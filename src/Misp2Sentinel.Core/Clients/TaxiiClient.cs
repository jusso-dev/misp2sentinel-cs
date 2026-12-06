using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Microsoft.Extensions.Logging;
using Misp2Sentinel.Core.Configuration;
using Misp2Sentinel.Core.Conversion;
using Misp2Sentinel.Core.Models;

namespace Misp2Sentinel.Core.Clients;

public sealed partial class TaxiiClient : ITaxiiClient, IDisposable
{
    private const int MaxRateLimitRetries = 5;
    private const string Taxii21MediaType = "application/taxii+json;version=2.1";
    private const string Taxii20MediaType = "application/vnd.oasis.taxii+json; version=2.0";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
    };

    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;
    private readonly TaxiiOptions _options;
    private readonly ILogger<TaxiiClient> _logger;
    private readonly Func<TimeSpan, CancellationToken, Task> _delayAsync;
    private readonly Func<DateTimeOffset> _utcNow;

    public TaxiiClient(
        TaxiiOptions options,
        ILogger<TaxiiClient> logger,
        HttpClient? httpClient = null,
        Func<TimeSpan, CancellationToken, Task>? delayAsync = null,
        Func<DateTimeOffset>? utcNow = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _delayAsync = delayAsync ?? ((span, ct) => Task.Delay(span, ct));
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);

        if (httpClient is not null)
        {
            _httpClient = httpClient;
            _ownsHttpClient = false;
        }
        else
        {
            _httpClient = CreateHttpClient(options);
            _ownsHttpClient = true;
        }
    }

    public static HttpClient CreateHttpClient(TaxiiOptions options)
    {
        var handler = new HttpClientHandler();
        if (!options.VerifyCert)
        {
            handler.ServerCertificateCustomValidationCallback =
                HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
        }

        return new HttpClient(handler)
        {
            Timeout = TimeSpan.FromMinutes(5),
        };
    }

    public async Task<TaxiiDiscoveryResponse?> DiscoverAsync(CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(_options.DiscoveryUrl))
        {
            return null;
        }

        _logger.LogInformation("Discovering TAXII server at {Url}", _options.DiscoveryUrl);
        var (status, body, _) = await SendTaxiiGetAsync(_options.DiscoveryUrl, null, cancellationToken).ConfigureAwait(false);
        if ((int)status < 200 || (int)status >= 300)
        {
            var snippet = body.Length > 400 ? body[..400] : body;
            throw new HttpRequestException(
                $"TAXII discovery request to {_options.DiscoveryUrl} failed with HTTP {(int)status}: {snippet}",
                null,
                status);
        }

        var discovery = JsonSerializer.Deserialize<TaxiiDiscoveryResponse>(body, JsonOptions);
        if (discovery is not null && Uri.TryCreate(_options.DiscoveryUrl, UriKind.Absolute, out var baseUri))
        {
            if (!string.IsNullOrWhiteSpace(discovery.Default))
            {
                discovery.Default = ResolveUrl(baseUri, discovery.Default);
            }

            if (discovery.ApiRoots is not null)
            {
                discovery.ApiRoots = discovery.ApiRoots
                    .Where(r => !string.IsNullOrWhiteSpace(r))
                    .Select(r => ResolveUrl(baseUri, r))
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();
            }
        }

        return discovery;
    }

    public async Task<IReadOnlyList<TaxiiCollection>> GetCollectionsAsync(
        string apiRootUrl,
        CancellationToken cancellationToken = default)
    {
        var collectionsUrl = $"{apiRootUrl.TrimEnd('/')}/collections/";
        _logger.LogInformation("Listing TAXII collections at {Url}", collectionsUrl);

        var (status, body, _) = await SendTaxiiGetAsync(collectionsUrl, null, cancellationToken).ConfigureAwait(false);
        if ((int)status < 200 || (int)status >= 300)
        {
            var snippet = body.Length > 400 ? body[..400] : body;
            throw new HttpRequestException(
                $"TAXII collections request to {collectionsUrl} failed with HTTP {(int)status}: {snippet}",
                null,
                status);
        }

        var parsed = JsonSerializer.Deserialize<TaxiiCollectionsResponse>(body, JsonOptions);
        return parsed?.Collections ?? [];
    }

    public async Task<TaxiiFetchResult> FetchAllObjectsAsync(CancellationToken cancellationToken = default)
    {
        var result = new TaxiiFetchResult();

        if (IsTaxii1Protocol())
        {
            await FetchTaxii1Async(result, cancellationToken).ConfigureAwait(false);
            return result;
        }

        // Case 1: Direct Collection objects URL provided
        if (!string.IsNullOrWhiteSpace(_options.CollectionUrl))
        {
            var url = _options.CollectionUrl.Trim();
            if (!url.EndsWith("/objects/", StringComparison.OrdinalIgnoreCase) &&
                !url.EndsWith("/objects", StringComparison.OrdinalIgnoreCase))
            {
                url = $"{url.TrimEnd('/')}/objects/";
            }

            result.CollectionsPolled++;
            await FetchTaxii2CollectionObjectsAsync(url, result, cancellationToken).ConfigureAwait(false);
            return result;
        }

        // Case 2: Resolve API root(s) via ApiRootUrl or DiscoveryUrl
        var apiRoots = new List<string>();
        if (!string.IsNullOrWhiteSpace(_options.ApiRootUrl))
        {
            apiRoots.Add(_options.ApiRootUrl.Trim());
        }
        else if (!string.IsNullOrWhiteSpace(_options.DiscoveryUrl))
        {
            var discovery = await DiscoverAsync(cancellationToken).ConfigureAwait(false);
            if (discovery is null)
            {
                throw new InvalidOperationException("TAXII discovery returned an empty response.");
            }

            if (!string.IsNullOrWhiteSpace(discovery.Default))
            {
                apiRoots.Add(discovery.Default);
            }

            if (discovery.ApiRoots is { Count: > 0 })
            {
                foreach (var root in discovery.ApiRoots)
                {
                    if (!apiRoots.Contains(root, StringComparer.OrdinalIgnoreCase))
                    {
                        apiRoots.Add(root);
                    }
                }
            }
        }

        if (apiRoots.Count == 0)
        {
            throw new InvalidOperationException("No TAXII API roots discovered or configured.");
        }

        var targetIds = new HashSet<string>(
            _options.CollectionIds.Where(c => !string.IsNullOrWhiteSpace(c)).Select(c => c.Trim()),
            StringComparer.OrdinalIgnoreCase);

        foreach (var apiRoot in apiRoots)
        {
            IReadOnlyList<TaxiiCollection> collections;
            try
            {
                collections = await GetCollectionsAsync(apiRoot, cancellationToken).ConfigureAwait(false);
            }
            catch (HttpRequestException ex) when (apiRoots.Count > 1)
            {
                _logger.LogWarning(ex, "Failed to query collections from API root {ApiRoot}; continuing", apiRoot);
                result.Warnings.Add($"Failed to query collections from {apiRoot}: {ex.Message}");
                continue;
            }

            var selected = collections
                .Where(c => c.CanRead)
                .Where(c => targetIds.Count == 0 ||
                            targetIds.Contains(c.Id) ||
                            (!string.IsNullOrWhiteSpace(c.Alias) && targetIds.Contains(c.Alias)) ||
                            (!string.IsNullOrWhiteSpace(c.Title) && targetIds.Contains(c.Title)))
                .ToList();

            foreach (var col in selected)
            {
                var objectsUrl = $"{apiRoot.TrimEnd('/')}/collections/{Uri.EscapeDataString(col.Id)}/objects/";
                _logger.LogInformation(
                    "Polling TAXII collection '{Title}' ({Id}) at {Url}",
                    col.Title ?? col.Id,
                    col.Id,
                    objectsUrl);
                result.CollectionsPolled++;
                await FetchTaxii2CollectionObjectsAsync(objectsUrl, result, cancellationToken).ConfigureAwait(false);
            }
        }

        return result;
    }

    private async Task FetchTaxii2CollectionObjectsAsync(
        string collectionObjectsUrl,
        TaxiiFetchResult result,
        CancellationToken cancellationToken)
    {
        var isTaxii20 = _options.ProtocolVersion.Trim().StartsWith("2.0", StringComparison.Ordinal);
        var resolvedAddedAfter = ResolveAddedAfter(_options.AddedAfter, _utcNow());
        string? nextCursor = null;
        var rangeStart = 0;
        var seenCursors = new HashSet<string>(StringComparer.Ordinal);
        var page = 0;

        while (page < _options.MaxPages)
        {
            page++;
            var requestUrl = BuildObjectsQueryUrl(collectionObjectsUrl, resolvedAddedAfter, nextCursor, isTaxii20);
            string? rangeHeader = isTaxii20
                ? $"items={rangeStart}-{rangeStart + _options.PageLimit - 1}"
                : null;

            var (status, body, headers) = await SendTaxiiGetAsync(requestUrl, rangeHeader, cancellationToken)
                .ConfigureAwait(false);

            if (status == HttpStatusCode.NotFound && page == 1)
            {
                _logger.LogWarning("TAXII collection returned 404 Not Found: {Url}", requestUrl);
                result.Warnings.Add($"Collection returned 404 Not Found: {requestUrl}");
                break;
            }

            if (status == HttpStatusCode.RequestedRangeNotSatisfiable)
            {
                // TAXII 2.0 end of range pagination
                break;
            }

            if ((int)status < 200 || (int)status >= 300)
            {
                var snippet = body.Length > 400 ? body[..400] : body;
                throw new HttpRequestException(
                    $"TAXII objects request to {requestUrl} failed with HTTP {(int)status}: {snippet}",
                    null,
                    status);
            }

            result.PagesFetched++;

            if (headers.TryGetValue("X-TAXII-Date-Added-Last", out var dateAddedLast) &&
                !string.IsNullOrWhiteSpace(dateAddedLast))
            {
                result.LastDateAdded = dateAddedLast;
            }

            if (string.IsNullOrWhiteSpace(body))
            {
                break;
            }

            var parsed = StixFeedParser.Parse(body, requestUrl);
            result.Objects.AddRange(parsed.Objects);
            result.Warnings.AddRange(parsed.Warnings);

            // Check TAXII 2.1 envelope pagination ("more" & "next")
            var hasMore = false;
            string? nextFromBody = null;
            try
            {
                using var doc = JsonDocument.Parse(body);
                if (doc.RootElement.ValueKind == JsonValueKind.Object)
                {
                    if (doc.RootElement.TryGetProperty("more", out var moreProp) &&
                        moreProp.ValueKind == JsonValueKind.True)
                    {
                        hasMore = true;
                    }

                    if (doc.RootElement.TryGetProperty("next", out var nextProp) &&
                        nextProp.ValueKind == JsonValueKind.String)
                    {
                        nextFromBody = nextProp.GetString();
                    }
                }
            }
            catch (JsonException)
            {
                // Already handled by StixFeedParser
            }

            if (hasMore && !string.IsNullOrWhiteSpace(nextFromBody))
            {
                if (!seenCursors.Add(nextFromBody))
                {
                    _logger.LogWarning("Stopping TAXII pagination: repeated 'next' cursor '{Next}'", nextFromBody);
                    break;
                }

                nextCursor = nextFromBody;
                continue;
            }

            // Check TAXII 2.0 Content-Range pagination ("items 0-99/250")
            if (headers.TryGetValue("Content-Range", out var contentRange) &&
                TryParseContentRange(contentRange, out var rangeEnd, out var totalItems))
            {
                if (rangeEnd + 1 < totalItems)
                {
                    rangeStart = rangeEnd + 1;
                    continue;
                }
            }
            else if (isTaxii20 && status == HttpStatusCode.PartialContent && parsed.Objects.Count > 0)
            {
                rangeStart += parsed.Objects.Count;
                continue;
            }

            break;
        }
    }

    private async Task FetchTaxii1Async(TaxiiFetchResult result, CancellationToken cancellationToken)
    {
        var pollUrl = !string.IsNullOrWhiteSpace(_options.PollServiceUrl)
            ? _options.PollServiceUrl.Trim()
            : (!string.IsNullOrWhiteSpace(_options.CollectionUrl)
                ? _options.CollectionUrl.Trim()
                : _options.DiscoveryUrl.Trim());

        var collectionNames = new List<string>();
        if (!string.IsNullOrWhiteSpace(_options.CollectionName))
        {
            collectionNames.Add(_options.CollectionName.Trim());
        }
        else if (_options.CollectionIds.Count > 0)
        {
            collectionNames.AddRange(_options.CollectionIds.Where(c => !string.IsNullOrWhiteSpace(c)).Select(c => c.Trim()));
        }
        else
        {
            collectionNames.Add("default");
        }

        var beginTimestamp = ResolveAddedAfter(_options.AddedAfter, _utcNow());
        var isHttps = pollUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase);

        foreach (var collectionName in collectionNames)
        {
            result.CollectionsPolled++;
            var msgId = Guid.NewGuid().ToString("N");
            var pollXml = BuildTaxii11PollRequestXml(msgId, collectionName, beginTimestamp);

            var (status, body) = await SendTaxii1PostAsync(pollUrl, pollXml, isHttps, cancellationToken).ConfigureAwait(false);
            if ((int)status < 200 || (int)status >= 300)
            {
                var snippet = body.Length > 400 ? body[..400] : body;
                throw new HttpRequestException(
                    $"TAXII 1.x poll request to {pollUrl} failed with HTTP {(int)status}: {snippet}",
                    null,
                    status);
            }

            result.PagesFetched++;
            var parsed = StixFeedParser.Parse(body, pollUrl);
            result.Objects.AddRange(parsed.Objects);
            result.Warnings.AddRange(parsed.Warnings);

            // Handle TAXII 1.1 multi-part Poll_Fulfillment if more="true"
            var page = 1;
            while (page < _options.MaxPages && TryGetTaxii1MoreInfo(body, out var resultId, out var partNum))
            {
                page++;
                var fulfillXml = BuildTaxii11PollFulfillmentXml(Guid.NewGuid().ToString("N"), collectionName, resultId, partNum + 1);
                (status, body) = await SendTaxii1PostAsync(pollUrl, fulfillXml, isHttps, cancellationToken).ConfigureAwait(false);
                if ((int)status < 200 || (int)status >= 300)
                {
                    break;
                }

                result.PagesFetched++;
                var nextParsed = StixFeedParser.Parse(body, pollUrl);
                result.Objects.AddRange(nextParsed.Objects);
                result.Warnings.AddRange(nextParsed.Warnings);
            }
        }
    }

    private async Task<(HttpStatusCode Status, string Body, Dictionary<string, string> Headers)> SendTaxiiGetAsync(
        string url,
        string? rangeHeader,
        CancellationToken cancellationToken)
    {
        var isTaxii20 = _options.ProtocolVersion.Trim().StartsWith("2.0", StringComparison.Ordinal);

        for (var attempt = 0; attempt <= MaxRateLimitRetries; attempt++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.TryAddWithoutValidation("Accept", isTaxii20 ? Taxii20MediaType : Taxii21MediaType);
            if (!string.IsNullOrWhiteSpace(rangeHeader))
            {
                request.Headers.TryAddWithoutValidation("Range", rangeHeader);
            }

            ApplyAuthenticationAndCustomHeaders(request);

            using var response = await _httpClient.SendAsync(request, cancellationToken).ConfigureAwait(false);
            var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

            if (response.StatusCode == HttpStatusCode.TooManyRequests && attempt < MaxRateLimitRetries)
            {
                var waitSeconds = SentinelClient.ParseRetryAfterSeconds(response, body, attempt + 1);
                _logger.LogWarning("TAXII server rate-limited request ({Url}). Retrying after {Seconds}s.", url, waitSeconds);
                await _delayAsync(TimeSpan.FromSeconds(waitSeconds), cancellationToken).ConfigureAwait(false);
                continue;
            }

            var headerDict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var h in response.Headers)
            {
                headerDict[h.Key] = string.Join(", ", h.Value);
            }
            foreach (var h in response.Content.Headers)
            {
                headerDict[h.Key] = string.Join(", ", h.Value);
            }

            return (response.StatusCode, body, headerDict);
        }

        throw new HttpRequestException($"TAXII request to {url} exceeded maximum rate-limit retries.");
    }

    private async Task<(HttpStatusCode Status, string Body)> SendTaxii1PostAsync(
        string url,
        string xmlBody,
        bool isHttps,
        CancellationToken cancellationToken)
    {
        for (var attempt = 0; attempt <= MaxRateLimitRetries; attempt++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, url);
            request.Headers.TryAddWithoutValidation("Accept", "application/xml");
            request.Headers.TryAddWithoutValidation("X-TAXII-Content-Type", "urn:taxii.mitre.org:message:xml:1.1");
            request.Headers.TryAddWithoutValidation("X-TAXII-Services", "urn:taxii.mitre.org:services:1.1");
            request.Headers.TryAddWithoutValidation("X-TAXII-Accept", "urn:taxii.mitre.org:message:xml:1.1");
            request.Headers.TryAddWithoutValidation(
                "X-TAXII-Protocol",
                isHttps ? "urn:taxii.mitre.org:protocol:https:1.0" : "urn:taxii.mitre.org:protocol:http:1.0");
            ApplyAuthenticationAndCustomHeaders(request);
            request.Content = new StringContent(xmlBody, Encoding.UTF8, "application/xml");

            using var response = await _httpClient.SendAsync(request, cancellationToken).ConfigureAwait(false);
            var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

            if (response.StatusCode == HttpStatusCode.TooManyRequests && attempt < MaxRateLimitRetries)
            {
                var waitSeconds = SentinelClient.ParseRetryAfterSeconds(response, body, attempt + 1);
                _logger.LogWarning("TAXII 1.x server rate-limited poll ({Url}). Retrying after {Seconds}s.", url, waitSeconds);
                await _delayAsync(TimeSpan.FromSeconds(waitSeconds), cancellationToken).ConfigureAwait(false);
                continue;
            }

            return (response.StatusCode, body);
        }

        throw new HttpRequestException($"TAXII 1.x poll request to {url} exceeded maximum rate-limit retries.");
    }

    private void ApplyAuthenticationAndCustomHeaders(HttpRequestMessage request)
    {
        if (!string.IsNullOrWhiteSpace(_options.BearerToken))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _options.BearerToken.Trim());
        }
        else if (!string.IsNullOrWhiteSpace(_options.Username))
        {
            var rawCreds = $"{_options.Username}:{_options.Password ?? string.Empty}";
            var encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(rawCreds));
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic", encoded);
        }

        if (!string.IsNullOrWhiteSpace(_options.ApiKey))
        {
            var headerName = string.IsNullOrWhiteSpace(_options.ApiKeyHeader)
                ? "X-API-Key"
                : _options.ApiKeyHeader.Trim();
            request.Headers.TryAddWithoutValidation(headerName, _options.ApiKey);
        }

        foreach (var (key, value) in _options.CustomHeaders)
        {
            if (!string.IsNullOrWhiteSpace(key) && value is not null)
            {
                request.Headers.TryAddWithoutValidation(key.Trim(), value);
            }
        }
    }

    private string BuildObjectsQueryUrl(
        string baseUrl,
        string? addedAfter,
        string? nextCursor,
        bool isTaxii20)
    {
        var queryParts = new List<string>();
        if (!isTaxii20 && _options.PageLimit > 0)
        {
            queryParts.Add($"limit={_options.PageLimit}");
        }

        if (!string.IsNullOrWhiteSpace(addedAfter))
        {
            queryParts.Add($"added_after={Uri.EscapeDataString(addedAfter)}");
        }

        if (!string.IsNullOrWhiteSpace(nextCursor))
        {
            queryParts.Add($"next={Uri.EscapeDataString(nextCursor)}");
        }

        if (_options.MatchTypes.Count > 0)
        {
            var joined = string.Join(",", _options.MatchTypes.Where(t => !string.IsNullOrWhiteSpace(t)).Select(t => t.Trim()));
            if (joined.Length > 0)
            {
                queryParts.Add($"match[type]={Uri.EscapeDataString(joined)}");
            }
        }

        if (queryParts.Count == 0)
        {
            return baseUrl;
        }

        var separator = baseUrl.Contains('?') ? "&" : "?";
        return $"{baseUrl}{separator}{string.Join("&", queryParts)}";
    }

    private bool IsTaxii1Protocol()
    {
        var ver = _options.ProtocolVersion?.Trim() ?? "2.1";
        if (ver.StartsWith("1.", StringComparison.Ordinal) || ver == "1")
        {
            return true;
        }

        return !string.IsNullOrWhiteSpace(_options.PollServiceUrl) &&
               string.IsNullOrWhiteSpace(_options.DiscoveryUrl) &&
               string.IsNullOrWhiteSpace(_options.ApiRootUrl) &&
               string.IsNullOrWhiteSpace(_options.CollectionUrl);
    }

    [GeneratedRegex(@"^(\d+)\s*([smhdw])$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RelativeWindowRegex();

    internal static string? ResolveAddedAfter(string? rawAddedAfter, DateTimeOffset utcNow)
    {
        if (string.IsNullOrWhiteSpace(rawAddedAfter))
        {
            return null;
        }

        var trimmed = rawAddedAfter.Trim();
        var relMatch = RelativeWindowRegex().Match(trimmed);
        if (relMatch.Success && int.TryParse(relMatch.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var amount))
        {
            var unit = relMatch.Groups[2].Value.ToLowerInvariant();
            var dt = unit switch
            {
                "s" => utcNow.AddSeconds(-amount),
                "m" => utcNow.AddMinutes(-amount),
                "h" => utcNow.AddHours(-amount),
                "d" => utcNow.AddDays(-amount),
                "w" => utcNow.AddDays(-amount * 7),
                _ => utcNow,
            };
            return dt.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.000Z", CultureInfo.InvariantCulture);
        }

        if (StixValidator.TryParseIsoTimestamp(trimmed, out var parsed))
        {
            return parsed.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.000Z", CultureInfo.InvariantCulture);
        }

        return trimmed;
    }

    [GeneratedRegex(@"items\s+(\d+)-(\d+)/(\d+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ContentRangeRegex();

    internal static bool TryParseContentRange(string contentRange, out int rangeEnd, out int total)
    {
        rangeEnd = 0;
        total = 0;
        var match = ContentRangeRegex().Match(contentRange);
        if (!match.Success)
        {
            return false;
        }

        return int.TryParse(match.Groups[2].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out rangeEnd) &&
               int.TryParse(match.Groups[3].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out total);
    }

    private static string ResolveUrl(Uri baseUri, string relativeOrAbsolute)
    {
        var trimmed = relativeOrAbsolute.Trim();
        if (Uri.TryCreate(trimmed, UriKind.Absolute, out var abs) &&
            (string.Equals(abs.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ||
             string.Equals(abs.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
        {
            return abs.ToString();
        }

        return new Uri(baseUri, trimmed).ToString();
    }

    private static string BuildTaxii11PollRequestXml(string messageId, string collectionName, string? beginTimestamp)
    {
        var escapedCollection = SecurityElement.Escape(collectionName);
        var beginNode = !string.IsNullOrWhiteSpace(beginTimestamp)
            ? $"<taxii_11:Exclusive_Begin_Timestamp>{SecurityElement.Escape(beginTimestamp)}</taxii_11:Exclusive_Begin_Timestamp>"
            : string.Empty;

        return $"""
            <taxii_11:Poll_Request xmlns:taxii_11="http://taxii.mitre.org/messages/taxii_xml_binding-1.1" message_id="{messageId}" collection_name="{escapedCollection}">
              {beginNode}
              <taxii_11:Poll_Parameters allow_asynch="false">
                <taxii_11:Response_Type>FULL</taxii_11:Response_Type>
              </taxii_11:Poll_Parameters>
            </taxii_11:Poll_Request>
            """;
    }

    private static string BuildTaxii11PollFulfillmentXml(string messageId, string collectionName, string resultId, int resultPartNumber)
    {
        return $"""
            <taxii_11:Poll_Fulfillment xmlns:taxii_11="http://taxii.mitre.org/messages/taxii_xml_binding-1.1" message_id="{messageId}" collection_name="{SecurityElement.Escape(collectionName)}" result_id="{SecurityElement.Escape(resultId)}" result_part_number="{resultPartNumber}" />
            """;
    }

    private static bool TryGetTaxii1MoreInfo(string xmlBody, out string resultId, out int partNumber)
    {
        resultId = string.Empty;
        partNumber = 1;
        try
        {
            var doc = XDocument.Parse(xmlBody);
            var root = doc.Root;
            if (root is null) return false;

            var moreAttr = root.Attribute("more")?.Value;
            if (!string.Equals(moreAttr, "true", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            resultId = root.Attribute("result_id")?.Value ?? string.Empty;
            if (string.IsNullOrWhiteSpace(resultId))
            {
                return false;
            }

            if (int.TryParse(root.Attribute("result_part_number")?.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedPart))
            {
                partNumber = parsedPart;
            }

            return true;
        }
        catch
        {
            return false;
        }
    }

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }
    }
}
