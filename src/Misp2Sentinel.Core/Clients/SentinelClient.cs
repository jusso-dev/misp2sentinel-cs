using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Web;
using Microsoft.Extensions.Logging;
using Misp2Sentinel.Core.Configuration;
using Misp2Sentinel.Core.Conversion;
using Misp2Sentinel.Core.Models;

namespace Misp2Sentinel.Core.Clients;

public sealed partial class SentinelClient : ISentinelClient, IDisposable
{
    private const int SafeMarginSeconds = 3;
    private const int MaxUploadRateLimitRetries = 6;
    private const int MaxDeleteRateLimitAttempts = 4;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
    };

    private static readonly JsonSerializerOptions PrettyJsonOptions = new()
    {
        WriteIndented = true,
    };

    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;
    private readonly Misp2SentinelOptions _options;
    private readonly IEntraTokenProvider _tokenProvider;
    private readonly ILogger<SentinelClient> _logger;
    private readonly Func<TimeSpan, CancellationToken, Task> _delayAsync;
    private readonly Func<DateTimeOffset> _utcNow;

    public SentinelClient(
        Misp2SentinelOptions options,
        IEntraTokenProvider tokenProvider,
        ILogger<SentinelClient> logger,
        HttpClient? httpClient = null,
        Func<TimeSpan, CancellationToken, Task>? delayAsync = null,
        Func<DateTimeOffset>? utcNow = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _tokenProvider = tokenProvider ?? throw new ArgumentNullException(nameof(tokenProvider));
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
            _httpClient = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
            _ownsHttpClient = true;
        }
    }

    public async Task<int> UploadIndicatorsAsync(
        IReadOnlyList<StixIndicator> indicators,
        CancellationToken cancellationToken = default)
    {
        if (indicators.Count == 0)
        {
            return 0;
        }

        var (uploadUrl, indicatorValueKey) = GetUploadEndpoint();
        var batchSize = _options.Microsoft.MaxIndicatorsPerRequest;
        var requestsInWindow = 0;
        var windowStart = _utcNow();
        var totalSent = 0;
        var offset = 0;

        while (offset < indicators.Count)
        {
            if (requestsInWindow >= _options.Microsoft.MaxRequestsPerMinute)
            {
                var elapsed = _utcNow() - windowStart;
                var sleepTime = TimeSpan.FromSeconds(60 + SafeMarginSeconds) - elapsed;
                if (sleepTime > TimeSpan.Zero)
                {
                    _logger.LogInformation("Pausing upload for API request limit ({Seconds:F1}s)", sleepTime.TotalSeconds);
                    await _delayAsync(sleepTime, cancellationToken).ConfigureAwait(false);
                }

                requestsInWindow = 0;
                windowStart = _utcNow();
            }

            var count = Math.Min(batchSize, indicators.Count - offset);
            var batch = new List<StixIndicator>(count);
            for (var i = 0; i < count; i++)
            {
                batch.Add(indicators[offset + i]);
            }

            var requestBody = new Dictionary<string, object>
            {
                ["sourcesystem"] = _options.Integration.SourceSystem,
                [indicatorValueKey] = batch,
            };

            var attempt = 0;
            var batchSucceeded = false;
            var abortUpload = false;

            while (attempt <= MaxUploadRateLimitRetries)
            {
                var token = await _tokenProvider.GetAccessTokenAsync(_options.Microsoft, cancellationToken).ConfigureAwait(false);
                using var request = CreateAuthorizedJsonRequest(HttpMethod.Post, uploadUrl, token, requestBody);
                using var response = await _httpClient.SendAsync(request, cancellationToken).ConfigureAwait(false);
                var responseText = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                requestsInWindow++;

                _logger.LogDebug("{StatusCode} - {Response}", (int)response.StatusCode, responseText);

                if (response.StatusCode == HttpStatusCode.TooManyRequests)
                {
                    attempt++;
                    if (attempt > MaxUploadRateLimitRetries)
                    {
                        _logger.LogError("Giving up uploading batch after {Attempts} rate-limit retries", MaxUploadRateLimitRetries);
                        abortUpload = true;
                        break;
                    }

                    var retrySeconds = ParseRetryAfterSeconds(response, responseText, attempt);
                    var wait = TimeSpan.FromSeconds(retrySeconds + SafeMarginSeconds);
                    _logger.LogWarning("Rate limit exceeded. Retrying after {Seconds} seconds.", wait.TotalSeconds);
                    await _delayAsync(wait, cancellationToken).ConfigureAwait(false);
                    continue;
                }

                if (response.StatusCode == HttpStatusCode.OK)
                {
                    if (ResponseContainsErrors(responseText, out var parsedRoot))
                    {
                        if (_options.Output.SentinelWriteResponse && parsedRoot.HasValue)
                        {
                            var formatted = JsonSerializer.Serialize(parsedRoot.Value, PrettyJsonOptions);
                            await File.AppendAllTextAsync(_options.Output.SentinelResponseFile, formatted + Environment.NewLine, cancellationToken)
                                .ConfigureAwait(false);
                        }

                        _logger.LogError(
                            "Error when submitting indicators - error string received from Sentinel: {Response}",
                            responseText);
                        abortUpload = true;
                        break;
                    }

                    offset += count;
                    totalSent += count;
                    var remaining = indicators.Count - offset;
                    _logger.LogInformation(
                        "Indicators sent - request number: {RequestNumber} / indicators: {BatchCount} / remaining: {Remaining}",
                        requestsInWindow,
                        count,
                        remaining);
                    batchSucceeded = true;
                    break;
                }

                _logger.LogError(
                    "Error when submitting indicators. Non HTTP-200 response ({StatusCode}): {Response}",
                    (int)response.StatusCode,
                    responseText);
                abortUpload = true;
                break;
            }

            if (abortUpload || !batchSucceeded)
            {
                break;
            }
        }

        return totalSent;
    }

    public async Task<bool> AlreadyInSentinelAsync(
        string stixPattern,
        CancellationToken cancellationToken = default)
    {
        if (!_options.Microsoft.HasManagementApiSettings)
        {
            _logger.LogWarning(
                "Cannot check if indicator exists in Sentinel: SubscriptionId, ResourceGroupName, and WorkspaceName are required.");
            return false;
        }

        var extracted = StixPatternConverter.ExtractQueryPatternAndValue(stixPattern);
        if (extracted is null)
        {
            return false;
        }

        try
        {
            var query = new SentinelQueryIndicatorsRequest
            {
                Keywords = extracted.Value.Value,
                PageSize = 1,
                IncludeDisabled = false,
                PatternTypes = [extracted.Value.PatternType],
            };

            var result = await QueryIndicatorsAsync(query, cancellationToken).ConfigureAwait(false);
            if (result is null)
            {
                return false;
            }

            return (result.Value is { Count: > 0 }) || (result.Results is { Count: > 0 });
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogDebug(ex, "Error checking whether indicator {Pattern} exists in Sentinel", stixPattern);
            return false;
        }
    }

    public async Task<SentinelQueryIndicatorsResponse?> QueryIndicatorsAsync(
        SentinelQueryIndicatorsRequest request,
        CancellationToken cancellationToken = default)
    {
        if (!_options.Microsoft.HasManagementApiSettings)
        {
            _logger.LogError(
                "Sentinel management API query requires Microsoft:SubscriptionId, ResourceGroupName, and WorkspaceName.");
            return null;
        }

        var url = GetQueryIndicatorsUrl();
        var token = await _tokenProvider.GetAccessTokenAsync(_options.Microsoft, cancellationToken).ConfigureAwait(false);

        using var httpRequest = CreateAuthorizedJsonRequest(HttpMethod.Post, url, token, request);
        using var response = await _httpClient.SendAsync(httpRequest, cancellationToken).ConfigureAwait(false);
        var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

        if (response.StatusCode != HttpStatusCode.OK)
        {
            var snippet = body.Length > 300 ? body[..300] : body;
            _logger.LogError(
                "Error querying Sentinel indicators: HTTP {StatusCode} {Body}",
                (int)response.StatusCode,
                snippet);
            return null;
        }

        return JsonSerializer.Deserialize<SentinelQueryIndicatorsResponse>(body, JsonOptions);
    }

    public async Task<bool> DeleteIndicatorAsync(
        string indicatorName,
        CancellationToken cancellationToken = default)
    {
        if (!_options.Microsoft.HasManagementApiSettings)
        {
            _logger.LogError(
                "Deleting Sentinel indicators requires Microsoft:SubscriptionId, ResourceGroupName, and WorkspaceName.");
            return false;
        }

        var url = GetDeleteIndicatorUrl(indicatorName);

        for (var attempt = 0; attempt < MaxDeleteRateLimitAttempts; attempt++)
        {
            try
            {
                var token = await _tokenProvider.GetAccessTokenAsync(_options.Microsoft, cancellationToken).ConfigureAwait(false);
                using var request = new HttpRequestMessage(HttpMethod.Delete, url);
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                request.Headers.TryAddWithoutValidation("User-Agent", _options.Microsoft.UserAgent);

                using var response = await _httpClient.SendAsync(request, cancellationToken).ConfigureAwait(false);

                if (response.StatusCode is HttpStatusCode.OK or HttpStatusCode.NoContent)
                {
                    return true;
                }

                if (response.StatusCode == HttpStatusCode.NotFound)
                {
                    _logger.LogDebug("Indicator {Name} already gone (404)", indicatorName);
                    return true;
                }

                var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

                if (response.StatusCode == HttpStatusCode.TooManyRequests)
                {
                    var waitSeconds = ParseRetryAfterSeconds(response, body, attempt + 1);
                    _logger.LogWarning(
                        "Rate-limited deleting {Name} (attempt {Attempt}), sleeping {Seconds}s",
                        indicatorName,
                        attempt + 1,
                        waitSeconds);
                    await _delayAsync(TimeSpan.FromSeconds(waitSeconds), cancellationToken).ConfigureAwait(false);
                    continue;
                }

                var snippet = body.Length > 300 ? body[..300] : body;
                _logger.LogError(
                    "Failed to delete indicator {Name}: HTTP {StatusCode} {Body}",
                    indicatorName,
                    (int)response.StatusCode,
                    snippet);
                return false;
            }
            catch (HttpRequestException ex)
            {
                _logger.LogError(ex, "Exception deleting indicator {Name}", indicatorName);
                return false;
            }
        }

        _logger.LogError("Giving up deleting indicator {Name} after repeated 429s", indicatorName);
        return false;
    }

    public async Task<int> RevokeIndicatorsAsync(
        IReadOnlyList<SentinelIndicatorResource> indicators,
        CancellationToken cancellationToken = default)
    {
        if (indicators.Count == 0)
        {
            return 0;
        }

        var (uploadUrl, indicatorValueKey) = GetUploadEndpoint();
        var nowIso = _utcNow().ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.000Z", CultureInfo.InvariantCulture);

        var stixObjects = new List<StixIndicator>();
        foreach (var ind in indicators)
        {
            var props = ind.Properties;
            var externalId = props?.ExternalId;
            if (string.IsNullOrWhiteSpace(externalId))
            {
                if (!string.IsNullOrWhiteSpace(ind.Name))
                {
                    externalId = $"indicator--{ind.Name}";
                }
                else
                {
                    _logger.LogWarning("Skipping indicator without externalId or name");
                    continue;
                }
            }

            stixObjects.Add(new StixIndicator
            {
                Type = "indicator",
                SpecVersion = "2.1",
                Id = externalId,
                Created = !string.IsNullOrWhiteSpace(props?.Created) ? props.Created! : nowIso,
                Modified = nowIso,
                Pattern = !string.IsNullOrWhiteSpace(props?.Pattern) ? props.Pattern! : "[ipv4-addr:value = '0.0.0.0']",
                PatternType = "stix",
                PatternVersion = null,
                ValidFrom = !string.IsNullOrWhiteSpace(props?.ValidFrom) ? props.ValidFrom! : nowIso,
                Revoked = true,
            });
        }

        if (stixObjects.Count == 0)
        {
            return 0;
        }

        var revokedCount = 0;
        for (var i = 0; i < stixObjects.Count; i += 100)
        {
            var batch = stixObjects.GetRange(i, Math.Min(100, stixObjects.Count - i));
            var body = new Dictionary<string, object>
            {
                ["sourcesystem"] = _options.Integration.SourceSystem,
                [indicatorValueKey] = batch,
            };

            try
            {
                var token = await _tokenProvider.GetAccessTokenAsync(_options.Microsoft, cancellationToken).ConfigureAwait(false);
                using var request = CreateAuthorizedJsonRequest(HttpMethod.Post, uploadUrl, token, body);
                using var response = await _httpClient.SendAsync(request, cancellationToken).ConfigureAwait(false);
                var respText = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                var snippet = string.IsNullOrEmpty(respText)
                    ? "(empty)"
                    : (respText.Length > 500 ? respText[..500] : respText);

                _logger.LogDebug("Revoke upload response: HTTP {StatusCode} {Body}", (int)response.StatusCode, snippet);

                if (response.StatusCode == HttpStatusCode.OK)
                {
                    revokedCount += batch.Count;
                }
                else
                {
                    _logger.LogError(
                        "Error revoking indicators (batch {Batch}): HTTP {StatusCode} {Body}",
                        i / 100,
                        (int)response.StatusCode,
                        snippet);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "Exception revoking indicators (batch {Batch})", i / 100);
            }
        }

        return revokedCount;
    }

    public static string? ExtractSkipToken(SentinelQueryIndicatorsResponse response)
    {
        if (!string.IsNullOrWhiteSpace(response.NextLink) &&
            Uri.TryCreate(response.NextLink, UriKind.Absolute, out var uri))
        {
            var query = HttpUtility.ParseQueryString(uri.Query);
            var token = query["$skipToken"] ?? query["skipToken"];
            if (!string.IsNullOrWhiteSpace(token))
            {
                return token;
            }
        }

        return !string.IsNullOrWhiteSpace(response.SkipToken) ? response.SkipToken : null;
    }

    private (string Url, string ValueKey) GetUploadEndpoint()
    {
        var workspaceId = _options.Microsoft.WorkspaceId;
        var apiVersion = _options.Microsoft.ApiVersion;

        if (_options.Microsoft.NewUploadApi)
        {
            return (
                $"https://api.ti.sentinel.azure.com/workspaces/{workspaceId}/threat-intelligence-stix-objects:upload?api-version={apiVersion}",
                "stixobjects");
        }

        return (
            $"https://sentinelus.azure-api.net/{workspaceId}/threatintelligence:upload-indicators?api-version={apiVersion}",
            "value");
    }

    private string GetQueryIndicatorsUrl()
    {
        return $"https://management.azure.com/subscriptions/{_options.Microsoft.SubscriptionId}" +
               $"/resourceGroups/{_options.Microsoft.ResourceGroupName}" +
               $"/providers/Microsoft.OperationalInsights/workspaces/{_options.Microsoft.WorkspaceName}" +
               $"/providers/Microsoft.SecurityInsights/threatIntelligence/main/queryIndicators" +
               $"?api-version={_options.Microsoft.DeleteApiVersion}";
    }

    private string GetDeleteIndicatorUrl(string indicatorName)
    {
        return $"https://management.azure.com/subscriptions/{_options.Microsoft.SubscriptionId}" +
               $"/resourceGroups/{_options.Microsoft.ResourceGroupName}" +
               $"/providers/Microsoft.OperationalInsights/workspaces/{_options.Microsoft.WorkspaceName}" +
               $"/providers/Microsoft.SecurityInsights/threatIntelligence/main/indicators/{Uri.EscapeDataString(indicatorName)}" +
               $"?api-version={_options.Microsoft.DeleteApiVersion}";
    }

    private HttpRequestMessage CreateAuthorizedJsonRequest(HttpMethod method, string url, string accessToken, object body)
    {
        var request = new HttpRequestMessage(method, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        request.Headers.TryAddWithoutValidation("User-Agent", _options.Microsoft.UserAgent);
        request.Content = new StringContent(
            JsonSerializer.Serialize(body, JsonOptions),
            Encoding.UTF8,
            "application/json");
        return request;
    }

    private static bool ResponseContainsErrors(string responseText, out JsonElement? parsedRoot)
    {
        parsedRoot = null;
        if (string.IsNullOrWhiteSpace(responseText))
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(responseText);
            if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                doc.RootElement.TryGetProperty("errors", out var errorsProp) &&
                errorsProp.ValueKind == JsonValueKind.Array &&
                errorsProp.GetArrayLength() > 0)
            {
                parsedRoot = doc.RootElement.Clone();
                return true;
            }
        }
        catch (JsonException)
        {
            // Non-JSON 200 response is treated as success (matching upstream)
        }

        return false;
    }

    [GeneratedRegex(@"(\d+)\s+second", RegexOptions.IgnoreCase)]
    private static partial Regex RetrySecondsRegex();

    internal static double ParseRetryAfterSeconds(HttpResponseMessage response, string responseBody, int attempt)
    {
        if (response.Headers.RetryAfter is { Delta: not null } retryDelta)
        {
            return Math.Max(1, retryDelta.Delta.Value.TotalSeconds);
        }

        if (response.Headers.TryGetValues("Retry-After", out var values))
        {
            var raw = values.FirstOrDefault();
            if (double.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out var parsedHeader) && parsedHeader > 0)
            {
                return parsedHeader;
            }
        }

        if (!string.IsNullOrWhiteSpace(responseBody))
        {
            try
            {
                using var doc = JsonDocument.Parse(responseBody);
                if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                    doc.RootElement.TryGetProperty("message", out var msgProp) &&
                    msgProp.ValueKind == JsonValueKind.String)
                {
                    var msg = msgProp.GetString() ?? string.Empty;
                    var match = RetrySecondsRegex().Match(msg);
                    if (match.Success && double.TryParse(match.Groups[1].Value, NumberStyles.Float, CultureInfo.InvariantCulture, out var parsedMsg))
                    {
                        return Math.Max(1, parsedMsg);
                    }
                }
            }
            catch (JsonException)
            {
                // Ignore non-JSON body
            }
        }

        return Math.Pow(2, Math.Max(0, attempt - 1));
    }

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }
    }
}
