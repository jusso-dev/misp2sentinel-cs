using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Misp2Sentinel.Core.Configuration;
using Misp2Sentinel.Core.Models;

namespace Misp2Sentinel.Core.Clients;

public sealed class MispClient : IMispClient, IDisposable
{
    private const int DecayingPageSize = 10000;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
    };

    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;
    private readonly MispOptions _options;
    private readonly ILogger<MispClient> _logger;

    public MispClient(MispOptions options, ILogger<MispClient> logger, HttpClient? httpClient = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));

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

    public static HttpClient CreateHttpClient(MispOptions options)
    {
        var handler = new HttpClientHandler();
        if (!options.VerifyCert)
        {
            handler.ServerCertificateCustomValidationCallback =
                HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
        }

        var client = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromMinutes(5),
        };
        return client;
    }

    public async Task<IReadOnlyList<MispEvent>> SearchEventsAsync(
        IReadOnlyDictionary<string, JsonElement> filters,
        int? limit = null,
        int? page = null,
        CancellationToken cancellationToken = default)
    {
        var payload = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["returnFormat"] = "json",
        };

        foreach (var (key, value) in filters)
        {
            payload[key] = value;
        }

        if (limit.HasValue && !payload.ContainsKey("limit"))
        {
            payload["limit"] = limit.Value;
        }

        if (page.HasValue && !payload.ContainsKey("page"))
        {
            payload["page"] = page.Value;
        }

        var json = await PostMispAsync("/events/restSearch", payload, cancellationToken).ConfigureAwait(false);
        return ParseEventsResponse(json);
    }

    public async Task<IReadOnlyDictionary<string, double?>> GetDecayingScoresAsync(
        int decayingModel,
        IReadOnlyCollection<string> acceptedAttributeTypes,
        string? eventUuid = null,
        CancellationToken cancellationToken = default)
    {
        _logger.LogInformation("Querying MISP for attribute decay scores (model {Model})", decayingModel);

        var decayingCache = new Dictionary<string, double?>(StringComparer.OrdinalIgnoreCase);
        var page = 1;
        var missingScoreCount = 0;

        while (true)
        {
            var payload = new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["returnFormat"] = "json",
                ["to_ids"] = 1,
                ["decayingModel"] = decayingModel.ToString(),
                ["includeDecayScore"] = true,
                ["type"] = acceptedAttributeTypes.ToArray(),
                ["limit"] = DecayingPageSize,
                ["page"] = page,
            };

            if (!string.IsNullOrWhiteSpace(eventUuid))
            {
                payload["eventid"] = eventUuid;
            }

            var json = await PostMispAsync("/attributes/restSearch", payload, cancellationToken).ConfigureAwait(false);
            var attributes = ParseAttributesResponse(json);

            if (attributes.Count == 0)
            {
                break;
            }

            foreach (var attribute in attributes)
            {
                if (string.IsNullOrWhiteSpace(attribute.Uuid))
                {
                    continue;
                }

                double? score = attribute.DecayScores is { Count: > 0 }
                    ? attribute.DecayScores[0].Score
                    : null;

                if (!score.HasValue)
                {
                    missingScoreCount++;
                }

                if (!decayingCache.TryGetValue(attribute.Uuid, out var currentScore) ||
                    !currentScore.HasValue ||
                    (score.HasValue && score.Value > currentScore.Value))
                {
                    decayingCache[attribute.Uuid] = score;
                }
            }

            if (attributes.Count < DecayingPageSize)
            {
                break;
            }

            page++;
        }

        _logger.LogInformation(
            "Initialized MISP decaying cache with {Count} unique attribute UUIDs",
            decayingCache.Count);

        if (missingScoreCount > 0)
        {
            _logger.LogDebug(
                "No usable decay score for {Count} attribute(s) with decaying model {Model}",
                missingScoreCount,
                decayingModel);
        }

        return decayingCache;
    }

    public async Task<IReadOnlyList<string>> GetToIdsDisabledValuesAsync(
        string timeframe,
        IReadOnlyCollection<string> acceptedAttributeTypes,
        CancellationToken cancellationToken = default)
    {
        _logger.LogInformation(
            "Querying MISP for attributes with to_ids=False changed in the last {Timeframe}",
            timeframe);

        var payload = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["returnFormat"] = "json",
            ["to_ids"] = 0,
            ["timestamp"] = timeframe,
            ["type"] = acceptedAttributeTypes.ToArray(),
        };

        var json = await PostMispAsync("/attributes/restSearch", payload, cancellationToken).ConfigureAwait(false);
        var attributes = ParseAttributesResponse(json);

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var values = new List<string>();
        foreach (var attr in attributes)
        {
            if (!string.IsNullOrEmpty(attr.Value) && seen.Add(attr.Value))
            {
                values.Add(attr.Value);
            }
        }

        _logger.LogInformation(
            "Found {Count} unique attribute values with to_ids recently set to False",
            values.Count);

        return values;
    }

    private async Task<string> PostMispAsync(
        string relativePath,
        object payload,
        CancellationToken cancellationToken)
    {
        var baseUrl = _options.Domain.TrimEnd('/');
        var url = $"{baseUrl}{relativePath}";

        using var request = new HttpRequestMessage(HttpMethod.Post, url);
        request.Headers.TryAddWithoutValidation("Authorization", _options.ApiKey);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        request.Content = new StringContent(
            JsonSerializer.Serialize(payload, JsonOptions),
            Encoding.UTF8,
            "application/json");

        using var response = await _httpClient.SendAsync(request, cancellationToken).ConfigureAwait(false);
        var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

        if (!response.IsSuccessStatusCode)
        {
            var snippet = body.Length > 500 ? body[..500] : body;
            throw new HttpRequestException(
                $"MISP API request to {relativePath} failed with HTTP {(int)response.StatusCode}: {snippet}",
                null,
                response.StatusCode);
        }

        return body;
    }

    public static IReadOnlyList<MispEvent> ParseEventsResponse(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return [];
        }

        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;

        JsonElement arrayElement;
        if (root.ValueKind == JsonValueKind.Array)
        {
            arrayElement = root;
        }
        else if (root.ValueKind == JsonValueKind.Object &&
                 root.TryGetProperty("response", out var responseProp) &&
                 responseProp.ValueKind == JsonValueKind.Array)
        {
            arrayElement = responseProp;
        }
        else
        {
            return [];
        }

        var events = new List<MispEvent>();
        foreach (var item in arrayElement.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            if (item.TryGetProperty("Event", out var eventProp))
            {
                var ev = eventProp.Deserialize<MispEvent>(JsonOptions);
                if (ev is not null)
                {
                    events.Add(ev);
                }
            }
            else
            {
                var ev = item.Deserialize<MispEvent>(JsonOptions);
                if (ev is not null && !string.IsNullOrEmpty(ev.Uuid))
                {
                    events.Add(ev);
                }
            }
        }

        return events;
    }

    public static IReadOnlyList<MispAttribute> ParseAttributesResponse(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return [];
        }

        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;

        JsonElement attrArray;
        if (root.ValueKind == JsonValueKind.Array)
        {
            attrArray = root;
        }
        else if (root.ValueKind == JsonValueKind.Object)
        {
            if (root.TryGetProperty("Attribute", out var directAttr) && directAttr.ValueKind == JsonValueKind.Array)
            {
                attrArray = directAttr;
            }
            else if (root.TryGetProperty("response", out var respProp))
            {
                if (respProp.ValueKind == JsonValueKind.Array)
                {
                    attrArray = respProp;
                }
                else if (respProp.ValueKind == JsonValueKind.Object &&
                         respProp.TryGetProperty("Attribute", out var nestedAttr) &&
                         nestedAttr.ValueKind == JsonValueKind.Array)
                {
                    attrArray = nestedAttr;
                }
                else
                {
                    return [];
                }
            }
            else
            {
                return [];
            }
        }
        else
        {
            return [];
        }

        return attrArray.Deserialize<List<MispAttribute>>(JsonOptions) ?? [];
    }

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }
    }
}
