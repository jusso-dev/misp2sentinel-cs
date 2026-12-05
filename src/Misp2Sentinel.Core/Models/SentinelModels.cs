using System.Text.Json.Serialization;

namespace Misp2Sentinel.Core.Models;

public sealed class SentinelQueryIndicatorsRequest
{
    [JsonPropertyName("keywords")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Keywords { get; set; }

    [JsonPropertyName("pageSize")]
    public int PageSize { get; set; } = 100;

    [JsonPropertyName("includeDisabled")]
    public bool IncludeDisabled { get; set; } = false;

    [JsonPropertyName("patternTypes")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<string>? PatternTypes { get; set; }

    [JsonPropertyName("sources")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<string>? Sources { get; set; }

    [JsonPropertyName("maxValidUntil")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? MaxValidUntil { get; set; }

    [JsonPropertyName("skipToken")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? SkipToken { get; set; }

    [JsonPropertyName("sortBy")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public List<SentinelSortColumn>? SortBy { get; set; }
}

public sealed class SentinelSortColumn
{
    [JsonPropertyName("itemKey")]
    public string ItemKey { get; set; } = string.Empty;

    [JsonPropertyName("sortOrder")]
    public string SortOrder { get; set; } = "descending";
}

public sealed class SentinelQueryIndicatorsResponse
{
    [JsonPropertyName("value")]
    public List<SentinelIndicatorResource>? Value { get; set; }

    [JsonPropertyName("results")]
    public List<SentinelIndicatorResource>? Results { get; set; }

    [JsonPropertyName("nextLink")]
    public string? NextLink { get; set; }

    [JsonPropertyName("skipToken")]
    public string? SkipToken { get; set; }
}

public sealed class SentinelIndicatorResource
{
    [JsonPropertyName("id")]
    public string? Id { get; set; }

    [JsonPropertyName("name")]
    public string? Name { get; set; }

    [JsonPropertyName("properties")]
    public SentinelIndicatorProperties? Properties { get; set; }
}

public sealed class SentinelIndicatorProperties
{
    [JsonPropertyName("externalId")]
    public string? ExternalId { get; set; }

    [JsonPropertyName("pattern")]
    public string? Pattern { get; set; }

    [JsonPropertyName("validFrom")]
    public string? ValidFrom { get; set; }

    [JsonPropertyName("validUntil")]
    public string? ValidUntil { get; set; }

    [JsonPropertyName("created")]
    public string? Created { get; set; }

    [JsonPropertyName("source")]
    public string? Source { get; set; }
}

public sealed class RunStatistics
{
    public TimeSpan Duration { get; set; }
    public bool DryRun { get; set; }
    public int IndicatorsPushed { get; set; }
    public int IndicatorsSkippedAlreadyPresent { get; set; }
    public bool VerifiedToIdsChange { get; set; }
    public int ToIdsDeleted { get; set; }
    public int ToIdsNotFound { get; set; }
    public bool DeletedOutdatedIndicators { get; set; }
    public int OutdatedDeleted { get; set; }
    public int OutdatedFailed { get; set; }
}

public sealed class ConfigCheckResult
{
    public bool MispOk { get; set; }
    public string MispMessage { get; set; } = string.Empty;
    public string? SampleEventInfo { get; set; }

    public bool AzureOk { get; set; }
    public string AzureMessage { get; set; } = string.Empty;

    public bool OverallSuccess => MispOk && AzureOk;
}
