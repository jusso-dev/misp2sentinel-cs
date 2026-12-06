using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace Misp2Sentinel.Core.Models;

public sealed class TaxiiDiscoveryResponse
{
    [JsonPropertyName("title")]
    public string? Title { get; set; }

    [JsonPropertyName("description")]
    public string? Description { get; set; }

    [JsonPropertyName("contact")]
    public string? Contact { get; set; }

    [JsonPropertyName("default")]
    public string? Default { get; set; }

    [JsonPropertyName("api_roots")]
    public List<string>? ApiRoots { get; set; }
}

public sealed class TaxiiCollectionsResponse
{
    [JsonPropertyName("collections")]
    public List<TaxiiCollection>? Collections { get; set; }
}

public sealed class TaxiiCollection
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("title")]
    public string? Title { get; set; }

    [JsonPropertyName("description")]
    public string? Description { get; set; }

    [JsonPropertyName("alias")]
    public string? Alias { get; set; }

    [JsonPropertyName("can_read")]
    public bool CanRead { get; set; } = true;

    [JsonPropertyName("can_write")]
    public bool CanWrite { get; set; }

    [JsonPropertyName("media_types")]
    public List<string>? MediaTypes { get; set; }
}

public sealed class TaxiiFetchResult
{
    public List<JsonObject> Objects { get; } = [];
    public int PagesFetched { get; set; }
    public int CollectionsPolled { get; set; }
    public string? LastDateAdded { get; set; }
    public List<string> Warnings { get; } = [];
}
