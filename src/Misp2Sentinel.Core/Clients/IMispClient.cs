using System.Text.Json;
using Misp2Sentinel.Core.Models;

namespace Misp2Sentinel.Core.Clients;

public interface IMispClient
{
    Task<IReadOnlyList<MispEvent>> SearchEventsAsync(
        IReadOnlyDictionary<string, JsonElement> filters,
        int? limit = null,
        int? page = null,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyDictionary<string, double?>> GetDecayingScoresAsync(
        int decayingModel,
        IReadOnlyCollection<string> acceptedAttributeTypes,
        string? eventUuid = null,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<string>> GetToIdsDisabledValuesAsync(
        string timeframe,
        IReadOnlyCollection<string> acceptedAttributeTypes,
        CancellationToken cancellationToken = default);
}
