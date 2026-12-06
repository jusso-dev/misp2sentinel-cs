using System.Text.Json.Nodes;
using Misp2Sentinel.Core.Models;

namespace Misp2Sentinel.Core.Clients;

public interface ISentinelClient
{
    Task<int> UploadIndicatorsAsync(
        IReadOnlyList<StixIndicator> indicators,
        CancellationToken cancellationToken = default);

    Task<StixUploadResult> UploadStixObjectsAsync(
        IReadOnlyList<JsonObject> stixObjects,
        string? sourceSystemOverride = null,
        CancellationToken cancellationToken = default);

    Task<bool> AlreadyInSentinelAsync(
        string stixPattern,
        CancellationToken cancellationToken = default);

    Task<SentinelQueryIndicatorsResponse?> QueryIndicatorsAsync(
        SentinelQueryIndicatorsRequest request,
        CancellationToken cancellationToken = default);

    Task<bool> DeleteIndicatorAsync(
        string indicatorName,
        CancellationToken cancellationToken = default);

    Task<int> RevokeIndicatorsAsync(
        IReadOnlyList<SentinelIndicatorResource> indicators,
        CancellationToken cancellationToken = default);
}
