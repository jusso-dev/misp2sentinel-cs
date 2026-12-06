using Microsoft.Extensions.Logging;
using Misp2Sentinel.Core.Clients;
using Misp2Sentinel.Core.Configuration;
using Misp2Sentinel.Core.Models;

namespace Misp2Sentinel.Core.Services;

/// <summary>
/// C# equivalent of delete-from-azure.py: queries recent indicators from Microsoft Sentinel
/// for the configured source system and revokes them via the STIX Objects Upload API.
/// </summary>
public sealed class RevokeService
{
    private readonly Misp2SentinelOptions _options;
    private readonly ISentinelClient _sentinelClient;
    private readonly ILogger<RevokeService> _logger;

    public RevokeService(
        Misp2SentinelOptions options,
        ISentinelClient sentinelClient,
        ILogger<RevokeService> logger)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _sentinelClient = sentinelClient ?? throw new ArgumentNullException(nameof(sentinelClient));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public async Task<(int Found, int Revoked)> RevokeLatestIndicatorsAsync(
        int maxIndicators = 10,
        CancellationToken cancellationToken = default)
    {
        if (maxIndicators <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxIndicators), "maxIndicators must be greater than 0.");
        }

        _logger.LogInformation("Querying up to {Max} latest indicators from Sentinel (source: {Source})",
            maxIndicators,
            _options.Integration.SourceSystem);

        var query = new SentinelQueryIndicatorsRequest
        {
            PageSize = maxIndicators,
            IncludeDisabled = false,
            Sources = [_options.Integration.SourceSystem],
            SortBy =
            [
                new SentinelSortColumn
                {
                    ItemKey = "lastUpdatedTimeUtc",
                    SortOrder = "descending",
                },
            ],
        };

        var response = await _sentinelClient.QueryIndicatorsAsync(query, cancellationToken).ConfigureAwait(false);
        var indicators = response?.GetItems() ?? [];
        _logger.LogInformation("Got {Count} results from Sentinel", indicators.Count);

        if (indicators.Count == 0)
        {
            _logger.LogInformation("No indicators to revoke");
            return (0, 0);
        }

        if (_options.Output.DryRun)
        {
            foreach (var ind in indicators)
            {
                _logger.LogInformation(
                    "Dry run - would revoke indicator: {Name} (pattern: {Pattern})",
                    ind.Name,
                    ind.Properties?.Pattern);
            }

            return (indicators.Count, 0);
        }

        var revoked = await _sentinelClient.RevokeIndicatorsAsync(indicators, cancellationToken).ConfigureAwait(false);
        _logger.LogInformation("Revoked {Count} indicators via STIX Objects API", revoked);
        return (indicators.Count, revoked);
    }
}
