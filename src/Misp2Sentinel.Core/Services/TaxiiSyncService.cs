using System.Diagnostics;
using Microsoft.Extensions.Logging;
using Misp2Sentinel.Core.Clients;
using Misp2Sentinel.Core.Configuration;
using Misp2Sentinel.Core.Models;

namespace Misp2Sentinel.Core.Services;

/// <summary>
/// Polls STIX threat intelligence from a TAXII 2.1, TAXII 2.0, or TAXII 1.x server,
/// normalizes all objects to STIX 2.1, and uploads them to Microsoft Sentinel.
/// </summary>
public sealed class TaxiiSyncService
{
    private readonly Misp2SentinelOptions _options;
    private readonly ITaxiiClient _taxiiClient;
    private readonly ISentinelClient _sentinelClient;
    private readonly ILogger<TaxiiSyncService> _logger;
    private readonly ILogger<StixIngestionService> _stixLogger;
    private readonly Func<DateTimeOffset> _utcNow;

    public TaxiiSyncService(
        Misp2SentinelOptions options,
        ITaxiiClient taxiiClient,
        ISentinelClient sentinelClient,
        ILogger<TaxiiSyncService> logger,
        ILogger<StixIngestionService>? stixLogger = null,
        Func<DateTimeOffset>? utcNow = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _taxiiClient = taxiiClient ?? throw new ArgumentNullException(nameof(taxiiClient));
        _sentinelClient = sentinelClient ?? throw new ArgumentNullException(nameof(sentinelClient));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _stixLogger = stixLogger ?? Microsoft.Extensions.Logging.Abstractions.NullLogger<StixIngestionService>.Instance;
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
    }

    public async Task<RunStatistics> RunAsync(CancellationToken cancellationToken = default)
    {
        var stopwatch = Stopwatch.StartNew();

        _logger.LogInformation(
            "Polling TAXII {Version} feed ({Endpoint})",
            _options.Taxii.ProtocolVersion,
            !string.IsNullOrWhiteSpace(_options.Taxii.CollectionUrl)
                ? _options.Taxii.CollectionUrl
                : (!string.IsNullOrWhiteSpace(_options.Taxii.ApiRootUrl)
                    ? _options.Taxii.ApiRootUrl
                    : (!string.IsNullOrWhiteSpace(_options.Taxii.PollServiceUrl)
                        ? _options.Taxii.PollServiceUrl
                        : _options.Taxii.DiscoveryUrl)));

        var fetchResult = await _taxiiClient.FetchAllObjectsAsync(cancellationToken).ConfigureAwait(false);

        foreach (var warning in fetchResult.Warnings)
        {
            _logger.LogWarning("TAXII warning: {Warning}", warning);
        }

        _logger.LogInformation(
            "Fetched {ObjectCount} raw STIX object(s) from {Collections} TAXII collection(s) across {Pages} page(s)",
            fetchResult.Objects.Count,
            fetchResult.CollectionsPolled,
            fetchResult.PagesFetched);

        if (!string.IsNullOrWhiteSpace(fetchResult.LastDateAdded))
        {
            _logger.LogInformation("TAXII latest date added cursor: {LastDateAdded}", fetchResult.LastDateAdded);
        }

        var sourceSystem = !string.IsNullOrWhiteSpace(_options.Taxii.SourceSystem)
            ? _options.Taxii.SourceSystem
            : _options.Integration.SourceSystem;

        using var ingestionService = new StixIngestionService(
            _options,
            _sentinelClient,
            _stixLogger,
            utcNow: _utcNow);

        return await ingestionService.NormalizeAndUploadAsync(
            fetchResult.Objects,
            "TAXII",
            sourceSystem,
            stopwatch,
            cancellationToken).ConfigureAwait(false);
    }
}
