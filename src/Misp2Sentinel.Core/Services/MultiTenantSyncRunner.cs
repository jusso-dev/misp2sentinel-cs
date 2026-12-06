using System.Diagnostics;
using Microsoft.Extensions.Logging;
using Misp2Sentinel.Core.Clients;
using Misp2Sentinel.Core.Configuration;
using Misp2Sentinel.Core.Models;

namespace Misp2Sentinel.Core.Services;

public sealed class MultiTenantSyncRunner
{
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<MultiTenantSyncRunner> _logger;

    public MultiTenantSyncRunner(ILoggerFactory loggerFactory)
    {
        _loggerFactory = loggerFactory ?? throw new ArgumentNullException(nameof(loggerFactory));
        _logger = loggerFactory.CreateLogger<MultiTenantSyncRunner>();
    }

    public async Task<IReadOnlyList<RunStatistics>> RunAllAsync(
        Misp2SentinelOptions options,
        SyncRunOptions? runOptions = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();

        var targets = GetTargets(options);
        var results = new List<RunStatistics>();

        using var tokenProvider = new EntraTokenProvider(_loggerFactory.CreateLogger<EntraTokenProvider>());

        // 1. MISP sync (when MISP is configured)
        if (options.HasMispConfigured)
        {
            using var mispClient = new MispClient(options.Misp, _loggerFactory.CreateLogger<MispClient>());

            foreach (var targetOptions in targets)
            {
                LogTarget(targetOptions);
                using var sentinelClient = new SentinelClient(
                    targetOptions,
                    tokenProvider,
                    _loggerFactory.CreateLogger<SentinelClient>());

                var syncService = new SyncService(
                    targetOptions,
                    mispClient,
                    sentinelClient,
                    _loggerFactory.CreateLogger<SyncService>());

                var stats = await syncService.RunAsync(runOptions, cancellationToken).ConfigureAwait(false);
                results.Add(stats);
            }
        }

        // 2. STIX log/file ingestion (read once, push to all targets)
        if (options.HasStixConfigured)
        {
            results.AddRange(await RunStixForTargetsAsync(options, targets, tokenProvider, cancellationToken).ConfigureAwait(false));
        }

        // 3. TAXII feed polling (poll once, push to all targets)
        if (options.HasTaxiiConfigured)
        {
            results.AddRange(await RunTaxiiForTargetsAsync(options, targets, tokenProvider, cancellationToken).ConfigureAwait(false));
        }

        return results;
    }

    public async Task<IReadOnlyList<RunStatistics>> RunStixAllAsync(
        Misp2SentinelOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.ValidateForStix();

        var targets = GetTargets(options);
        using var tokenProvider = new EntraTokenProvider(_loggerFactory.CreateLogger<EntraTokenProvider>());
        return await RunStixForTargetsAsync(options, targets, tokenProvider, cancellationToken).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<RunStatistics>> RunTaxiiAllAsync(
        Misp2SentinelOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.ValidateForTaxii();

        var targets = GetTargets(options);
        using var tokenProvider = new EntraTokenProvider(_loggerFactory.CreateLogger<EntraTokenProvider>());
        return await RunTaxiiForTargetsAsync(options, targets, tokenProvider, cancellationToken).ConfigureAwait(false);
    }

    private async Task<List<RunStatistics>> RunStixForTargetsAsync(
        Misp2SentinelOptions rootOptions,
        List<Misp2SentinelOptions> targets,
        IEntraTokenProvider tokenProvider,
        CancellationToken cancellationToken)
    {
        var results = new List<RunStatistics>(targets.Count);
        var stixLogger = _loggerFactory.CreateLogger<StixIngestionService>();

        // Read all configured files / directories / URLs / stdin once so multi-tenant runs never re-read stdin or remote URLs
        using var firstSentinel = new SentinelClient(targets[0], tokenProvider, _loggerFactory.CreateLogger<SentinelClient>());
        using var readerService = new StixIngestionService(targets[0], firstSentinel, stixLogger);
        var rawObjects = await readerService.ReadConfiguredSourcesAsync(cancellationToken).ConfigureAwait(false);

        var sourceSystem = !string.IsNullOrWhiteSpace(rootOptions.Stix.SourceSystem)
            ? rootOptions.Stix.SourceSystem
            : rootOptions.Integration.SourceSystem;

        for (var i = 0; i < targets.Count; i++)
        {
            var targetOptions = targets[i];
            LogTarget(targetOptions);

            if (i == 0)
            {
                var sw = Stopwatch.StartNew();
                var stats = await readerService.NormalizeAndUploadAsync(
                    rawObjects,
                    "STIX",
                    sourceSystem,
                    sw,
                    cancellationToken).ConfigureAwait(false);
                results.Add(stats);
            }
            else
            {
                using var sentinelClient = new SentinelClient(
                    targetOptions,
                    tokenProvider,
                    _loggerFactory.CreateLogger<SentinelClient>());
                using var stixService = new StixIngestionService(targetOptions, sentinelClient, stixLogger);
                var sw = Stopwatch.StartNew();
                var stats = await stixService.NormalizeAndUploadAsync(
                    rawObjects,
                    "STIX",
                    sourceSystem,
                    sw,
                    cancellationToken).ConfigureAwait(false);
                results.Add(stats);
            }
        }

        return results;
    }

    private async Task<List<RunStatistics>> RunTaxiiForTargetsAsync(
        Misp2SentinelOptions rootOptions,
        List<Misp2SentinelOptions> targets,
        IEntraTokenProvider tokenProvider,
        CancellationToken cancellationToken)
    {
        var results = new List<RunStatistics>(targets.Count);
        var stixLogger = _loggerFactory.CreateLogger<StixIngestionService>();

        using var taxiiClient = new TaxiiClient(rootOptions.Taxii, _loggerFactory.CreateLogger<TaxiiClient>());
        var fetchResult = await taxiiClient.FetchAllObjectsAsync(cancellationToken).ConfigureAwait(false);

        foreach (var warning in fetchResult.Warnings)
        {
            _logger.LogWarning("TAXII warning: {Warning}", warning);
        }

        _logger.LogInformation(
            "Fetched {ObjectCount} raw STIX object(s) from {Collections} TAXII collection(s) across {Pages} page(s)",
            fetchResult.Objects.Count,
            fetchResult.CollectionsPolled,
            fetchResult.PagesFetched);

        var sourceSystem = !string.IsNullOrWhiteSpace(rootOptions.Taxii.SourceSystem)
            ? rootOptions.Taxii.SourceSystem
            : rootOptions.Integration.SourceSystem;

        foreach (var targetOptions in targets)
        {
            LogTarget(targetOptions);
            using var sentinelClient = new SentinelClient(
                targetOptions,
                tokenProvider,
                _loggerFactory.CreateLogger<SentinelClient>());
            using var stixService = new StixIngestionService(targetOptions, sentinelClient, stixLogger);
            var sw = Stopwatch.StartNew();
            var stats = await stixService.NormalizeAndUploadAsync(
                fetchResult.Objects,
                "TAXII",
                sourceSystem,
                sw,
                cancellationToken).ConfigureAwait(false);
            results.Add(stats);
        }

        return results;
    }

    private static List<Misp2SentinelOptions> GetTargets(Misp2SentinelOptions options)
        => options.Tenants.Count > 0
            ? options.Tenants.Select(options.CloneForTenant).ToList()
            : [options];

    private void LogTarget(Misp2SentinelOptions targetOptions)
    {
        _logger.LogInformation("Tenant: {Tenant}", targetOptions.Microsoft.Tenant);
        _logger.LogInformation("Client ID: {ClientId}", targetOptions.Microsoft.ClientId);
        _logger.LogInformation("Workspace ID: {WorkspaceId}", targetOptions.Microsoft.WorkspaceId);
        _logger.LogInformation(
            "Client Secret (obfuscated): {Secret}",
            ConfigurationLoader.ObfuscateSecret(targetOptions.Microsoft.ClientSecret));
    }
}
