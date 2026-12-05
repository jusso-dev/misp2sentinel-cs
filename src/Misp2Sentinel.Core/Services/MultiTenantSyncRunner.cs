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

        var targets = options.Tenants.Count > 0
            ? options.Tenants.Select(options.CloneForTenant).ToList()
            : [options];

        var results = new List<RunStatistics>(targets.Count);

        using var mispClient = new MispClient(options.Misp, _loggerFactory.CreateLogger<MispClient>());
        using var tokenProvider = new EntraTokenProvider(_loggerFactory.CreateLogger<EntraTokenProvider>());

        foreach (var targetOptions in targets)
        {
            _logger.LogInformation("Tenant: {Tenant}", targetOptions.Microsoft.Tenant);
            _logger.LogInformation("Client ID: {ClientId}", targetOptions.Microsoft.ClientId);
            _logger.LogInformation("Workspace ID: {WorkspaceId}", targetOptions.Microsoft.WorkspaceId);
            _logger.LogInformation(
                "Client Secret (obfuscated): {Secret}",
                ConfigurationLoader.ObfuscateSecret(targetOptions.Microsoft.ClientSecret));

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

        return results;
    }
}
