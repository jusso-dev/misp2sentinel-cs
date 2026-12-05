using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Logging;
using Misp2Sentinel.Core.Configuration;
using Misp2Sentinel.Core.Services;

namespace Misp2Sentinel.AzureFunction;

public sealed class Misp2SentinelFunction
{
    private readonly MultiTenantSyncRunner _syncRunner;
    private readonly ILogger<Misp2SentinelFunction> _logger;

    public Misp2SentinelFunction(
        MultiTenantSyncRunner syncRunner,
        ILogger<Misp2SentinelFunction> logger)
    {
        _syncRunner = syncRunner ?? throw new ArgumentNullException(nameof(syncRunner));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    [Function("MISP2Sentinel")]
    public async Task RunAsync(
        [TimerTrigger("%timerTriggerSchedule%")] TimerInfo timerInfo,
        CancellationToken cancellationToken)
    {
        var utcTimestamp = DateTimeOffset.UtcNow.ToString("O");

        if (timerInfo.IsPastDue)
        {
            _logger.LogInformation("The timer is past due!");
        }

        _logger.LogInformation("Start MISP2Sentinel");

        var options = await ConfigurationLoader.LoadAsync(logger: _logger, cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        // Azure Function defaults (matching upstream AzureFunction/MISP2Sentinel/config.py)
        if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("days_to_expire_start")) &&
            string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("Integration__DaysToExpireStart")))
        {
            options.Integration.DaysToExpireStart = "current_date";
        }

        // In Azure Functions (especially WEBSITE_RUN_FROM_PACKAGE=1), wwwroot is read-only.
        // Redirect relative debug output paths into the writable temp directory.
        if (!Path.IsPathRooted(options.Output.ParsedIndicatorsFile))
        {
            options.Output.ParsedIndicatorsFile = Path.Combine(Path.GetTempPath(), options.Output.ParsedIndicatorsFile);
        }

        if (!Path.IsPathRooted(options.Output.SentinelResponseFile))
        {
            options.Output.SentinelResponseFile = Path.Combine(Path.GetTempPath(), options.Output.SentinelResponseFile);
        }

        await _syncRunner.RunAllAsync(options, cancellationToken: cancellationToken).ConfigureAwait(false);

        _logger.LogInformation("End MISP2Sentinel");
        _logger.LogInformation("C# timer trigger function ran at {Timestamp}", utcTimestamp);
    }
}
