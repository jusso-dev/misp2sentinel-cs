using System.Reflection;
using Microsoft.Extensions.Logging;
using Misp2Sentinel.Cli;
using Misp2Sentinel.Core.Clients;
using Misp2Sentinel.Core.Configuration;
using Misp2Sentinel.Core.Logging;
using Misp2Sentinel.Core.Services;

var parsed = CliCommandParser.Parse(args);
if (!string.IsNullOrEmpty(parsed.ParseError))
{
    Console.Error.WriteLine($"Error: {parsed.ParseError}");
    Console.Error.WriteLine();
    Console.Error.WriteLine(CliCommandParser.GetHelpText());
    return 1;
}

if (parsed.Command == CliCommand.Help)
{
    Console.WriteLine(CliCommandParser.GetHelpText());
    return 0;
}

if (parsed.Command == CliCommand.Version)
{
    var version = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "1.0.0";
    Console.WriteLine($"misp2sentinel {version}");
    return 0;
}

using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    cts.Cancel();
};

Misp2SentinelOptions options;
try
{
    options = await ConfigurationLoader.LoadAsync(parsed.ConfigPath, cancellationToken: cts.Token);
    if (parsed.DryRunOverride)
    {
        options.Output.DryRun = true;
    }

    if (parsed.VerboseOverride)
    {
        options.Output.VerboseLog = true;
    }

    if (parsed.NoLogFile)
    {
        options.Output.LogFile = string.Empty;
    }

    options.Validate();
}
catch (Exception ex)
{
    if (parsed.AdoLogging || AzureDevOpsLoggerProvider.IsRunningInAzurePipelines())
    {
        Console.WriteLine($"##vso[task.logissue type=error]Configuration error: {ex.Message}");
    }
    Console.Error.WriteLine($"Configuration error: {ex.Message}");
    return 1;
}

var adoEnabled = parsed.AdoLogging || AzureDevOpsLoggerProvider.IsRunningInAzurePipelines();
var minLevel = options.Output.VerboseLog ? LogLevel.Debug : LogLevel.Information;
using var loggerFactory = LoggerFactory.Create(builder =>
{
    builder.SetMinimumLevel(minLevel);
    builder.AddSimpleConsole(console =>
    {
        console.TimestampFormat = "yyyy-MM-dd HH:mm:ss ";
        console.SingleLine = true;
    });

    if (adoEnabled)
    {
        builder.AddProvider(new AzureDevOpsLoggerProvider());
    }

    if (!string.IsNullOrWhiteSpace(options.Output.LogFile))
    {
        builder.AddProvider(new FileLoggerProvider(options.Output.LogFile, minLevel));
    }
});

var logger = loggerFactory.CreateLogger("misp2sentinel");

try
{
    switch (parsed.Command)
    {
        case CliCommand.Sync:
        {
            logger.LogInformation("====== Start MISP2Sentinel ======");
            if (parsed.EventUuid.HasValue)
            {
                logger.LogInformation("Valid UUID parameter provided: {Uuid}", parsed.EventUuid.Value);
            }

            var runner = new MultiTenantSyncRunner(loggerFactory);
            var stats = await runner.RunAllAsync(
                options,
                new SyncRunOptions
                {
                    EventUuid = parsed.EventUuid,
                    VerifyRecentToIdsChange = parsed.VerifyRecentToIdsChange,
                    DeleteOutdatedIndicators = parsed.DeleteOutdatedIndicators,
                },
                cts.Token);

            if (adoEnabled)
            {
                AzureDevOpsLoggerProvider.EmitSyncVariables(stats);
            }

            logger.LogInformation("====== End MISP2Sentinel ======");
            return 0;
        }

        case CliCommand.CheckConfig:
        {
            using var mispClient = new MispClient(options.Misp, loggerFactory.CreateLogger<MispClient>());
            using var tokenProvider = new EntraTokenProvider(loggerFactory.CreateLogger<EntraTokenProvider>());
            var checker = new ConfigCheckService(
                options,
                mispClient,
                tokenProvider,
                loggerFactory.CreateLogger<ConfigCheckService>());

            var result = await checker.CheckAsync(cts.Token);
            Console.WriteLine($"MISP  : {(result.MispOk ? "OK" : "FAIL")} - {result.MispMessage}");
            Console.WriteLine($"Azure : {(result.AzureOk ? "OK" : "FAIL")} - {result.AzureMessage}");
            return result.OverallSuccess ? 0 : 1;
        }

        case CliCommand.Revoke:
        {
            logger.LogInformation("Start MISP2Sentinel - Revoke indicators in Microsoft Sentinel");
            var targetOptions = options.Tenants.Count > 0
                ? options.CloneForTenant(options.Tenants[0])
                : options;

            using var tokenProvider = new EntraTokenProvider(loggerFactory.CreateLogger<EntraTokenProvider>());
            using var sentinelClient = new SentinelClient(
                targetOptions,
                tokenProvider,
                loggerFactory.CreateLogger<SentinelClient>());
            var revokeService = new RevokeService(
                targetOptions,
                sentinelClient,
                loggerFactory.CreateLogger<RevokeService>());

            await revokeService.RevokeLatestIndicatorsAsync(parsed.MaxIndicators, cts.Token);
            logger.LogInformation("End MISP2Sentinel - Revoke");
            return 0;
        }

        default:
            return 1;
    }
}
catch (OperationCanceledException)
{
    logger.LogWarning("Operation cancelled.");
    return 130;
}
catch (Exception ex)
{
    logger.LogError(ex, "MISP2Sentinel failed with an unhandled error");
    return 1;
}
