using System.Globalization;

namespace Misp2Sentinel.Cli;

public enum CliCommand
{
    Sync,
    CheckConfig,
    Revoke,
    Help,
    Version,
}

public sealed class CliArguments
{
    public CliCommand Command { get; init; } = CliCommand.Sync;
    public string? ConfigPath { get; init; }
    public Guid? EventUuid { get; init; }
    public bool VerifyRecentToIdsChange { get; init; }
    public bool DeleteOutdatedIndicators { get; init; }
    public bool DryRunOverride { get; init; }
    public bool VerboseOverride { get; init; }
    public bool NoLogFile { get; init; }
    public bool AdoLogging { get; init; }
    public int MaxIndicators { get; init; } = 10;
    public string? ParseError { get; init; }
}

public static class CliCommandParser
{
    public static CliArguments Parse(string[] args)
    {
        var command = CliCommand.Sync;
        string? configPath = null;
        Guid? eventUuid = null;
        var verifyToIds = false;
        var deleteOutdated = false;
        var dryRun = false;
        var verbose = false;
        var noLogFile = false;
        var adoLogging = false;
        var maxIndicators = 10;

        var startIndex = 0;
        if (args.Length > 0 && !args[0].StartsWith('-'))
        {
            var sub = args[0].Trim().ToLowerInvariant();
            switch (sub)
            {
                case "sync":
                    command = CliCommand.Sync;
                    startIndex = 1;
                    break;
                case "check-config":
                case "check":
                    command = CliCommand.CheckConfig;
                    startIndex = 1;
                    break;
                case "revoke":
                case "delete-from-azure":
                    command = CliCommand.Revoke;
                    startIndex = 1;
                    break;
                case "help":
                    return new CliArguments { Command = CliCommand.Help };
                case "version":
                    return new CliArguments { Command = CliCommand.Version };
                default:
                    return new CliArguments
                    {
                        Command = CliCommand.Help,
                        ParseError = $"Unknown command '{args[0]}'. Expected one of: sync, check-config, revoke.",
                    };
            }
        }

        for (var i = startIndex; i < args.Length; i++)
        {
            var arg = args[i];
            switch (arg)
            {
                case "-h":
                case "--help":
                    return new CliArguments { Command = CliCommand.Help };
                case "--version":
                    return new CliArguments { Command = CliCommand.Version };
                case "-c":
                case "--config":
                    if (i + 1 >= args.Length)
                    {
                        return new CliArguments { ParseError = $"Missing value for '{arg}'." };
                    }
                    configPath = args[++i];
                    break;
                case "--uuid":
                    if (i + 1 >= args.Length)
                    {
                        return new CliArguments { ParseError = "Missing value for '--uuid'." };
                    }
                    var rawUuid = args[++i].Trim();
                    if (!Guid.TryParse(rawUuid, out var parsedUuid))
                    {
                        return new CliArguments { ParseError = $"Invalid UUID parameter provided: '{rawUuid}'." };
                    }
                    eventUuid = parsedUuid;
                    break;
                case "--verify-recent-toids-change":
                    verifyToIds = true;
                    break;
                case "--delete-outdated-indicators":
                    deleteOutdated = true;
                    break;
                case "--dry-run":
                    dryRun = true;
                    break;
                case "-v":
                case "--verbose":
                    verbose = true;
                    break;
                case "--no-log-file":
                    noLogFile = true;
                    break;
                case "--ado-logging":
                    adoLogging = true;
                    break;
                case "--max-indicators":
                    if (i + 1 >= args.Length)
                    {
                        return new CliArguments { ParseError = "Missing value for '--max-indicators'." };
                    }
                    if (!int.TryParse(args[++i], NumberStyles.Integer, CultureInfo.InvariantCulture, out maxIndicators) ||
                        maxIndicators <= 0)
                    {
                        return new CliArguments { ParseError = "Value for '--max-indicators' must be a positive integer." };
                    }
                    break;
                default:
                    return new CliArguments { ParseError = $"Unknown option '{arg}'." };
            }
        }

        return new CliArguments
        {
            Command = command,
            ConfigPath = configPath,
            EventUuid = eventUuid,
            VerifyRecentToIdsChange = verifyToIds,
            DeleteOutdatedIndicators = deleteOutdated,
            DryRunOverride = dryRun,
            VerboseOverride = verbose,
            NoLogFile = noLogFile,
            AdoLogging = adoLogging,
            MaxIndicators = maxIndicators,
        };
    }

    public static string GetHelpText() => """
        misp2sentinel — MISP to Microsoft Sentinel STIX 2.1 indicator synchronization (C# / .NET 10)

        USAGE:
          misp2sentinel [command] [options]

        COMMANDS:
          sync            Fetch MISP events, convert attributes to STIX 2.1, and upload to Sentinel (default)
          check-config    Verify connectivity and authentication against both MISP and Microsoft Entra
          revoke          Query the latest MISP indicators in Sentinel and revoke them via the STIX Objects API

        OPTIONS:
          -c, --config <path>              Path to JSON configuration file (default: ./appsettings.json if present)
          --uuid <event-uuid>              Process a single MISP event by UUID (sync)
          --verify-recent-toids-change     Find MISP attributes flipped to to_ids=False and delete from Sentinel (sync)
          --delete-outdated-indicators     Delete expired Sentinel indicators whose validUntil is in the past (sync)
          --max-indicators <n>             Maximum indicators to revoke (revoke, default: 10)
          --dry-run                        Process indicators / cleanup without modifying Sentinel
          --no-log-file                    Disable file logging (stdout only; useful for CI/CD and containers)
          --ado-logging                    Emit Azure DevOps Pipelines logging commands (auto-enabled on TF_BUILD=True)
          -v, --verbose                    Enable debug-level logging
          --version                        Show version information
          -h, --help                       Show this help message
        """;
}
