using System.Globalization;

namespace Misp2Sentinel.Cli;

public enum CliCommand
{
    Sync,
    IngestStix,
    SyncTaxii,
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

    // STIX / TAXII options
    public List<string> InputPaths { get; init; } = [];
    public bool Recursive { get; init; }
    public string? SourceSystemOverride { get; init; }
    public bool IndicatorsOnly { get; init; }
    public bool NoConvertObservables { get; init; }
    public bool IncludeExpired { get; init; }
    public bool SkipRevoked { get; init; }

    public string? TaxiiUrl { get; init; }
    public string? TaxiiApiRootUrl { get; init; }
    public string? TaxiiCollectionUrl { get; init; }
    public List<string> TaxiiCollections { get; init; } = [];
    public string? TaxiiVersion { get; init; }
    public string? TaxiiAddedAfter { get; init; }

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

        var inputPaths = new List<string>();
        var recursive = false;
        string? sourceSystemOverride = null;
        var indicatorsOnly = false;
        var noConvertObservables = false;
        var includeExpired = false;
        var skipRevoked = false;

        string? taxiiUrl = null;
        string? taxiiApiRootUrl = null;
        string? taxiiCollectionUrl = null;
        var taxiiCollections = new List<string>();
        string? taxiiVersion = null;
        string? taxiiAddedAfter = null;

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
                case "ingest-stix":
                case "stix":
                case "ingest":
                    command = CliCommand.IngestStix;
                    startIndex = 1;
                    break;
                case "sync-taxii":
                case "taxii":
                    command = CliCommand.SyncTaxii;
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
                        ParseError = $"Unknown command '{args[0]}'. Expected one of: sync, ingest-stix, sync-taxii, check-config, revoke.",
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
                case "-i":
                case "--input":
                    if (i + 1 >= args.Length)
                    {
                        return new CliArguments { ParseError = $"Missing value for '{arg}'." };
                    }
                    inputPaths.Add(args[++i]);
                    break;
                case "--recursive":
                    recursive = true;
                    break;
                case "--source-system":
                    if (i + 1 >= args.Length)
                    {
                        return new CliArguments { ParseError = "Missing value for '--source-system'." };
                    }
                    sourceSystemOverride = args[++i];
                    break;
                case "--indicators-only":
                    indicatorsOnly = true;
                    break;
                case "--no-convert-observables":
                    noConvertObservables = true;
                    break;
                case "--include-expired":
                    includeExpired = true;
                    break;
                case "--skip-revoked":
                    skipRevoked = true;
                    break;
                case "--taxii-url":
                    if (i + 1 >= args.Length)
                    {
                        return new CliArguments { ParseError = "Missing value for '--taxii-url'." };
                    }
                    taxiiUrl = args[++i];
                    break;
                case "--taxii-api-root":
                    if (i + 1 >= args.Length)
                    {
                        return new CliArguments { ParseError = "Missing value for '--taxii-api-root'." };
                    }
                    taxiiApiRootUrl = args[++i];
                    break;
                case "--taxii-collection-url":
                    if (i + 1 >= args.Length)
                    {
                        return new CliArguments { ParseError = "Missing value for '--taxii-collection-url'." };
                    }
                    taxiiCollectionUrl = args[++i];
                    break;
                case "--collection":
                    if (i + 1 >= args.Length)
                    {
                        return new CliArguments { ParseError = "Missing value for '--collection'." };
                    }
                    taxiiCollections.Add(args[++i]);
                    break;
                case "--taxii-version":
                    if (i + 1 >= args.Length)
                    {
                        return new CliArguments { ParseError = "Missing value for '--taxii-version'." };
                    }
                    taxiiVersion = args[++i];
                    break;
                case "--added-after":
                    if (i + 1 >= args.Length)
                    {
                        return new CliArguments { ParseError = "Missing value for '--added-after'." };
                    }
                    taxiiAddedAfter = args[++i];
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
            InputPaths = inputPaths,
            Recursive = recursive,
            SourceSystemOverride = sourceSystemOverride,
            IndicatorsOnly = indicatorsOnly,
            NoConvertObservables = noConvertObservables,
            IncludeExpired = includeExpired,
            SkipRevoked = skipRevoked,
            TaxiiUrl = taxiiUrl,
            TaxiiApiRootUrl = taxiiApiRootUrl,
            TaxiiCollectionUrl = taxiiCollectionUrl,
            TaxiiCollections = taxiiCollections,
            TaxiiVersion = taxiiVersion,
            TaxiiAddedAfter = taxiiAddedAfter,
        };
    }

    public static string GetHelpText() => """
        misp2sentinel — MISP, STIX & TAXII to Microsoft Sentinel STIX 2.1 synchronization (C# / .NET 10)

        USAGE:
          misp2sentinel [command] [options]

        COMMANDS:
          sync            Synchronize configured sources (MISP, STIX, and/or TAXII) to Sentinel (default)
          ingest-stix     Ingest STIX 2.1/2.0/1.x or TAXII format logs (files, directories, URLs, stdin) into Sentinel
          sync-taxii      Poll a TAXII 2.1, 2.0, or 1.x server and upload STIX objects to Sentinel
          check-config    Verify connectivity and authentication against configured sources and Microsoft Entra
          revoke          Query the latest indicators in Sentinel and revoke them via the STIX Objects API

        OPTIONS:
          -c, --config <path>              Path to JSON configuration file (default: ./appsettings.json if present)
          --uuid <event-uuid>              Process a single MISP event by UUID (sync)
          --verify-recent-toids-change     Find MISP attributes flipped to to_ids=False and delete from Sentinel (sync)
          --delete-outdated-indicators     Delete expired Sentinel indicators whose validUntil is in the past (sync)
          -i, --input <path|url|->         STIX/TAXII log file, directory, HTTP(S) URL, or '-' for stdin (repeatable)
          --recursive                      Recursively scan directories provided to --input
          --source-system <name>           Override the sourceSystem label written to Sentinel
          --indicators-only                Upload only STIX indicator objects (skip non-indicator SDOs/SROs)
          --no-convert-observables         Do not synthesize indicators from standalone STIX Cyber Observables
          --include-expired                Include STIX indicators whose valid_until is in the past
          --skip-revoked                   Skip STIX indicators with revoked=true
          --taxii-url <url>                TAXII 2.x discovery URL or TAXII 1.x poll service URL
          --taxii-api-root <url>           Direct TAXII 2.x API root URL
          --taxii-collection-url <url>     Direct TAXII 2.x collection objects URL
          --collection <id|alias|name>     TAXII collection ID, alias, or name to poll (repeatable)
          --taxii-version <2.1|2.0|1.1>    TAXII protocol version (default: 2.1)
          --added-after <iso|24h|7d>       Only fetch TAXII objects added after this ISO timestamp or window
          --max-indicators <n>             Maximum indicators to revoke (revoke, default: 10)
          --dry-run                        Process indicators / cleanup without modifying Sentinel
          --no-log-file                    Disable file logging (stdout only; useful for CI/CD and containers)
          --ado-logging                    Emit Azure DevOps Pipelines logging commands (auto-enabled on TF_BUILD=True)
          -v, --verbose                    Enable debug-level logging
          --version                        Show version information
          -h, --help                       Show this help message
        """;
}
