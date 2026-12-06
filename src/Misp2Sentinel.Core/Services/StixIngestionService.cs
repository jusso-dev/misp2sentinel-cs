using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Misp2Sentinel.Core.Clients;
using Misp2Sentinel.Core.Configuration;
using Misp2Sentinel.Core.Conversion;
using Misp2Sentinel.Core.Models;

namespace Misp2Sentinel.Core.Services;

/// <summary>
/// Ingests STIX 2.1, STIX 2.0, TAXII 2.x envelopes, NDJSON/JSONL logs, and STIX/TAXII 1.x XML
/// from local files, directories, HTTP(S) URLs, or stdin, normalizes them to STIX 2.1,
/// and uploads them to Microsoft Sentinel.
/// </summary>
public sealed class StixIngestionService : IDisposable
{
    private static readonly JsonSerializerOptions PrettyJsonOptions = new()
    {
        WriteIndented = true,
    };

    private readonly Misp2SentinelOptions _options;
    private readonly ISentinelClient _sentinelClient;
    private readonly ILogger<StixIngestionService> _logger;
    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;
    private readonly TextReader _stdinReader;
    private readonly Func<DateTimeOffset> _utcNow;

    public StixIngestionService(
        Misp2SentinelOptions options,
        ISentinelClient sentinelClient,
        ILogger<StixIngestionService> logger,
        HttpClient? httpClient = null,
        TextReader? stdinReader = null,
        Func<DateTimeOffset>? utcNow = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _sentinelClient = sentinelClient ?? throw new ArgumentNullException(nameof(sentinelClient));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _stdinReader = stdinReader ?? Console.In;
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);

        if (httpClient is not null)
        {
            _httpClient = httpClient;
            _ownsHttpClient = false;
        }
        else
        {
            var handler = new HttpClientHandler();
            if (!options.Stix.VerifyCert)
            {
                handler.ServerCertificateCustomValidationCallback =
                    HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
            }
            _httpClient = new HttpClient(handler) { Timeout = TimeSpan.FromMinutes(5) };
            _ownsHttpClient = true;
        }
    }

    public async Task<RunStatistics> RunAsync(CancellationToken cancellationToken = default)
    {
        var stopwatch = Stopwatch.StartNew();
        var rawObjects = await ReadConfiguredSourcesAsync(cancellationToken).ConfigureAwait(false);

        var sourceSystem = !string.IsNullOrWhiteSpace(_options.Stix.SourceSystem)
            ? _options.Stix.SourceSystem
            : _options.Integration.SourceSystem;

        var stats = await NormalizeAndUploadAsync(
            rawObjects,
            "STIX",
            sourceSystem,
            stopwatch,
            cancellationToken).ConfigureAwait(false);

        return stats;
    }

    internal async Task<List<JsonObject>> ReadConfiguredSourcesAsync(CancellationToken cancellationToken = default)
    {
        var rawObjects = new List<JsonObject>();
        var filesOrSourcesRead = 0;

        foreach (var rawPath in _options.Stix.InputPaths)
        {
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                continue;
            }

            var path = rawPath.Trim();

            if (path == "-")
            {
                _logger.LogInformation("Reading STIX/TAXII logs from standard input");
                var stdinContent = await _stdinReader.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
                CollectParsedObjects(stdinContent, "stdin", rawObjects);
                filesOrSourcesRead++;
                continue;
            }

            if (path.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                path.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                _logger.LogInformation("Downloading STIX/TAXII feed from {Url}", path);
                using var response = await _httpClient.GetAsync(path, cancellationToken).ConfigureAwait(false);
                var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                if (!response.IsSuccessStatusCode)
                {
                    var snippet = body.Length > 300 ? body[..300] : body;
                    throw new HttpRequestException(
                        $"Failed to fetch STIX/TAXII feed from {path}: HTTP {(int)response.StatusCode} {snippet}",
                        null,
                        response.StatusCode);
                }

                CollectParsedObjects(body, path, rawObjects);
                filesOrSourcesRead++;
                continue;
            }

            if (Directory.Exists(path))
            {
                var allowedExtensions = new HashSet<string>(
                    _options.Stix.FileExtensions
                        .Where(e => !string.IsNullOrWhiteSpace(e))
                        .Select(e => e.StartsWith('.') ? e.Trim() : $".{e.Trim()}"),
                    StringComparer.OrdinalIgnoreCase);

                var searchOption = _options.Stix.Recursive
                    ? SearchOption.AllDirectories
                    : SearchOption.TopDirectoryOnly;

                var files = Directory.EnumerateFiles(path, "*", searchOption)
                    .Where(f => allowedExtensions.Count == 0 || allowedExtensions.Contains(Path.GetExtension(f)))
                    .OrderBy(f => f, StringComparer.OrdinalIgnoreCase)
                    .ToList();

                _logger.LogInformation("Scanning directory '{Directory}': found {Count} matching STIX/TAXII log file(s)", path, files.Count);

                foreach (var file in files)
                {
                    var content = await File.ReadAllTextAsync(file, cancellationToken).ConfigureAwait(false);
                    CollectParsedObjects(content, file, rawObjects);
                    filesOrSourcesRead++;
                }

                continue;
            }

            if (File.Exists(path))
            {
                _logger.LogInformation("Reading STIX/TAXII log file '{File}'", path);
                var content = await File.ReadAllTextAsync(path, cancellationToken).ConfigureAwait(false);
                CollectParsedObjects(content, path, rawObjects);
                filesOrSourcesRead++;
                continue;
            }

            throw new FileNotFoundException($"STIX/TAXII input path not found: {path}", path);
        }

        _logger.LogInformation(
            "Parsed {ObjectCount} raw STIX object(s) from {SourceCount} source(s)",
            rawObjects.Count,
            filesOrSourcesRead);

        return rawObjects;
    }

    public async Task<RunStatistics> IngestContentAsync(
        string content,
        string sourceName = "inline",
        CancellationToken cancellationToken = default)
    {
        var stopwatch = Stopwatch.StartNew();
        var rawObjects = new List<JsonObject>();
        CollectParsedObjects(content, sourceName, rawObjects);

        var sourceSystem = !string.IsNullOrWhiteSpace(_options.Stix.SourceSystem)
            ? _options.Stix.SourceSystem
            : _options.Integration.SourceSystem;

        return await NormalizeAndUploadAsync(
            rawObjects,
            "STIX",
            sourceSystem,
            stopwatch,
            cancellationToken).ConfigureAwait(false);
    }

    internal async Task<RunStatistics> NormalizeAndUploadAsync(
        IReadOnlyList<JsonObject> rawObjects,
        string sourceLabel,
        string sourceSystem,
        Stopwatch stopwatch,
        CancellationToken cancellationToken)
    {
        var normalized = StixObjectNormalizer.Normalize(rawObjects, _options, _utcNow());

        foreach (var diag in normalized.Diagnostics)
        {
            _logger.LogDebug("{Diagnostic}", diag);
        }

        _logger.LogInformation(
            "Normalized STIX objects ({Source}): {Valid} valid ({Indicators} indicators, {NonIndicators} non-indicators, {Synthesized} synthesized from observables), " +
            "{Expired} expired, {Revoked} revoked-skipped, {Unsupported} unsupported, {Invalid} invalid, {Dedup} deduplicated",
            sourceLabel,
            normalized.ValidObjects.Count,
            normalized.IndicatorCount,
            normalized.NonIndicatorCount,
            normalized.SynthesizedFromObservablesCount,
            normalized.SkippedExpiredCount,
            normalized.SkippedRevokedCount,
            normalized.SkippedUnsupportedTypeCount,
            normalized.SkippedInvalidCount,
            normalized.DeduplicatedCount);

        var objectsToUpload = new List<JsonObject>(normalized.ValidObjects.Count);
        var skippedAlreadyPresent = 0;

        foreach (var obj in normalized.ValidObjects)
        {
            var type = obj["type"]?.GetValue<string>();
            if (_options.Microsoft.CheckIfExistInSentinel &&
                string.Equals(type, "indicator", StringComparison.Ordinal))
            {
                var pattern = obj["pattern"]?.GetValue<string>();
                if (!string.IsNullOrWhiteSpace(pattern))
                {
                    var exists = await _sentinelClient.AlreadyInSentinelAsync(pattern, cancellationToken)
                        .ConfigureAwait(false);
                    if (exists)
                    {
                        skippedAlreadyPresent++;
                        _logger.LogInformation("Skipping indicator already in Sentinel: {Pattern}", pattern);
                        continue;
                    }
                }
            }

            objectsToUpload.Add(obj);
        }

        var indicatorsQueued = objectsToUpload.Count(o => string.Equals(o["type"]?.GetValue<string>(), "indicator", StringComparison.Ordinal));
        var nonIndicatorsQueued = objectsToUpload.Count - indicatorsQueued;

        if (_options.Output.WriteParsedIndicators && objectsToUpload.Count > 0)
        {
            var dir = Path.GetDirectoryName(Path.GetFullPath(_options.Output.ParsedIndicatorsFile));
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var arr = new JsonArray();
            foreach (var obj in objectsToUpload)
            {
                arr.Add(obj.DeepClone());
            }
            var serialized = arr.ToJsonString(PrettyJsonOptions);
            await File.WriteAllTextAsync(
                _options.Output.ParsedIndicatorsFile,
                serialized + Environment.NewLine,
                cancellationToken).ConfigureAwait(false);
        }

        var pushedTotal = 0;
        var failedTotal = 0;

        if (_options.Output.DryRun)
        {
            _logger.LogInformation(
                "Dry run. Would upload {Total} STIX object(s) ({Indicators} indicators, {NonIndicators} non-indicators) to Sentinel with sourceSystem '{SourceSystem}'",
                objectsToUpload.Count,
                indicatorsQueued,
                nonIndicatorsQueued,
                sourceSystem);
            pushedTotal = objectsToUpload.Count;
        }
        else if (objectsToUpload.Count > 0)
        {
            _logger.LogInformation(
                "Uploading {Total} STIX object(s) to Sentinel (sourceSystem: '{SourceSystem}')",
                objectsToUpload.Count,
                sourceSystem);

            var uploadResult = await _sentinelClient.UploadStixObjectsAsync(
                objectsToUpload,
                sourceSystem,
                cancellationToken).ConfigureAwait(false);

            pushedTotal = uploadResult.SucceededCount;
            failedTotal = uploadResult.FailedCount;

            _logger.LogInformation(
                "Uploaded {Succeeded} STIX object(s) to Sentinel ({Failed} failed across {Batches} batch(es))",
                uploadResult.SucceededCount,
                uploadResult.FailedCount,
                uploadResult.BatchesSent);
        }

        stopwatch.Stop();

        var indicatorsPushed = failedTotal == 0
            ? indicatorsQueued
            : Math.Min(indicatorsQueued, pushedTotal);
        var nonIndicatorsPushed = failedTotal == 0
            ? nonIndicatorsQueued
            : Math.Max(0, pushedTotal - indicatorsPushed);

        var stats = new RunStatistics
        {
            Duration = stopwatch.Elapsed,
            DryRun = _options.Output.DryRun,
            Source = sourceLabel,
            IndicatorsPushed = indicatorsPushed,
            NonIndicatorStixObjectsPushed = nonIndicatorsPushed,
            IndicatorsFailed = failedTotal,
            IndicatorsSkippedAlreadyPresent = skippedAlreadyPresent,
            IndicatorsSkippedInvalidOrExpired = normalized.SkippedExpiredCount + normalized.SkippedInvalidCount,
        };

        LogRunStatistics(stats);
        return stats;
    }

    private void CollectParsedObjects(string content, string sourceName, List<JsonObject> sink)
    {
        var parsed = StixFeedParser.Parse(content, sourceName);
        _logger.LogDebug(
            "Parsed {Count} STIX object(s) from '{Source}' (detected format: {Format})",
            parsed.Objects.Count,
            sourceName,
            parsed.DetectedFormat);

        foreach (var warning in parsed.Warnings)
        {
            _logger.LogWarning("STIX parse warning ({Source}): {Warning}", sourceName, warning);
        }

        sink.AddRange(parsed.Objects);
    }

    private void LogRunStatistics(RunStatistics stats)
    {
        var formattedDuration = stats.Duration.ToString(@"hh\:mm\:ss", CultureInfo.InvariantCulture);
        _logger.LogInformation("====== {Source} Ingestion Statistics ======", stats.Source);
        _logger.LogInformation("  Duration                              : {Duration}", formattedDuration);
        _logger.LogInformation("  Dry run                               : {DryRun}", stats.DryRun);
        _logger.LogInformation("  Indicators pushed to Sentinel         : {Pushed}", stats.IndicatorsPushed);
        if (stats.NonIndicatorStixObjectsPushed > 0)
        {
            _logger.LogInformation("  Other STIX 2.1 objects pushed         : {NonIndicators}", stats.NonIndicatorStixObjectsPushed);
        }
        if (stats.IndicatorsFailed > 0)
        {
            _logger.LogInformation("  Objects failed to upload              : {Failed}", stats.IndicatorsFailed);
        }
        if (stats.IndicatorsSkippedInvalidOrExpired > 0)
        {
            _logger.LogInformation("  Indicators skipped (invalid/expired)  : {SkippedInvalid}", stats.IndicatorsSkippedInvalidOrExpired);
        }
        if (_options.Microsoft.CheckIfExistInSentinel)
        {
            _logger.LogInformation("  Indicators skipped (already present)  : {Skipped}", stats.IndicatorsSkippedAlreadyPresent);
        }
        _logger.LogInformation("=========================================");
    }

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }
    }
}
