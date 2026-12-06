using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Misp2Sentinel.Core.Clients;
using Misp2Sentinel.Core.Configuration;
using Misp2Sentinel.Core.Constants;
using Misp2Sentinel.Core.Conversion;
using Misp2Sentinel.Core.Models;

namespace Misp2Sentinel.Core.Services;

public sealed class SyncRunOptions
{
    public Guid? EventUuid { get; init; }
    public bool VerifyRecentToIdsChange { get; init; }
    public bool DeleteOutdatedIndicators { get; init; }
}

public sealed class SyncService
{
    private static readonly JsonSerializerOptions PrettyJsonOptions = new()
    {
        WriteIndented = true,
    };

    private readonly Misp2SentinelOptions _options;
    private readonly IMispClient _mispClient;
    private readonly ISentinelClient _sentinelClient;
    private readonly ILogger<SyncService> _logger;
    private readonly Func<DateTimeOffset> _utcNow;

    public SyncService(
        Misp2SentinelOptions options,
        IMispClient mispClient,
        ISentinelClient sentinelClient,
        ILogger<SyncService> logger,
        Func<DateTimeOffset>? utcNow = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _mispClient = mispClient ?? throw new ArgumentNullException(nameof(mispClient));
        _sentinelClient = sentinelClient ?? throw new ArgumentNullException(nameof(sentinelClient));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
    }

    public async Task<RunStatistics> RunAsync(
        SyncRunOptions? runOptions = null,
        CancellationToken cancellationToken = default)
    {
        runOptions ??= new SyncRunOptions();
        var stopwatch = Stopwatch.StartNew();

        var verifyToIds = runOptions.VerifyRecentToIdsChange || _options.Integration.EnableVerifyToIdsChange;
        var deleteOutdated = runOptions.DeleteOutdatedIndicators || _options.Integration.EnableDeleteOutdatedIndicators;

        var toIdsDeleted = 0;
        var toIdsNotFound = 0;
        if (verifyToIds)
        {
            _logger.LogInformation("Running to_ids verification");
            (toIdsDeleted, toIdsNotFound) = await VerifyRecentToIdsChangeAsync(cancellationToken).ConfigureAwait(false);
        }

        var outdatedDeleted = 0;
        var outdatedFailed = 0;
        if (deleteOutdated)
        {
            _logger.LogInformation("Running outdated indicator cleanup");
            (outdatedDeleted, outdatedFailed) = await DeleteOutdatedIndicatorsAsync(cancellationToken).ConfigureAwait(false);
        }

        _logger.LogInformation("Fetching and parsing data from MISP {MispDomain}", _options.Misp.Domain);
        _logger.LogInformation("Using Microsoft Upload Indicator API");

        var (pushed, skippedAlreadyPresent) = await SyncEventsAndIndicatorsAsync(
            runOptions.EventUuid?.ToString("D"),
            cancellationToken).ConfigureAwait(false);

        _logger.LogInformation("Pushed {Count} indicators from MISP to Sentinel", pushed);
        if (_options.Microsoft.CheckIfExistInSentinel)
        {
            _logger.LogInformation(
                "Skipped {Count} MISP indicators because they were already in Sentinel",
                skippedAlreadyPresent);
        }

        stopwatch.Stop();

        var stats = new RunStatistics
        {
            Duration = stopwatch.Elapsed,
            DryRun = _options.Output.DryRun,
            IndicatorsPushed = pushed,
            IndicatorsSkippedAlreadyPresent = skippedAlreadyPresent,
            VerifiedToIdsChange = verifyToIds,
            ToIdsDeleted = toIdsDeleted,
            ToIdsNotFound = toIdsNotFound,
            DeletedOutdatedIndicators = deleteOutdated,
            OutdatedDeleted = outdatedDeleted,
            OutdatedFailed = outdatedFailed,
        };

        LogRunStatistics(stats);
        return stats;
    }

    public async Task<(int Deleted, int NotFound)> VerifyRecentToIdsChangeAsync(CancellationToken cancellationToken = default)
    {
        var acceptedTypes = MispConstants.GetAcceptedMispTypes(_options.Integration.CustomAttributes);
        var values = await _mispClient.GetToIdsDisabledValuesAsync(
            _options.Integration.TimeframeToIdsChange,
            acceptedTypes,
            cancellationToken).ConfigureAwait(false);

        if (values.Count == 0)
        {
            _logger.LogInformation("No indicators to delete from Sentinel based on to_ids change");
            return (0, 0);
        }

        return await DeleteIndicatorsMatchingValuesAsync(values, cancellationToken).ConfigureAwait(false);
    }

    public async Task<(int Deleted, int NotFound)> DeleteIndicatorsMatchingValuesAsync(
        IReadOnlyList<string> values,
        CancellationToken cancellationToken = default)
    {
        var remainingValues = new HashSet<string>(values, StringComparer.Ordinal);
        var toDelete = new Dictionary<string, string>(StringComparer.Ordinal);
        string? skipToken = null;

        while (remainingValues.Count > 0)
        {
            var query = new SentinelQueryIndicatorsRequest
            {
                PageSize = 100,
                IncludeDisabled = false,
                Sources = [_options.Integration.SourceSystem],
                SkipToken = skipToken,
            };

            var response = await _sentinelClient.QueryIndicatorsAsync(query, cancellationToken).ConfigureAwait(false);
            var indicators = response?.GetItems();
            if (indicators is null || indicators.Count == 0)
            {
                break;
            }

            foreach (var indicator in indicators)
            {
                var pattern = indicator.Properties?.Pattern ?? string.Empty;
                if (string.IsNullOrEmpty(pattern) || string.IsNullOrEmpty(indicator.Name))
                {
                    continue;
                }

                foreach (var val in remainingValues.ToList())
                {
                    var escapedVal = StixPatternConverter.EscapeStixValue(val);
                    if (pattern.Contains($"'{val}'", StringComparison.Ordinal) ||
                        (!string.Equals(escapedVal, val, StringComparison.Ordinal) &&
                         pattern.Contains($"'{escapedVal}'", StringComparison.Ordinal)))
                    {
                        toDelete[val] = indicator.Name;
                        remainingValues.Remove(val);
                    }
                }
            }

            if (remainingValues.Count == 0)
            {
                break;
            }

            skipToken = SentinelClient.ExtractSkipToken(response!);
            if (string.IsNullOrWhiteSpace(skipToken))
            {
                break;
            }
        }

        var deletedCount = 0;
        foreach (var (attrValue, indicatorName) in toDelete)
        {
            if (string.IsNullOrWhiteSpace(indicatorName))
            {
                continue;
            }

            if (_options.Output.DryRun)
            {
                _logger.LogInformation(
                    "Dry run - would delete from Sentinel: {Value} ({Name})",
                    attrValue,
                    indicatorName);
                deletedCount++;
                continue;
            }

            if (await _sentinelClient.DeleteIndicatorAsync(indicatorName, cancellationToken).ConfigureAwait(false))
            {
                _logger.LogInformation("Deleted from Sentinel: {Value} ({Name})", attrValue, indicatorName);
                deletedCount++;
            }
        }

        var notFoundCount = remainingValues.Count;
        foreach (var missing in remainingValues)
        {
            _logger.LogDebug("Not found in Sentinel: {Value}", missing);
        }

        _logger.LogInformation(
            "to_ids verification complete: {Deleted} deleted, {NotFound} not found in Sentinel",
            deletedCount,
            notFoundCount);

        return (deletedCount, notFoundCount);
    }

    public async Task<(int Deleted, int Failed)> DeleteOutdatedIndicatorsAsync(CancellationToken cancellationToken = default)
    {
        var nowIso = _utcNow().ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
        var processedNames = new HashSet<string>(StringComparer.Ordinal);
        var totalDeleted = 0;
        var totalFailed = 0;
        string? skipToken = null;

        while (true)
        {
            var query = new SentinelQueryIndicatorsRequest
            {
                Sources = [_options.Integration.SourceSystem],
                MaxValidUntil = nowIso,
                IncludeDisabled = false,
                PageSize = 100,
                SkipToken = skipToken,
            };

            var response = await _sentinelClient.QueryIndicatorsAsync(query, cancellationToken).ConfigureAwait(false);
            var indicators = response?.GetItems();
            if (indicators is null || indicators.Count == 0)
            {
                break;
            }

            var newInBatch = 0;
            foreach (var indicator in indicators)
            {
                var name = indicator.Name ?? string.Empty;
                if (string.IsNullOrEmpty(name) || !processedNames.Add(name))
                {
                    continue;
                }

                newInBatch++;
                var pattern = indicator.Properties?.Pattern ?? string.Empty;
                var validUntil = indicator.Properties?.ValidUntil ?? string.Empty;

                if (_options.Output.DryRun)
                {
                    _logger.LogInformation(
                        "Dry run - would delete outdated indicator: {Name} (validUntil: {ValidUntil}, pattern: {Pattern})",
                        name,
                        validUntil,
                        pattern);
                    continue;
                }

                _logger.LogInformation(
                    "Deleting: {Name} (validUntil: {ValidUntil}, pattern: {Pattern})",
                    name,
                    validUntil,
                    pattern);

                if (await _sentinelClient.DeleteIndicatorAsync(name, cancellationToken).ConfigureAwait(false))
                {
                    totalDeleted++;
                }
                else
                {
                    totalFailed++;
                }
            }

            skipToken = SentinelClient.ExtractSkipToken(response!);
            if (string.IsNullOrWhiteSpace(skipToken))
            {
                break;
            }

            if (newInBatch == 0 && !_options.Output.DryRun)
            {
                break;
            }
        }

        if (_options.Output.DryRun)
        {
            _logger.LogInformation("Outdated indicator cleanup complete (dry run)");
        }
        else
        {
            _logger.LogInformation(
                "Outdated indicator cleanup: {Deleted} deleted, {Failed} failed",
                totalDeleted,
                totalFailed);
        }

        return (totalDeleted, totalFailed);
    }

    private async Task<(int PushedCount, int SkippedAlreadyPresentCount)> SyncEventsAndIndicatorsAsync(
        string? eventUuid,
        CancellationToken cancellationToken)
    {
        var acceptedTypes = MispConstants.GetAcceptedMispTypes(_options.Integration.CustomAttributes);
        var customAttributes = new HashSet<string>(_options.Integration.CustomAttributes, StringComparer.OrdinalIgnoreCase);

        IReadOnlyDictionary<string, JsonElement> filters;
        if (!string.IsNullOrWhiteSpace(eventUuid))
        {
            filters = new Dictionary<string, JsonElement>(StringComparer.Ordinal)
            {
                ["uuid"] = JsonSerializer.SerializeToElement(eventUuid),
            };
            _logger.LogInformation("Using event UUID filter: {EventUuid}", eventUuid);
        }
        else
        {
            filters = _options.Misp.EventFilters;
        }

        var useDecayingScore = _options.Misp.DecayingScoreAsConfidence || _options.Misp.DecayingScoreThreshold.HasValue;
        IReadOnlyDictionary<string, double?>? decayingCache = null;
        if (useDecayingScore)
        {
            decayingCache = await _mispClient.GetDecayingScoresAsync(
                _options.Misp.DecayingModel,
                acceptedTypes,
                eventUuid,
                cancellationToken).ConfigureAwait(false);
        }

        if (_options.Output.WriteParsedIndicators)
        {
            var dir = Path.GetDirectoryName(Path.GetFullPath(_options.Output.ParsedIndicatorsFile));
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            await File.WriteAllTextAsync(_options.Output.ParsedIndicatorsFile, string.Empty, cancellationToken)
                .ConfigureAwait(false);
        }

        var seenIndicatorValues = new HashSet<string>(StringComparer.Ordinal);
        var indicatorCount = 0;
        var skippedAlreadyPresent = 0;
        var page = 1;
        var hasExplicitLimit = filters.ContainsKey("limit");

        while (true)
        {
            var resultSet = new List<StixIndicator>();

            IReadOnlyList<MispEvent> events;
            try
            {
                events = hasExplicitLimit
                    ? await _mispClient.SearchEventsAsync(filters, cancellationToken: cancellationToken).ConfigureAwait(false)
                    : await _mispClient.SearchEventsAsync(filters, _options.Misp.EventLimitPerPage, page, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "Error when fetching events from MISP (page {Page})", page);
                break;
            }

            if (events.Count == 0)
            {
                break;
            }

            _logger.LogInformation("Received MISP events page {Page} with {Count} events", page, events.Count);

            var nowUtc = _utcNow();
            foreach (var rawEvent in events)
            {
                var mispEvent = MispEventProcessor.Process(rawEvent, _options);

                if (_options.Output.WriteParsedEventId)
                {
                    _logger.LogInformation("Processing event {EventId} {EventInfo}", mispEvent.Id, mispEvent.Info);
                }

                foreach (var element in mispEvent.FlattenedAttributes)
                {
                    if (string.IsNullOrEmpty(element.Value) || seenIndicatorValues.Contains(element.Value))
                    {
                        continue;
                    }

                    if (!element.ToIds || !acceptedTypes.Contains(element.Type))
                    {
                        continue;
                    }

                    double? decayingScore = null;
                    if (useDecayingScore && decayingCache is not null && !string.IsNullOrEmpty(element.Uuid))
                    {
                        decayingCache.TryGetValue(element.Uuid, out decayingScore);
                        if (_options.Misp.DecayingScoreThreshold.HasValue &&
                            decayingScore.HasValue &&
                            decayingScore.Value <= _options.Misp.DecayingScoreThreshold.Value)
                        {
                            _logger.LogDebug(
                                "Skipping indicator {Value} due to low decay score ({Score})",
                                element.Value,
                                decayingScore.Value);
                            continue;
                        }
                    }

                    var indicator = StixIndicatorMapper.Map(element, mispEvent, _options, decayingScore, nowUtc);
                    if (indicator is null)
                    {
                        continue;
                    }

                    if (!string.IsNullOrWhiteSpace(indicator.ValidUntil))
                    {
                        if (!StixValidator.TryParseIsoTimestamp(indicator.ValidUntil, out var validUntilDt))
                        {
                            _logger.LogDebug(
                                "Unable to parse valid_until {ValidUntil}, skipping indicator {Value}",
                                indicator.ValidUntil,
                                element.Value);
                            continue;
                        }

                        if (validUntilDt <= nowUtc)
                        {
                            _logger.LogDebug(
                                "Skipping indicator because valid_until is in the past: {ValidUntil} {Value}",
                                indicator.ValidUntil,
                                element.Value);
                            continue;
                        }
                    }

                    var isCustom = customAttributes.Contains(element.Type);
                    var (isValid, validationError) = StixValidator.Validate(indicator, isCustom);
                    if (!isValid)
                    {
                        _logger.LogError(
                            "Skipping invalid STIX indicator ({Error}): {Value} from MISP event {EventId}",
                            validationError,
                            element.Value,
                            mispEvent.Id);
                        continue;
                    }

                    if (_options.Microsoft.CheckIfExistInSentinel)
                    {
                        var sw = Stopwatch.StartNew();
                        var exists = await _sentinelClient.AlreadyInSentinelAsync(indicator.Pattern, cancellationToken)
                            .ConfigureAwait(false);
                        sw.Stop();
                        _logger.LogDebug(
                            "already_in_sentinel check duration for {Pattern}: {Duration}",
                            indicator.Pattern,
                            sw.Elapsed);

                        if (exists)
                        {
                            skippedAlreadyPresent++;
                            _logger.LogInformation("Skipping indicator already in Sentinel: {Pattern}", indicator.Pattern);
                            continue;
                        }
                    }

                    _logger.LogDebug("Add {Pattern} to list of indicators to upload", indicator.Pattern);
                    if (_options.Misp.DecayingScoreAsConfidence)
                    {
                        _logger.LogDebug("Confidence from decaying score: {Confidence}", indicator.Confidence);
                    }

                    resultSet.Add(indicator);
                    seenIndicatorValues.Add(element.Value);
                }
            }

            _logger.LogInformation("Processed {Count} indicators", resultSet.Count);

            if (_options.Output.DryRun)
            {
                _logger.LogInformation("Dry run. Not uploading to Sentinel");
                indicatorCount += resultSet.Count;
            }
            else if (resultSet.Count > 0)
            {
                _logger.LogInformation("Start uploading indicators");
                var sent = await _sentinelClient.UploadIndicatorsAsync(resultSet, cancellationToken).ConfigureAwait(false);
                indicatorCount += sent;
                _logger.LogInformation("Finished uploading indicators");
            }

            if (_options.Output.WriteParsedIndicators && resultSet.Count > 0)
            {
                var serialized = JsonSerializer.Serialize(resultSet, PrettyJsonOptions);
                await File.AppendAllTextAsync(
                    _options.Output.ParsedIndicatorsFile,
                    serialized + Environment.NewLine,
                    cancellationToken).ConfigureAwait(false);
            }

            if (hasExplicitLimit)
            {
                break;
            }

            page++;
        }

        return (indicatorCount, skippedAlreadyPresent);
    }

    private void LogRunStatistics(RunStatistics stats)
    {
        var formattedDuration = stats.Duration.ToString(@"hh\:mm\:ss", CultureInfo.InvariantCulture);
        _logger.LogInformation("====== Run statistics ======");
        _logger.LogInformation("  Duration                              : {Duration}", formattedDuration);
        _logger.LogInformation("  Dry run                               : {DryRun}", stats.DryRun);
        _logger.LogInformation("  Indicators pushed to Sentinel         : {Pushed}", stats.IndicatorsPushed);
        if (_options.Microsoft.CheckIfExistInSentinel)
        {
            _logger.LogInformation("  Indicators skipped (already present)  : {Skipped}", stats.IndicatorsSkippedAlreadyPresent);
        }

        if (stats.VerifiedToIdsChange)
        {
            _logger.LogInformation("  to_ids deletions (deleted/not found)  : {Deleted} / {NotFound}", stats.ToIdsDeleted, stats.ToIdsNotFound);
        }

        if (stats.DeletedOutdatedIndicators)
        {
            _logger.LogInformation("  Outdated deletions (deleted/failed)   : {Deleted} / {Failed}", stats.OutdatedDeleted, stats.OutdatedFailed);
        }

        _logger.LogInformation("============================");
    }
}
