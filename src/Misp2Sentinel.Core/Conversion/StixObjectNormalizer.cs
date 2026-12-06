using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Misp2Sentinel.Core.Configuration;
using Misp2Sentinel.Core.Constants;

namespace Misp2Sentinel.Core.Conversion;

public sealed class StixNormalizationResult
{
    public List<JsonObject> ValidObjects { get; } = [];
    public int IndicatorCount { get; set; }
    public int NonIndicatorCount { get; set; }
    public int SynthesizedFromObservablesCount { get; set; }
    public int SkippedExpiredCount { get; set; }
    public int SkippedRevokedCount { get; set; }
    public int SkippedUnsupportedTypeCount { get; set; }
    public int SkippedInvalidCount { get; set; }
    public int DeduplicatedCount { get; set; }
    public List<string> Diagnostics { get; } = [];
}

/// <summary>
/// Normalizes, upgrades (STIX 2.0 -> 2.1), synthesizes observable indicators, deduplicates,
/// and validates raw STIX objects for ingestion into Microsoft Sentinel.
/// </summary>
public static class StixObjectNormalizer
{
    private static readonly HashSet<string> Stix20IndicatorTypesVocab = new(StringComparer.OrdinalIgnoreCase)
    {
        "anomalous-activity",
        "anonymization",
        "benign",
        "compromised",
        "malicious-activity",
        "attribution",
        "unknown",
    };

    public static StixNormalizationResult Normalize(
        IEnumerable<JsonObject> rawObjects,
        Misp2SentinelOptions options,
        DateTimeOffset? utcNowOverride = null)
    {
        ArgumentNullException.ThrowIfNull(rawObjects);
        ArgumentNullException.ThrowIfNull(options);

        var now = (utcNowOverride ?? DateTimeOffset.UtcNow).ToUniversalTime();
        var nowIso = StixIndicatorMapper.FormatIsoUtc(now);
        var result = new StixNormalizationResult();

        var includeNonIndicators = options.Stix.IncludeNonIndicatorObjects && options.Microsoft.NewUploadApi;
        var convertObservables = options.Stix.ConvertObservablesToIndicators;

        // Pass 1: Normalize all SDOs/SROs and collect SCOs / observed-data for potential indicator synthesis
        var dedupById = new Dictionary<string, (JsonObject Obj, DateTimeOffset Modified)>(StringComparer.Ordinal);
        var explicitIndicatorPatterns = new HashSet<string>(StringComparer.Ordinal);
        var observableCandidates = new List<(JsonObject Observable, JsonObject? ParentObservedData)>();

        foreach (var raw in rawObjects)
        {
            if (raw is null)
            {
                continue;
            }

            var type = GetString(raw, "type")?.Trim().ToLowerInvariant();
            if (string.IsNullOrWhiteSpace(type))
            {
                result.SkippedInvalidCount++;
                result.Diagnostics.Add("Skipped STIX object missing 'type' property.");
                continue;
            }

            // Collect Cyber Observable Objects for indicator synthesis
            if (StixValidator.StixCyberObservableTypes.Contains(type))
            {
                if (convertObservables)
                {
                    observableCandidates.Add((raw, null));
                }
                else
                {
                    result.SkippedUnsupportedTypeCount++;
                }
                continue;
            }

            // Extract embedded STIX 2.0 observed-data.objects map for indicator synthesis as well
            if (type == "observed-data" && convertObservables && raw["objects"] is JsonObject embeddedObservables)
            {
                foreach (var kv in embeddedObservables)
                {
                    if (kv.Value is JsonObject embeddedSco)
                    {
                        observableCandidates.Add((embeddedSco, raw));
                    }
                }
            }

            if (!StixValidator.SentinelSupportedStixTypes.Contains(type))
            {
                result.SkippedUnsupportedTypeCount++;
                result.Diagnostics.Add($"Skipped unsupported STIX type '{type}' for Microsoft Sentinel.");
                continue;
            }

            if (type != "indicator" && !includeNonIndicators)
            {
                result.SkippedUnsupportedTypeCount++;
                continue;
            }

            var normalized = NormalizeSdoOrSro(raw, type, options, now, nowIso, result);
            if (normalized is null)
            {
                continue;
            }

            var id = GetString(normalized, "id")!;
            var modified = TryGetTimestamp(normalized, "modified", out var modDt)
                ? modDt
                : (TryGetTimestamp(normalized, "created", out var creDt) ? creDt : now);

            if (dedupById.TryGetValue(id, out var existing))
            {
                result.DeduplicatedCount++;
                if (modified >= existing.Modified)
                {
                    dedupById[id] = (normalized, modified);
                }
            }
            else
            {
                dedupById[id] = (normalized, modified);
            }

            if (type == "indicator")
            {
                var pattern = GetString(normalized, "pattern");
                if (!string.IsNullOrWhiteSpace(pattern))
                {
                    explicitIndicatorPatterns.Add(pattern);
                }
            }
        }

        // Pass 2: Synthesize STIX 2.1 indicator SDOs from standalone SCOs / observed-data
        if (convertObservables && observableCandidates.Count > 0)
        {
            foreach (var (sco, parentObservedData) in observableCandidates)
            {
                var synthesizedIndicators = SynthesizeIndicatorsFromObservable(sco, parentObservedData, options, now, nowIso);
                foreach (var ind in synthesizedIndicators)
                {
                    var pattern = GetString(ind, "pattern");
                    if (string.IsNullOrWhiteSpace(pattern) || explicitIndicatorPatterns.Contains(pattern))
                    {
                        result.DeduplicatedCount++;
                        continue;
                    }

                    var (isValid, err) = StixValidator.ValidateStixObject(ind);
                    if (!isValid)
                    {
                        result.SkippedInvalidCount++;
                        result.Diagnostics.Add($"Skipped invalid synthesized indicator: {err}");
                        continue;
                    }

                    var id = GetString(ind, "id")!;
                    if (!dedupById.ContainsKey(id))
                    {
                        dedupById[id] = (ind, now);
                        explicitIndicatorPatterns.Add(pattern);
                        result.SynthesizedFromObservablesCount++;
                    }
                    else
                    {
                        result.DeduplicatedCount++;
                    }
                }
            }
        }

        foreach (var (_, (obj, _)) in dedupById)
        {
            var type = GetString(obj, "type");
            if (string.Equals(type, "indicator", StringComparison.Ordinal))
            {
                result.IndicatorCount++;
            }
            else
            {
                result.NonIndicatorCount++;
            }

            result.ValidObjects.Add(obj);
        }

        return result;
    }

    private static JsonObject? NormalizeSdoOrSro(
        JsonObject raw,
        string type,
        Misp2SentinelOptions options,
        DateTimeOffset now,
        string nowIso,
        StixNormalizationResult result)
    {
        var clone = (JsonObject)raw.DeepClone();
        clone["type"] = type;

        var originalSpecVersion = GetString(clone, "spec_version");
        var isStix20 = string.IsNullOrWhiteSpace(originalSpecVersion) ||
                       originalSpecVersion.StartsWith("2.0", StringComparison.Ordinal);
        clone["spec_version"] = "2.1";

        // Normalize ID
        var rawId = GetString(clone, "id");
        if (!StixValidator.IsValidStixId(rawId, type))
        {
            var seed = !string.IsNullOrWhiteSpace(rawId)
                ? $"{type}|{rawId}"
                : $"{type}|{clone.ToJsonString()}";
            clone["id"] = $"{type}--{StixFeedParser.CreateDeterministicUuid(seed):D}";
        }

        // Normalize timestamps
        var isMarkingDef = type == "marking-definition";
        var createdDt = TryGetTimestamp(clone, "created", out var parsedCreated)
            ? parsedCreated
            : (TryGetTimestamp(clone, "valid_from", out var parsedVfForCreated) ? parsedVfForCreated : now);
        clone["created"] = StixIndicatorMapper.FormatIsoUtc(createdDt);

        if (!isMarkingDef)
        {
            var modifiedDt = TryGetTimestamp(clone, "modified", out var parsedModified)
                ? parsedModified
                : createdDt;
            if (modifiedDt < createdDt)
            {
                modifiedDt = createdDt;
            }
            clone["modified"] = StixIndicatorMapper.FormatIsoUtc(modifiedDt);
        }

        // Validate or drop malformed created_by_ref
        var createdByRef = GetString(clone, "created_by_ref");
        if (!string.IsNullOrWhiteSpace(createdByRef) && !StixValidator.IsValidStixId(createdByRef, "identity"))
        {
            clone.Remove("created_by_ref");
        }

        // Filter object_marking_refs to valid marking-definition UUIDs
        if (clone["object_marking_refs"] is JsonArray markingArr)
        {
            var validMarkings = new JsonArray();
            var seenMarkings = new HashSet<string>(StringComparer.Ordinal);
            foreach (var item in markingArr)
            {
                var refStr = item?.GetValueKind() == JsonValueKind.String ? item.GetValue<string>() : null;
                if (StixValidator.IsValidStixId(refStr, "marking-definition") && seenMarkings.Add(refStr!))
                {
                    validMarkings.Add(refStr!);
                }
            }

            if (validMarkings.Count > 0)
            {
                clone["object_marking_refs"] = validMarkings;
            }
            else
            {
                clone.Remove("object_marking_refs");
            }
        }

        // Normalize confidence to 0..100 integer if present
        if (clone["confidence"] is JsonValue confVal)
        {
            if (TryGetNumericAsInt(confVal, out var confInt))
            {
                clone["confidence"] = Math.Clamp(confInt, 0, 100);
            }
            else
            {
                clone.Remove("confidence");
            }
        }

        // Type-specific STIX 2.0 -> 2.1 upgrades and Sentinel readiness
        switch (type)
        {
            case "indicator":
                if (!NormalizeIndicator(clone, isStix20, options, now, createdDt, result))
                {
                    return null;
                }
                break;

            case "malware":
                if (clone["is_family"] is null)
                {
                    clone["is_family"] = false;
                }
                if (isStix20 && clone["malware_types"] is null && clone["labels"] is JsonArray malLabels && malLabels.Count > 0)
                {
                    clone["malware_types"] = (JsonArray)malLabels.DeepClone();
                }
                break;

            case "threat-actor":
                if (isStix20 && clone["threat_actor_types"] is null && clone["labels"] is JsonArray taLabels && taLabels.Count > 0)
                {
                    clone["threat_actor_types"] = (JsonArray)taLabels.DeepClone();
                }
                break;

            case "tool":
                if (isStix20 && clone["tool_types"] is null && clone["labels"] is JsonArray toolLabels && toolLabels.Count > 0)
                {
                    clone["tool_types"] = (JsonArray)toolLabels.DeepClone();
                }
                break;

            case "report":
                if (isStix20 && clone["report_types"] is null && clone["labels"] is JsonArray repLabels && repLabels.Count > 0)
                {
                    clone["report_types"] = (JsonArray)repLabels.DeepClone();
                }
                break;
        }

        var (isValid, validationError) = StixValidator.ValidateStixObject(clone);
        if (!isValid)
        {
            result.SkippedInvalidCount++;
            result.Diagnostics.Add($"Skipped invalid STIX {type}: {validationError}");
            return null;
        }

        return clone;
    }

    private static bool NormalizeIndicator(
        JsonObject clone,
        bool isStix20,
        Misp2SentinelOptions options,
        DateTimeOffset now,
        DateTimeOffset createdDt,
        StixNormalizationResult result)
    {
        var id = GetString(clone, "id") ?? "(unknown)";

        var isRevoked = TryGetBool(clone, "revoked", out var revokedVal) && revokedVal;
        if (isRevoked && options.Stix.SkipRevokedIndicators)
        {
            result.SkippedRevokedCount++;
            return false;
        }
        clone["revoked"] = isRevoked;

        var pattern = GetString(clone, "pattern")?.Trim();
        if (string.IsNullOrWhiteSpace(pattern))
        {
            result.SkippedInvalidCount++;
            result.Diagnostics.Add($"Skipped STIX indicator {id}: missing pattern.");
            return false;
        }
        clone["pattern"] = pattern;

        // STIX 2.0 did not have pattern_type; Sentinel STIX 2.1 requires pattern_type = "stix"
        var patternType = GetString(clone, "pattern_type")?.Trim();
        if (string.IsNullOrWhiteSpace(patternType))
        {
            clone["pattern_type"] = "stix";
            clone["pattern_version"] = "2.1";
        }
        else if (string.Equals(patternType, "stix", StringComparison.OrdinalIgnoreCase))
        {
            clone["pattern_type"] = "stix";
            if (clone["pattern_version"] is null)
            {
                clone["pattern_version"] = "2.1";
            }
        }
        else
        {
            // Non-STIX pattern types (e.g., snort, yara, sigma) are not supported by Sentinel STIX indicator pattern validation
            result.SkippedInvalidCount++;
            result.Diagnostics.Add($"Skipped indicator {id} with unsupported pattern_type '{patternType}'.");
            return false;
        }

        // valid_from
        var validFromDt = TryGetTimestamp(clone, "valid_from", out var parsedVf) ? parsedVf : createdDt;
        clone["valid_from"] = StixIndicatorMapper.FormatIsoUtc(validFromDt);

        // valid_until
        if (TryGetTimestamp(clone, "valid_until", out var validUntilDt))
        {
            clone["valid_until"] = StixIndicatorMapper.FormatIsoUtc(validUntilDt);
            if (!isRevoked && options.Stix.SkipExpiredIndicators && validUntilDt <= now)
            {
                result.SkippedExpiredCount++;
                result.Diagnostics.Add($"Skipped expired indicator {id} (valid_until={clone["valid_until"]}).");
                return false;
            }
        }
        else if (options.Stix.ApplyDefaultValidUntilWhenMissing && !isRevoked)
        {
            var computedUntil = ComputeDefaultValidUntil(pattern, validFromDt, now, options);
            if (computedUntil <= validFromDt)
            {
                computedUntil = validFromDt.AddDays(Math.Max(1, options.Integration.DaysToExpire));
            }
            clone["valid_until"] = StixIndicatorMapper.FormatIsoUtc(computedUntil);

            if (options.Stix.SkipExpiredIndicators && computedUntil <= now)
            {
                result.SkippedExpiredCount++;
                result.Diagnostics.Add($"Skipped expired indicator {id} (computed valid_until={clone["valid_until"]}).");
                return false;
            }
        }

        // confidence default
        if (clone["confidence"] is null)
        {
            clone["confidence"] = Math.Clamp(options.Integration.DefaultConfidence, 0, 100);
        }

        // indicator_types (STIX 2.0 stored indicator types in "labels")
        if (clone["indicator_types"] is not JsonArray existingTypes || existingTypes.Count == 0)
        {
            var promotedTypes = new JsonArray();
            if (isStix20 && clone["labels"] is JsonArray stix20Labels)
            {
                foreach (var lbl in stix20Labels)
                {
                    var s = lbl?.GetValueKind() == JsonValueKind.String ? lbl.GetValue<string>()?.Trim() : null;
                    if (!string.IsNullOrWhiteSpace(s) && Stix20IndicatorTypesVocab.Contains(s))
                    {
                        promotedTypes.Add(s);
                    }
                }
            }

            if (promotedTypes.Count == 0 && !string.IsNullOrWhiteSpace(options.Integration.DefaultThreatType))
            {
                promotedTypes.Add(options.Integration.DefaultThreatType);
            }

            if (promotedTypes.Count > 0)
            {
                clone["indicator_types"] = promotedTypes;
            }
        }

        // Default TLP marking if none present
        if (clone["object_marking_refs"] is null &&
            !string.IsNullOrWhiteSpace(options.Integration.DefaultTlp) &&
            MispConstants.TlpMarkingObjectDefinition.TryGetValue(options.Integration.DefaultTlp, out var defaultMarkingRef))
        {
            clone["object_marking_refs"] = new JsonArray(defaultMarkingRef);
        }

        return true;
    }

    private static List<JsonObject> SynthesizeIndicatorsFromObservable(
        JsonObject sco,
        JsonObject? parentObservedData,
        Misp2SentinelOptions options,
        DateTimeOffset now,
        string nowIso)
    {
        var type = GetString(sco, "type")?.Trim().ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(type))
        {
            return [];
        }

        var patterns = ExtractPatternsFromSco(type, sco);
        if (patterns.Count == 0)
        {
            return [];
        }

        var createdDt = parentObservedData is not null && TryGetTimestamp(parentObservedData, "first_observed", out var fo)
            ? fo
            : (parentObservedData is not null && TryGetTimestamp(parentObservedData, "created", out var pc) ? pc : now);
        var validFromIso = StixIndicatorMapper.FormatIsoUtc(createdDt);
        var createdIso = parentObservedData is not null && TryGetTimestamp(parentObservedData, "created", out var pCreated)
            ? StixIndicatorMapper.FormatIsoUtc(pCreated)
            : nowIso;

        var scoId = GetString(sco, "id");
        var results = new List<JsonObject>(patterns.Count);

        foreach (var (pattern, labelName) in patterns)
        {
            var validUntilDt = ComputeDefaultValidUntil(pattern, createdDt, now, options);
            if (validUntilDt <= createdDt)
            {
                validUntilDt = createdDt.AddDays(Math.Max(1, options.Integration.DaysToExpire));
            }

            if (options.Stix.SkipExpiredIndicators && validUntilDt <= now)
            {
                continue;
            }

            var seed = !string.IsNullOrWhiteSpace(scoId)
                ? $"sco-indicator|{scoId}|{pattern}"
                : $"sco-indicator|{pattern}";

            var indicator = new JsonObject
            {
                ["type"] = "indicator",
                ["spec_version"] = "2.1",
                ["id"] = $"indicator--{StixFeedParser.CreateDeterministicUuid(seed):D}",
                ["created"] = createdIso,
                ["modified"] = nowIso,
                ["name"] = labelName,
                ["description"] = $"Indicator synthesized from STIX {type} observable",
                ["pattern"] = pattern,
                ["pattern_type"] = "stix",
                ["pattern_version"] = "2.1",
                ["valid_from"] = validFromIso,
                ["valid_until"] = StixIndicatorMapper.FormatIsoUtc(validUntilDt),
                ["revoked"] = false,
                ["confidence"] = Math.Clamp(options.Integration.DefaultConfidence, 0, 100),
                ["indicator_types"] = new JsonArray(options.Integration.DefaultThreatType),
            };

            // Inherit marking refs / created_by_ref from SCO or parent observed-data
            var markingSource = sco["object_marking_refs"] as JsonArray ?? parentObservedData?["object_marking_refs"] as JsonArray;
            if (markingSource is { Count: > 0 })
            {
                var validMarkings = new JsonArray();
                foreach (var m in markingSource)
                {
                    var s = m?.GetValueKind() == JsonValueKind.String ? m.GetValue<string>() : null;
                    if (StixValidator.IsValidStixId(s, "marking-definition"))
                    {
                        validMarkings.Add(s!);
                    }
                }
                if (validMarkings.Count > 0)
                {
                    indicator["object_marking_refs"] = validMarkings;
                }
            }

            if (indicator["object_marking_refs"] is null &&
                MispConstants.TlpMarkingObjectDefinition.TryGetValue(options.Integration.DefaultTlp, out var defaultTlpRef))
            {
                indicator["object_marking_refs"] = new JsonArray(defaultTlpRef);
            }

            var createdByRef = GetString(parentObservedData, "created_by_ref");
            if (StixValidator.IsValidStixId(createdByRef, "identity"))
            {
                indicator["created_by_ref"] = createdByRef;
            }

            results.Add(indicator);
        }

        return results;
    }

    private static List<(string Pattern, string Name)> ExtractPatternsFromSco(string type, JsonObject sco)
    {
        var list = new List<(string, string)>();

        switch (type)
        {
            case "ipv4-addr":
            {
                var val = GetString(sco, "value")?.Trim();
                if (!string.IsNullOrWhiteSpace(val))
                {
                    list.Add(($"[ipv4-addr:value = '{StixPatternConverter.EscapeStixValue(val)}']", $"IPv4 {val}"));
                }
                break;
            }

            case "ipv6-addr":
            {
                var val = GetString(sco, "value")?.Trim();
                if (!string.IsNullOrWhiteSpace(val))
                {
                    list.Add(($"[ipv6-addr:value = '{StixPatternConverter.EscapeStixValue(val)}']", $"IPv6 {val}"));
                }
                break;
            }

            case "domain-name":
            {
                var val = GetString(sco, "value")?.Trim();
                if (!string.IsNullOrWhiteSpace(val))
                {
                    list.Add(($"[domain-name:value = '{StixPatternConverter.EscapeStixValue(val)}']", $"Domain {val}"));
                }
                break;
            }

            case "url":
            {
                var val = GetString(sco, "value")?.Trim();
                if (!string.IsNullOrWhiteSpace(val))
                {
                    list.Add(($"[url:value = '{StixPatternConverter.EscapeStixValue(val)}']", $"URL {val}"));
                }
                break;
            }

            case "email-addr":
            {
                var val = GetString(sco, "value")?.Trim();
                if (!string.IsNullOrWhiteSpace(val))
                {
                    list.Add(($"[email-addr:value = '{StixPatternConverter.EscapeStixValue(val)}']", $"Email {val}"));
                }
                break;
            }

            case "mac-addr":
            {
                var val = GetString(sco, "value")?.Trim();
                if (!string.IsNullOrWhiteSpace(val))
                {
                    list.Add(($"[mac-addr:value = '{StixPatternConverter.EscapeStixValue(val)}']", $"MAC {val}"));
                }
                break;
            }

            case "windows-registry-key":
            {
                var key = GetString(sco, "key")?.Trim();
                if (!string.IsNullOrWhiteSpace(key))
                {
                    list.Add(($"[windows-registry-key:key = '{StixPatternConverter.EscapeStixValue(key)}']", $"Registry {key}"));
                }
                break;
            }

            case "mutex":
            {
                var name = GetString(sco, "name")?.Trim();
                if (!string.IsNullOrWhiteSpace(name))
                {
                    list.Add(($"[mutex:name = '{StixPatternConverter.EscapeStixValue(name)}']", $"Mutex {name}"));
                }
                break;
            }

            case "autonomous-system":
            {
                if (sco["number"] is JsonValue numVal && TryGetNumericAsInt(numVal, out var asn))
                {
                    list.Add(($"[autonomous-system:number = {asn}]", $"AS{asn}"));
                }
                break;
            }

            case "file":
            {
                var fileName = GetString(sco, "name")?.Trim();
                if (sco["hashes"] is JsonObject hashes && hashes.Count > 0)
                {
                    foreach (var kv in hashes)
                    {
                        var algo = kv.Key.Trim();
                        var hashVal = kv.Value?.GetValueKind() == JsonValueKind.String
                            ? kv.Value.GetValue<string>()?.Trim()
                            : null;
                        if (!string.IsNullOrWhiteSpace(algo) && !string.IsNullOrWhiteSpace(hashVal))
                        {
                            var name = !string.IsNullOrWhiteSpace(fileName)
                                ? $"File {fileName} ({algo})"
                                : $"File hash ({algo}) {hashVal}";
                            list.Add(($"[file:hashes.'{StixPatternConverter.EscapeStixValue(algo)}' = '{StixPatternConverter.EscapeStixValue(hashVal)}']", name));
                        }
                    }
                }
                else if (!string.IsNullOrWhiteSpace(fileName))
                {
                    list.Add(($"[file:name = '{StixPatternConverter.EscapeStixValue(fileName)}']", $"File {fileName}"));
                }
                break;
            }
        }

        return list;
    }

    private static DateTimeOffset ComputeDefaultValidUntil(
        string pattern,
        DateTimeOffset validFromUtc,
        DateTimeOffset nowUtc,
        Misp2SentinelOptions options)
    {
        var daysToExpire = options.Integration.DaysToExpire;
        if (options.Integration.DaysToExpireMapping.Count > 0)
        {
            foreach (var (key, mappedDays) in options.Integration.DaysToExpireMapping)
            {
                var normalizedKey = key.Trim().ToLowerInvariant();
                if (!string.IsNullOrEmpty(normalizedKey) &&
                    pattern.Contains(normalizedKey, StringComparison.OrdinalIgnoreCase))
                {
                    daysToExpire = mappedDays;
                }
            }
        }

        var startMode = options.Integration.DaysToExpireStart?.Trim().ToLowerInvariant() ?? "valid_from";
        var baseDate = startMode == "current_date" ? nowUtc : validFromUtc;
        return baseDate.AddDays(daysToExpire);
    }

    private static string? GetString(JsonObject? obj, string propName)
        => obj is not null && obj[propName] is JsonValue val && val.GetValueKind() == JsonValueKind.String
            ? val.GetValue<string>()
            : null;

    private static bool TryGetBool(JsonObject obj, string propName, out bool result)
    {
        if (obj[propName] is JsonValue val)
        {
            if (val.GetValueKind() == JsonValueKind.True)
            {
                result = true;
                return true;
            }
            if (val.GetValueKind() == JsonValueKind.False)
            {
                result = false;
                return true;
            }
            if (val.GetValueKind() == JsonValueKind.String && bool.TryParse(val.GetValue<string>(), out result))
            {
                return true;
            }
        }

        result = false;
        return false;
    }

    private static bool TryGetNumericAsInt(JsonValue val, out int result)
    {
        if (val.TryGetValue<int>(out result))
        {
            return true;
        }
        if (val.TryGetValue<double>(out var d))
        {
            result = (int)Math.Round(d, MidpointRounding.AwayFromZero);
            return true;
        }
        if (val.GetValueKind() == JsonValueKind.String &&
            double.TryParse(val.GetValue<string>(), NumberStyles.Float, CultureInfo.InvariantCulture, out var parsed))
        {
            result = (int)Math.Round(parsed, MidpointRounding.AwayFromZero);
            return true;
        }

        result = 0;
        return false;
    }

    private static bool TryGetTimestamp(JsonObject obj, string propName, out DateTimeOffset timestamp)
    {
        var raw = GetString(obj, propName);
        return StixValidator.TryParseIsoTimestamp(raw, out timestamp);
    }
}
