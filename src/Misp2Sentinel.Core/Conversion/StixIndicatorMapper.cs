using System.Globalization;
using Misp2Sentinel.Core.Configuration;
using Misp2Sentinel.Core.Constants;
using Misp2Sentinel.Core.Models;

namespace Misp2Sentinel.Core.Conversion;

public static class StixIndicatorMapper
{
    public static StixIndicator? Map(
        MispAttribute element,
        ProcessedMispEvent mispEvent,
        Misp2SentinelOptions options,
        double? decayingScore = null,
        DateTimeOffset? utcNowOverride = null)
    {
        ArgumentNullException.ThrowIfNull(element);
        ArgumentNullException.ThrowIfNull(mispEvent);
        ArgumentNullException.ThrowIfNull(options);

        var now = (utcNowOverride ?? DateTimeOffset.UtcNow).ToUniversalTime();
        var customAttributes = new HashSet<string>(options.Integration.CustomAttributes, StringComparer.OrdinalIgnoreCase);

        var pattern = StixPatternConverter.Convert(
            element.Type,
            element.Value,
            options.Misp.RemovePipeFromAttribute,
            customAttributes);

        if (pattern is null)
        {
            return null;
        }

        var indicatorId = BuildStixIndicatorId(element.Uuid);
        var validFromDt = ParseTimestampOrDefault(element.Timestamp, now);
        var validFromIso = FormatIsoUtc(validFromDt);
        var validUntilDt = ComputeValidUntil(element, pattern, validFromDt, now, options);
        var validUntilIso = FormatIsoUtc(validUntilDt);
        var nowIso = FormatIsoUtc(now);

        var comment = element.Comment?.Trim() ?? string.Empty;
        var description = comment.Length > 0
            ? $"{comment} - {mispEvent.Name}"
            : mispEvent.Name;

        var confidence = options.Integration.DefaultConfidence;
        var indicatorTypes = new List<string>();
        var objectMarkingRefs = new List<string>();
        var killChainPhases = new List<StixKillChainPhase>();
        var labels = new List<string>();
        var labelSet = new HashSet<string>(StringComparer.Ordinal);
        string? attributeTlp = null;
        var hasAttributeThreatType = false;

        foreach (var tag in element.Tags)
        {
            if (options.Integration.IgnoreLocalTags && tag.Local)
            {
                continue;
            }

            var label = tag.Name?.Trim() ?? string.Empty;
            if (label.Length == 0)
            {
                continue;
            }

            if (labelSet.Add(label))
            {
                labels.Add(label);
            }

            if (label.Contains("tlp:", StringComparison.OrdinalIgnoreCase) &&
                MispConstants.TlpMarkingObjectDefinition.ContainsKey(label))
            {
                attributeTlp = label.ToLowerInvariant();
            }

            // Confidence tag: misp:confidence-level="completely-confident"
            var confPrefix = $"{MispConstants.MispConfidencePrefix}=";
            var confIdx = label.IndexOf(confPrefix, StringComparison.OrdinalIgnoreCase);
            if (confIdx >= 0)
            {
                var confVal = label[(confIdx + confPrefix.Length)..].Replace("\"", string.Empty).Trim();
                if (MispConstants.MispConfidenceMatches.TryGetValue(confVal, out var matchedConf))
                {
                    confidence = matchedConf;
                }
            }

            // Sentinel threat type override
            const string threatTypePrefix = "sentinel-threattype:";
            var threatIdx = label.IndexOf(threatTypePrefix, StringComparison.OrdinalIgnoreCase);
            if (threatIdx >= 0)
            {
                var threatType = label[(threatIdx + threatTypePrefix.Length)..].Trim();
                if (!string.IsNullOrEmpty(threatType))
                {
                    hasAttributeThreatType = true;
                    if (!indicatorTypes.Contains(threatType, StringComparer.Ordinal))
                    {
                        indicatorTypes.Add(threatType);
                    }
                }
            }

            // Kill chain phases
            const string killChainPrefix = "kill-chain:";
            var kcIdx = label.IndexOf(killChainPrefix, StringComparison.OrdinalIgnoreCase);
            if (kcIdx >= 0)
            {
                var phase = label[(kcIdx + killChainPrefix.Length)..].Trim();
                if (MispConstants.KillChainMarkingObjectDefinition.ContainsKey(phase))
                {
                    killChainPhases.Add(new StixKillChainPhase
                    {
                        KillChainName = MispConstants.LockheedMartinKillChainName,
                        PhaseName = phase,
                    });
                }
            }
        }

        // Priority 1 for confidence: MISP decay score when enabled & available
        if (options.Misp.DecayingScoreAsConfidence && decayingScore.HasValue)
        {
            var rounded = (int)Math.Round(decayingScore.Value, MidpointRounding.AwayFromZero);
            confidence = Math.Clamp(rounded, 0, 100);
        }

        // Threat type fallback: event-level then default
        if (!hasAttributeThreatType)
        {
            if (!string.IsNullOrWhiteSpace(mispEvent.SentinelThreatType))
            {
                indicatorTypes.Add(mispEvent.SentinelThreatType);
            }
            else
            {
                indicatorTypes.Add(options.Integration.DefaultThreatType);
            }
        }

        // TLP marking: attribute overrides event
        var effectiveTlp = attributeTlp ?? mispEvent.Tlp;
        if (!string.IsNullOrWhiteSpace(effectiveTlp) &&
            MispConstants.TlpMarkingObjectDefinition.TryGetValue(effectiveTlp, out var markingRef))
        {
            objectMarkingRefs.Add(markingRef);
        }

        // Merge event tags and clean up labels
        foreach (var eventLabel in mispEvent.Labels)
        {
            if (labelSet.Add(eventLabel))
            {
                labels.Add(eventLabel);
            }
        }

        var cleanedLabels = CleanupLabels(labels, options.Integration.TagsIgnore, options.Integration.AllowedTaxonomies);

        var mispBaseUrl = options.Misp.Domain.TrimEnd('/');
        var externalReferences = new List<StixExternalReference>
        {
            new()
            {
                SourceName = "MISP",
                Description = $"MISP Event: {mispEvent.Info}",
                ExternalId = mispEvent.Uuid,
                Url = $"{mispBaseUrl}/events/view/{mispEvent.Uuid}",
            },
        };

        string? createdByRef = Guid.TryParseExact(mispEvent.OrgUuid, "D", out _)
            ? $"identity--{mispEvent.OrgUuid.ToLowerInvariant()}"
            : (!string.IsNullOrWhiteSpace(mispEvent.OrgUuid) ? $"identity--{mispEvent.OrgUuid}" : null);

        return new StixIndicator
        {
            Type = "indicator",
            SpecVersion = "2.1",
            Id = indicatorId,
            CreatedByRef = createdByRef,
            PatternType = "stix",
            PatternVersion = "2.1",
            Revoked = false,
            Pattern = pattern,
            ValidFrom = validFromIso,
            ValidUntil = validUntilIso,
            Created = nowIso,
            Modified = nowIso,
            Name = mispEvent.Info?.Trim() ?? string.Empty,
            Description = description,
            Confidence = confidence,
            IndicatorTypes = indicatorTypes,
            ObjectMarkingRefs = objectMarkingRefs,
            KillChainPhases = killChainPhases,
            Labels = cleanedLabels,
            ExternalReferences = externalReferences,
        };
    }

    public static string BuildStixIndicatorId(string? attributeUuid)
    {
        if (!string.IsNullOrWhiteSpace(attributeUuid) &&
            Guid.TryParseExact(attributeUuid, "D", out var parsed) &&
            IsUuidVersion4(parsed) &&
            string.Equals(parsed.ToString("D"), attributeUuid, StringComparison.Ordinal))
        {
            return $"indicator--{attributeUuid}";
        }

        return $"indicator--{Guid.NewGuid():D}";
    }

    public static bool IsUuidVersion4(Guid guid)
    {
        // RFC 4122 version 4: version nibble (byte index 6 in big-endian, 13th hex char in "N" format) == '4'
        var hex = guid.ToString("N");
        return hex[12] == '4';
    }

    public static DateTimeOffset ParseTimestampOrDefault(string? raw, DateTimeOffset fallbackUtc)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return TruncateToSeconds(fallbackUtc);
        }

        var trimmed = raw.Trim();
        if (long.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out var unixSeconds))
        {
            try
            {
                return DateTimeOffset.FromUnixTimeSeconds(unixSeconds).ToUniversalTime();
            }
            catch (ArgumentOutOfRangeException)
            {
                return TruncateToSeconds(fallbackUtc);
            }
        }

        if (DateTimeOffset.TryParse(
                trimmed,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out var parsed))
        {
            return TruncateToSeconds(parsed);
        }

        return TruncateToSeconds(fallbackUtc);
    }

    public static DateTimeOffset ComputeValidUntil(
        MispAttribute element,
        string pattern,
        DateTimeOffset validFromUtc,
        DateTimeOffset nowUtc,
        Misp2SentinelOptions options)
    {
        var mispExpiryRaw = !string.IsNullOrWhiteSpace(element.ValidUntil)
            ? element.ValidUntil
            : element.LastSeen;

        if (!options.Integration.DaysToExpireIgnoreMispLastSeen &&
            !string.IsNullOrWhiteSpace(mispExpiryRaw) &&
            TryParseFlexibleDateTime(mispExpiryRaw, out var parsedMispExpiry))
        {
            return TruncateToSeconds(parsedMispExpiry);
        }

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
        return TruncateToSeconds(baseDate.AddDays(daysToExpire));
    }

    public static List<string> CleanupLabels(
        IEnumerable<string> labels,
        IReadOnlyList<string> tagsIgnore,
        IReadOnlyList<string> allowedTaxonomies)
    {
        var result = new List<string>();

        foreach (var label in labels)
        {
            var trimmed = label.Trim();
            if (trimmed.Length == 0)
            {
                continue;
            }

            var ignore = false;
            foreach (var ignored in tagsIgnore)
            {
                var ignoredTrimmed = ignored.Trim();
                if (ignoredTrimmed.Length > 0 &&
                    trimmed.Contains(ignoredTrimmed, StringComparison.OrdinalIgnoreCase))
                {
                    ignore = true;
                    break;
                }
            }

            if (!ignore && allowedTaxonomies.Count > 0)
            {
                var matchedTaxonomy = false;
                foreach (var taxonomy in allowedTaxonomies)
                {
                    var taxPrefix = $"{taxonomy.Trim()}:";
                    if (trimmed.Contains(taxPrefix, StringComparison.OrdinalIgnoreCase))
                    {
                        matchedTaxonomy = true;
                        break;
                    }
                }

                if (!matchedTaxonomy)
                {
                    ignore = true;
                }
            }

            if (!ignore)
            {
                result.Add(label);
            }
        }

        return result;
    }

    public static string FormatIsoUtc(DateTimeOffset dt)
        => dt.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);

    private static DateTimeOffset TruncateToSeconds(DateTimeOffset dt)
    {
        var utc = dt.ToUniversalTime();
        return new DateTimeOffset(utc.Year, utc.Month, utc.Day, utc.Hour, utc.Minute, utc.Second, TimeSpan.Zero);
    }

    private static bool TryParseFlexibleDateTime(string raw, out DateTimeOffset result)
    {
        var trimmed = raw.Trim();
        if (long.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out var unixSeconds))
        {
            try
            {
                result = DateTimeOffset.FromUnixTimeSeconds(unixSeconds).ToUniversalTime();
                return true;
            }
            catch (ArgumentOutOfRangeException)
            {
                result = default;
                return false;
            }
        }

        return DateTimeOffset.TryParse(
            trimmed,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
            out result);
    }
}
