using System.Globalization;
using System.Text.RegularExpressions;
using Misp2Sentinel.Core.Models;

namespace Misp2Sentinel.Core.Conversion;

public static partial class StixValidator
{
    // Validates simple STIX 2.1 comparison patterns produced by StixPatternConverter, e.g.:
    // [ipv4-addr:value = '1.2.3.4']
    // [file:hashes.'SHA256' = 'abc...']
    // [file:name = 'evil\'s.exe']
    [GeneratedRegex(@"^\[[a-z0-9\-]+:[a-z0-9_\-\.\']+\s*=\s*'([^'\\]|\\.)+'\]$", RegexOptions.IgnoreCase | RegexOptions.Singleline)]
    private static partial Regex SimpleStixPatternRegex();

    public static (bool IsValid, string? Error) Validate(StixIndicator indicator, bool isCustomAttribute = false)
    {
        if (!string.Equals(indicator.Type, "indicator", StringComparison.Ordinal))
        {
            return (false, $"Invalid STIX type '{indicator.Type}'. Expected 'indicator'.");
        }

        if (!string.Equals(indicator.SpecVersion, "2.1", StringComparison.Ordinal))
        {
            return (false, $"Invalid spec_version '{indicator.SpecVersion}'. Expected '2.1'.");
        }

        if (!IsValidStixId(indicator.Id, "indicator"))
        {
            return (false, $"Invalid STIX indicator id '{indicator.Id}'.");
        }

        if (!string.IsNullOrWhiteSpace(indicator.CreatedByRef) && !IsValidStixId(indicator.CreatedByRef, "identity"))
        {
            return (false, $"Invalid created_by_ref '{indicator.CreatedByRef}'.");
        }

        if (string.IsNullOrWhiteSpace(indicator.Pattern))
        {
            return (false, "STIX pattern cannot be empty.");
        }

        if (!isCustomAttribute && !SimpleStixPatternRegex().IsMatch(indicator.Pattern))
        {
            return (false, $"Invalid STIX 2.1 pattern syntax: '{indicator.Pattern}'.");
        }

        if (!string.Equals(indicator.PatternType, "stix", StringComparison.Ordinal))
        {
            return (false, $"Invalid pattern_type '{indicator.PatternType}'. Expected 'stix'.");
        }

        if (!TryParseIsoTimestamp(indicator.Created, out _))
        {
            return (false, $"Invalid created timestamp '{indicator.Created}'.");
        }

        if (!TryParseIsoTimestamp(indicator.Modified, out _))
        {
            return (false, $"Invalid modified timestamp '{indicator.Modified}'.");
        }

        if (!TryParseIsoTimestamp(indicator.ValidFrom, out var validFrom))
        {
            return (false, $"Invalid valid_from timestamp '{indicator.ValidFrom}'.");
        }

        if (!string.IsNullOrWhiteSpace(indicator.ValidUntil))
        {
            if (!TryParseIsoTimestamp(indicator.ValidUntil, out var validUntil))
            {
                return (false, $"Invalid valid_until timestamp '{indicator.ValidUntil}'.");
            }

            if (validUntil <= validFrom)
            {
                return (false, $"valid_until ({indicator.ValidUntil}) must be later than valid_from ({indicator.ValidFrom}).");
            }
        }

        if (indicator.Confidence is < 0 or > 100)
        {
            return (false, $"Confidence must be between 0 and 100, got {indicator.Confidence}.");
        }

        if (indicator.ObjectMarkingRefs is not null)
        {
            foreach (var markingRef in indicator.ObjectMarkingRefs)
            {
                if (!IsValidStixId(markingRef, "marking-definition"))
                {
                    return (false, $"Invalid object_marking_ref '{markingRef}'.");
                }
            }
        }

        return (true, null);
    }

    public static bool IsValidStixId(string? value, string expectedPrefix)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var prefix = $"{expectedPrefix}--";
        if (!value.StartsWith(prefix, StringComparison.Ordinal))
        {
            return false;
        }

        var guidPart = value[prefix.Length..];
        return Guid.TryParseExact(guidPart, "D", out _);
    }

    public static bool TryParseIsoTimestamp(string? value, out DateTimeOffset timestamp)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            timestamp = default;
            return false;
        }

        return DateTimeOffset.TryParse(
            value,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
            out timestamp);
    }
}
