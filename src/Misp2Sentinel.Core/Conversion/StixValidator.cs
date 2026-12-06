using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Misp2Sentinel.Core.Models;

namespace Misp2Sentinel.Core.Conversion;

public static partial class StixValidator
{
    public static readonly IReadOnlySet<string> SentinelSupportedStixTypes =
        new HashSet<string>(StringComparer.Ordinal)
        {
            "attack-pattern",
            "campaign",
            "course-of-action",
            "grouping",
            "identity",
            "indicator",
            "infrastructure",
            "intrusion-set",
            "location",
            "malware",
            "malware-analysis",
            "marking-definition",
            "note",
            "observed-data",
            "opinion",
            "relationship",
            "report",
            "sighting",
            "threat-actor",
            "tool",
            "vulnerability",
        };

    public static readonly IReadOnlySet<string> StixCyberObservableTypes =
        new HashSet<string>(StringComparer.Ordinal)
        {
            "artifact",
            "autonomous-system",
            "directory",
            "domain-name",
            "email-addr",
            "email-message",
            "file",
            "ipv4-addr",
            "ipv6-addr",
            "mac-addr",
            "mutex",
            "network-traffic",
            "process",
            "software",
            "url",
            "user-account",
            "windows-registry-key",
            "x509-certificate",
        };

    [GeneratedRegex(@"^[a-z][a-z0-9\-]*$", RegexOptions.CultureInvariant)]
    private static partial Regex StixTypeNameRegex();

    // Matches at least one STIX object path + comparison operator inside [...]
    // e.g. ipv4-addr:value = '1.2.3.4', file:hashes.'SHA-256' = '...', autonomous-system:number = 64512,
    // domain-name:value IN ('a.com', 'b.com'), url:value LIKE '%evil%'
    [GeneratedRegex(
        @"[a-z][a-z0-9\-]*:[a-z0-9_\-\.\'\[\]\*]+(?:\s*(?:!=|<=|>=|=|<|>)\s*|\s+(?:NOT\s+)?(?:IN|LIKE|MATCHES|ISSUBSET|ISSUPERSET)\s+)(?:'(?:[^'\\]|\\.)*'|\(|t'[^']+'|h'[0-9a-fA-F]+'|b'[A-Za-z0-9+/=]+'|-?\d+(?:\.\d+)?|true|false)",
        RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.CultureInvariant)]
    private static partial Regex ComparisonClauseRegex();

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

        if (!isCustomAttribute && !IsValidStixPattern(indicator.Pattern))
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

    public static (bool IsValid, string? Error) ValidateStixObject(JsonObject obj, bool isCustomAttribute = false)
    {
        ArgumentNullException.ThrowIfNull(obj);

        var type = GetString(obj, "type");
        if (string.IsNullOrWhiteSpace(type) || !StixTypeNameRegex().IsMatch(type))
        {
            return (false, $"Invalid or missing STIX type '{type}'.");
        }

        var id = GetString(obj, "id");
        if (!IsValidStixId(id, type))
        {
            return (false, $"Invalid STIX id '{id}' for type '{type}'.");
        }

        var specVersion = GetString(obj, "spec_version");
        if (!string.Equals(specVersion, "2.1", StringComparison.Ordinal))
        {
            return (false, $"Invalid spec_version '{specVersion}' on {id}. Expected '2.1'.");
        }

        var createdByRef = GetString(obj, "created_by_ref");
        if (!string.IsNullOrWhiteSpace(createdByRef) && !IsValidStixId(createdByRef, "identity"))
        {
            return (false, $"Invalid created_by_ref '{createdByRef}' on {id}.");
        }

        var isSco = StixCyberObservableTypes.Contains(type);
        var isMarkingDef = string.Equals(type, "marking-definition", StringComparison.Ordinal);

        if (!isSco)
        {
            var created = GetString(obj, "created");
            if (!TryParseIsoTimestamp(created, out _))
            {
                return (false, $"Invalid or missing created timestamp '{created}' on {id}.");
            }

            if (!isMarkingDef)
            {
                var modified = GetString(obj, "modified");
                if (!TryParseIsoTimestamp(modified, out _))
                {
                    return (false, $"Invalid or missing modified timestamp '{modified}' on {id}.");
                }
            }
        }

        if (obj["confidence"] is JsonValue confVal)
        {
            if (!TryGetInt(confVal, out var conf) || conf is < 0 or > 100)
            {
                return (false, $"Confidence must be an integer between 0 and 100 on {id}.");
            }
        }

        if (obj["object_marking_refs"] is JsonArray markingRefs)
        {
            foreach (var item in markingRefs)
            {
                var refStr = item?.GetValueKind() == JsonValueKind.String ? item.GetValue<string>() : null;
                if (!IsValidStixId(refStr, "marking-definition"))
                {
                    return (false, $"Invalid object_marking_ref '{refStr}' on {id}.");
                }
            }
        }

        if (string.Equals(type, "indicator", StringComparison.Ordinal))
        {
            var pattern = GetString(obj, "pattern");
            if (string.IsNullOrWhiteSpace(pattern))
            {
                return (false, $"STIX indicator {id} pattern cannot be empty.");
            }

            if (!isCustomAttribute && !IsValidStixPattern(pattern))
            {
                return (false, $"Invalid STIX 2.1 pattern syntax on {id}: '{pattern}'.");
            }

            var patternType = GetString(obj, "pattern_type");
            if (!string.Equals(patternType, "stix", StringComparison.Ordinal))
            {
                return (false, $"Invalid pattern_type '{patternType}' on {id}. Expected 'stix'.");
            }

            var validFromRaw = GetString(obj, "valid_from");
            if (!TryParseIsoTimestamp(validFromRaw, out var validFrom))
            {
                return (false, $"Invalid or missing valid_from timestamp '{validFromRaw}' on {id}.");
            }

            var validUntilRaw = GetString(obj, "valid_until");
            if (!string.IsNullOrWhiteSpace(validUntilRaw))
            {
                if (!TryParseIsoTimestamp(validUntilRaw, out var validUntil))
                {
                    return (false, $"Invalid valid_until timestamp '{validUntilRaw}' on {id}.");
                }

                if (validUntil <= validFrom)
                {
                    return (false, $"valid_until ({validUntilRaw}) must be later than valid_from ({validFromRaw}) on {id}.");
                }
            }
        }
        else if (string.Equals(type, "relationship", StringComparison.Ordinal))
        {
            if (string.IsNullOrWhiteSpace(GetString(obj, "relationship_type")))
            {
                return (false, $"Relationship {id} is missing relationship_type.");
            }

            var sourceRef = GetString(obj, "source_ref");
            var targetRef = GetString(obj, "target_ref");
            if (!IsValidAnyStixId(sourceRef) || !IsValidAnyStixId(targetRef))
            {
                return (false, $"Relationship {id} must have valid source_ref and target_ref.");
            }
        }
        else if (string.Equals(type, "sighting", StringComparison.Ordinal))
        {
            var sightingOfRef = GetString(obj, "sighting_of_ref");
            if (!IsValidAnyStixId(sightingOfRef))
            {
                return (false, $"Sighting {id} must have a valid sighting_of_ref.");
            }
        }

        return (true, null);
    }

    public static bool IsValidStixPattern(string? pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern))
        {
            return false;
        }

        var trimmed = pattern.Trim();
        if (trimmed[0] is not ('[' or '('))
        {
            return false;
        }

        var inSingleQuote = false;
        var escaped = false;
        var bracketDepth = 0;
        var parenDepth = 0;
        var bracketSegments = new List<string>();
        var currentSegmentStart = -1;

        for (var i = 0; i < trimmed.Length; i++)
        {
            var ch = trimmed[i];
            if (inSingleQuote)
            {
                if (escaped)
                {
                    escaped = false;
                    continue;
                }

                if (ch == '\\')
                {
                    escaped = true;
                    continue;
                }

                if (ch == '\'')
                {
                    inSingleQuote = false;
                }

                continue;
            }

            switch (ch)
            {
                case '\'':
                    inSingleQuote = true;
                    break;
                case '[':
                    if (bracketDepth == 0)
                    {
                        currentSegmentStart = i + 1;
                    }
                    bracketDepth++;
                    break;
                case ']':
                    bracketDepth--;
                    if (bracketDepth < 0)
                    {
                        return false;
                    }
                    if (bracketDepth == 0 && currentSegmentStart >= 0)
                    {
                        bracketSegments.Add(trimmed[currentSegmentStart..i]);
                        currentSegmentStart = -1;
                    }
                    break;
                case '(':
                    parenDepth++;
                    break;
                case ')':
                    parenDepth--;
                    if (parenDepth < 0)
                    {
                        return false;
                    }
                    break;
            }
        }

        if (inSingleQuote || escaped || bracketDepth != 0 || parenDepth != 0 || bracketSegments.Count == 0)
        {
            return false;
        }

        foreach (var segment in bracketSegments)
        {
            if (string.IsNullOrWhiteSpace(segment) || !ComparisonClauseRegex().IsMatch(segment))
            {
                return false;
            }
        }

        return true;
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

    public static bool IsValidAnyStixId(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var sep = value.IndexOf("--", StringComparison.Ordinal);
        if (sep <= 0 || sep + 2 >= value.Length)
        {
            return false;
        }

        var typePart = value[..sep];
        var guidPart = value[(sep + 2)..];
        return StixTypeNameRegex().IsMatch(typePart) && Guid.TryParseExact(guidPart, "D", out _);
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

    private static string? GetString(JsonObject obj, string propName)
    {
        return obj[propName] is JsonValue val && val.GetValueKind() == JsonValueKind.String
            ? val.GetValue<string>()
            : null;
    }

    private static bool TryGetInt(JsonValue val, out int result)
    {
        if (val.TryGetValue<int>(out result))
        {
            return true;
        }

        if (val.TryGetValue<double>(out var d) && Math.Abs(d - Math.Round(d)) < 0.0001)
        {
            result = (int)Math.Round(d);
            return true;
        }

        result = 0;
        return false;
    }
}
