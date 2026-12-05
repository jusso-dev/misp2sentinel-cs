using System.Net;
using System.Net.Sockets;
using Misp2Sentinel.Core.Constants;

namespace Misp2Sentinel.Core.Conversion;

public static class StixPatternConverter
{
    public static string EscapeStixValue(string value)
    {
        return value.Replace("\\", "\\\\").Replace("'", "\\'");
    }

    public static string? Convert(
        string attributeType,
        string value,
        bool removePipeFromAttribute = true,
        IReadOnlySet<string>? customAttributes = null)
    {
        if (string.IsNullOrWhiteSpace(attributeType) || string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var attrType = attributeType.Trim().ToLowerInvariant();
        var rawValue = value;

        if (removePipeFromAttribute && attrType.Contains('|'))
        {
            var typeParts = attrType.Split('|', 2);
            var valueParts = rawValue.Split('|', 2);
            attrType = typeParts[0].Trim();
            rawValue = valueParts[0].Trim();
        }

        if (string.IsNullOrEmpty(rawValue))
        {
            return null;
        }

        // File name
        if (attrType == "filename")
        {
            return $"[file:name = '{EscapeStixValue(rawValue)}']";
        }

        // File hashes
        if (MispConstants.StixHashAlgorithmMap.TryGetValue(attrType, out var algo))
        {
            return $"[file:hashes.'{algo}' = '{EscapeStixValue(rawValue)}']";
        }

        // JA3
        if (attrType == "ja3-fingerprint-md5")
        {
            return $"[ja3:value = '{EscapeStixValue(rawValue)}']";
        }

        // URLs
        if (attrType == "url")
        {
            return $"[url:value = '{EscapeStixValue(rawValue)}']";
        }

        // Hostname / domain
        if (attrType is "hostname" or "domain")
        {
            return $"[domain-name:value = '{EscapeStixValue(rawValue)}']";
        }

        // IP addresses (strictly validate IPv4 dotted-quad or IPv6)
        if (attrType is "ip-src" or "ip-dst")
        {
            var trimmedIp = rawValue.Trim();
            if (!TryParseStrictIpAddress(trimmedIp, out var ip))
            {
                return null;
            }

            return ip!.AddressFamily == AddressFamily.InterNetwork
                ? $"[ipv4-addr:value = '{ip}']"
                : $"[ipv6-addr:value = '{ip}']";
        }

        // Custom attribute types: freetext pattern
        var customs = customAttributes ?? MispConstants.DefaultCustomAttributes;
        if (customs.Contains(attrType))
        {
            return EscapeStixValue(rawValue);
        }

        return null;
    }

    public static (string PatternType, string Value)? ExtractQueryPatternAndValue(string stixPattern)
    {
        if (string.IsNullOrWhiteSpace(stixPattern))
        {
            return null;
        }

        var eqIndex = stixPattern.IndexOf('=');
        if (eqIndex <= 0 || eqIndex >= stixPattern.Length - 1)
        {
            return null;
        }

        var left = stixPattern[..eqIndex]
            .Trim()
            .Replace("[", string.Empty)
            .Replace("]", string.Empty)
            .Replace(":value", string.Empty, StringComparison.OrdinalIgnoreCase);

        if (left.Contains("hashes", StringComparison.OrdinalIgnoreCase))
        {
            left = left.Split(':')[0].Trim();
        }
        else if (left.Contains(':'))
        {
            left = left.Split(':')[0].Trim();
        }

        var right = stixPattern[(eqIndex + 1)..]
            .Trim()
            .Replace("[", string.Empty)
            .Replace("]", string.Empty);

        return (left, right);
    }

    public static bool TryParseStrictIpAddress(string input, out IPAddress? ip)
    {
        ip = null;
        if (string.IsNullOrWhiteSpace(input) || input.Contains('/') || input.Contains(' '))
        {
            return false;
        }

        if (!IPAddress.TryParse(input, out var parsed))
        {
            return false;
        }

        // Guard against .NET treating bare integers like "12345" as IPv4 addresses
        if (parsed.AddressFamily == AddressFamily.InterNetwork)
        {
            var parts = input.Split('.');
            if (parts.Length != 4)
            {
                return false;
            }

            foreach (var part in parts)
            {
                if (!byte.TryParse(part, out _))
                {
                    return false;
                }
            }
        }

        ip = parsed;
        return true;
    }
}
