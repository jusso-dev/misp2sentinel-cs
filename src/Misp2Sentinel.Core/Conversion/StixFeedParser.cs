using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml;
using System.Xml.Linq;
using Misp2Sentinel.Core.Constants;

namespace Misp2Sentinel.Core.Conversion;

public sealed class StixParseResult
{
    public List<JsonObject> Objects { get; } = [];
    public List<string> Warnings { get; } = [];
    public string DetectedFormat { get; set; } = "unknown";
}

/// <summary>
/// Parses STIX 2.1, STIX 2.0, TAXII 2.1/2.0 envelopes, NDJSON/JSONL logs,
/// Sentinel STIX upload payloads, STIX 1.x XML, and TAXII 1.x XML poll responses
/// into raw STIX JSON objects ready for normalization and Sentinel ingestion.
/// </summary>
public static class StixFeedParser
{
    private static readonly Guid DeterministicNamespace = new("6ba7b810-9dad-11d1-80b4-00c04fd430c8");

    public static StixParseResult Parse(string content, string? sourceName = null)
    {
        var result = new StixParseResult();
        if (string.IsNullOrWhiteSpace(content))
        {
            return result;
        }

        var trimmed = content.Trim();
        if (trimmed.StartsWith('<'))
        {
            ParseXml(trimmed, result, sourceName);
            return result;
        }

        ParseJsonOrNdjson(trimmed, result, sourceName);
        return result;
    }

    public static async Task<StixParseResult> ParseStreamAsync(
        Stream stream,
        string? sourceName = null,
        CancellationToken cancellationToken = default)
    {
        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, leaveOpen: true);
        var text = await reader.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
        return Parse(text, sourceName);
    }

    private static void ParseJsonOrNdjson(string content, StixParseResult result, string? sourceName)
    {
        // Fast path: single valid JSON document (object or array)
        try
        {
            var node = JsonNode.Parse(content, documentOptions: new JsonDocumentOptions
            {
                CommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true,
            });

            if (node is not null)
            {
                ExtractFromJsonNode(node, result);
                return;
            }
        }
        catch (JsonException)
        {
            // Fall through to NDJSON / concatenated JSON document parsing
        }

        // Stream/multi-document JSON parser: handles both line-delimited JSON (NDJSON/JSONL),
        // concatenated multi-line JSON objects/arrays (e.g., parsed_indicators.txt),
        // and log files with JSON payloads embedded per line.
        var extractedAny = TryParseConcatenatedJson(content, result);
        if (extractedAny)
        {
            if (result.DetectedFormat == "unknown")
            {
                result.DetectedFormat = "ndjson";
            }
            return;
        }

        // Line-by-line fallback (tolerates blank lines, comments, or syslog/timestamp prefixes before JSON)
        var lineNo = 0;
        using var sr = new StringReader(content);
        string? line;
        while ((line = sr.ReadLine()) is not null)
        {
            lineNo++;
            var trimmedLine = line.Trim();
            if (trimmedLine.Length == 0 || trimmedLine.StartsWith('#') || trimmedLine.StartsWith("//", StringComparison.Ordinal))
            {
                continue;
            }

            if (trimmedLine.StartsWith('<'))
            {
                ParseXml(trimmedLine, result, $"{sourceName}:{lineNo}");
                continue;
            }

            var jsonCandidate = trimmedLine;
            if (!jsonCandidate.StartsWith('{') && !jsonCandidate.StartsWith('['))
            {
                var braceIdx = jsonCandidate.IndexOf('{');
                var bracketIdx = jsonCandidate.IndexOf('[');
                var startIdx = (braceIdx, bracketIdx) switch
                {
                    (>= 0, >= 0) => Math.Min(braceIdx, bracketIdx),
                    (>= 0, < 0) => braceIdx,
                    (< 0, >= 0) => bracketIdx,
                    _ => -1,
                };

                if (startIdx < 0)
                {
                    result.Warnings.Add($"Line {lineNo} in '{sourceName ?? "input"}' does not contain JSON or XML.");
                    continue;
                }

                jsonCandidate = jsonCandidate[startIdx..];
            }

            try
            {
                var lineNode = JsonNode.Parse(jsonCandidate, documentOptions: new JsonDocumentOptions
                {
                    CommentHandling = JsonCommentHandling.Skip,
                    AllowTrailingCommas = true,
                });

                if (lineNode is not null)
                {
                    ExtractFromJsonNode(lineNode, result);
                    result.DetectedFormat = "ndjson";
                }
            }
            catch (JsonException ex)
            {
                result.Warnings.Add($"Failed to parse line {lineNo} in '{sourceName ?? "input"}': {ex.Message}");
            }
        }
    }

    private static bool TryParseConcatenatedJson(string content, StixParseResult result)
    {
        var bytes = Encoding.UTF8.GetBytes(content);
        var offset = 0;
        var parsedCount = 0;

        while (offset < bytes.Length)
        {
            while (offset < bytes.Length && IsWhitespace(bytes[offset]))
            {
                offset++;
            }

            if (offset >= bytes.Length)
            {
                break;
            }

            var slice = bytes.AsSpan(offset);
            var reader = new Utf8JsonReader(slice, new JsonReaderOptions
            {
                CommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true,
            });

            try
            {
                if (!JsonDocument.TryParseValue(ref reader, out var doc) || doc is null)
                {
                    return parsedCount > 0;
                }

                using (doc)
                {
                    var node = JsonNode.Parse(doc.RootElement.GetRawText());
                    if (node is not null)
                    {
                        ExtractFromJsonNode(node, result);
                        parsedCount++;
                    }
                }

                offset += (int)reader.BytesConsumed;
            }
            catch (JsonException)
            {
                return false;
            }
        }

        if (parsedCount > 1)
        {
            result.DetectedFormat = "ndjson";
        }

        return parsedCount > 0;
    }

    private static bool IsWhitespace(byte b)
        => b is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n';

    private static void ExtractFromJsonNode(JsonNode node, StixParseResult result)
    {
        if (node is JsonArray array)
        {
            if (result.DetectedFormat == "unknown")
            {
                result.DetectedFormat = "stix-array";
            }

            foreach (var item in array)
            {
                if (item is not null)
                {
                    ExtractFromJsonNode(item, result);
                }
            }

            return;
        }

        if (node is not JsonObject obj)
        {
            return;
        }

        // Case 1: STIX 2.x Bundle -> { "type": "bundle", "objects": [...] }
        var type = GetString(obj, "type");
        if (string.Equals(type, "bundle", StringComparison.OrdinalIgnoreCase))
        {
            if (result.DetectedFormat == "unknown")
            {
                result.DetectedFormat = "stix-bundle";
            }

            if (obj["objects"] is JsonArray bundleObjects)
            {
                foreach (var item in bundleObjects)
                {
                    if (item is JsonObject childObj)
                    {
                        ExtractFromJsonNode(childObj, result);
                    }
                }
            }

            return;
        }

        // Case 2: TAXII 2.1/2.0 Envelope -> { "more": ..., "next": ..., "objects": [...] } (no "type" property)
        if (string.IsNullOrWhiteSpace(type) && obj["objects"] is JsonArray envelopeObjects)
        {
            if (result.DetectedFormat == "unknown")
            {
                result.DetectedFormat = "taxii-envelope";
            }

            foreach (var item in envelopeObjects)
            {
                if (item is JsonObject childObj)
                {
                    ExtractFromJsonNode(childObj, result);
                }
            }

            return;
        }

        // Case 3: Sentinel STIX Upload payload -> { "sourcesystem": "...", "stixobjects": [...] }
        if (string.IsNullOrWhiteSpace(type) && obj["stixobjects"] is JsonArray sentinelObjects)
        {
            if (result.DetectedFormat == "unknown")
            {
                result.DetectedFormat = "sentinel-stix-payload";
            }

            foreach (var item in sentinelObjects)
            {
                if (item is JsonObject childObj)
                {
                    ExtractFromJsonNode(childObj, result);
                }
            }

            return;
        }

        // Case 4: Legacy Sentinel payload or wrapped log -> { "value": [...] } or { "data": {...} }
        if (string.IsNullOrWhiteSpace(type) && obj["value"] is JsonArray valueObjects)
        {
            if (result.DetectedFormat == "unknown")
            {
                result.DetectedFormat = "sentinel-legacy-payload";
            }

            foreach (var item in valueObjects)
            {
                if (item is JsonObject childObj)
                {
                    ExtractFromJsonNode(childObj, result);
                }
            }

            return;
        }

        // Case 5: Single STIX object -> { "type": "indicator" | "malware" | ... }
        if (!string.IsNullOrWhiteSpace(type))
        {
            if (result.DetectedFormat == "unknown")
            {
                result.DetectedFormat = "stix-object";
            }

            result.Objects.Add((JsonObject)obj.DeepClone());
            return;
        }

        // Case 6: Log wrapper containing a nested "stix", "bundle", "envelope", or "payload"
        foreach (var wrapperKey in new[] { "stix", "bundle", "envelope", "payload", "body", "message" })
        {
            if (obj[wrapperKey] is JsonObject nestedObj)
            {
                ExtractFromJsonNode(nestedObj, result);
                return;
            }

            if (obj[wrapperKey] is JsonArray nestedArr)
            {
                ExtractFromJsonNode(nestedArr, result);
                return;
            }

            if (obj[wrapperKey] is JsonValue nestedVal && nestedVal.GetValueKind() == JsonValueKind.String)
            {
                var nestedStr = nestedVal.GetValue<string>().Trim();
                if (nestedStr.StartsWith('{') || nestedStr.StartsWith('[') || nestedStr.StartsWith('<'))
                {
                    var nestedParsed = Parse(nestedStr);
                    result.Objects.AddRange(nestedParsed.Objects);
                    result.Warnings.AddRange(nestedParsed.Warnings);
                    return;
                }
            }
        }
    }

    private static void ParseXml(string xmlContent, StixParseResult result, string? sourceName)
    {
        XDocument doc;
        try
        {
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
            };
            using var sr = new StringReader(xmlContent);
            using var xr = XmlReader.Create(sr, settings);
            doc = XDocument.Load(xr);
        }
        catch (Exception ex)
        {
            result.Warnings.Add($"Failed to parse XML from '{sourceName ?? "input"}': {ex.Message}");
            return;
        }

        var root = doc.Root;
        if (root is null)
        {
            return;
        }

        var rootLocal = root.Name.LocalName;

        // TAXII 1.x Poll_Response or Inbox_Message
        if (string.Equals(rootLocal, "Poll_Response", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(rootLocal, "Inbox_Message", StringComparison.OrdinalIgnoreCase))
        {
            result.DetectedFormat = "taxii-1.x-xml";
            var contentBlocks = root.Descendants()
                .Where(e => string.Equals(e.Name.LocalName, "Content_Block", StringComparison.OrdinalIgnoreCase));

            foreach (var block in contentBlocks)
            {
                var contentEl = block.Elements()
                    .FirstOrDefault(e => string.Equals(e.Name.LocalName, "Content", StringComparison.OrdinalIgnoreCase));
                if (contentEl is null)
                {
                    continue;
                }

                // Content might have child XML elements (STIX_Package) or embedded text/JSON
                if (contentEl.HasElements)
                {
                    foreach (var child in contentEl.Elements())
                    {
                        if (string.Equals(child.Name.LocalName, "STIX_Package", StringComparison.OrdinalIgnoreCase))
                        {
                            ParseStix1Package(child, result);
                        }
                        else
                        {
                            ParseStix1Package(child, result);
                        }
                    }
                }
                else
                {
                    var innerText = contentEl.Value.Trim();
                    if (innerText.StartsWith('{') || innerText.StartsWith('['))
                    {
                        ParseJsonOrNdjson(innerText, result, sourceName);
                    }
                    else if (innerText.StartsWith('<'))
                    {
                        ParseXml(innerText, result, sourceName);
                    }
                }
            }

            return;
        }

        // Direct STIX 1.x STIX_Package
        if (string.Equals(rootLocal, "STIX_Package", StringComparison.OrdinalIgnoreCase))
        {
            result.DetectedFormat = "stix-1.x-xml";
            ParseStix1Package(root, result);
            return;
        }

        result.Warnings.Add($"Unrecognized XML root element '{rootLocal}' in '{sourceName ?? "input"}'.");
    }

    private static void ParseStix1Package(XElement packageEl, StixParseResult result)
    {
        var packageTimestamp = packageEl.Attribute("timestamp")?.Value;
        var packageTitle = FindFirstDescendantValue(packageEl, "STIX_Header", "Title");
        var packageTlp = ExtractStix1Tlp(packageEl);

        var indicators = packageEl.Descendants()
            .Where(e => string.Equals(e.Name.LocalName, "Indicator", StringComparison.OrdinalIgnoreCase))
            .ToList();

        var seenPatterns = new HashSet<string>(StringComparer.Ordinal);

        foreach (var indEl in indicators)
        {
            var indIdAttr = indEl.Attribute("id")?.Value;
            var timestamp = indEl.Attribute("timestamp")?.Value ?? packageTimestamp;
            var title = FindFirstChildValue(indEl, "Title") ?? packageTitle ?? "STIX 1.x Indicator";
            var description = FindFirstChildValue(indEl, "Description");
            var tlp = ExtractStix1Tlp(indEl) ?? packageTlp;
            var confidence = ParseStix1Confidence(indEl);
            var validFrom = FindFirstDescendantValue(indEl, "Valid_Time_Position", "Start_Time") ?? timestamp;
            var validUntil = FindFirstDescendantValue(indEl, "Valid_Time_Position", "End_Time");

            var indicatorTypes = indEl.Elements()
                .Where(e => string.Equals(e.Name.LocalName, "Type", StringComparison.OrdinalIgnoreCase))
                .Select(e => e.Value.Trim())
                .Where(v => v.Length > 0)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            var patterns = ExtractCyboxPatterns(indEl);
            if (patterns.Count == 0)
            {
                continue;
            }

            for (var i = 0; i < patterns.Count; i++)
            {
                var pattern = patterns[i];
                seenPatterns.Add(pattern);

                var seed = !string.IsNullOrWhiteSpace(indIdAttr)
                    ? $"{indIdAttr}|{i}|{pattern}"
                    : pattern;
                var stixId = $"indicator--{CreateDeterministicUuid(seed):D}";

                var obj = BuildStix21IndicatorJson(
                    stixId,
                    pattern,
                    title,
                    description,
                    timestamp,
                    validFrom,
                    validUntil,
                    confidence,
                    indicatorTypes,
                    tlp);

                result.Objects.Add(obj);
            }
        }

        // Also extract standalone <Observables>/<Observable> not already covered by an <Indicator>
        var standaloneObservables = packageEl.Elements()
            .Where(e => string.Equals(e.Name.LocalName, "Observables", StringComparison.OrdinalIgnoreCase))
            .SelectMany(o => o.Elements().Where(e => string.Equals(e.Name.LocalName, "Observable", StringComparison.OrdinalIgnoreCase)));

        foreach (var obsEl in standaloneObservables)
        {
            var obsTitle = FindFirstChildValue(obsEl, "Title") ?? packageTitle ?? "STIX 1.x Observable";
            var obsDesc = FindFirstChildValue(obsEl, "Description");
            var patterns = ExtractCyboxPatterns(obsEl);
            foreach (var pattern in patterns)
            {
                if (!seenPatterns.Add(pattern))
                {
                    continue;
                }

                var stixId = $"indicator--{CreateDeterministicUuid($"obs|{pattern}"):D}";
                var obj = BuildStix21IndicatorJson(
                    stixId,
                    pattern,
                    obsTitle,
                    obsDesc,
                    packageTimestamp,
                    packageTimestamp,
                    null,
                    null,
                    [],
                    packageTlp);
                result.Objects.Add(obj);
            }
        }
    }

    private static List<string> ExtractCyboxPatterns(XElement container)
    {
        var patterns = new List<string>();
        var dedup = new HashSet<string>(StringComparer.Ordinal);

        void AddPattern(string? p)
        {
            if (!string.IsNullOrWhiteSpace(p) && dedup.Add(p))
            {
                patterns.Add(p);
            }
        }

        // CybOX Address_Value (IPv4, IPv6, Email, MAC, CIDR)
        foreach (var addrEl in container.Descendants().Where(e => string.Equals(e.Name.LocalName, "Address_Value", StringComparison.OrdinalIgnoreCase)))
        {
            var category = addrEl.Parent?.Attribute("category")?.Value?.Trim().ToLowerInvariant() ?? string.Empty;
            foreach (var rawVal in SplitCyboxValues(addrEl.Value))
            {
                if (category.Contains("e-mail") || category.Contains("email") || rawVal.Contains('@'))
                {
                    AddPattern($"[email-addr:value = '{StixPatternConverter.EscapeStixValue(rawVal)}']");
                }
                else if (category.Contains("mac"))
                {
                    AddPattern($"[mac-addr:value = '{StixPatternConverter.EscapeStixValue(rawVal)}']");
                }
                else if (StixPatternConverter.TryParseStrictIpAddress(rawVal, out var ip))
                {
                    var objType = ip!.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? "ipv4-addr" : "ipv6-addr";
                    AddPattern($"[{objType}:value = '{ip}']");
                }
                else if (rawVal.Contains('/'))
                {
                    var objType = rawVal.Contains(':') ? "ipv6-addr" : "ipv4-addr";
                    AddPattern($"[{objType}:value = '{StixPatternConverter.EscapeStixValue(rawVal)}']");
                }
            }
        }

        // CybOX DomainName / URI / URL
        foreach (var propEl in container.Descendants().Where(e => string.Equals(e.Name.LocalName, "Properties", StringComparison.OrdinalIgnoreCase)))
        {
            var xsiType = propEl.Attributes()
                .FirstOrDefault(a => string.Equals(a.Name.LocalName, "type", StringComparison.OrdinalIgnoreCase))
                ?.Value ?? string.Empty;

            if (xsiType.Contains("DomainName", StringComparison.OrdinalIgnoreCase))
            {
                var val = FindFirstChildValue(propEl, "Value");
                foreach (var v in SplitCyboxValues(val))
                {
                    AddPattern($"[domain-name:value = '{StixPatternConverter.EscapeStixValue(v)}']");
                }
            }
            else if (xsiType.Contains("URI", StringComparison.OrdinalIgnoreCase) ||
                     xsiType.Contains("URL", StringComparison.OrdinalIgnoreCase))
            {
                var val = FindFirstChildValue(propEl, "Value");
                foreach (var v in SplitCyboxValues(val))
                {
                    AddPattern($"[url:value = '{StixPatternConverter.EscapeStixValue(v)}']");
                }
            }
            else if (xsiType.Contains("WinRegistryKey", StringComparison.OrdinalIgnoreCase))
            {
                var keyVal = FindFirstChildValue(propEl, "Key");
                foreach (var v in SplitCyboxValues(keyVal))
                {
                    AddPattern($"[windows-registry-key:key = '{StixPatternConverter.EscapeStixValue(v)}']");
                }
            }
            else if (xsiType.Contains("Mutex", StringComparison.OrdinalIgnoreCase))
            {
                var nameVal = FindFirstChildValue(propEl, "Name");
                foreach (var v in SplitCyboxValues(nameVal))
                {
                    AddPattern($"[mutex:name = '{StixPatternConverter.EscapeStixValue(v)}']");
                }
            }
        }

        // CybOX File_Name
        foreach (var fnEl in container.Descendants().Where(e => string.Equals(e.Name.LocalName, "File_Name", StringComparison.OrdinalIgnoreCase)))
        {
            foreach (var v in SplitCyboxValues(fnEl.Value))
            {
                AddPattern($"[file:name = '{StixPatternConverter.EscapeStixValue(v)}']");
            }
        }

        // CybOX Hashes (<Hash><Type>SHA256</Type><Simple_Hash_Value>...</Simple_Hash_Value></Hash>)
        foreach (var hashEl in container.Descendants().Where(e => string.Equals(e.Name.LocalName, "Hash", StringComparison.OrdinalIgnoreCase)))
        {
            var hashType = FindFirstChildValue(hashEl, "Type")?.Trim() ?? string.Empty;
            var hashVal = FindFirstChildValue(hashEl, "Simple_Hash_Value") ?? FindFirstChildValue(hashEl, "Fuzzy_Hash_Value");
            if (string.IsNullOrWhiteSpace(hashVal))
            {
                continue;
            }

            var stixAlgo = NormalizeStix21HashAlgorithm(hashType, hashVal.Trim());
            if (stixAlgo is null)
            {
                continue;
            }

            foreach (var v in SplitCyboxValues(hashVal))
            {
                AddPattern($"[file:hashes.'{stixAlgo}' = '{StixPatternConverter.EscapeStixValue(v)}']");
            }
        }

        return patterns;
    }

    private static IEnumerable<string> SplitCyboxValues(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            yield break;
        }

        // CybOX uses "##comma##" delimiter for multi-value conditions
        var parts = raw.Split(["##comma##"], StringSplitOptions.RemoveEmptyEntries);
        foreach (var part in parts)
        {
            var trimmed = part.Trim();
            if (trimmed.Length > 0)
            {
                yield return trimmed;
            }
        }
    }

    private static string? NormalizeStix21HashAlgorithm(string rawType, string sampleValue)
    {
        var normalized = rawType.Trim().ToUpperInvariant().Replace("_", "-");
        return normalized switch
        {
            "MD5" => "MD5",
            "SHA1" or "SHA-1" => "SHA-1",
            "SHA224" or "SHA-224" => "SHA-224",
            "SHA256" or "SHA-256" => "SHA-256",
            "SHA384" or "SHA-384" => "SHA-384",
            "SHA512" or "SHA-512" => "SHA-512",
            "SHA3-256" => "SHA3-256",
            "SHA3-512" => "SHA3-512",
            "SSDEEP" => "SSDEEP",
            "TLSH" => "TLSH",
            "" => sampleValue.Length switch
            {
                32 => "MD5",
                40 => "SHA-1",
                64 => "SHA-256",
                128 => "SHA-512",
                _ => null,
            },
            _ => normalized,
        };
    }

    private static JsonObject BuildStix21IndicatorJson(
        string id,
        string pattern,
        string name,
        string? description,
        string? timestamp,
        string? validFrom,
        string? validUntil,
        int? confidence,
        List<string> indicatorTypes,
        string? tlp)
    {
        var nowIso = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
        var created = NormalizeTimestampOrFallback(timestamp, nowIso);
        var effectiveValidFrom = NormalizeTimestampOrFallback(validFrom, created);

        var obj = new JsonObject
        {
            ["type"] = "indicator",
            ["spec_version"] = "2.1",
            ["id"] = id,
            ["created"] = created,
            ["modified"] = created,
            ["name"] = name,
            ["pattern"] = pattern,
            ["pattern_type"] = "stix",
            ["pattern_version"] = "2.1",
            ["valid_from"] = effectiveValidFrom,
            ["revoked"] = false,
        };

        if (!string.IsNullOrWhiteSpace(description))
        {
            obj["description"] = description.Trim();
        }

        if (!string.IsNullOrWhiteSpace(validUntil) && StixValidator.TryParseIsoTimestamp(validUntil, out var vuDt))
        {
            obj["valid_until"] = vuDt.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
        }

        if (confidence.HasValue)
        {
            obj["confidence"] = Math.Clamp(confidence.Value, 0, 100);
        }

        if (indicatorTypes.Count > 0)
        {
            var arr = new JsonArray();
            foreach (var t in indicatorTypes)
            {
                arr.Add(t);
            }
            obj["indicator_types"] = arr;
        }

        if (!string.IsNullOrWhiteSpace(tlp) &&
            MispConstants.TlpMarkingObjectDefinition.TryGetValue(tlp, out var markingRef))
        {
            obj["object_marking_refs"] = new JsonArray(markingRef);
        }

        return obj;
    }

    private static string? ExtractStix1Tlp(XElement element)
    {
        var tlpEl = element.Descendants()
            .FirstOrDefault(e => string.Equals(e.Name.LocalName, "Marking_Structure", StringComparison.OrdinalIgnoreCase) &&
                                 e.Attribute("color") is not null);
        var color = tlpEl?.Attribute("color")?.Value?.Trim().ToLowerInvariant();
        return color switch
        {
            "white" or "clear" => "tlp:clear",
            "green" => "tlp:green",
            "amber" => "tlp:amber",
            "amber+strict" => "tlp:amber+strict",
            "red" => "tlp:red",
            _ => null,
        };
    }

    private static int? ParseStix1Confidence(XElement indEl)
    {
        var raw = FindFirstDescendantValue(indEl, "Confidence", "Value")?.Trim();
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        if (int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var num))
        {
            return Math.Clamp(num, 0, 100);
        }

        return raw.ToLowerInvariant() switch
        {
            "high" => 85,
            "medium" => 50,
            "low" => 25,
            "none" => 0,
            _ => null,
        };
    }

    private static string NormalizeTimestampOrFallback(string? raw, string fallbackIso)
    {
        if (!string.IsNullOrWhiteSpace(raw) && StixValidator.TryParseIsoTimestamp(raw, out var dt))
        {
            return dt.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
        }

        return fallbackIso;
    }

    private static string? FindFirstChildValue(XElement parent, string localName)
        => parent.Elements()
            .FirstOrDefault(e => string.Equals(e.Name.LocalName, localName, StringComparison.OrdinalIgnoreCase))
            ?.Value?.Trim();

    private static string? FindFirstDescendantValue(XElement root, string parentLocalName, string childLocalName)
    {
        var parent = root.Descendants()
            .FirstOrDefault(e => string.Equals(e.Name.LocalName, parentLocalName, StringComparison.OrdinalIgnoreCase));
        return parent is null ? null : FindFirstChildValue(parent, childLocalName);
    }

    private static string? GetString(JsonObject obj, string propName)
        => obj[propName] is JsonValue val && val.GetValueKind() == JsonValueKind.String
            ? val.GetValue<string>()
            : null;

    internal static Guid CreateDeterministicUuid(string name)
    {
        // RFC 4122 UUID v5 (SHA-1) for stable, idempotent STIX IDs
        var nsBytes = DeterministicNamespace.ToByteArray();
        SwapGuidByteOrder(nsBytes);
        var nameBytes = Encoding.UTF8.GetBytes(name);
        var buffer = new byte[nsBytes.Length + nameBytes.Length];
        Buffer.BlockCopy(nsBytes, 0, buffer, 0, nsBytes.Length);
        Buffer.BlockCopy(nameBytes, 0, buffer, nsBytes.Length, nameBytes.Length);

        var hash = SHA1.HashData(buffer);
        var guidBytes = new byte[16];
        Array.Copy(hash, 0, guidBytes, 0, 16);

        // Set version 5 and RFC 4122 variant
        guidBytes[6] = (byte)((guidBytes[6] & 0x0F) | 0x50);
        guidBytes[8] = (byte)((guidBytes[8] & 0x3F) | 0x80);
        SwapGuidByteOrder(guidBytes);
        return new Guid(guidBytes);
    }

    private static void SwapGuidByteOrder(byte[] guid)
    {
        (guid[0], guid[3]) = (guid[3], guid[0]);
        (guid[1], guid[2]) = (guid[2], guid[1]);
        (guid[4], guid[5]) = (guid[5], guid[4]);
        (guid[6], guid[7]) = (guid[7], guid[6]);
    }
}
