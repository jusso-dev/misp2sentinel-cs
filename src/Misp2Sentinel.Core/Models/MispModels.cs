using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Misp2Sentinel.Core.Models;

public sealed class MispEventEnvelope
{
    [JsonPropertyName("Event")]
    public MispEvent? Event { get; set; }
}

public sealed class MispEvent
{
    [JsonPropertyName("id")]
    [JsonConverter(typeof(FlexibleStringConverter))]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("uuid")]
    public string Uuid { get; set; } = string.Empty;

    [JsonPropertyName("info")]
    public string Info { get; set; } = string.Empty;

    [JsonPropertyName("date")]
    public string Date { get; set; } = string.Empty;

    [JsonPropertyName("threat_level_id")]
    [JsonConverter(typeof(FlexibleIntConverter))]
    public int ThreatLevelId { get; set; } = 4;

    [JsonPropertyName("analysis")]
    [JsonConverter(typeof(FlexibleIntConverter))]
    public int Analysis { get; set; } = 0;

    [JsonPropertyName("distribution")]
    [JsonConverter(typeof(FlexibleStringConverter))]
    public string Distribution { get; set; } = string.Empty;

    [JsonPropertyName("Orgc")]
    public MispOrg? Orgc { get; set; }

    [JsonPropertyName("Attribute")]
    public List<MispAttribute> Attributes { get; set; } = [];

    [JsonPropertyName("Object")]
    public List<MispObject> Objects { get; set; } = [];

    [JsonPropertyName("Tag")]
    public List<MispTag> Tags { get; set; } = [];

    [JsonPropertyName("EventReport")]
    public List<JsonElement> EventReports { get; set; } = [];
}

public sealed class MispOrg
{
    [JsonPropertyName("id")]
    [JsonConverter(typeof(FlexibleStringConverter))]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("uuid")]
    public string Uuid { get; set; } = string.Empty;
}

public sealed class MispObject
{
    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("Attribute")]
    public List<MispAttribute> Attributes { get; set; } = [];
}

public sealed class MispAttribute
{
    [JsonPropertyName("id")]
    [JsonConverter(typeof(FlexibleStringConverter))]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("uuid")]
    public string Uuid { get; set; } = string.Empty;

    [JsonPropertyName("type")]
    public string Type { get; set; } = string.Empty;

    [JsonPropertyName("category")]
    public string Category { get; set; } = string.Empty;

    [JsonPropertyName("value")]
    [JsonConverter(typeof(FlexibleStringConverter))]
    public string Value { get; set; } = string.Empty;

    [JsonPropertyName("comment")]
    public string Comment { get; set; } = string.Empty;

    [JsonPropertyName("to_ids")]
    [JsonConverter(typeof(FlexibleBoolConverter))]
    public bool ToIds { get; set; }

    [JsonPropertyName("timestamp")]
    [JsonConverter(typeof(FlexibleStringConverter))]
    public string? Timestamp { get; set; }

    [JsonPropertyName("last_seen")]
    [JsonConverter(typeof(FlexibleStringConverter))]
    public string? LastSeen { get; set; }

    [JsonPropertyName("valid_until")]
    [JsonConverter(typeof(FlexibleStringConverter))]
    public string? ValidUntil { get; set; }

    [JsonPropertyName("Tag")]
    public List<MispTag> Tags { get; set; } = [];

    [JsonPropertyName("decay_score")]
    public List<MispDecayScore>? DecayScores { get; set; }
}

public sealed class MispTag
{
    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("local")]
    [JsonConverter(typeof(FlexibleBoolConverter))]
    public bool Local { get; set; }
}

public sealed class MispDecayScore
{
    [JsonPropertyName("score")]
    [JsonConverter(typeof(FlexibleNullableDoubleConverter))]
    public double? Score { get; set; }

    [JsonPropertyName("decayed")]
    [JsonConverter(typeof(FlexibleBoolConverter))]
    public bool Decayed { get; set; }
}

public sealed class FlexibleBoolConverter : JsonConverter<bool>
{
    public override bool Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        return reader.TokenType switch
        {
            JsonTokenType.True => true,
            JsonTokenType.False => false,
            JsonTokenType.Number => reader.TryGetInt64(out var n) && n != 0,
            JsonTokenType.String => ParseString(reader.GetString()),
            JsonTokenType.Null => false,
            _ => false,
        };
    }

    public override void Write(Utf8JsonWriter writer, bool value, JsonSerializerOptions options)
        => writer.WriteBooleanValue(value);

    private static bool ParseString(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return false;
        var trimmed = s.Trim();
        if (bool.TryParse(trimmed, out var b)) return b;
        if (long.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n)) return n != 0;
        return false;
    }
}

public sealed class FlexibleIntConverter : JsonConverter<int>
{
    public override int Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        return reader.TokenType switch
        {
            JsonTokenType.Number => reader.TryGetInt32(out var n) ? n : 0,
            JsonTokenType.String => int.TryParse(reader.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : 0,
            JsonTokenType.Null => 0,
            _ => 0,
        };
    }

    public override void Write(Utf8JsonWriter writer, int value, JsonSerializerOptions options)
        => writer.WriteNumberValue(value);
}

public sealed class FlexibleStringConverter : JsonConverter<string>
{
    public override string Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        return reader.TokenType switch
        {
            JsonTokenType.String => reader.GetString() ?? string.Empty,
            JsonTokenType.Number => reader.TryGetInt64(out var l)
                ? l.ToString(CultureInfo.InvariantCulture)
                : reader.GetDouble().ToString(CultureInfo.InvariantCulture),
            JsonTokenType.True => "true",
            JsonTokenType.False => string.Empty,
            JsonTokenType.Null => string.Empty,
            _ => string.Empty,
        };
    }

    public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options)
        => writer.WriteStringValue(value);
}

public sealed class FlexibleNullableDoubleConverter : JsonConverter<double?>
{
    public override double? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        return reader.TokenType switch
        {
            JsonTokenType.Number => reader.TryGetDouble(out var d) ? d : null,
            JsonTokenType.String => double.TryParse(reader.GetString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var d) ? d : null,
            JsonTokenType.Null => null,
            _ => null,
        };
    }

    public override void Write(Utf8JsonWriter writer, double? value, JsonSerializerOptions options)
    {
        if (value.HasValue)
            writer.WriteNumberValue(value.Value);
        else
            writer.WriteNullValue();
    }
}
