using Misp2Sentinel.Core.Configuration;
using Misp2Sentinel.Core.Constants;
using Misp2Sentinel.Core.Models;

namespace Misp2Sentinel.Core.Conversion;

public sealed class ProcessedMispEvent
{
    public string Id { get; init; } = string.Empty;
    public string Uuid { get; init; } = string.Empty;
    public string Info { get; init; } = string.Empty;
    public string EventDate { get; init; } = string.Empty;
    public string ThreatLevel { get; init; } = "Undefined";
    public string Analysis { get; init; } = "Initial";
    public string Distribution { get; init; } = string.Empty;
    public string Org { get; init; } = string.Empty;
    public string OrgUuid { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string Tlp { get; init; } = MispConstants.SentinelDefaultTlp;
    public string? SentinelThreatType { get; init; }
    public List<string> Labels { get; init; } = [];
    public List<MispAttribute> FlattenedAttributes { get; init; } = [];
}

public static class MispEventProcessor
{
    public static ProcessedMispEvent Process(MispEvent rawEvent, Misp2SentinelOptions options)
    {
        ArgumentNullException.ThrowIfNull(rawEvent);
        ArgumentNullException.ThrowIfNull(options);

        var flattenedAttributes = new List<MispAttribute>();

        if (options.Misp.FlattenAttributes)
        {
            foreach (var mispObject in rawEvent.Objects)
            {
                foreach (var objAttr in mispObject.Attributes)
                {
                    var trimmedComment = objAttr.Comment?.Trim() ?? string.Empty;
                    var annotatedComment = trimmedComment.Length > 0
                        ? $"{objAttr.Comment} (was part of {mispObject.Name} object)"
                        : $"(was part of {mispObject.Name} object)";

                    flattenedAttributes.Add(new MispAttribute
                    {
                        Id = objAttr.Id,
                        Uuid = objAttr.Uuid,
                        Type = objAttr.Type,
                        Category = objAttr.Category,
                        Value = objAttr.Value,
                        Comment = annotatedComment,
                        ToIds = objAttr.ToIds,
                        Timestamp = objAttr.Timestamp,
                        LastSeen = objAttr.LastSeen,
                        ValidUntil = objAttr.ValidUntil,
                        Tags = [.. objAttr.Tags],
                        DecayScores = objAttr.DecayScores is null ? null : [.. objAttr.DecayScores],
                    });
                }
            }

            flattenedAttributes.AddRange(rawEvent.Attributes);
        }
        else
        {
            flattenedAttributes.AddRange(rawEvent.Attributes);
        }

        if (options.Misp.RemoveEventReports && rawEvent.EventReports.Count > 0)
        {
            rawEvent.EventReports.Clear();
        }

        var labels = new List<string>();
        var labelSet = new HashSet<string>(StringComparer.Ordinal);
        var tlp = options.Integration.DefaultTlp;
        string? sentinelThreatType = null;

        foreach (var tag in rawEvent.Tags)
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

            if (label.Contains("tlp:", StringComparison.OrdinalIgnoreCase) &&
                MispConstants.TlpMarkingObjectDefinition.ContainsKey(label))
            {
                tlp = label.ToLowerInvariant();
            }

            const string threatTypePrefix = "sentinel-threattype:";
            var threatIdx = label.IndexOf(threatTypePrefix, StringComparison.OrdinalIgnoreCase);
            if (threatIdx >= 0)
            {
                var extracted = label[(threatIdx + threatTypePrefix.Length)..].Trim();
                if (!string.IsNullOrEmpty(extracted))
                {
                    sentinelThreatType = extracted;
                }
            }

            if (labelSet.Add(label))
            {
                labels.Add(label);
            }
        }

        var orgName = rawEvent.Orgc?.Name?.Trim() ?? string.Empty;
        var orgUuid = rawEvent.Orgc?.Uuid?.Trim() ?? string.Empty;
        var threatLevel = MispConstants.MispThreatLevel.TryGetValue(rawEvent.ThreatLevelId, out var tl)
            ? tl
            : "Undefined";
        var analysis = MispConstants.MispAnalysis.TryGetValue(rawEvent.Analysis, out var an)
            ? an
            : "Initial";

        return new ProcessedMispEvent
        {
            Id = rawEvent.Id,
            Uuid = rawEvent.Uuid,
            Info = rawEvent.Info,
            EventDate = rawEvent.Date,
            ThreatLevel = threatLevel,
            Analysis = analysis,
            Distribution = rawEvent.Distribution,
            Org = orgName,
            OrgUuid = orgUuid,
            Name = $"{rawEvent.Info} ({rawEvent.Id}-{rawEvent.Uuid}) by {orgName} on {rawEvent.Date}",
            Tlp = tlp,
            SentinelThreatType = sentinelThreatType,
            Labels = labels,
            FlattenedAttributes = flattenedAttributes,
        };
    }
}
