using Misp2Sentinel.Core.Configuration;
using Misp2Sentinel.Core.Constants;
using Misp2Sentinel.Core.Conversion;
using Misp2Sentinel.Core.Models;

namespace Misp2Sentinel.Tests;

public sealed class MispEventAndMapperTests
{
    private static Misp2SentinelOptions CreateOptions() => new()
    {
        Misp = new MispOptions
        {
            Domain = "https://misp.example.com/",
            ApiKey = "test-key",
            FlattenAttributes = true,
            RemoveEventReports = true,
            RemovePipeFromAttribute = true,
        },
        Integration = new IntegrationOptions
        {
            DefaultConfidence = 50,
            DaysToExpire = 50,
            DaysToExpireStart = "valid_from",
            DaysToExpireIgnoreMispLastSeen = true,
            DaysToExpireMapping = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
            {
                ["ipv4-addr"] = 180,
                ["domain-name"] = 180,
                ["url"] = 365,
            },
        },
    };

    private static MispEvent CreateSampleEvent() => new()
    {
        Id = "42",
        Uuid = "11111111-1111-4111-8111-111111111111",
        Info = "APT Cobalt Strike C2",
        Date = "2026-05-01",
        ThreatLevelId = 1,
        Analysis = 2,
        Distribution = "3",
        Orgc = new MispOrg
        {
            Id = "1",
            Name = "SOC Team",
            Uuid = "22222222-2222-4222-8222-222222222222",
        },
        Tags =
        [
            new MispTag { Name = "tlp:amber", Local = false },
            new MispTag { Name = "sentinel-threattype:C2", Local = false },
            new MispTag { Name = "misp-galaxy:mitre-attack-pattern=\"T1071\"", Local = false },
            new MispTag { Name = "workflow:state=\"complete\"", Local = false },
            new MispTag { Name = "internal:secret-local-tag", Local = true },
        ],
        Objects =
        [
            new MispObject
            {
                Name = "file",
                Attributes =
                [
                    new MispAttribute
                    {
                        Uuid = "33333333-3333-4333-8333-333333333333",
                        Type = "sha256",
                        Value = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                        Comment = "payload",
                        ToIds = true,
                        Timestamp = "1777593600",
                    },
                ],
            },
        ],
        Attributes =
        [
            new MispAttribute
            {
                Uuid = "44444444-4444-4444-8444-444444444444",
                Type = "ip-dst",
                Value = "203.0.113.10",
                Comment = "Primary beacon",
                ToIds = true,
                Timestamp = "1777593600",
                Tags =
                [
                    new MispTag { Name = "TLP:RED", Local = false },
                    new MispTag { Name = "misp:confidence-level=\"completely-confident\"", Local = false },
                    new MispTag { Name = "kill-chain:Command and Control", Local = false },
                    new MispTag { Name = "admiralty-scale:source-reliability=\"a\"", Local = false },
                ],
            },
        ],
    };

    [Fact]
    public void EventProcessor_FlattensObjectsAndExtractsEventMetadata()
    {
        var options = CreateOptions();
        var processed = MispEventProcessor.Process(CreateSampleEvent(), options);

        Assert.Equal("High", processed.ThreatLevel);
        Assert.Equal("Completed", processed.Analysis);
        Assert.Equal("tlp:amber", processed.Tlp);
        Assert.Equal("C2", processed.SentinelThreatType);
        Assert.Equal("APT Cobalt Strike C2 (42-11111111-1111-4111-8111-111111111111) by SOC Team on 2026-05-01", processed.Name);
        Assert.DoesNotContain("internal:secret-local-tag", processed.Labels);

        Assert.Equal(2, processed.FlattenedAttributes.Count);
        Assert.Equal("payload (was part of file object)", processed.FlattenedAttributes[0].Comment);
        Assert.Equal("Primary beacon", processed.FlattenedAttributes[1].Comment);
    }

    [Fact]
    public void IndicatorMapper_MapsAllFieldsWithCorrectPrecedence()
    {
        var options = CreateOptions();
        var processed = MispEventProcessor.Process(CreateSampleEvent(), options);
        var now = new DateTimeOffset(2026, 5, 2, 12, 0, 0, TimeSpan.Zero);

        var ipAttr = processed.FlattenedAttributes[1];
        var indicator = StixIndicatorMapper.Map(ipAttr, processed, options, decayingScore: null, utcNowOverride: now);

        Assert.NotNull(indicator);
        Assert.Equal("indicator--44444444-4444-4444-8444-444444444444", indicator.Id);
        Assert.Equal("identity--22222222-2222-4222-8222-222222222222", indicator.CreatedByRef);
        Assert.Equal("[ipv4-addr:value = '203.0.113.10']", indicator.Pattern);
        Assert.Equal(100, indicator.Confidence);
        Assert.Contains("C2", indicator.IndicatorTypes!);
        // Attribute TLP:RED (case-insensitive) overrides event tlp:amber
        Assert.Contains(MispConstants.TlpMarkingObjectDefinition["tlp:red"], indicator.ObjectMarkingRefs!);
        Assert.Single(indicator.KillChainPhases!);
        Assert.Equal("Command and Control", indicator.KillChainPhases![0].PhaseName);
        Assert.Equal("lockheed-martin-cyber-kill-chain", indicator.KillChainPhases![0].KillChainName);
        // TagsIgnore strips tlp: and misp-galaxy:
        Assert.DoesNotContain(indicator.Labels!, l => l.StartsWith("tlp:", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(indicator.Labels!, l => l.StartsWith("misp-galaxy:", StringComparison.OrdinalIgnoreCase));
        Assert.Contains("workflow:state=\"complete\"", indicator.Labels!);
        Assert.Contains("admiralty-scale:source-reliability=\"a\"", indicator.Labels!);
        // External reference URL normalized without double slash
        Assert.Equal("https://misp.example.com/events/view/11111111-1111-4111-8111-111111111111", indicator.ExternalReferences![0].Url);
        // Expiry uses ipv4-addr mapping (180 days from valid_from 2026-05-01T00:00:00Z)
        var expectedValidFrom = DateTimeOffset.FromUnixTimeSeconds(1777593600);
        Assert.Equal(StixIndicatorMapper.FormatIsoUtc(expectedValidFrom.AddDays(180)), indicator.ValidUntil);
    }

    [Fact]
    public void IndicatorMapper_DecayScoreOverridesConfidenceTag()
    {
        var options = CreateOptions();
        options.Misp.DecayingScoreAsConfidence = true;

        var processed = MispEventProcessor.Process(CreateSampleEvent(), options);
        var ipAttr = processed.FlattenedAttributes[1]; // has completely-confident (100) tag

        var indicator = StixIndicatorMapper.Map(ipAttr, processed, options, decayingScore: 63.6);
        Assert.NotNull(indicator);
        Assert.Equal(64, indicator.Confidence);
    }

    [Fact]
    public void IndicatorMapper_RegeneratesNonV4Uuid()
    {
        var options = CreateOptions();
        var processed = MispEventProcessor.Process(CreateSampleEvent(), options);
        var attr = new MispAttribute
        {
            Uuid = "11111111-1111-1111-8111-111111111111", // UUID v1, not v4
            Type = "domain",
            Value = "bad.example",
            ToIds = true,
            Timestamp = "1777593600",
        };

        var indicator = StixIndicatorMapper.Map(attr, processed, options);
        Assert.NotNull(indicator);
        Assert.NotEqual("indicator--11111111-1111-1111-8111-111111111111", indicator.Id);
        Assert.True(StixValidator.IsValidStixId(indicator.Id, "indicator"));
    }

    [Fact]
    public void IndicatorMapper_HonorsAllowedTaxonomies()
    {
        var options = CreateOptions();
        options.Integration.AllowedTaxonomies = ["admiralty-scale"];

        var processed = MispEventProcessor.Process(CreateSampleEvent(), options);
        var indicator = StixIndicatorMapper.Map(processed.FlattenedAttributes[1], processed, options);

        Assert.NotNull(indicator);
        Assert.Single(indicator.Labels!);
        Assert.Equal("admiralty-scale:source-reliability=\"a\"", indicator.Labels![0]);
    }
}
