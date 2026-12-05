using Misp2Sentinel.Core.Conversion;
using Misp2Sentinel.Core.Models;

namespace Misp2Sentinel.Tests;

public sealed class StixValidatorTests
{
    private static StixIndicator CreateValidIndicator() => new()
    {
        Type = "indicator",
        SpecVersion = "2.1",
        Id = $"indicator--{Guid.NewGuid():D}",
        CreatedByRef = $"identity--{Guid.NewGuid():D}",
        Created = "2026-01-01T00:00:00Z",
        Modified = "2026-01-01T00:00:00Z",
        ValidFrom = "2026-01-01T00:00:00Z",
        ValidUntil = "2026-06-01T00:00:00Z",
        Pattern = "[ipv4-addr:value = '203.0.113.5']",
        PatternType = "stix",
        PatternVersion = "2.1",
        Confidence = 75,
        ObjectMarkingRefs = ["marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"],
    };

    [Fact]
    public void Validate_ValidStixIndicator_Succeeds()
    {
        var (isValid, error) = StixValidator.Validate(CreateValidIndicator());
        Assert.True(isValid, error);
        Assert.Null(error);
    }

    [Fact]
    public void Validate_ValidCustomFreetextIndicator_SucceedsWhenCustom()
    {
        var indicator = CreateValidIndicator();
        indicator.Pattern = "DE89370400440532013000";

        Assert.False(StixValidator.Validate(indicator, isCustomAttribute: false).IsValid);
        Assert.True(StixValidator.Validate(indicator, isCustomAttribute: true).IsValid);
    }

    [Fact]
    public void Validate_RejectsInvalidPatternSyntax()
    {
        var indicator = CreateValidIndicator();
        indicator.Pattern = "[ipv4-addr:value = 'unterminated";
        Assert.False(StixValidator.Validate(indicator).IsValid);
    }

    [Fact]
    public void Validate_RejectsValidUntilBeforeValidFrom()
    {
        var indicator = CreateValidIndicator();
        indicator.ValidFrom = "2026-06-01T00:00:00Z";
        indicator.ValidUntil = "2026-01-01T00:00:00Z";
        Assert.False(StixValidator.Validate(indicator).IsValid);
    }

    [Fact]
    public void Validate_RejectsOutOfRangeConfidence()
    {
        var indicator = CreateValidIndicator();
        indicator.Confidence = 101;
        Assert.False(StixValidator.Validate(indicator).IsValid);
    }
}
