using System.Text.Json.Nodes;
using Misp2Sentinel.Core.Configuration;
using Misp2Sentinel.Core.Conversion;

namespace Misp2Sentinel.Tests;

public sealed class StixFeedParserAndNormalizerTests
{
    private static readonly DateTimeOffset FixedNow = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

    private static Misp2SentinelOptions CreateDefaultOptions() => new()
    {
        Microsoft = new MicrosoftAuthOptions
        {
            Tenant = "t",
            ClientId = "c",
            ClientSecret = "s",
            WorkspaceId = "w",
            NewUploadApi = true,
        },
        Integration = new IntegrationOptions
        {
            SourceSystem = "STIX-Feed",
            DefaultConfidence = 60,
            DefaultThreatType = "malicious-activity",
            DefaultTlp = "tlp:amber",
            DaysToExpire = 30,
            DaysToExpireStart = "current_date",
        },
        Stix = new StixOptions
        {
            ConvertObservablesToIndicators = true,
            IncludeNonIndicatorObjects = true,
            SkipExpiredIndicators = true,
            SkipRevokedIndicators = false,
            ApplyDefaultValidUntilWhenMissing = true,
        },
    };

    [Fact]
    public void ParseAndNormalize_Stix21Bundle_PreservesIndicatorsAndOtherSdos()
    {
        const string bundleJson = """
        {
          "type": "bundle",
          "id": "bundle--11111111-1111-4111-8111-111111111111",
          "objects": [
            {
              "type": "indicator",
              "spec_version": "2.1",
              "id": "indicator--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
              "created": "2026-05-30T10:00:00Z",
              "modified": "2026-05-30T10:00:00Z",
              "name": "C2 Compound Indicator",
              "pattern": "[ipv4-addr:value = '203.0.113.10' OR domain-name:value = 'c2.evil.example']",
              "pattern_type": "stix",
              "pattern_version": "2.1",
              "valid_from": "2026-05-30T10:00:00Z",
              "valid_until": "2026-07-30T10:00:00Z",
              "confidence": 85,
              "indicator_types": ["malicious-activity"]
            },
            {
              "type": "malware",
              "spec_version": "2.1",
              "id": "malware--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
              "created": "2026-05-30T10:00:00Z",
              "modified": "2026-05-30T10:00:00Z",
              "name": "CobaltBeacon",
              "is_family": true,
              "malware_types": ["remote-access-trojan"]
            },
            {
              "type": "relationship",
              "spec_version": "2.1",
              "id": "relationship--cccccccc-cccc-4ccc-8ccc-cccccccccccc",
              "created": "2026-05-30T10:00:00Z",
              "modified": "2026-05-30T10:00:00Z",
              "relationship_type": "indicates",
              "source_ref": "indicator--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
              "target_ref": "malware--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
            }
          ]
        }
        """;

        var parsed = StixFeedParser.Parse(bundleJson, "bundle.json");
        Assert.Equal("stix-bundle", parsed.DetectedFormat);
        Assert.Equal(3, parsed.Objects.Count);

        var normalized = StixObjectNormalizer.Normalize(parsed.Objects, CreateDefaultOptions(), FixedNow);
        Assert.Equal(3, normalized.ValidObjects.Count);
        Assert.Equal(1, normalized.IndicatorCount);
        Assert.Equal(2, normalized.NonIndicatorCount);
        Assert.Equal(0, normalized.SkippedInvalidCount);

        var ind = normalized.ValidObjects.Single(o => o["type"]?.GetValue<string>() == "indicator");
        Assert.Equal(85, ind["confidence"]?.GetValue<int>());
        Assert.Equal("2.1", ind["spec_version"]?.GetValue<string>());
    }

    [Fact]
    public void ParseAndNormalize_Stix20Bundle_UpgradesToStix21AndSynthesizesObservedData()
    {
        const string stix20Json = """
        {
          "type": "bundle",
          "id": "bundle--22222222-2222-4222-8222-222222222222",
          "spec_version": "2.0",
          "objects": [
            {
              "type": "indicator",
              "id": "indicator--12121212-1212-4121-8121-121212121212",
              "created": "2026-05-20T00:00:00Z",
              "modified": "2026-05-20T00:00:00Z",
              "name": "STIX 2.0 Hash Indicator",
              "labels": ["malicious-activity", "ransomware"],
              "pattern": "[file:hashes.'SHA-256' = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']",
              "valid_from": "2026-05-20T00:00:00Z"
            },
            {
              "type": "malware",
              "id": "malware--34343434-3434-4343-8343-343434343434",
              "created": "2026-05-20T00:00:00Z",
              "modified": "2026-05-20T00:00:00Z",
              "name": "OldMalware",
              "labels": ["trojan"]
            },
            {
              "type": "observed-data",
              "id": "observed-data--56565656-5656-4565-8565-565656565656",
              "created": "2026-05-25T00:00:00Z",
              "modified": "2026-05-25T00:00:00Z",
              "first_observed": "2026-05-25T00:00:00Z",
              "last_observed": "2026-05-25T01:00:00Z",
              "number_observed": 3,
              "objects": {
                "0": { "type": "ipv4-addr", "value": "198.51.100.44" },
                "1": { "type": "domain-name", "value": "observed-c2.example" }
              }
            }
          ]
        }
        """;

        var parsed = StixFeedParser.Parse(stix20Json);
        var normalized = StixObjectNormalizer.Normalize(parsed.Objects, CreateDefaultOptions(), FixedNow);

        // 1 original indicator + 2 synthesized indicators from observed-data + 1 malware + 1 observed-data = 5
        Assert.Equal(5, normalized.ValidObjects.Count);
        Assert.Equal(3, normalized.IndicatorCount);
        Assert.Equal(2, normalized.SynthesizedFromObservablesCount);

        var upgradedInd = normalized.ValidObjects.Single(o => o["id"]?.GetValue<string>() == "indicator--12121212-1212-4121-8121-121212121212");
        Assert.Equal("2.1", upgradedInd["spec_version"]?.GetValue<string>());
        Assert.Equal("stix", upgradedInd["pattern_type"]?.GetValue<string>());
        Assert.Equal("2.1", upgradedInd["pattern_version"]?.GetValue<string>());
        Assert.Contains("malicious-activity", upgradedInd["indicator_types"]!.AsArray().Select(x => x!.GetValue<string>()));
        Assert.NotNull(upgradedInd["valid_until"]);

        var upgradedMalware = normalized.ValidObjects.Single(o => o["type"]?.GetValue<string>() == "malware");
        Assert.Equal("2.1", upgradedMalware["spec_version"]?.GetValue<string>());
        Assert.False(upgradedMalware["is_family"]!.GetValue<bool>());
        Assert.Contains("trojan", upgradedMalware["malware_types"]!.AsArray().Select(x => x!.GetValue<string>()));

        Assert.Contains(normalized.ValidObjects, o => o["pattern"]?.GetValue<string>() == "[ipv4-addr:value = '198.51.100.44']");
        Assert.Contains(normalized.ValidObjects, o => o["pattern"]?.GetValue<string>() == "[domain-name:value = 'observed-c2.example']");
    }

    [Fact]
    public void Parse_TaxiiEnvelopeAndNdjsonWithLogPrefixesAndConcatenatedJson_ExtractsAllObjects()
    {
        const string mixedNdjson = """
        # Comment line from SIEM export
        {"more": true, "next": "page-2", "objects": [{"type":"indicator","spec_version":"2.1","id":"indicator--aaaaaaaa-0000-4000-8000-000000000001","created":"2026-06-01T00:00:00Z","modified":"2026-06-01T00:00:00Z","pattern":"[ipv4-addr:value = '192.0.2.1']","pattern_type":"stix","valid_from":"2026-06-01T00:00:00Z"}]}
        2026-06-01T01:00:00Z INFO taxii-poller {"type":"indicator","spec_version":"2.1","id":"indicator--aaaaaaaa-0000-4000-8000-000000000002","created":"2026-06-01T00:00:00Z","modified":"2026-06-01T00:00:00Z","pattern":"[url:value = 'https://phish.example/login']","pattern_type":"stix","valid_from":"2026-06-01T00:00:00Z"}
        {"sourcesystem":"ExternalTI","stixobjects":[{"type":"domain-name","id":"domain-name--bbbbbbbb-0000-4000-8000-000000000003","value":"log-domain.example"}]}
        """;

        var parsed = StixFeedParser.Parse(mixedNdjson, "feed.jsonl");
        Assert.Equal(3, parsed.Objects.Count);

        var normalized = StixObjectNormalizer.Normalize(parsed.Objects, CreateDefaultOptions(), FixedNow);
        Assert.Equal(3, normalized.ValidObjects.Count);
        Assert.Equal(3, normalized.IndicatorCount);
        Assert.Equal(1, normalized.SynthesizedFromObservablesCount);
    }

    [Fact]
    public void Parse_Taxii11PollResponseWithStix1XmlAndEmbeddedJson_ConvertsToStix21Indicators()
    {
        const string taxii1Xml = """
        <taxii_11:Poll_Response xmlns:taxii_11="http://taxii.mitre.org/messages/taxii_xml_binding-1.1"
            xmlns:stix="http://stix.mitre.org/stix-1"
            xmlns:indicator="http://stix.mitre.org/Indicator-2"
            xmlns:cybox="http://cybox.mitre.org/cybox-2"
            xmlns:AddressObj="http://cybox.mitre.org/objects#AddressObject-2"
            xmlns:DomainNameObj="http://cybox.mitre.org/objects#DomainNameObject-1"
            xmlns:FileObj="http://cybox.mitre.org/objects#FileObject-2"
            xmlns:cyboxCommon="http://cybox.mitre.org/common-2"
            xmlns:tlpMarking="http://data-marking.mitre.org/extensions/MarkingStructure#TLP-1"
            xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
            message_id="1" collection_name="default">
          <taxii_11:Content_Block>
            <taxii_11:Content>
              <stix:STIX_Package id="example:Package-1" timestamp="2026-05-29T08:00:00Z">
                <stix:STIX_Header>
                  <stix:Title>Legacy Feed</stix:Title>
                  <stix:Handling>
                    <Marking_Structure xsi:type="tlpMarking:TLPMarkingStructureType" color="RED" />
                  </stix:Handling>
                </stix:STIX_Header>
                <stix:Indicators>
                  <stix:Indicator id="example:indicator-1" timestamp="2026-05-29T08:00:00Z">
                    <indicator:Title>Legacy Botnet C2</indicator:Title>
                    <indicator:Description>Known botnet IP and domain</indicator:Description>
                    <indicator:Confidence><Value>High</Value></indicator:Confidence>
                    <indicator:Observable>
                      <cybox:Object>
                        <cybox:Properties xsi:type="AddressObj:AddressObjectType" category="ipv4-addr">
                          <AddressObj:Address_Value>198.51.100.77##comma##198.51.100.78</AddressObj:Address_Value>
                        </cybox:Properties>
                      </cybox:Object>
                    </indicator:Observable>
                    <indicator:Observable>
                      <cybox:Object>
                        <cybox:Properties xsi:type="DomainNameObj:DomainNameObjectType">
                          <DomainNameObj:Value>legacy-c2.example</DomainNameObj:Value>
                        </cybox:Properties>
                      </cybox:Object>
                    </indicator:Observable>
                    <indicator:Observable>
                      <cybox:Object>
                        <cybox:Properties xsi:type="FileObj:FileObjectType">
                          <FileObj:Hashes>
                            <cyboxCommon:Hash>
                              <cyboxCommon:Type>SHA256</cyboxCommon:Type>
                              <cyboxCommon:Simple_Hash_Value>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</cyboxCommon:Simple_Hash_Value>
                            </cyboxCommon:Hash>
                          </FileObj:Hashes>
                        </cybox:Properties>
                      </cybox:Object>
                    </indicator:Observable>
                  </stix:Indicator>
                </stix:Indicators>
              </stix:STIX_Package>
            </taxii_11:Content>
          </taxii_11:Content_Block>
        </taxii_11:Poll_Response>
        """;

        var parsed = StixFeedParser.Parse(taxii1Xml, "poll_response.xml");
        Assert.Equal("taxii-1.x-xml", parsed.DetectedFormat);
        Assert.Equal(4, parsed.Objects.Count);

        var normalized = StixObjectNormalizer.Normalize(parsed.Objects, CreateDefaultOptions(), FixedNow);
        Assert.Equal(4, normalized.ValidObjects.Count);
        Assert.Contains(normalized.ValidObjects, o => o["pattern"]?.GetValue<string>() == "[ipv4-addr:value = '198.51.100.77']");
        Assert.Contains(normalized.ValidObjects, o => o["pattern"]?.GetValue<string>() == "[ipv4-addr:value = '198.51.100.78']");
        Assert.Contains(normalized.ValidObjects, o => o["pattern"]?.GetValue<string>() == "[domain-name:value = 'legacy-c2.example']");
        Assert.Contains(normalized.ValidObjects, o => o["pattern"]?.GetValue<string>() == "[file:hashes.'SHA-256' = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa']");
        Assert.All(normalized.ValidObjects, o => Assert.Equal(85, o["confidence"]?.GetValue<int>()));
    }

    [Fact]
    public void Normalize_DeduplicatesByIdKeepingLatestModified_SkipsExpired_PreservesRevoked()
    {
        var sameId = "indicator--99999999-9999-4999-8999-999999999999";
        var expiredId = "indicator--88888888-8888-4888-8888-888888888888";
        var revokedId = "indicator--77777777-7777-4777-8777-777777777777";
        var yaraId = "indicator--66666666-6666-4666-8666-666666666666";

        var rawObjects = new List<JsonObject>
        {
            // Older version
            JsonNode.Parse($$"""{"type":"indicator","spec_version":"2.1","id":"{{sameId}}","created":"2026-05-01T00:00:00Z","modified":"2026-05-02T00:00:00Z","pattern":"[ipv4-addr:value = '192.0.2.10']","pattern_type":"stix","valid_from":"2026-05-01T00:00:00Z","valid_until":"2026-09-01T00:00:00Z","confidence":30}""")!.AsObject(),
            // Newer version of same ID
            JsonNode.Parse($$"""{"type":"indicator","spec_version":"2.1","id":"{{sameId}}","created":"2026-05-01T00:00:00Z","modified":"2026-05-15T00:00:00Z","pattern":"[ipv4-addr:value = '192.0.2.10']","pattern_type":"stix","valid_from":"2026-05-01T00:00:00Z","valid_until":"2026-09-01T00:00:00Z","confidence":95}""")!.AsObject(),
            // Expired indicator (valid_until < FixedNow)
            JsonNode.Parse($$"""{"type":"indicator","spec_version":"2.1","id":"{{expiredId}}","created":"2025-01-01T00:00:00Z","modified":"2025-01-01T00:00:00Z","pattern":"[ipv4-addr:value = '192.0.2.11']","pattern_type":"stix","valid_from":"2025-01-01T00:00:00Z","valid_until":"2025-06-01T00:00:00Z"}""")!.AsObject(),
            // Revoked indicator (kept even with past valid_until so Sentinel revokes it)
            JsonNode.Parse($$"""{"type":"indicator","spec_version":"2.1","id":"{{revokedId}}","created":"2025-01-01T00:00:00Z","modified":"2026-05-30T00:00:00Z","pattern":"[ipv4-addr:value = '192.0.2.12']","pattern_type":"stix","valid_from":"2025-01-01T00:00:00Z","valid_until":"2025-12-01T00:00:00Z","revoked":true}""")!.AsObject(),
            // Unsupported pattern_type = yara
            JsonNode.Parse($$"""{"type":"indicator","spec_version":"2.1","id":"{{yaraId}}","created":"2026-05-01T00:00:00Z","modified":"2026-05-01T00:00:00Z","pattern":"rule x { condition: true }","pattern_type":"yara","valid_from":"2026-05-01T00:00:00Z","valid_until":"2026-09-01T00:00:00Z"}""")!.AsObject(),
        };

        var result = StixObjectNormalizer.Normalize(rawObjects, CreateDefaultOptions(), FixedNow);

        Assert.Equal(2, result.ValidObjects.Count);
        Assert.Equal(1, result.DeduplicatedCount);
        Assert.Equal(1, result.SkippedExpiredCount);
        Assert.Equal(1, result.SkippedInvalidCount);

        var kept = result.ValidObjects.Single(o => o["id"]?.GetValue<string>() == sameId);
        Assert.Equal(95, kept["confidence"]?.GetValue<int>());

        var revoked = result.ValidObjects.Single(o => o["id"]?.GetValue<string>() == revokedId);
        Assert.True(revoked["revoked"]!.GetValue<bool>());
    }

    [Theory]
    [InlineData("[ipv4-addr:value='1.2.3.4']", true)]
    [InlineData("[ipv4-addr:value = '1.2.3.4' OR ipv4-addr:value = '5.6.7.8']", true)]
    [InlineData("([file:hashes.'SHA-256' = 'abcd'] AND [domain-name:value = 'evil.example'])", true)]
    [InlineData("[file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e']", true)]
    [InlineData("[autonomous-system:number = 64512]", true)]
    [InlineData("[domain-name:value IN ('a.example', 'b.example')]", true)]
    [InlineData("[ipv4-addr:value = 'unterminated", false)]
    [InlineData("[]", false)]
    [InlineData("plain-text-not-a-pattern", false)]
    [InlineData("[ipv4-addr:value = '1.2.3.4']] ", false)]
    public void StixValidator_IsValidStixPattern_HandlesSimpleCompoundAndInvalidPatterns(string pattern, bool expectedValid)
    {
        Assert.Equal(expectedValid, StixValidator.IsValidStixPattern(pattern));
    }
}
