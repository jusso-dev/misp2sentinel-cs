using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using Misp2Sentinel.Cli;
using Misp2Sentinel.Core.Clients;
using Misp2Sentinel.Core.Configuration;
using Misp2Sentinel.Core.Models;
using Misp2Sentinel.Core.Services;

namespace Misp2Sentinel.Tests;

public sealed class ServicesAndCliTests
{
    private sealed class FakeMispClient : IMispClient
    {
        public List<IReadOnlyList<MispEvent>> EventPages { get; } = [];
        public Dictionary<string, double?> DecayScores { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<string> DisabledToIdsValues { get; } = [];
        public int SearchCalls { get; private set; }

        public Task<IReadOnlyList<MispEvent>> SearchEventsAsync(
            IReadOnlyDictionary<string, JsonElement> filters,
            int? limit = null,
            int? page = null,
            CancellationToken cancellationToken = default)
        {
            SearchCalls++;
            var idx = (page ?? 1) - 1;
            if (idx < EventPages.Count)
            {
                return Task.FromResult(EventPages[idx]);
            }

            return Task.FromResult<IReadOnlyList<MispEvent>>([]);
        }

        public Task<IReadOnlyDictionary<string, double?>> GetDecayingScoresAsync(
            int decayingModel,
            IReadOnlyCollection<string> acceptedAttributeTypes,
            string? eventUuid = null,
            CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyDictionary<string, double?>>(DecayScores);

        public Task<IReadOnlyList<string>> GetToIdsDisabledValuesAsync(
            string timeframe,
            IReadOnlyCollection<string> acceptedAttributeTypes,
            CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<string>>(DisabledToIdsValues);
    }

    private sealed class FakeSentinelClient : ISentinelClient
    {
        public List<StixIndicator> Uploaded { get; } = [];
        public List<JsonObject> UploadedStixObjects { get; } = [];
        public HashSet<string> ExistingPatterns { get; } = new(StringComparer.Ordinal);
        public List<SentinelIndicatorResource> QueryResults { get; } = [];
        public List<string> DeletedNames { get; } = [];
        public List<SentinelIndicatorResource> RevokedResources { get; } = [];

        public Task<int> UploadIndicatorsAsync(IReadOnlyList<StixIndicator> indicators, CancellationToken cancellationToken = default)
        {
            Uploaded.AddRange(indicators);
            return Task.FromResult(indicators.Count);
        }

        public Task<StixUploadResult> UploadStixObjectsAsync(
            IReadOnlyList<JsonObject> stixObjects,
            string? sourceSystemOverride = null,
            CancellationToken cancellationToken = default)
        {
            UploadedStixObjects.AddRange(stixObjects);
            return Task.FromResult(new StixUploadResult
            {
                SucceededCount = stixObjects.Count,
                BatchesSent = stixObjects.Count > 0 ? 1 : 0,
            });
        }

        public Task<bool> AlreadyInSentinelAsync(string stixPattern, CancellationToken cancellationToken = default)
            => Task.FromResult(ExistingPatterns.Contains(stixPattern));

        public Task<SentinelQueryIndicatorsResponse?> QueryIndicatorsAsync(
            SentinelQueryIndicatorsRequest request,
            CancellationToken cancellationToken = default)
            => Task.FromResult<SentinelQueryIndicatorsResponse?>(new SentinelQueryIndicatorsResponse
            {
                Value = QueryResults,
            });

        public Task<bool> DeleteIndicatorAsync(string indicatorName, CancellationToken cancellationToken = default)
        {
            DeletedNames.Add(indicatorName);
            return Task.FromResult(true);
        }

        public Task<int> RevokeIndicatorsAsync(
            IReadOnlyList<SentinelIndicatorResource> indicators,
            CancellationToken cancellationToken = default)
        {
            RevokedResources.AddRange(indicators);
            return Task.FromResult(indicators.Count);
        }
    }

    private sealed class FakeTokenProvider(string? token) : IEntraTokenProvider
    {
        public Task<string> GetAccessTokenAsync(MicrosoftAuthOptions auth, CancellationToken cancellationToken = default)
            => token is null
                ? throw new InvalidOperationException("bad credentials")
                : Task.FromResult(token);
    }

    [Fact]
    public async Task SyncService_RunsFullPipeline_WithDecayFiltering_Dedup_AndCleanup()
    {
        var now = new DateTimeOffset(2026, 5, 10, 0, 0, 0, TimeSpan.Zero);
        var ts = now.AddDays(-1).ToUnixTimeSeconds().ToString();

        var options = new Misp2SentinelOptions
        {
            Misp = new MispOptions
            {
                Domain = "https://misp.example.com",
                ApiKey = "k",
                DecayingScoreAsConfidence = true,
                DecayingScoreThreshold = 10,
            },
            Microsoft = new MicrosoftAuthOptions
            {
                Tenant = "t",
                ClientId = "c",
                ClientSecret = "s",
                WorkspaceId = "w",
                CheckIfExistInSentinel = true,
            },
            Integration = new IntegrationOptions
            {
                SourceSystem = "MISP",
                DaysToExpire = 90,
                DaysToExpireStart = "valid_from",
            },
        };

        var misp = new FakeMispClient();
        var goodUuid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        var lowDecayUuid = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        var existingUuid = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
        misp.DecayScores[goodUuid] = 82.0;
        misp.DecayScores[lowDecayUuid] = 5.0; // <= threshold 10 -> skipped
        misp.DecayScores[existingUuid] = 90.0;
        misp.DisabledToIdsValues.Add("192.0.2.99");

        misp.EventPages.Add([
            new MispEvent
            {
                Id = "1",
                Uuid = "11111111-1111-4111-8111-111111111111",
                Info = "Campaign Alpha",
                Date = "2026-05-09",
                Orgc = new MispOrg { Name = "Org", Uuid = "22222222-2222-4222-8222-222222222222" },
                Attributes =
                [
                    new MispAttribute { Uuid = goodUuid, Type = "ip-dst", Value = "203.0.113.1", ToIds = true, Timestamp = ts },
                    new MispAttribute { Uuid = goodUuid, Type = "ip-dst", Value = "203.0.113.1", ToIds = true, Timestamp = ts }, // duplicate value
                    new MispAttribute { Uuid = lowDecayUuid, Type = "ip-dst", Value = "203.0.113.2", ToIds = true, Timestamp = ts }, // low decay
                    new MispAttribute { Uuid = existingUuid, Type = "domain", Value = "already.example", ToIds = true, Timestamp = ts }, // already in sentinel
                    new MispAttribute { Uuid = "dddddddd-dddd-4ddd-8ddd-dddddddddddd", Type = "ip-dst", Value = "203.0.113.3", ToIds = false, Timestamp = ts }, // to_ids=false
                ],
            },
        ]);

        var sentinel = new FakeSentinelClient();
        sentinel.ExistingPatterns.Add("[domain-name:value = 'already.example']");
        sentinel.QueryResults.Add(new SentinelIndicatorResource
        {
            Name = "sentinel-ind-old",
            Properties = new SentinelIndicatorProperties
            {
                Pattern = "[ipv4-addr:value = '192.0.2.99']",
                ValidUntil = "2026-01-01T00:00:00Z",
            },
        });

        var svc = new SyncService(options, misp, sentinel, NullLogger<SyncService>.Instance, () => now);
        var stats = await svc.RunAsync(new SyncRunOptions
        {
            VerifyRecentToIdsChange = true,
            DeleteOutdatedIndicators = true,
        });

        Assert.Equal(1, stats.IndicatorsPushed);
        Assert.Equal(1, stats.IndicatorsSkippedAlreadyPresent);
        Assert.Equal(1, stats.ToIdsDeleted);
        Assert.Equal(0, stats.ToIdsNotFound);
        Assert.Equal(1, stats.OutdatedDeleted);
        Assert.Single(sentinel.Uploaded);
        Assert.Equal("[ipv4-addr:value = '203.0.113.1']", sentinel.Uploaded[0].Pattern);
        Assert.Equal(82, sentinel.Uploaded[0].Confidence);
        Assert.Equal(2, sentinel.DeletedNames.Count);
    }

    [Fact]
    public async Task ConfigCheckService_ReportsSuccessAndFailure()
    {
        var options = new Misp2SentinelOptions
        {
            Misp = new MispOptions { Domain = "https://misp.local", ApiKey = "k" },
            Microsoft = new MicrosoftAuthOptions { Tenant = "t", ClientId = "c", ClientSecret = "s", WorkspaceId = "w" },
        };

        var misp = new FakeMispClient();
        misp.EventPages.Add([new MispEvent { Info = "Hello MISP" }]);

        var okChecker = new ConfigCheckService(options, misp, new FakeTokenProvider("valid-token"), NullLogger<ConfigCheckService>.Instance);
        var okResult = await okChecker.CheckAsync();
        Assert.True(okResult.OverallSuccess);
        Assert.Equal("Hello MISP", okResult.SampleEventInfo);

        var failChecker = new ConfigCheckService(options, misp, new FakeTokenProvider(null), NullLogger<ConfigCheckService>.Instance);
        var failResult = await failChecker.CheckAsync();
        Assert.True(failResult.MispOk);
        Assert.False(failResult.AzureOk);
        Assert.False(failResult.OverallSuccess);
    }

    [Fact]
    public async Task RevokeService_RevokesQueriedIndicators()
    {
        var options = new Misp2SentinelOptions
        {
            Integration = new IntegrationOptions { SourceSystem = "MISP" },
        };
        var sentinel = new FakeSentinelClient();
        sentinel.QueryResults.Add(new SentinelIndicatorResource
        {
            Name = "ind-1",
            Properties = new SentinelIndicatorProperties { ExternalId = "indicator--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" },
        });

        var svc = new RevokeService(options, sentinel, NullLogger<RevokeService>.Instance);
        var (found, revoked) = await svc.RevokeLatestIndicatorsAsync(10);

        Assert.Equal(1, found);
        Assert.Equal(1, revoked);
        Assert.Single(sentinel.RevokedResources);
    }

    [Fact]
    public void CliCommandParser_ParsesAllCommandsAndFlags()
    {
        var syncArgs = CliCommandParser.Parse(["--uuid", "11111111-1111-4111-8111-111111111111", "--verify-recent-toids-change", "--delete-outdated-indicators", "--dry-run", "-v"]);
        Assert.Null(syncArgs.ParseError);
        Assert.Equal(CliCommand.Sync, syncArgs.Command);
        Assert.Equal(Guid.Parse("11111111-1111-4111-8111-111111111111"), syncArgs.EventUuid);
        Assert.True(syncArgs.VerifyRecentToIdsChange);
        Assert.True(syncArgs.DeleteOutdatedIndicators);
        Assert.True(syncArgs.DryRunOverride);
        Assert.True(syncArgs.VerboseOverride);

        var checkArgs = CliCommandParser.Parse(["check-config", "--config", "my.json"]);
        Assert.Null(checkArgs.ParseError);
        Assert.Equal(CliCommand.CheckConfig, checkArgs.Command);
        Assert.Equal("my.json", checkArgs.ConfigPath);

        var revokeArgs = CliCommandParser.Parse(["revoke", "--max-indicators", "25"]);
        Assert.Null(revokeArgs.ParseError);
        Assert.Equal(CliCommand.Revoke, revokeArgs.Command);
        Assert.Equal(25, revokeArgs.MaxIndicators);

        var badUuid = CliCommandParser.Parse(["--uuid", "not-a-guid"]);
        Assert.NotNull(badUuid.ParseError);

        var stixArgs = CliCommandParser.Parse([
            "ingest-stix",
            "--input", "a.json",
            "-i", "b.xml",
            "--recursive",
            "--source-system", "ThreatLogs",
            "--indicators-only",
            "--no-convert-observables",
            "--include-expired",
            "--skip-revoked",
            "--dry-run",
        ]);
        Assert.Null(stixArgs.ParseError);
        Assert.Equal(CliCommand.IngestStix, stixArgs.Command);
        Assert.Equal(["a.json", "b.xml"], stixArgs.InputPaths);
        Assert.True(stixArgs.Recursive);
        Assert.Equal("ThreatLogs", stixArgs.SourceSystemOverride);
        Assert.True(stixArgs.IndicatorsOnly);
        Assert.True(stixArgs.NoConvertObservables);
        Assert.True(stixArgs.IncludeExpired);
        Assert.True(stixArgs.SkipRevoked);

        var taxiiArgs = CliCommandParser.Parse([
            "sync-taxii",
            "--taxii-url", "https://taxii.example/taxii2/",
            "--collection", "c1",
            "--collection", "c2",
            "--taxii-version", "2.1",
            "--added-after", "24h",
        ]);
        Assert.Null(taxiiArgs.ParseError);
        Assert.Equal(CliCommand.SyncTaxii, taxiiArgs.Command);
        Assert.Equal("https://taxii.example/taxii2/", taxiiArgs.TaxiiUrl);
        Assert.Equal(["c1", "c2"], taxiiArgs.TaxiiCollections);
        Assert.Equal("2.1", taxiiArgs.TaxiiVersion);
        Assert.Equal("24h", taxiiArgs.TaxiiAddedAfter);
    }
}
