using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Misp2Sentinel.Core.Clients;
using Misp2Sentinel.Core.Configuration;
using Misp2Sentinel.Core.Models;
using Misp2Sentinel.Tests.TestHelpers;

namespace Misp2Sentinel.Tests;

public sealed class ClientsTests
{
    private sealed class StubTokenProvider(string token) : IEntraTokenProvider
    {
        public Task<string> GetAccessTokenAsync(MicrosoftAuthOptions auth, CancellationToken cancellationToken = default)
            => Task.FromResult(token);
    }

    [Fact]
    public async Task MispClient_SearchEventsAndDecayScores_ParsesFlexibleMispJson()
    {
        var handler = new FakeHttpMessageHandler((req, body) =>
        {
            if (req.RequestUri!.AbsolutePath.EndsWith("/events/restSearch"))
            {
                return FakeHttpMessageHandler.JsonResponse(HttpStatusCode.OK, """
                {
                  "response": [
                    {
                      "Event": {
                        "id": 101,
                        "uuid": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                        "info": "Test Event",
                        "date": "2026-05-01",
                        "threat_level_id": "2",
                        "analysis": 1,
                        "Orgc": { "name": "CERT", "uuid": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb" },
                        "Attribute": [
                          {
                            "uuid": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
                            "type": "ip-dst",
                            "value": "198.51.100.7",
                            "to_ids": 1,
                            "timestamp": 1777593600
                          }
                        ]
                      }
                    }
                  ]
                }
                """);
            }

            if (req.RequestUri!.AbsolutePath.EndsWith("/attributes/restSearch"))
            {
                return FakeHttpMessageHandler.JsonResponse(HttpStatusCode.OK, """
                {
                  "response": {
                    "Attribute": [
                      {
                        "uuid": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
                        "value": "198.51.100.7",
                        "decay_score": [{ "score": 45.2 }]
                      },
                      {
                        "uuid": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
                        "value": "198.51.100.7",
                        "decay_score": [{ "score": 88.5 }]
                      }
                    ]
                  }
                }
                """);
            }

            return FakeHttpMessageHandler.JsonResponse(HttpStatusCode.NotFound, "{}");
        });

        using var http = new HttpClient(handler);
        var client = new MispClient(
            new MispOptions { Domain = "https://misp.local", ApiKey = "secret-api-key" },
            NullLogger<MispClient>.Instance,
            http);

        var events = await client.SearchEventsAsync(new Dictionary<string, JsonElement>(), limit: 10, page: 1);
        Assert.Single(events);
        Assert.Equal("101", events[0].Id);
        Assert.Single(events[0].Attributes);
        Assert.True(events[0].Attributes[0].ToIds);
        Assert.Equal("secret-api-key", handler.Requests[0].Headers["Authorization"]);

        var scores = await client.GetDecayingScoresAsync(1, ["ip-dst"]);
        Assert.Single(scores);
        Assert.Equal(88.5, scores["cccccccc-cccc-4ccc-8ccc-cccccccccccc"]);
    }

    [Fact]
    public async Task EntraTokenProvider_CachesTokenUntilExpiry()
    {
        var now = new DateTimeOffset(2026, 5, 1, 0, 0, 0, TimeSpan.Zero);
        var callCount = 0;

        var handler = new FakeHttpMessageHandler((_, _) =>
        {
            callCount++;
            return FakeHttpMessageHandler.JsonResponse(HttpStatusCode.OK, """
            { "access_token": "tok-123", "expires_in": 3600 }
            """);
        });

        using var http = new HttpClient(handler);
        using var provider = new EntraTokenProvider(NullLogger<EntraTokenProvider>.Instance, http, () => now);
        var auth = new MicrosoftAuthOptions
        {
            Tenant = "tenant-a",
            ClientId = "client-a",
            ClientSecret = "secret-a",
            Scope = "https://management.azure.com/.default",
        };

        var t1 = await provider.GetAccessTokenAsync(auth);
        var t2 = await provider.GetAccessTokenAsync(auth);
        Assert.Equal("tok-123", t1);
        Assert.Equal("tok-123", t2);
        Assert.Equal(1, callCount);

        now = now.AddSeconds(3600);
        var t3 = await provider.GetAccessTokenAsync(auth);
        Assert.Equal("tok-123", t3);
        Assert.Equal(2, callCount);
    }

    [Fact]
    public async Task SentinelClient_UploadRetriesSameBatchOn429_AndUsesNewApiPayload()
    {
        var delays = new List<TimeSpan>();
        var attempts = 0;

        var handler = new FakeHttpMessageHandler((_, _) =>
        {
            attempts++;
            if (attempts == 1)
            {
                return FakeHttpMessageHandler.JsonResponse(
                    HttpStatusCode.TooManyRequests,
                    """{"message": "Rate limit is exceeded. Try again in 7 seconds."}""");
            }

            return FakeHttpMessageHandler.JsonResponse(HttpStatusCode.OK, """{"errors": []}""");
        });

        var options = new Misp2SentinelOptions
        {
            Microsoft = new MicrosoftAuthOptions
            {
                WorkspaceId = "ws-guid-1",
                NewUploadApi = true,
                ApiVersion = "2024-02-01-preview",
                MaxIndicatorsPerRequest = 2,
                MaxRequestsPerMinute = 100,
            },
            Integration = new IntegrationOptions { SourceSystem = "MISP" },
        };

        using var http = new HttpClient(handler);
        using var client = new SentinelClient(
            options,
            new StubTokenProvider("bearer-tok"),
            NullLogger<SentinelClient>.Instance,
            http,
            (span, _) =>
            {
                delays.Add(span);
                return Task.CompletedTask;
            });

        var indicators = new List<StixIndicator>
        {
            new() { Id = $"indicator--{Guid.NewGuid():D}", Pattern = "[ipv4-addr:value = '1.1.1.1']" },
            new() { Id = $"indicator--{Guid.NewGuid():D}", Pattern = "[ipv4-addr:value = '2.2.2.2']" },
            new() { Id = $"indicator--{Guid.NewGuid():D}", Pattern = "[ipv4-addr:value = '3.3.3.3']" },
        };

        var sent = await client.UploadIndicatorsAsync(indicators);

        Assert.Equal(3, sent);
        Assert.Equal(3, attempts); // 1 failed 429 + 1 retry for batch 1 + 1 for batch 2
        Assert.Single(delays);
        Assert.Equal(TimeSpan.FromSeconds(10), delays[0]); // 7 + 3 safe margin
        Assert.Contains("api.ti.sentinel.azure.com/workspaces/ws-guid-1/threat-intelligence-stix-objects:upload", handler.Requests[0].Url);
        Assert.Contains("\"stixobjects\"", handler.Requests[1].Body);
    }

    [Fact]
    public async Task SentinelClient_DeleteIndicator_Treats404AsSuccess_AndRetries429()
    {
        var delays = new List<TimeSpan>();
        var call = 0;
        var handler = new FakeHttpMessageHandler((_, _) =>
        {
            call++;
            if (call == 1)
            {
                var resp = FakeHttpMessageHandler.JsonResponse(HttpStatusCode.TooManyRequests, "{}");
                resp.Headers.Add("Retry-After", "2");
                return resp;
            }
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        var options = new Misp2SentinelOptions
        {
            Microsoft = new MicrosoftAuthOptions
            {
                SubscriptionId = "sub-1",
                ResourceGroupName = "rg-1",
                WorkspaceName = "ws-name",
                DeleteApiVersion = "2025-09-01",
            },
        };

        using var http = new HttpClient(handler);
        using var client = new SentinelClient(
            options,
            new StubTokenProvider("tok"),
            NullLogger<SentinelClient>.Instance,
            http,
            (span, _) =>
            {
                delays.Add(span);
                return Task.CompletedTask;
            });

        var deleted = await client.DeleteIndicatorAsync("ind-name-1");
        Assert.True(deleted);
        Assert.Equal(2, call);
        Assert.Single(delays);
        Assert.Equal(TimeSpan.FromSeconds(2), delays[0]);
    }

    [Fact]
    public void SentinelClient_ExtractSkipToken_ParsesNextLinkAndBody()
    {
        var respWithNextLink = new SentinelQueryIndicatorsResponse
        {
            NextLink = "https://management.azure.com/foo?api-version=2025-09-01&$skipToken=abc%2B123",
        };
        Assert.Equal("abc+123", SentinelClient.ExtractSkipToken(respWithNextLink));

        var respWithDirect = new SentinelQueryIndicatorsResponse { SkipToken = "direct-token" };
        Assert.Equal("direct-token", SentinelClient.ExtractSkipToken(respWithDirect));
    }
}
