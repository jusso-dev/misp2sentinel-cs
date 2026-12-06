using System.Net;
using Microsoft.Extensions.Logging.Abstractions;
using Misp2Sentinel.Core.Clients;
using Misp2Sentinel.Core.Configuration;
using Misp2Sentinel.Tests.TestHelpers;

namespace Misp2Sentinel.Tests;

public sealed class TaxiiClientTests
{
    [Fact]
    public async Task Taxii21_DiscoveryCollectionsAndPaginatedObjects_WithBasicAuthAnd429Retry()
    {
        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var delays = new List<TimeSpan>();
        var page1Attempts = 0;

        var handler = new FakeHttpMessageHandler((req, _) =>
        {
            var url = req.RequestUri!.ToString();

            if (url == "https://taxii.example.com/taxii2/")
            {
                return FakeHttpMessageHandler.JsonResponse(HttpStatusCode.OK, """
                {
                  "title": "Test TAXII 2.1 Server",
                  "default": "/taxii2/api1/",
                  "api_roots": ["/taxii2/api1/"]
                }
                """);
            }

            if (url == "https://taxii.example.com/taxii2/api1/collections/")
            {
                return FakeHttpMessageHandler.JsonResponse(HttpStatusCode.OK, """
                {
                  "collections": [
                    { "id": "col-read", "title": "Indicators", "alias": "ind", "can_read": true, "can_write": false },
                    { "id": "col-no-read", "title": "Private", "can_read": false, "can_write": false }
                  ]
                }
                """);
            }

            if (url.StartsWith("https://taxii.example.com/taxii2/api1/collections/col-read/objects/"))
            {
                if (!url.Contains("next="))
                {
                    page1Attempts++;
                    if (page1Attempts == 1)
                    {
                        var r429 = FakeHttpMessageHandler.JsonResponse(HttpStatusCode.TooManyRequests, "{}");
                        r429.Headers.Add("Retry-After", "3");
                        return r429;
                    }

                    var resp1 = FakeHttpMessageHandler.JsonResponse(HttpStatusCode.OK, """
                    {
                      "more": true,
                      "next": "cursor-page-2",
                      "objects": [
                        {
                          "type": "indicator",
                          "spec_version": "2.1",
                          "id": "indicator--11111111-1111-4111-8111-111111111111",
                          "created": "2026-06-01T00:00:00Z",
                          "modified": "2026-06-01T00:00:00Z",
                          "pattern": "[ipv4-addr:value = '203.0.113.1']",
                          "pattern_type": "stix",
                          "valid_from": "2026-06-01T00:00:00Z"
                        }
                      ]
                    }
                    """);
                    resp1.Headers.Add("X-TAXII-Date-Added-Last", "2026-06-01T01:00:00.000Z");
                    return resp1;
                }

                if (url.Contains("next=cursor-page-2"))
                {
                    var resp2 = FakeHttpMessageHandler.JsonResponse(HttpStatusCode.OK, """
                    {
                      "more": false,
                      "objects": [
                        {
                          "type": "indicator",
                          "spec_version": "2.1",
                          "id": "indicator--22222222-2222-4222-8222-222222222222",
                          "created": "2026-06-01T02:00:00Z",
                          "modified": "2026-06-01T02:00:00Z",
                          "pattern": "[domain-name:value = 'taxii-page2.example']",
                          "pattern_type": "stix",
                          "valid_from": "2026-06-01T02:00:00Z"
                        }
                      ]
                    }
                    """);
                    resp2.Headers.Add("X-TAXII-Date-Added-Last", "2026-06-01T02:00:00.000Z");
                    return resp2;
                }
            }

            return FakeHttpMessageHandler.JsonResponse(HttpStatusCode.NotFound, "{}");
        });

        using var http = new HttpClient(handler);
        var options = new TaxiiOptions
        {
            DiscoveryUrl = "https://taxii.example.com/taxii2/",
            ProtocolVersion = "2.1",
            Username = "alice",
            Password = "secret",
            ApiKey = "my-api-key",
            ApiKeyHeader = "X-TAXII-Key",
            AddedAfter = "24h",
            PageLimit = 50,
            MatchTypes = ["indicator"],
        };

        using var client = new TaxiiClient(
            options,
            NullLogger<TaxiiClient>.Instance,
            http,
            (span, _) => { delays.Add(span); return Task.CompletedTask; },
            () => now);

        var fetched = await client.FetchAllObjectsAsync();

        Assert.Equal(1, fetched.CollectionsPolled);
        Assert.Equal(2, fetched.PagesFetched);
        Assert.Equal(2, fetched.Objects.Count);
        Assert.Equal("2026-06-01T02:00:00.000Z", fetched.LastDateAdded);
        Assert.Single(delays);
        Assert.Equal(TimeSpan.FromSeconds(3), delays[0]);

        // Verify auth & Accept headers (.NET normalizes media-type parameter spacing)
        Assert.StartsWith("Basic ", handler.Requests[0].Headers["Authorization"]);
        Assert.Equal("my-api-key", handler.Requests[0].Headers["X-TAXII-Key"]);
        Assert.Contains("application/taxii+json", handler.Requests[0].Headers["Accept"]);
        Assert.Contains("version=2.1", handler.Requests[0].Headers["Accept"]);
        // Verify added_after (24h before 2026-06-01T12:00:00Z -> 2026-05-31T12:00:00.000Z) and match[type]
        var objectsReqUrl = handler.Requests[2].Url;
        Assert.Contains("added_after=2026-05-31T12%3A00%3A00.000Z", objectsReqUrl);
        Assert.Contains("match[type]=indicator", objectsReqUrl);
    }

    [Fact]
    public async Task Taxii20_ContentRangePagination_FetchesAllPages()
    {
        var handler = new FakeHttpMessageHandler((req, _) =>
        {
            var range = req.Headers.TryGetValues("Range", out var vals) ? vals.FirstOrDefault() : null;
            if (range == "items=0-0")
            {
                var resp = FakeHttpMessageHandler.JsonResponse(HttpStatusCode.PartialContent, """
                {
                  "type": "bundle",
                  "id": "bundle--11111111-1111-4111-8111-111111111111",
                  "objects": [
                    { "type": "indicator", "id": "indicator--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "created": "2026-06-01T00:00:00Z", "modified": "2026-06-01T00:00:00Z", "pattern": "[ipv4-addr:value = '192.0.2.1']", "valid_from": "2026-06-01T00:00:00Z" }
                  ]
                }
                """);
                resp.Content.Headers.TryAddWithoutValidation("Content-Range", "items 0-0/2");
                return resp;
            }

            if (range == "items=1-1")
            {
                var resp = FakeHttpMessageHandler.JsonResponse(HttpStatusCode.OK, """
                {
                  "type": "bundle",
                  "id": "bundle--22222222-2222-4222-8222-222222222222",
                  "objects": [
                    { "type": "indicator", "id": "indicator--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "created": "2026-06-01T00:00:00Z", "modified": "2026-06-01T00:00:00Z", "pattern": "[ipv4-addr:value = '192.0.2.2']", "valid_from": "2026-06-01T00:00:00Z" }
                  ]
                }
                """);
                resp.Content.Headers.TryAddWithoutValidation("Content-Range", "items 1-1/2");
                return resp;
            }

            return FakeHttpMessageHandler.JsonResponse(HttpStatusCode.RequestedRangeNotSatisfiable, "{}");
        });

        using var http = new HttpClient(handler);
        using var client = new TaxiiClient(
            new TaxiiOptions
            {
                CollectionUrl = "https://taxii20.example/api/collections/c1/objects/",
                ProtocolVersion = "2.0",
                PageLimit = 1,
                BearerToken = "tok-20",
            },
            NullLogger<TaxiiClient>.Instance,
            http);

        var fetched = await client.FetchAllObjectsAsync();
        Assert.Equal(2, fetched.PagesFetched);
        Assert.Equal(2, fetched.Objects.Count);
        Assert.Equal("Bearer tok-20", handler.Requests[0].Headers["Authorization"]);
        Assert.Contains("application/vnd.oasis.taxii+json; version=2.0", handler.Requests[0].Headers["Accept"]);
    }

    [Fact]
    public async Task Taxii11_PollAndMultiPartFulfillment_ExtractsAllIndicators()
    {
        var handler = new FakeHttpMessageHandler((_, body) =>
        {
            var bodyText = body ?? string.Empty;
            if (bodyText.Contains("Poll_Request"))
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""
                    <taxii_11:Poll_Response xmlns:taxii_11="http://taxii.mitre.org/messages/taxii_xml_binding-1.1"
                        message_id="1" collection_name="feed1" more="true" result_id="res-42" result_part_number="1">
                      <taxii_11:Content_Block>
                        <taxii_11:Content>{"type":"indicator","spec_version":"2.1","id":"indicator--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","created":"2026-06-01T00:00:00Z","modified":"2026-06-01T00:00:00Z","pattern":"[ipv4-addr:value = '203.0.113.50']","pattern_type":"stix","valid_from":"2026-06-01T00:00:00Z"}</taxii_11:Content>
                      </taxii_11:Content_Block>
                    </taxii_11:Poll_Response>
                    """),
                };
            }

            if (bodyText.Contains("Poll_Fulfillment") && bodyText.Contains("result_part_number=\"2\""))
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""
                    <taxii_11:Poll_Response xmlns:taxii_11="http://taxii.mitre.org/messages/taxii_xml_binding-1.1"
                        message_id="2" collection_name="feed1" more="false" result_id="res-42" result_part_number="2">
                      <taxii_11:Content_Block>
                        <taxii_11:Content>{"type":"indicator","spec_version":"2.1","id":"indicator--bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","created":"2026-06-01T00:00:00Z","modified":"2026-06-01T00:00:00Z","pattern":"[ipv4-addr:value = '203.0.113.51']","pattern_type":"stix","valid_from":"2026-06-01T00:00:00Z"}</taxii_11:Content>
                      </taxii_11:Content_Block>
                    </taxii_11:Poll_Response>
                    """),
                };
            }

            return new HttpResponseMessage(HttpStatusCode.BadRequest);
        });

        using var http = new HttpClient(handler);
        using var client = new TaxiiClient(
            new TaxiiOptions
            {
                PollServiceUrl = "https://taxii11.example/services/poll",
                CollectionName = "feed1",
                ProtocolVersion = "1.1",
            },
            NullLogger<TaxiiClient>.Instance,
            http);

        var fetched = await client.FetchAllObjectsAsync();
        Assert.Equal(2, fetched.PagesFetched);
        Assert.Equal(2, fetched.Objects.Count);
    }
}
