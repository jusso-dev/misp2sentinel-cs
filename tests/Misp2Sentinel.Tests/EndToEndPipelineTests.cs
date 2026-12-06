using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using Misp2Sentinel.Cli;
using Misp2Sentinel.Core.Clients;
using Misp2Sentinel.Core.Configuration;
using Misp2Sentinel.Core.Services;

namespace Misp2Sentinel.Tests;

public sealed class EndToEndPipelineTests
{
    private sealed class LocalMockServer : IAsyncDisposable
    {
        private readonly HttpListener _listener = new();
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loopTask;
        private readonly Func<HttpListenerRequest, string, (int StatusCode, string ContentType, string Body, Dictionary<string, string>? Headers)> _handler;

        public string BaseUrl { get; }
        public ConcurrentQueue<(string Method, string PathAndQuery, Dictionary<string, string> Headers, string Body)> ReceivedRequests { get; } = new();

        public LocalMockServer(
            Func<HttpListenerRequest, string, (int StatusCode, string ContentType, string Body, Dictionary<string, string>? Headers)> handler)
        {
            _handler = handler;
            var port = GetFreeTcpPort();
            BaseUrl = $"http://127.0.0.1:{port}";
            _listener.Prefixes.Add($"{BaseUrl}/");
            _listener.Start();
            _loopTask = Task.Run(ListenLoopAsync);
        }

        private async Task ListenLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                HttpListenerContext ctx;
                try
                {
                    ctx = await _listener.GetContextAsync().ConfigureAwait(false);
                }
                catch (HttpListenerException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }

                try
                {
                    string body;
                    using (var reader = new StreamReader(ctx.Request.InputStream, ctx.Request.ContentEncoding ?? Encoding.UTF8))
                    {
                        body = await reader.ReadToEndAsync().ConfigureAwait(false);
                    }

                    var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    foreach (string? key in ctx.Request.Headers.AllKeys)
                    {
                        if (key is not null)
                        {
                            headers[key] = ctx.Request.Headers[key] ?? string.Empty;
                        }
                    }

                    ReceivedRequests.Enqueue((ctx.Request.HttpMethod, ctx.Request.RawUrl ?? "/", headers, body));

                    var (status, contentType, respBody, respHeaders) = _handler(ctx.Request, body);
                    ctx.Response.StatusCode = status;
                    ctx.Response.ContentType = contentType;
                    if (respHeaders is not null)
                    {
                        foreach (var (k, v) in respHeaders)
                        {
                            ctx.Response.Headers[k] = v;
                        }
                    }

                    var bytes = Encoding.UTF8.GetBytes(respBody);
                    ctx.Response.ContentLength64 = bytes.Length;
                    await ctx.Response.OutputStream.WriteAsync(bytes).ConfigureAwait(false);
                    ctx.Response.OutputStream.Close();
                }
                catch
                {
                    try { ctx.Response.StatusCode = 500; ctx.Response.Close(); } catch { }
                }
            }
        }

        private static int GetFreeTcpPort()
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            listener.Stop();
            return port;
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            try { _listener.Stop(); } catch { }
            try { _listener.Close(); } catch { }
            try { await _loopTask.ConfigureAwait(false); } catch { }
            _cts.Dispose();
        }
    }

    private static string GetFutureIso(int daysAhead = 60)
        => DateTimeOffset.UtcNow.AddDays(daysAhead).ToString("yyyy-MM-ddTHH:mm:ssZ");

    private static string GetRecentIso(int hoursAgo = 2)
        => DateTimeOffset.UtcNow.AddHours(-hoursAgo).ToString("yyyy-MM-ddTHH:mm:ssZ");

    private static async Task<(int ExitCode, string StdOut, string StdErr)> RunCliAsync(
        string[] args,
        string? stdinContent = null,
        Dictionary<string, string>? envVars = null)
    {
        var cliDll = typeof(CliCommandParser).Assembly.Location;
        var psi = new ProcessStartInfo("dotnet", [cliDll, .. args])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = stdinContent is not null,
            UseShellExecute = false,
            CreateNoWindow = true,
        };

        if (envVars is not null)
        {
            foreach (var (k, v) in envVars)
            {
                psi.Environment[k] = v;
            }
        }

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start CLI process.");
        if (stdinContent is not null)
        {
            await proc.StandardInput.WriteAsync(stdinContent);
            proc.StandardInput.Close();
        }

        var stdoutTask = proc.StandardOutput.ReadToEndAsync();
        var stderrTask = proc.StandardError.ReadToEndAsync();
        await proc.WaitForExitAsync();

        return (proc.ExitCode, await stdoutTask, await stderrTask);
    }

    [Fact]
    public async Task EndToEnd_MultiFormatStixDirectoryAndTaxii21AndMisp_UploadsToMultiTenantSentinelOverRealHttp()
    {
        var recent = GetRecentIso();
        var future = GetFutureIso();
        var uploadedByWorkspace = new ConcurrentDictionary<string, List<(string SourceSystem, JsonObject Obj)>>();
        var tokenCalls = 0;

        await using var server = new LocalMockServer((req, body) =>
        {
            var path = req.Url!.AbsolutePath;
            var query = req.Url.Query;

            // 1. Entra ID OAuth2 token endpoint
            if (path.EndsWith("/oauth2/v2.0/token"))
            {
                Interlocked.Increment(ref tokenCalls);
                Assert.Contains("grant_type=client_credentials", body);
                return (200, "application/json", """{"access_token":"real-e2e-jwt-token","expires_in":3600}""", null);
            }

            // 2. Microsoft Sentinel STIX 2.1 Upload API
            if (path.Contains("/threat-intelligence-stix-objects:upload"))
            {
                Assert.Equal("Bearer real-e2e-jwt-token", req.Headers["Authorization"]);
                var parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
                var wsId = parts[1]; // workspaces/{wsId}/threat-intelligence-stix-objects:upload

                var root = JsonNode.Parse(body)!.AsObject();
                var srcSys = root["sourcesystem"]!.GetValue<string>();
                var stixArr = root["stixobjects"]!.AsArray();
                var list = uploadedByWorkspace.GetOrAdd(wsId, _ => []);
                lock (list)
                {
                    foreach (var item in stixArr)
                    {
                        list.Add((srcSys, item!.AsObject()));
                    }
                }

                return (200, "application/json", """{"errors":[]}""", null);
            }

            // 3. TAXII 2.1 Discovery
            if (path == "/taxii2/")
            {
                Assert.StartsWith("Basic ", req.Headers["Authorization"] ?? string.Empty);
                return (200, "application/taxii+json;version=2.1", """
                {
                  "title": "E2E Local TAXII 2.1",
                  "default": "/taxii2/api1/",
                  "api_roots": ["/taxii2/api1/"]
                }
                """, null);
            }

            // 4. TAXII 2.1 Collections
            if (path == "/taxii2/api1/collections/")
            {
                return (200, "application/taxii+json;version=2.1", """
                {
                  "collections": [
                    { "id": "col-threat", "title": "Threat Feed", "can_read": true, "can_write": false }
                  ]
                }
                """, null);
            }

            // 5. TAXII 2.1 Paginated Objects
            if (path == "/taxii2/api1/collections/col-threat/objects/")
            {
                if (!query.Contains("next=p2"))
                {
                    return (200, "application/taxii+json;version=2.1", $$"""
                    {
                      "more": true,
                      "next": "p2",
                      "objects": [
                        {
                          "type": "indicator",
                          "spec_version": "2.1",
                          "id": "indicator--10000000-0000-4000-8000-000000000001",
                          "created": "{{recent}}",
                          "modified": "{{recent}}",
                          "name": "TAXII Page 1 IP",
                          "pattern": "[ipv4-addr:value = '198.51.100.101']",
                          "pattern_type": "stix",
                          "valid_from": "{{recent}}",
                          "valid_until": "{{future}}"
                        }
                      ]
                    }
                    """, new Dictionary<string, string> { ["X-TAXII-Date-Added-Last"] = recent });
                }

                return (200, "application/taxii+json;version=2.1", $$"""
                {
                  "more": false,
                  "objects": [
                    {
                      "type": "threat-actor",
                      "spec_version": "2.1",
                      "id": "threat-actor--10000000-0000-4000-8000-000000000002",
                      "created": "{{recent}}",
                      "modified": "{{recent}}",
                      "name": "APT-E2E"
                    },
                    {
                      "type": "url",
                      "id": "url--10000000-0000-4000-8000-000000000003",
                      "value": "https://taxii-sco.example/dropper"
                    }
                  ]
                }
                """, null);
            }

            // 6. MISP /events/restSearch
            if (path == "/events/restSearch")
            {
                var reqJson = JsonNode.Parse(body)!.AsObject();
                var page = reqJson["page"]?.GetValue<int>() ?? 1;
                if (page > 1)
                {
                    return (200, "application/json", """{"response":[]}""", null);
                }

                var ts = DateTimeOffset.UtcNow.AddHours(-1).ToUnixTimeSeconds();
                return (200, "application/json", $$"""
                {
                  "response": [
                    {
                      "Event": {
                        "id": "99",
                        "uuid": "55555555-5555-4555-8555-555555555555",
                        "info": "MISP E2E Event",
                        "date": "2026-06-01",
                        "Orgc": { "name": "SOC", "uuid": "66666666-6666-4666-8666-666666666666" },
                        "Attribute": [
                          {
                            "uuid": "77777777-7777-4777-8777-777777777777",
                            "type": "ip-dst",
                            "value": "203.0.113.200",
                            "to_ids": true,
                            "timestamp": {{ts}}
                          }
                        ]
                      }
                    }
                  ]
                }
                """, null);
            }

            return (404, "application/json", """{"error":"not found"}""", null);
        });

        var tempDir = Path.Combine(Path.GetTempPath(), $"misp2sentinel-e2e-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            // Write a STIX 2.0 bundle file, a TAXII 2.1 envelope NDJSON log, and a STIX 1.x XML file
            await File.WriteAllTextAsync(Path.Combine(tempDir, "bundle20.json"), $$"""
            {
              "type": "bundle",
              "id": "bundle--20000000-0000-4000-8000-000000000001",
              "spec_version": "2.0",
              "objects": [
                {
                  "type": "indicator",
                  "id": "indicator--20000000-0000-4000-8000-000000000002",
                  "created": "{{recent}}",
                  "modified": "{{recent}}",
                  "labels": ["malicious-activity"],
                  "pattern": "[domain-name:value = 'stix20-file.example']",
                  "valid_from": "{{recent}}"
                }
              ]
            }
            """);

            await File.WriteAllTextAsync(Path.Combine(tempDir, "taxii-export.jsonl"), $$"""
            {"more":false,"objects":[{"type":"indicator","spec_version":"2.1","id":"indicator--30000000-0000-4000-8000-000000000001","created":"{{recent}}","modified":"{{recent}}","pattern":"[file:hashes.'SHA-256' = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']","pattern_type":"stix","valid_from":"{{recent}}","valid_until":"{{future}}"}]}
            """);

            await File.WriteAllTextAsync(Path.Combine(tempDir, "legacy.xml"), $$"""
            <stix:STIX_Package xmlns:stix="http://stix.mitre.org/stix-1"
                xmlns:indicator="http://stix.mitre.org/Indicator-2"
                xmlns:cybox="http://cybox.mitre.org/cybox-2"
                xmlns:AddressObj="http://cybox.mitre.org/objects#AddressObject-2"
                xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                timestamp="{{recent}}">
              <stix:Indicators>
                <stix:Indicator id="e2e:ind-xml" timestamp="{{recent}}">
                  <indicator:Title>XML Legacy IP</indicator:Title>
                  <indicator:Observable>
                    <cybox:Object>
                      <cybox:Properties xsi:type="AddressObj:AddressObjectType" category="ipv4-addr">
                        <AddressObj:Address_Value>192.0.2.250</AddressObj:Address_Value>
                      </cybox:Properties>
                    </cybox:Object>
                  </indicator:Observable>
                </stix:Indicator>
              </stix:Indicators>
            </stix:STIX_Package>
            """);

            var options = new Misp2SentinelOptions
            {
                Microsoft = new MicrosoftAuthOptions
                {
                    AuthorityHost = server.BaseUrl,
                    UploadApiBaseUrl = server.BaseUrl,
                    ManagementApiBaseUrl = server.BaseUrl,
                    NewUploadApi = true,
                },
                Tenants =
                [
                    new TenantTarget { TenantId = "tenant-1", Id = "cli-1", Secret = "sec-1", WorkspaceId = "ws-tenant-1" },
                    new TenantTarget { TenantId = "tenant-2", Id = "cli-2", Secret = "sec-2", WorkspaceId = "ws-tenant-2" },
                ],
                Misp = new MispOptions
                {
                    Domain = server.BaseUrl,
                    ApiKey = "misp-key",
                },
                Stix = new StixOptions
                {
                    InputPaths = [tempDir],
                    SourceSystem = "STIX-Logs",
                },
                Taxii = new TaxiiOptions
                {
                    Enabled = true,
                    DiscoveryUrl = $"{server.BaseUrl}/taxii2/",
                    Username = "taxii-user",
                    Password = "taxii-pass",
                    SourceSystem = "TAXII-Feed",
                },
                Integration = new IntegrationOptions
                {
                    SourceSystem = "MISP",
                    DaysToExpire = 90,
                    DaysToExpireStart = "current_date",
                },
            };

            var runner = new MultiTenantSyncRunner(NullLoggerFactory.Instance);
            var stats = await runner.RunAllAsync(options);

            // 2 tenants x 3 sources (MISP, STIX, TAXII) = 6 RunStatistics entries
            Assert.Equal(6, stats.Count);
            Assert.All(stats, s => Assert.Equal(0, s.IndicatorsFailed));

            // Both tenants received identical objects:
            // MISP: 1 indicator (203.0.113.200)
            // STIX dir: 3 indicators (stix20-file.example, sha256, 192.0.2.250)
            // TAXII 2.1: 1 indicator (198.51.100.101) + 1 threat-actor + 1 synthesized url indicator = 3 objects
            // Total per workspace = 7 STIX 2.1 objects!
            foreach (var wsId in new[] { "ws-tenant-1", "ws-tenant-2" })
            {
                Assert.True(uploadedByWorkspace.TryGetValue(wsId, out var items));
                Assert.Equal(7, items.Count);
                Assert.All(items, x => Assert.Equal("2.1", x.Obj["spec_version"]?.GetValue<string>()));
                Assert.Contains(items, x => x.SourceSystem == "MISP" && x.Obj["pattern"]?.GetValue<string>() == "[ipv4-addr:value = '203.0.113.200']");
                Assert.Contains(items, x => x.SourceSystem == "STIX-Logs" && x.Obj["pattern"]?.GetValue<string>() == "[domain-name:value = 'stix20-file.example']");
                Assert.Contains(items, x => x.SourceSystem == "STIX-Logs" && x.Obj["pattern"]?.GetValue<string>() == "[ipv4-addr:value = '192.0.2.250']");
                Assert.Contains(items, x => x.SourceSystem == "TAXII-Feed" && x.Obj["pattern"]?.GetValue<string>() == "[ipv4-addr:value = '198.51.100.101']");
                Assert.Contains(items, x => x.SourceSystem == "TAXII-Feed" && x.Obj["pattern"]?.GetValue<string>() == "[url:value = 'https://taxii-sco.example/dropper']");
                Assert.Contains(items, x => x.SourceSystem == "TAXII-Feed" && x.Obj["type"]?.GetValue<string>() == "threat-actor");
            }

            // TAXII discovery was called only ONCE even though there are 2 Sentinel tenants!
            Assert.Equal(1, server.ReceivedRequests.Count(r => r.PathAndQuery == "/taxii2/"));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task EndToEnd_SentinelPartialBatchErrors_ContinuesNextBatchAndTracksExactCounts()
    {
        var batchNum = 0;
        var tempDir = Path.Combine(Path.GetTempPath(), $"misp2sentinel-err-{Guid.NewGuid():N}");
        var responseLogFile = Path.Combine(tempDir, "nested", "sentinel_response.txt");

        await using var server = new LocalMockServer((req, body) =>
        {
            var path = req.Url!.AbsolutePath;
            if (path.EndsWith("/oauth2/v2.0/token"))
            {
                return (200, "application/json", """{"access_token":"tok","expires_in":3600}""", null);
            }

            if (path.Contains("/threat-intelligence-stix-objects:upload"))
            {
                var n = Interlocked.Increment(ref batchNum);
                if (n == 1)
                {
                    // Simulate Sentinel partial batch error on index 1 out of 2
                    return (200, "application/json", """{"errors":[{"recordIndex":1,"errorMessages":["Bad indicator"]}]}""", null);
                }

                return (200, "application/json", """{"errors":[]}""", null);
            }

            return (404, "application/json", "{}", null);
        });

        try
        {
            var options = new Misp2SentinelOptions
            {
                Microsoft = new MicrosoftAuthOptions
                {
                    Tenant = "t",
                    ClientId = "c",
                    ClientSecret = "s",
                    WorkspaceId = "ws-err",
                    AuthorityHost = server.BaseUrl,
                    UploadApiBaseUrl = server.BaseUrl,
                    MaxIndicatorsPerRequest = 2,
                },
                Output = new OutputOptions
                {
                    SentinelWriteResponse = true,
                    SentinelResponseFile = responseLogFile,
                },
            };

            using var tokenProvider = new EntraTokenProvider(NullLogger<EntraTokenProvider>.Instance);
            using var sentinelClient = new SentinelClient(options, tokenProvider, NullLogger<SentinelClient>.Instance);

            var recent = GetRecentIso();
            var future = GetFutureIso();
            var objects = Enumerable.Range(1, 3).Select(i => JsonNode.Parse($$"""
            {
              "type": "indicator",
              "spec_version": "2.1",
              "id": "indicator--40000000-0000-4000-8000-00000000000{{i}}",
              "created": "{{recent}}",
              "modified": "{{recent}}",
              "pattern": "[ipv4-addr:value = '198.51.100.{{i}}']",
              "pattern_type": "stix",
              "valid_from": "{{recent}}",
              "valid_until": "{{future}}"
            }
            """)!.AsObject()).ToList();

            var result = await sentinelClient.UploadStixObjectsAsync(objects, "STIX-Partial");

            Assert.Equal(2, result.BatchesSent);
            Assert.Equal(2, result.SucceededCount); // 1 from batch 1 + 1 from batch 2
            Assert.Equal(1, result.FailedCount);
            Assert.Single(result.Errors);
            Assert.True(File.Exists(responseLogFile));
            Assert.Contains("Bad indicator", await File.ReadAllTextAsync(responseLogFile));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task EndToEnd_CliExecutable_IngestStixFileStdin_SyncTaxii_CheckConfig_AndRevoke()
    {
        var recent = GetRecentIso();
        var future = GetFutureIso();
        var uploadedObjects = new ConcurrentBag<(string SourceSystem, JsonObject Obj)>();
        var revokedReceived = new ConcurrentBag<JsonObject>();

        await using var server = new LocalMockServer((req, body) =>
        {
            var path = req.Url!.AbsolutePath;
            if (path.EndsWith("/oauth2/v2.0/token"))
            {
                return (200, "application/json", """{"access_token":"cli-e2e-tok","expires_in":3600}""", null);
            }

            if (path.Contains("/threat-intelligence-stix-objects:upload"))
            {
                var root = JsonNode.Parse(body)!.AsObject();
                var src = root["sourcesystem"]!.GetValue<string>();
                foreach (var item in root["stixobjects"]!.AsArray())
                {
                    var obj = item!.AsObject();
                    if (obj["revoked"]?.GetValue<bool>() == true)
                    {
                        revokedReceived.Add(obj);
                    }
                    else
                    {
                        uploadedObjects.Add((src, obj));
                    }
                }
                return (200, "application/json", """{"errors":[]}""", null);
            }

            if (path.EndsWith("/queryIndicators"))
            {
                return (200, "application/json", $$"""
                {
                  "results": [
                    {
                      "name": "rev-1",
                      "properties": {
                        "externalId": "indicator--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                        "pattern": "[ipv4-addr:value = '192.0.2.88']",
                        "created": "{{recent}}",
                        "validFrom": "{{recent}}"
                      }
                    }
                  ]
                }
                """, null);
            }

            if (path == "/taxii2/")
            {
                return (200, "application/taxii+json;version=2.1", """
                { "title": "CLI TAXII", "default": "/taxii2/root1/", "api_roots": ["/taxii2/root1/"] }
                """, null);
            }

            if (path == "/taxii2/root1/collections/")
            {
                return (200, "application/taxii+json;version=2.1", """
                { "collections": [{ "id": "col-cli", "title": "CLI Feed", "can_read": true }] }
                """, null);
            }

            if (path == "/taxii2/root1/collections/col-cli/objects/")
            {
                return (200, "application/taxii+json;version=2.1", $$"""
                {
                  "more": false,
                  "objects": [
                    {
                      "type": "indicator",
                      "spec_version": "2.1",
                      "id": "indicator--90000000-0000-4000-8000-000000000001",
                      "created": "{{recent}}",
                      "modified": "{{recent}}",
                      "pattern": "[domain-name:value = 'cli-taxii.example']",
                      "pattern_type": "stix",
                      "valid_from": "{{recent}}",
                      "valid_until": "{{future}}"
                    }
                  ]
                }
                """, null);
            }

            if (path == "/feeds/stix.ndjson")
            {
                return (200, "application/x-ndjson", $$"""
                {"type":"indicator","spec_version":"2.1","id":"indicator--93000000-0000-4000-8000-000000000001","created":"{{recent}}","modified":"{{recent}}","pattern":"[ipv4-addr:value = '203.0.113.93']","pattern_type":"stix","valid_from":"{{recent}}","valid_until":"{{future}}"}
                """, null);
            }

            if (path == "/taxii1/poll")
            {
                Assert.Contains("Poll_Request", body);
                return (200, "application/xml", $$"""
                <taxii_11:Poll_Response xmlns:taxii_11="http://taxii.mitre.org/messages/taxii_xml_binding-1.1"
                    xmlns:stix="http://stix.mitre.org/stix-1"
                    xmlns:indicator="http://stix.mitre.org/Indicator-2"
                    xmlns:cybox="http://cybox.mitre.org/cybox-2"
                    xmlns:DomainNameObj="http://cybox.mitre.org/objects#DomainNameObject-1"
                    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                    message_id="1" collection_name="feed1">
                  <taxii_11:Content_Block>
                    <taxii_11:Content>
                      <stix:STIX_Package timestamp="{{recent}}">
                        <stix:Indicators>
                          <stix:Indicator id="cli:t1" timestamp="{{recent}}">
                            <indicator:Title>TAXII 1.1 CLI Domain</indicator:Title>
                            <indicator:Observable>
                              <cybox:Object>
                                <cybox:Properties xsi:type="DomainNameObj:DomainNameObjectType">
                                  <DomainNameObj:Value>taxii11-cli.example</DomainNameObj:Value>
                                </cybox:Properties>
                              </cybox:Object>
                            </indicator:Observable>
                          </stix:Indicator>
                        </stix:Indicators>
                      </stix:STIX_Package>
                    </taxii_11:Content>
                  </taxii_11:Content_Block>
                </taxii_11:Poll_Response>
                """, null);
            }

            return (404, "application/json", "{}", null);
        });

        var tempDir = Path.Combine(Path.GetTempPath(), $"misp2sentinel-cli-e2e-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var configPath = Path.Combine(tempDir, "appsettings.json");
            await File.WriteAllTextAsync(configPath, $$"""
            {
              "Microsoft": {
                "Tenant": "cli-tenant",
                "ClientId": "cli-client",
                "ClientSecret": "cli-secret",
                "WorkspaceId": "cli-workspace",
                "SubscriptionId": "sub-1",
                "ResourceGroupName": "rg-1",
                "WorkspaceName": "ws-1",
                "AuthorityHost": "{{server.BaseUrl}}",
                "UploadApiBaseUrl": "{{server.BaseUrl}}",
                "ManagementApiBaseUrl": "{{server.BaseUrl}}"
              },
              "Taxii": {
                "Enabled": true,
                "DiscoveryUrl": "{{server.BaseUrl}}/taxii2/"
              },
              "Integration": {
                "SourceSystem": "DefaultTI",
                "DaysToExpire": 60,
                "DaysToExpireStart": "current_date"
              }
            }
            """);

            var stixFile = Path.Combine(tempDir, "indicators.stix.json");
            await File.WriteAllTextAsync(stixFile, $$"""
            {
              "type": "bundle",
              "id": "bundle--91000000-0000-4000-8000-000000000001",
              "objects": [
                {
                  "type": "indicator",
                  "spec_version": "2.1",
                  "id": "indicator--91000000-0000-4000-8000-000000000002",
                  "created": "{{recent}}",
                  "modified": "{{recent}}",
                  "pattern": "[ipv4-addr:value = '203.0.113.91']",
                  "pattern_type": "stix",
                  "valid_from": "{{recent}}",
                  "valid_until": "{{future}}"
                }
              ]
            }
            """);

            // 1. CLI ingest-stix from file
            var res1 = await RunCliAsync(["ingest-stix", "--config", configPath, "--input", stixFile, "--source-system", "CLI-STIX-File", "--no-log-file"]);
            Assert.True(res1.ExitCode == 0, $"ingest-stix file failed:\nSTDOUT:\n{res1.StdOut}\nSTDERR:\n{res1.StdErr}");
            Assert.Contains(uploadedObjects, x => x.SourceSystem == "CLI-STIX-File" && x.Obj["pattern"]?.GetValue<string>() == "[ipv4-addr:value = '203.0.113.91']");

            // 2. CLI ingest-stix from stdin ("-") with a TAXII 2.1 envelope log
            var stdinPayload = $$"""{"more":false,"objects":[{"type":"indicator","spec_version":"2.1","id":"indicator--92000000-0000-4000-8000-000000000001","created":"{{recent}}","modified":"{{recent}}","pattern":"[url:value = 'https://stdin-taxii.example/bad']","pattern_type":"stix","valid_from":"{{recent}}","valid_until":"{{future}}"}]}""";
            var res2 = await RunCliAsync(["ingest-stix", "--config", configPath, "--input", "-", "--source-system", "CLI-STDIN", "--no-log-file"], stdinContent: stdinPayload);
            Assert.True(res2.ExitCode == 0, $"ingest-stix stdin failed:\nSTDOUT:\n{res2.StdOut}\nSTDERR:\n{res2.StdErr}");
            Assert.Contains(uploadedObjects, x => x.SourceSystem == "CLI-STDIN" && x.Obj["pattern"]?.GetValue<string>() == "[url:value = 'https://stdin-taxii.example/bad']");

            // 3. CLI sync-taxii polling local TAXII 2.1 server
            var res3 = await RunCliAsync(["sync-taxii", "--config", configPath, "--collection", "col-cli", "--source-system", "CLI-TAXII", "--no-log-file"]);
            Assert.True(res3.ExitCode == 0, $"sync-taxii failed:\nSTDOUT:\n{res3.StdOut}\nSTDERR:\n{res3.StdErr}");
            Assert.Contains(uploadedObjects, x => x.SourceSystem == "CLI-TAXII" && x.Obj["pattern"]?.GetValue<string>() == "[domain-name:value = 'cli-taxii.example']");

            // 4. CLI check-config (TAXII + Azure, no MISP required!)
            var res4 = await RunCliAsync(["check-config", "--config", configPath, "--no-log-file"]);
            Assert.True(res4.ExitCode == 0, $"check-config failed:\nSTDOUT:\n{res4.StdOut}\nSTDERR:\n{res4.StdErr}");
            Assert.Contains("TAXII : OK", res4.StdOut);
            Assert.Contains("Azure : OK", res4.StdOut);

            // 5. CLI revoke (no MISP required, reads "results" from queryIndicators!)
            var res5 = await RunCliAsync(["revoke", "--config", configPath, "--max-indicators", "5", "--no-log-file"]);
            Assert.True(res5.ExitCode == 0, $"revoke failed:\nSTDOUT:\n{res5.StdOut}\nSTDERR:\n{res5.StdErr}");
            Assert.Single(revokedReceived);
            Assert.Equal("indicator--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", revokedReceived.Single()["id"]?.GetValue<string>());

            // 6. CLI ingest-stix from HTTP NDJSON URL
            var res6 = await RunCliAsync(["ingest-stix", "--config", configPath, "--input", $"{server.BaseUrl}/feeds/stix.ndjson", "--source-system", "CLI-HTTP-NDJSON", "--no-log-file"]);
            Assert.True(res6.ExitCode == 0, $"ingest-stix URL failed:\nSTDOUT:\n{res6.StdOut}\nSTDERR:\n{res6.StdErr}");
            Assert.Contains(uploadedObjects, x => x.SourceSystem == "CLI-HTTP-NDJSON" && x.Obj["pattern"]?.GetValue<string>() == "[ipv4-addr:value = '203.0.113.93']");

            // 7. CLI sync-taxii against TAXII 1.1 XML poll server
            var res7 = await RunCliAsync([
                "sync-taxii",
                "--config", configPath,
                "--taxii-version", "1.1",
                "--taxii-url", $"{server.BaseUrl}/taxii1/poll",
                "--collection", "feed1",
                "--source-system", "CLI-TAXII-11",
                "--no-log-file",
            ]);
            Assert.True(res7.ExitCode == 0, $"sync-taxii 1.1 failed:\nSTDOUT:\n{res7.StdOut}\nSTDERR:\n{res7.StdErr}");
            Assert.Contains(uploadedObjects, x => x.SourceSystem == "CLI-TAXII-11" && x.Obj["pattern"]?.GetValue<string>() == "[domain-name:value = 'taxii11-cli.example']");
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }
}
