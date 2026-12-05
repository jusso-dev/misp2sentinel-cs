using Microsoft.Extensions.Logging;
using Misp2Sentinel.Cli;
using Misp2Sentinel.Core.Configuration;
using Misp2Sentinel.Core.Logging;
using Misp2Sentinel.Core.Models;

namespace Misp2Sentinel.Tests;

public sealed class DeploymentTargetsTests
{
    [Fact]
    public void AzureDevOpsLoggerProvider_EmitsVsoIssuesAndOutputVariables()
    {
        using var sw = new StringWriter();
        using var provider = new AzureDevOpsLoggerProvider(LogLevel.Warning, sw);
        var logger = provider.CreateLogger("test");

        logger.LogInformation("ignored info");
        logger.LogWarning("rate limited");
        logger.LogError(new InvalidOperationException("boom"), "upload failed");

        AzureDevOpsLoggerProvider.EmitSyncVariables(
            [
                new RunStatistics
                {
                    IndicatorsPushed = 12,
                    IndicatorsSkippedAlreadyPresent = 3,
                    ToIdsDeleted = 2,
                    OutdatedDeleted = 5,
                },
                new RunStatistics
                {
                    IndicatorsPushed = 8,
                    IndicatorsSkippedAlreadyPresent = 1,
                    ToIdsDeleted = 0,
                    OutdatedDeleted = 1,
                },
            ],
            sw);

        var output = sw.ToString();
        Assert.DoesNotContain("ignored info", output);
        Assert.Contains("##vso[task.logissue type=warning]rate limited", output);
        Assert.Contains("##vso[task.logissue type=error]upload failed (boom)", output);
        Assert.Contains("##vso[task.setvariable variable=MISP2SENTINEL_INDICATORS_PUSHED;isOutput=true]20", output);
        Assert.Contains("##vso[task.setvariable variable=MISP2SENTINEL_INDICATORS_SKIPPED;isOutput=true]4", output);
        Assert.Contains("##vso[task.setvariable variable=MISP2SENTINEL_TOIDS_DELETED;isOutput=true]2", output);
        Assert.Contains("##vso[task.setvariable variable=MISP2SENTINEL_OUTDATED_DELETED;isOutput=true]6", output);
    }

    [Fact]
    public void CliCommandParser_ParsesAdoAndNoLogFileFlags()
    {
        var parsed = CliCommandParser.Parse(["sync", "--no-log-file", "--ado-logging", "--dry-run"]);
        Assert.Null(parsed.ParseError);
        Assert.Equal(CliCommand.Sync, parsed.Command);
        Assert.True(parsed.NoLogFile);
        Assert.True(parsed.AdoLogging);
        Assert.True(parsed.DryRunOverride);
    }

    [Fact]
    public async Task ConfigurationLoader_AllowsEmptyLogFileAndLoadsJsonConfig()
    {
        var tmpFile = Path.Combine(Path.GetTempPath(), $"misp2sentinel-test-{Guid.NewGuid():N}.json");
        try
        {
            await File.WriteAllTextAsync(tmpFile, """
            {
              "Microsoft": {
                "Tenant": "t-json",
                "ClientId": "c-json",
                "ClientSecret": "s-json",
                "WorkspaceId": "w-json"
              },
              "Misp": {
                "Domain": "https://misp.json.local",
                "ApiKey": "k-json",
                "EventFilters": {
                  "published": 1,
                  "tags": ["tlp:green"],
                  "publish_timestamp": "7d"
                }
              }
            }
            """);

            var env = new Dictionary<string, string?>
            {
                ["log_file"] = "",
            };

            var options = await ConfigurationLoader.LoadAsync(tmpFile, env);
            options.Validate();

            Assert.Equal("https://misp.json.local", options.Misp.Domain);
            Assert.Equal("7d", options.Misp.EventFilters["publish_timestamp"].GetString());
            Assert.Equal("tlp:green", options.Misp.EventFilters["tags"][0].GetString());
            Assert.Equal(string.Empty, options.Output.LogFile);
        }
        finally
        {
            if (File.Exists(tmpFile)) File.Delete(tmpFile);
        }
    }
}
