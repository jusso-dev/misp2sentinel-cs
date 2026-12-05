using Misp2Sentinel.Core.Configuration;

namespace Misp2Sentinel.Tests;

public sealed class ConfigurationLoaderTests
{
    private sealed class FakeKeyVaultResolver(Dictionary<string, string> secrets) : IKeyVaultSecretResolver
    {
        public Task<string?> GetSecretAsync(string vaultName, string secretName, CancellationToken cancellationToken = default)
        {
            secrets.TryGetValue($"{vaultName}:{secretName}", out var val);
            return Task.FromResult<string?>(val);
        }
    }

    [Fact]
    public async Task LoadAsync_AppliesFlatEnvironmentVariablesAndMultiTenantJson()
    {
        var env = new Dictionary<string, string?>
        {
            ["mispurl"] = "https://misp.internal",
            ["mispkey"] = "misp-secret-key",
            ["local_mode"] = "true",
            ["misp_event_filters"] = """{"published": 1, "publish_timestamp": "12h"}""",
            ["tenants"] = """[{"tenantId":"t1","id":"c1","secret":"s1","workspaceId":"w1"},{"tenantId":"t2","id":"c2","secret":"s2","workspaceId":"w2"}]""",
            ["enable_verify_toids_change"] = "true",
            ["enable_delete_outdated_indicators"] = "true",
            ["dry_run"] = "true",
            ["misp_decaying_score_as_confidence"] = "true",
            ["misp_decaying_score_threshold"] = "15.5",
        };

        var options = await ConfigurationLoader.LoadAsync(environmentOverrides: env);
        options.Validate();

        Assert.Equal("https://misp.internal", options.Misp.Domain);
        Assert.Equal("misp-secret-key", options.Misp.ApiKey);
        Assert.False(options.Misp.VerifyCert);
        Assert.Equal("12h", options.Misp.EventFilters["publish_timestamp"].GetString());
        Assert.Equal(2, options.Tenants.Count);
        Assert.True(options.Integration.EnableVerifyToIdsChange);
        Assert.True(options.Integration.EnableDeleteOutdatedIndicators);
        Assert.True(options.Output.DryRun);
        Assert.True(options.Misp.DecayingScoreAsConfidence);
        Assert.Equal(15.5, options.Misp.DecayingScoreThreshold);
    }

    [Fact]
    public async Task LoadAsync_ResolvesSecretsFromKeyVault()
    {
        var env = new Dictionary<string, string?>
        {
            ["mispurl"] = "https://misp.example.com",
            ["tenant_id"] = "t1",
            ["client_id"] = "c1",
            ["workspace_id"] = "w1",
            ["key_vault_name"] = "my-kv",
        };

        var kv = new FakeKeyVaultResolver(new Dictionary<string, string>
        {
            ["my-kv:MISP-Key"] = "kv-misp-secret",
            ["my-kv:ClientSecret"] = "kv-client-secret",
        });

        var options = await ConfigurationLoader.LoadAsync(environmentOverrides: env, keyVaultResolver: kv);
        options.Validate();

        Assert.Equal("kv-misp-secret", options.Misp.ApiKey);
        Assert.Equal("kv-client-secret", options.Microsoft.ClientSecret);
    }

    [Fact]
    public async Task LoadAsync_ThrowsHelpfulErrorOnUnresolvedKeyVaultReference()
    {
        var env = new Dictionary<string, string?>
        {
            ["mispurl"] = "https://misp.example.com",
            ["mispkey"] = "@Microsoft.KeyVault(SecretUri=https://vault.vault.azure.net/secrets/mispkey/)",
        };

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            ConfigurationLoader.LoadAsync(environmentOverrides: env));

        Assert.Contains("was not resolved", ex.Message);
    }

    [Fact]
    public void ObfuscateSecret_NeverExposesPrefix()
    {
        Assert.Equal("****wxyz", ConfigurationLoader.ObfuscateSecret("super-secret-value-wxyz"));
        Assert.Equal("****", ConfigurationLoader.ObfuscateSecret("1234"));
        Assert.Equal("(empty)", ConfigurationLoader.ObfuscateSecret(""));
    }
}
