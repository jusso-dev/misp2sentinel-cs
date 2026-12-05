using System.Text.Json;
using System.Text.Json.Serialization;
using Misp2Sentinel.Core.Constants;

namespace Misp2Sentinel.Core.Configuration;

public sealed class Misp2SentinelOptions
{
    public MicrosoftAuthOptions Microsoft { get; set; } = new();

    public MispOptions Misp { get; set; } = new();

    public IntegrationOptions Integration { get; set; } = new();

    public OutputOptions Output { get; set; } = new();

    public KeyVaultOptions KeyVault { get; set; } = new();

    public List<TenantTarget> Tenants { get; set; } = [];

    public Misp2SentinelOptions CloneForTenant(TenantTarget target)
    {
        return new Misp2SentinelOptions
        {
            Microsoft = new MicrosoftAuthOptions
            {
                Tenant = target.TenantId,
                ClientId = target.Id,
                ClientSecret = target.Secret,
                WorkspaceId = target.WorkspaceId,
                NewUploadApi = Microsoft.NewUploadApi,
                Scope = Microsoft.Scope,
                SubscriptionId = !string.IsNullOrWhiteSpace(target.SubscriptionId)
                    ? target.SubscriptionId
                    : Microsoft.SubscriptionId,
                ResourceGroupName = !string.IsNullOrWhiteSpace(target.ResourceGroupName)
                    ? target.ResourceGroupName
                    : Microsoft.ResourceGroupName,
                WorkspaceName = !string.IsNullOrWhiteSpace(target.WorkspaceName)
                    ? target.WorkspaceName
                    : Microsoft.WorkspaceName,
                ApiVersion = Microsoft.ApiVersion,
                DeleteApiVersion = Microsoft.DeleteApiVersion,
                MaxIndicatorsPerRequest = Microsoft.MaxIndicatorsPerRequest,
                MaxRequestsPerMinute = Microsoft.MaxRequestsPerMinute,
                UserAgent = Microsoft.UserAgent,
                CheckIfExistInSentinel = Microsoft.CheckIfExistInSentinel,
                TargetProduct = Microsoft.TargetProduct,
                Action = Microsoft.Action,
                PassiveOnly = Microsoft.PassiveOnly,
            },
            Misp = Misp,
            Integration = Integration,
            Output = Output,
            KeyVault = KeyVault,
            Tenants = [],
        };
    }

    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(Misp.Domain))
        {
            throw new InvalidOperationException("Missing MISP configuration: Misp:Domain (or env 'mispurl' / 'misp_domain') is required.");
        }

        if (string.IsNullOrWhiteSpace(Misp.ApiKey))
        {
            throw new InvalidOperationException("Missing MISP configuration: Misp:ApiKey (or env 'mispkey' / 'misp_key') is required.");
        }

        if (Tenants.Count == 0)
        {
            ValidateMicrosoftAuth(Microsoft);
        }
        else
        {
            for (var i = 0; i < Tenants.Count; i++)
            {
                var t = Tenants[i];
                if (string.IsNullOrWhiteSpace(t.TenantId) ||
                    string.IsNullOrWhiteSpace(t.Id) ||
                    string.IsNullOrWhiteSpace(t.Secret) ||
                    string.IsNullOrWhiteSpace(t.WorkspaceId))
                {
                    throw new InvalidOperationException(
                        $"Invalid tenant entry at index {i}: expected non-empty tenantId, id, secret, and workspaceId.");
                }
            }
        }

        if (Microsoft.MaxIndicatorsPerRequest is <= 0 or > 100)
        {
            throw new InvalidOperationException("Microsoft:MaxIndicatorsPerRequest must be between 1 and 100.");
        }

        if (Microsoft.MaxRequestsPerMinute <= 0)
        {
            throw new InvalidOperationException("Microsoft:MaxRequestsPerMinute must be greater than 0.");
        }

        if (Misp.EventLimitPerPage <= 0)
        {
            throw new InvalidOperationException("Misp:EventLimitPerPage must be greater than 0.");
        }
    }

    public static void ValidateMicrosoftAuth(MicrosoftAuthOptions auth)
    {
        if (string.IsNullOrWhiteSpace(auth.Tenant))
        {
            throw new InvalidOperationException("Missing Microsoft configuration: Microsoft:Tenant (or env 'tenant_id') is required.");
        }

        if (string.IsNullOrWhiteSpace(auth.ClientId))
        {
            throw new InvalidOperationException("Missing Microsoft configuration: Microsoft:ClientId (or env 'client_id') is required.");
        }

        if (string.IsNullOrWhiteSpace(auth.ClientSecret))
        {
            throw new InvalidOperationException("Missing Microsoft configuration: Microsoft:ClientSecret (or env 'client_secret') is required.");
        }

        if (string.IsNullOrWhiteSpace(auth.WorkspaceId))
        {
            throw new InvalidOperationException("Missing Microsoft configuration: Microsoft:WorkspaceId (or env 'workspace_id') is required.");
        }
    }
}

public sealed class MicrosoftAuthOptions
{
    public string Tenant { get; set; } = string.Empty;
    public string ClientId { get; set; } = string.Empty;
    public string ClientSecret { get; set; } = string.Empty;
    public string WorkspaceId { get; set; } = string.Empty;
    public bool NewUploadApi { get; set; } = true;
    public string Scope { get; set; } = "https://management.azure.com/.default";

    // Required for delete-from-azure / revoke, verify-recent-toids-change, delete-outdated-indicators, and CheckIfExistInSentinel
    public string? SubscriptionId { get; set; }
    public string? ResourceGroupName { get; set; }
    public string? WorkspaceName { get; set; }

    public string ApiVersion { get; set; } = "2024-02-01-preview";
    public string DeleteApiVersion { get; set; } = "2025-09-01";
    public int MaxIndicatorsPerRequest { get; set; } = 100;
    public int MaxRequestsPerMinute { get; set; } = 100;
    public string UserAgent { get; set; } = "MISP-1.0";
    public bool CheckIfExistInSentinel { get; set; } = false;

    // Legacy compatibility fields
    public string TargetProduct { get; set; } = "Azure Sentinel";
    public string Action { get; set; } = "alert";
    public bool PassiveOnly { get; set; } = false;

    public bool HasManagementApiSettings =>
        !string.IsNullOrWhiteSpace(SubscriptionId) &&
        !string.IsNullOrWhiteSpace(ResourceGroupName) &&
        !string.IsNullOrWhiteSpace(WorkspaceName);
}

public sealed class MispOptions
{
    public string Domain { get; set; } = string.Empty;
    public string ApiKey { get; set; } = string.Empty;
    public bool VerifyCert { get; set; } = true;

    public Dictionary<string, JsonElement> EventFilters { get; set; } = CreateDefaultEventFilters();

    public int EventLimitPerPage { get; set; } = 500;
    public bool FlattenAttributes { get; set; } = true;
    public bool RemoveEventReports { get; set; } = true;
    public bool RemovePipeFromAttribute { get; set; } = true;

    public int DecayingModel { get; set; } = 1;
    public bool DecayingScoreAsConfidence { get; set; } = false;
    public double? DecayingScoreThreshold { get; set; } = null;

    public static Dictionary<string, JsonElement> CreateDefaultEventFilters()
    {
        const string defaultJson = """
        {
          "published": 1,
          "enforceWarninglist": true,
          "includeEventTags": true,
          "publish_timestamp": "14d"
        }
        """;
        return JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(defaultJson)!;
    }
}

public sealed class IntegrationOptions
{
    public string SourceSystem { get; set; } = "MISP";
    public bool IgnoreLocalTags { get; set; } = true;
    public int DefaultConfidence { get; set; } = 50;
    public string DefaultThreatType { get; set; } = MispConstants.SentinelDefaultThreatType;
    public string DefaultTlp { get; set; } = MispConstants.SentinelDefaultTlp;

    public int DaysToExpire { get; set; } = 50;
    public string DaysToExpireStart { get; set; } = "valid_from";
    public Dictionary<string, int> DaysToExpireMapping { get; set; } = new(StringComparer.OrdinalIgnoreCase)
    {
        ["ipv4-addr"] = 180,
        ["ipv6-addr"] = 180,
        ["domain-name"] = 180,
        ["url"] = 365,
    };
    public bool DaysToExpireIgnoreMispLastSeen { get; set; } = true;

    public string TimeframeToIdsChange { get; set; } = "1d";
    public bool EnableVerifyToIdsChange { get; set; } = false;
    public bool EnableDeleteOutdatedIndicators { get; set; } = false;

    public List<string> TagsIgnore { get; set; } = [.. MispConstants.DefaultMispTagsIgnore];
    public List<string> AllowedTaxonomies { get; set; } = [];
    public List<string> CustomAttributes { get; set; } = [.. MispConstants.DefaultCustomAttributes];
}

public sealed class OutputOptions
{
    public string LogFile { get; set; } = Path.Combine(Path.GetTempPath(), "misp2sentinel.log");
    public bool VerboseLog { get; set; } = false;
    public bool WriteParsedIndicators { get; set; } = false;
    public string ParsedIndicatorsFile { get; set; } = MispConstants.ParsedIndicatorsFileName;
    public bool WriteParsedEventId { get; set; } = false;
    public bool SentinelWriteResponse { get; set; } = false;
    public string SentinelResponseFile { get; set; } = MispConstants.SentinelResponseFileName;
    public bool DryRun { get; set; } = false;
}

public sealed class KeyVaultOptions
{
    public string? VaultName { get; set; }
    public string MispKeySecretName { get; set; } = "MISP-Key";
    public string ClientSecretName { get; set; } = "ClientSecret";
}

public sealed class TenantTarget
{
    [JsonPropertyName("tenantId")]
    public string TenantId { get; set; } = string.Empty;

    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("secret")]
    public string Secret { get; set; } = string.Empty;

    [JsonPropertyName("workspaceId")]
    public string WorkspaceId { get; set; } = string.Empty;

    [JsonPropertyName("subscriptionId")]
    public string? SubscriptionId { get; set; }

    [JsonPropertyName("resourceGroupName")]
    public string? ResourceGroupName { get; set; }

    [JsonPropertyName("workspaceName")]
    public string? WorkspaceName { get; set; }
}
