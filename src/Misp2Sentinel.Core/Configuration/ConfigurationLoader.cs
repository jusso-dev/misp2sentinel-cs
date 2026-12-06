using System.Globalization;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace Misp2Sentinel.Core.Configuration;

public static class ConfigurationLoader
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };

    public static async Task<Misp2SentinelOptions> LoadAsync(
        string? configFilePath = null,
        IDictionary<string, string?>? environmentOverrides = null,
        IKeyVaultSecretResolver? keyVaultResolver = null,
        ILogger? logger = null,
        CancellationToken cancellationToken = default)
    {
        var builder = new ConfigurationBuilder();
        string? resolvedConfigPath = null;

        if (!string.IsNullOrWhiteSpace(configFilePath))
        {
            resolvedConfigPath = Path.GetFullPath(configFilePath);
            if (!File.Exists(resolvedConfigPath))
            {
                throw new FileNotFoundException($"Configuration file not found: {resolvedConfigPath}", resolvedConfigPath);
            }

            builder.AddJsonFile(resolvedConfigPath, optional: false, reloadOnChange: false);
        }
        else
        {
            var cwdConfig = Path.GetFullPath("appsettings.json");
            var baseDirConfig = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
            if (File.Exists(cwdConfig))
            {
                resolvedConfigPath = cwdConfig;
                builder.AddJsonFile(cwdConfig, optional: true, reloadOnChange: false);
            }
            else if (File.Exists(baseDirConfig))
            {
                resolvedConfigPath = baseDirConfig;
                builder.AddJsonFile(baseDirConfig, optional: true, reloadOnChange: false);
            }
        }

        if (environmentOverrides is null)
        {
            builder.AddEnvironmentVariables();
        }
        else
        {
            builder.AddInMemoryCollection(environmentOverrides);
        }

        var configRoot = builder.Build();
        var options = new Misp2SentinelOptions();
        configRoot.Bind(options);

        // Preserve explicit EventFilters JSON if defined in JSON config file
        if (resolvedConfigPath is not null)
        {
            TryBindRawEventFiltersFromFile(resolvedConfigPath, options);
        }

        // Apply upstream-compatible flat environment variables (used by AzureFunction & Docker/CLI)
        Func<string, string?> getEnv = key =>
        {
            if (environmentOverrides is not null)
            {
                foreach (var kv in environmentOverrides)
                {
                    if (string.Equals(kv.Key, key, StringComparison.OrdinalIgnoreCase))
                    {
                        return kv.Value;
                    }
                }
                return null;
            }
            return Environment.GetEnvironmentVariable(key);
        };

        ApplyFlatEnvironmentVariables(options, getEnv, logger);

        // Resolve Azure Key Vault secrets if KeyVault:VaultName or key_vault_name is configured
        if (!string.IsNullOrWhiteSpace(options.KeyVault.VaultName))
        {
            var resolver = keyVaultResolver ?? new KeyVaultSecretResolver();
            logger?.LogInformation("Resolving secrets from Azure Key Vault '{VaultName}'", options.KeyVault.VaultName);

            var mispKey = await resolver.GetSecretAsync(
                options.KeyVault.VaultName,
                options.KeyVault.MispKeySecretName,
                cancellationToken).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(mispKey))
            {
                options.Misp.ApiKey = mispKey;
            }

            var clientSecret = await resolver.GetSecretAsync(
                options.KeyVault.VaultName,
                options.KeyVault.ClientSecretName,
                cancellationToken).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(clientSecret))
            {
                options.Microsoft.ClientSecret = clientSecret;
            }
        }

        return options;
    }

    private static void TryBindRawEventFiltersFromFile(string filePath, Misp2SentinelOptions options)
    {
        using var stream = File.OpenRead(filePath);
        using var doc = JsonDocument.Parse(stream, new JsonDocumentOptions
        {
            CommentHandling = JsonCommentHandling.Skip,
            AllowTrailingCommas = true,
        });

        if (doc.RootElement.ValueKind != JsonValueKind.Object)
        {
            return;
        }

        foreach (var prop in doc.RootElement.EnumerateObject())
        {
            if (!string.Equals(prop.Name, "Misp", StringComparison.OrdinalIgnoreCase) ||
                prop.Value.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            foreach (var mispProp in prop.Value.EnumerateObject())
            {
                if (string.Equals(mispProp.Name, "EventFilters", StringComparison.OrdinalIgnoreCase) &&
                    mispProp.Value.ValueKind == JsonValueKind.Object)
                {
                    var filters = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
                    foreach (var filterProp in mispProp.Value.EnumerateObject())
                    {
                        filters[filterProp.Name] = filterProp.Value.Clone();
                    }
                    options.Misp.EventFilters = filters;
                    return;
                }
            }
        }
    }

    private static void ApplyFlatEnvironmentVariables(
        Misp2SentinelOptions options,
        Func<string, string?> getEnv,
        ILogger? logger)
    {
        static string? FirstNonEmpty(Func<string, string?> getter, params string[] keys)
        {
            foreach (var key in keys)
            {
                var val = getter(key);
                if (!string.IsNullOrWhiteSpace(val))
                {
                    return val;
                }
            }
            return null;
        }

        var vaultName = FirstNonEmpty(getEnv, "key_vault_name");
        if (vaultName is not null) options.KeyVault.VaultName = vaultName;

        var mispUrl = FirstNonEmpty(getEnv, "mispurl", "misp_domain");
        if (mispUrl is not null) options.Misp.Domain = mispUrl;

        var mispKey = FirstNonEmpty(getEnv, "mispkey", "misp_key");
        if (mispKey is not null)
        {
            CheckUnresolvedKeyVaultRef("mispkey", mispKey);
            options.Misp.ApiKey = mispKey;
        }

        var localMode = FirstNonEmpty(getEnv, "local_mode");
        if (localMode is not null && TryParseBool(localMode, out var isLocalMode))
        {
            options.Misp.VerifyCert = !isLocalMode;
        }

        var verifyCert = FirstNonEmpty(getEnv, "misp_verifycert");
        if (verifyCert is not null && TryParseBool(verifyCert, out var verifyCertVal))
        {
            options.Misp.VerifyCert = verifyCertVal;
        }

        var tenantId = FirstNonEmpty(getEnv, "tenant_id");
        if (tenantId is not null) options.Microsoft.Tenant = tenantId;

        var clientId = FirstNonEmpty(getEnv, "client_id");
        if (clientId is not null) options.Microsoft.ClientId = clientId;

        var clientSecret = FirstNonEmpty(getEnv, "client_secret");
        if (clientSecret is not null)
        {
            CheckUnresolvedKeyVaultRef("client_secret", clientSecret);
            options.Microsoft.ClientSecret = clientSecret;
        }

        var workspaceId = FirstNonEmpty(getEnv, "workspace_id");
        if (workspaceId is not null) options.Microsoft.WorkspaceId = workspaceId;

        var subscriptionId = FirstNonEmpty(getEnv, "subscription_id");
        if (subscriptionId is not null) options.Microsoft.SubscriptionId = subscriptionId;

        var resourceGroupName = FirstNonEmpty(getEnv, "resource_group_name");
        if (resourceGroupName is not null) options.Microsoft.ResourceGroupName = resourceGroupName;

        var workspaceName = FirstNonEmpty(getEnv, "workspace_name");
        if (workspaceName is not null) options.Microsoft.WorkspaceName = workspaceName;

        var apiVersion = FirstNonEmpty(getEnv, "ms_api_version");
        if (apiVersion is not null) options.Microsoft.ApiVersion = apiVersion;

        var deleteApiVersion = FirstNonEmpty(getEnv, "ms_delete_api_version");
        if (deleteApiVersion is not null) options.Microsoft.DeleteApiVersion = deleteApiVersion;

        var sourceSystem = FirstNonEmpty(getEnv, "sourcesystem");
        if (sourceSystem is not null) options.Integration.SourceSystem = sourceSystem;

        var dryRun = FirstNonEmpty(getEnv, "dry_run");
        if (dryRun is not null && TryParseBool(dryRun, out var dryRunVal))
        {
            options.Output.DryRun = dryRunVal;
        }

        var verboseLog = FirstNonEmpty(getEnv, "verbose_log");
        if (verboseLog is not null && TryParseBool(verboseLog, out var verboseVal))
        {
            options.Output.VerboseLog = verboseVal;
        }

        var logFile = getEnv("log_file");
        if (logFile is not null) options.Output.LogFile = logFile;

        var parsedIndicatorsFile = FirstNonEmpty(getEnv, "parsed_indicators_file");
        if (parsedIndicatorsFile is not null) options.Output.ParsedIndicatorsFile = parsedIndicatorsFile;

        var sentinelResponseFile = FirstNonEmpty(getEnv, "sentinel_response_file");
        if (sentinelResponseFile is not null) options.Output.SentinelResponseFile = sentinelResponseFile;

        var enableToIds = FirstNonEmpty(getEnv, "enable_verify_toids_change");
        if (enableToIds is not null && TryParseBool(enableToIds, out var enableToIdsVal))
        {
            options.Integration.EnableVerifyToIdsChange = enableToIdsVal;
        }

        var enableOutdated = FirstNonEmpty(getEnv, "enable_delete_outdated_indicators");
        if (enableOutdated is not null && TryParseBool(enableOutdated, out var enableOutdatedVal))
        {
            options.Integration.EnableDeleteOutdatedIndicators = enableOutdatedVal;
        }

        var timeframeToIds = FirstNonEmpty(getEnv, "timeframe_toids_change");
        if (timeframeToIds is not null) options.Integration.TimeframeToIdsChange = timeframeToIds;

        var checkExists = FirstNonEmpty(getEnv, "ms_check_if_exist_in_sentinel");
        if (checkExists is not null && TryParseBool(checkExists, out var checkExistsVal))
        {
            options.Microsoft.CheckIfExistInSentinel = checkExistsVal;
        }

        var decayingModel = FirstNonEmpty(getEnv, "misp_decaying_model");
        if (decayingModel is not null && int.TryParse(decayingModel, NumberStyles.Integer, CultureInfo.InvariantCulture, out var modelId))
        {
            options.Misp.DecayingModel = modelId;
        }

        var decayingAsConf = FirstNonEmpty(getEnv, "misp_decaying_score_as_confidence");
        if (decayingAsConf is not null && TryParseBool(decayingAsConf, out var decayingAsConfVal))
        {
            options.Misp.DecayingScoreAsConfidence = decayingAsConfVal;
        }

        var decayingThreshold = FirstNonEmpty(getEnv, "misp_decaying_score_threshold");
        if (decayingThreshold is not null && double.TryParse(decayingThreshold, NumberStyles.Float, CultureInfo.InvariantCulture, out var thresholdVal))
        {
            options.Misp.DecayingScoreThreshold = thresholdVal;
        }

        var daysToExpire = FirstNonEmpty(getEnv, "days_to_expire");
        if (daysToExpire is not null && int.TryParse(daysToExpire, NumberStyles.Integer, CultureInfo.InvariantCulture, out var daysVal))
        {
            options.Integration.DaysToExpire = daysVal;
        }

        var daysToExpireStart = FirstNonEmpty(getEnv, "days_to_expire_start");
        if (daysToExpireStart is not null) options.Integration.DaysToExpireStart = daysToExpireStart;

        var filtersRaw = FirstNonEmpty(getEnv, "misp_event_filters");
        if (filtersRaw is not null)
        {
            try
            {
                var parsed = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(filtersRaw, JsonOptions);
                if (parsed is null)
                {
                    throw new InvalidOperationException("misp_event_filters must be a JSON object.");
                }
                options.Misp.EventFilters = parsed;
            }
            catch (JsonException ex)
            {
                throw new InvalidOperationException(
                    "Error parsing 'misp_event_filters'. Make sure the content is a valid JSON object.", ex);
            }
        }

        var tenantsRaw = FirstNonEmpty(getEnv, "tenants");
        if (tenantsRaw is not null)
        {
            CheckUnresolvedKeyVaultRef("tenants", tenantsRaw);
            try
            {
                var tenants = JsonSerializer.Deserialize<List<TenantTarget>>(tenantsRaw, JsonOptions);
                if (tenants is not null)
                {
                    options.Tenants = tenants;
                }
            }
            catch (JsonException ex)
            {
                logger?.LogError(ex, "Failed to parse 'tenants' JSON environment variable");
                throw new InvalidOperationException(
                    "Error parsing 'tenants'. Make sure it is a valid JSON array of tenant objects.", ex);
            }
        }

        // Optional sovereign cloud / endpoint overrides
        var authorityHost = FirstNonEmpty(getEnv, "ms_authority_host");
        if (authorityHost is not null) options.Microsoft.AuthorityHost = authorityHost;

        var uploadApiBaseUrl = FirstNonEmpty(getEnv, "ms_upload_api_base_url");
        if (uploadApiBaseUrl is not null) options.Microsoft.UploadApiBaseUrl = uploadApiBaseUrl;

        var managementApiBaseUrl = FirstNonEmpty(getEnv, "ms_management_api_base_url");
        if (managementApiBaseUrl is not null) options.Microsoft.ManagementApiBaseUrl = managementApiBaseUrl;

        // STIX log/file ingestion flat env vars
        var stixInputsRaw = FirstNonEmpty(getEnv, "stix_input_paths", "stix_inputs", "stix_input");
        if (stixInputsRaw is not null)
        {
            options.Stix.InputPaths = ParseStringList(stixInputsRaw);
        }

        var stixRecursive = FirstNonEmpty(getEnv, "stix_recursive");
        if (stixRecursive is not null && TryParseBool(stixRecursive, out var stixRecursiveVal))
        {
            options.Stix.Recursive = stixRecursiveVal;
        }

        var stixConvertObs = FirstNonEmpty(getEnv, "stix_convert_observables");
        if (stixConvertObs is not null && TryParseBool(stixConvertObs, out var stixConvertObsVal))
        {
            options.Stix.ConvertObservablesToIndicators = stixConvertObsVal;
        }

        var stixIncludeNonInd = FirstNonEmpty(getEnv, "stix_include_non_indicators");
        if (stixIncludeNonInd is not null && TryParseBool(stixIncludeNonInd, out var stixIncludeNonIndVal))
        {
            options.Stix.IncludeNonIndicatorObjects = stixIncludeNonIndVal;
        }

        var stixSkipExpired = FirstNonEmpty(getEnv, "stix_skip_expired");
        if (stixSkipExpired is not null && TryParseBool(stixSkipExpired, out var stixSkipExpiredVal))
        {
            options.Stix.SkipExpiredIndicators = stixSkipExpiredVal;
        }

        var stixSkipRevoked = FirstNonEmpty(getEnv, "stix_skip_revoked");
        if (stixSkipRevoked is not null && TryParseBool(stixSkipRevoked, out var stixSkipRevokedVal))
        {
            options.Stix.SkipRevokedIndicators = stixSkipRevokedVal;
        }

        var stixSourceSystem = FirstNonEmpty(getEnv, "stix_source_system");
        if (stixSourceSystem is not null) options.Stix.SourceSystem = stixSourceSystem;

        // TAXII server flat env vars
        var taxiiEnabled = FirstNonEmpty(getEnv, "taxii_enabled");
        if (taxiiEnabled is not null && TryParseBool(taxiiEnabled, out var taxiiEnabledVal))
        {
            options.Taxii.Enabled = taxiiEnabledVal;
        }

        var taxiiUrl = FirstNonEmpty(getEnv, "taxii_discovery_url", "taxii_url");
        if (taxiiUrl is not null) options.Taxii.DiscoveryUrl = taxiiUrl;

        var taxiiApiRoot = FirstNonEmpty(getEnv, "taxii_api_root", "taxii_api_root_url");
        if (taxiiApiRoot is not null) options.Taxii.ApiRootUrl = taxiiApiRoot;

        var taxiiCollectionUrl = FirstNonEmpty(getEnv, "taxii_collection_url");
        if (taxiiCollectionUrl is not null) options.Taxii.CollectionUrl = taxiiCollectionUrl;

        var taxiiPollUrl = FirstNonEmpty(getEnv, "taxii_poll_url", "taxii_poll_service_url");
        if (taxiiPollUrl is not null) options.Taxii.PollServiceUrl = taxiiPollUrl;

        var taxiiCollectionName = FirstNonEmpty(getEnv, "taxii_collection_name");
        if (taxiiCollectionName is not null) options.Taxii.CollectionName = taxiiCollectionName;

        var taxiiCollectionIds = FirstNonEmpty(getEnv, "taxii_collection_ids", "taxii_collections");
        if (taxiiCollectionIds is not null)
        {
            options.Taxii.CollectionIds = ParseStringList(taxiiCollectionIds);
        }

        var taxiiVersion = FirstNonEmpty(getEnv, "taxii_version", "taxii_protocol_version");
        if (taxiiVersion is not null) options.Taxii.ProtocolVersion = taxiiVersion;

        var taxiiUsername = FirstNonEmpty(getEnv, "taxii_username");
        if (taxiiUsername is not null) options.Taxii.Username = taxiiUsername;

        var taxiiPassword = FirstNonEmpty(getEnv, "taxii_password");
        if (taxiiPassword is not null)
        {
            CheckUnresolvedKeyVaultRef("taxii_password", taxiiPassword);
            options.Taxii.Password = taxiiPassword;
        }

        var taxiiBearerToken = FirstNonEmpty(getEnv, "taxii_bearer_token", "taxii_token");
        if (taxiiBearerToken is not null)
        {
            CheckUnresolvedKeyVaultRef("taxii_bearer_token", taxiiBearerToken);
            options.Taxii.BearerToken = taxiiBearerToken;
        }

        var taxiiApiKey = FirstNonEmpty(getEnv, "taxii_api_key");
        if (taxiiApiKey is not null)
        {
            CheckUnresolvedKeyVaultRef("taxii_api_key", taxiiApiKey);
            options.Taxii.ApiKey = taxiiApiKey;
        }

        var taxiiApiKeyHeader = FirstNonEmpty(getEnv, "taxii_api_key_header");
        if (taxiiApiKeyHeader is not null) options.Taxii.ApiKeyHeader = taxiiApiKeyHeader;

        var taxiiAddedAfter = FirstNonEmpty(getEnv, "taxii_added_after");
        if (taxiiAddedAfter is not null) options.Taxii.AddedAfter = taxiiAddedAfter;

        var taxiiVerifyCert = FirstNonEmpty(getEnv, "taxii_verify_cert");
        if (taxiiVerifyCert is not null && TryParseBool(taxiiVerifyCert, out var taxiiVerifyCertVal))
        {
            options.Taxii.VerifyCert = taxiiVerifyCertVal;
        }

        var taxiiLimit = FirstNonEmpty(getEnv, "taxii_limit", "taxii_page_limit");
        if (taxiiLimit is not null && int.TryParse(taxiiLimit, NumberStyles.Integer, CultureInfo.InvariantCulture, out var taxiiLimitVal))
        {
            options.Taxii.PageLimit = taxiiLimitVal;
        }

        var taxiiSourceSystem = FirstNonEmpty(getEnv, "taxii_source_system");
        if (taxiiSourceSystem is not null) options.Taxii.SourceSystem = taxiiSourceSystem;
    }

    private static List<string> ParseStringList(string raw)
    {
        var trimmed = raw.Trim();
        if (trimmed.StartsWith('['))
        {
            try
            {
                var parsed = JsonSerializer.Deserialize<List<string>>(trimmed, JsonOptions);
                if (parsed is not null)
                {
                    return parsed.Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim()).ToList();
                }
            }
            catch (JsonException)
            {
                // Fall back to delimiter split
            }
        }

        return trimmed
            .Split([',', ';'], StringSplitOptions.RemoveEmptyEntries)
            .Select(s => s.Trim())
            .Where(s => s.Length > 0)
            .ToList();
    }

    private static void CheckUnresolvedKeyVaultRef(string name, string value)
    {
        if (value.TrimStart().StartsWith("@Microsoft.KeyVault", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"Key Vault reference for '{name}' was not resolved. Check the Function App managed identity and Key Vault access policy / RBAC role.");
        }
    }

    private static bool TryParseBool(string value, out bool result)
    {
        var trimmed = value.Trim();
        if (bool.TryParse(trimmed, out result))
        {
            return true;
        }

        if (trimmed == "1")
        {
            result = true;
            return true;
        }

        if (trimmed == "0")
        {
            result = false;
            return true;
        }

        return false;
    }

    public static string ObfuscateSecret(string? secret)
    {
        if (string.IsNullOrEmpty(secret))
        {
            return "(empty)";
        }

        if (secret.Length <= 4)
        {
            return new string('*', secret.Length);
        }

        return $"****{secret[^4..]}";
    }
}
