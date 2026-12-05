# MISP2Sentinel Azure Function (.NET 10 Isolated Worker)

This project runs MISP2Sentinel on a timer schedule inside Azure Functions using the **.NET 10 Isolated Worker** model (`FUNCTIONS_WORKER_RUNTIME=dotnet-isolated`). It shares `Misp2Sentinel.Core` with the standalone CLI, so every feature — including STIX 2.1 conversion, multi-tenant uploads, MISP Decay Model confidence/filtering, `to_ids` deletion, and outdated indicator cleanup — is available identically in all hosts.

## Prerequisites

- An Azure subscription with one or more Microsoft Sentinel workspaces
- An Azure App registration granted **Microsoft Sentinel Contributor** on each target workspace
- A MISP instance and read-only MISP API key
- An Azure Function App configured for **.NET 10 (Isolated Worker)** on Linux or Windows

## Local Development

```bash
cp src/Misp2Sentinel.AzureFunction/local.settings.example.json src/Misp2Sentinel.AzureFunction/local.settings.json
# Fill in MISP and Sentinel settings in local.settings.json

cd src/Misp2Sentinel.AzureFunction
func start
```

> Note: When deployed with `WEBSITE_RUN_FROM_PACKAGE=1`, `wwwroot` is read-only. Relative debug output files (`parsed_indicators.txt`, `sentinel_response.txt`) are automatically redirected into the writable temp directory (`Path.GetTempPath()`).

## Environment Variables

Configure these under **Settings > Environment variables** in your Function App (or in `local.settings.json` for local development — see [`local.settings.example.json`](./local.settings.example.json)):

| Variable | Required | Description |
|----------|----------|-------------|
| `FUNCTIONS_WORKER_RUNTIME` | Yes | Must be `dotnet-isolated`. |
| `timerTriggerSchedule` | Yes | 6-field NCRONTAB expression, e.g. `0 0 */2 * * *` (every 2 hours). |
| `mispurl` | Yes | Full URL of your MISP instance (e.g. `https://misp.example.com`). |
| `mispkey` | Yes* | MISP API key or `@Microsoft.KeyVault(SecretUri=...)` reference (*optional if `key_vault_name` is set). |
| `tenants` | Yes* | JSON array of target workspaces (or Key Vault reference). If omitted, falls back to single-tenant `tenant_id`, `client_id`, `client_secret`, `workspace_id`. |
| `misp_event_filters` | No | JSON object passed to MISP `/events/restSearch`. Defaults to `{"published": 1, "enforceWarninglist": true, "includeEventTags": true, "publish_timestamp": "14d"}`. |
| `local_mode` | No | Set to `true` to skip TLS certificate validation when calling MISP. Defaults to `false`. |
| `key_vault_name` | No | Optional Azure Key Vault name to fetch `MISP-Key` and `ClientSecret` via `DefaultAzureCredential`. |
| `sourcesystem` | No | Source system written to Sentinel indicators. Defaults to `MISP`. |
| `dry_run` | No | Set to `true` to log actions without modifying Sentinel. Defaults to `false`. |
| `enable_verify_toids_change` | No | Set to `true` to delete Sentinel indicators whose MISP attribute was flipped to `to_ids=False`. |
| `timeframe_toids_change` | No | Lookback window for `to_ids` verification (e.g. `1d`, `12h`). Defaults to `1d`. |
| `enable_delete_outdated_indicators` | No | Set to `true` to delete expired Sentinel indicators (`validUntil <= now`). |
| `subscription_id` | Cleanup | Azure subscription ID (required for cleanup or `ms_check_if_exist_in_sentinel`). |
| `resource_group_name` | Cleanup | Resource group containing the Sentinel workspace. |
| `workspace_name` | Cleanup | Sentinel workspace name (not the GUID). |
| `ms_delete_api_version` | No | Sentinel management API version for query/delete. Defaults to `2025-09-01`. |
| `misp_decaying_model` | No | MISP decaying model ID (default `1`). |
| `misp_decaying_score_as_confidence` | No | Set to `true` to use MISP decay score as indicator confidence. |
| `misp_decaying_score_threshold` | No | Optional numeric threshold; indicators with decay score `<= threshold` are skipped. |

### Multi-tenant `tenants` secret format

```json
[
  {
    "tenantId": "<TENANT_ID>",
    "id": "<APP_CLIENT_ID>",
    "secret": "<APP_CLIENT_SECRET>",
    "workspaceId": "<WORKSPACE_GUID>",
    "subscriptionId": "<OPTIONAL_SUBSCRIPTION_ID>",
    "resourceGroupName": "<OPTIONAL_RESOURCE_GROUP>",
    "workspaceName": "<OPTIONAL_WORKSPACE_NAME>"
  }
]
```

## Build & Deploy

### Azure Functions Core Tools

```bash
dotnet publish src/Misp2Sentinel.AzureFunction/Misp2Sentinel.AzureFunction.csproj -c Release -o ./dist/azurefunction
cd dist/azurefunction
func azure functionapp publish <your-function-app-name>
```

### Azure CLI (Zip Deploy)

```bash
./scripts/publish.sh
az functionapp deployment source config-zip \
  --resource-group <resource-group> \
  --name <your-function-app-name> \
  --src ./dist/misp2sentinel-azurefunction.zip
```

### Azure DevOps Pipelines

Use the root [`azure-pipelines.yml`](../../azure-pipelines.yml) with `deployAzureFunction: true`, `azureSubscription`, and `functionAppName` to build, test, package, and deploy directly via `AzureFunctionApp@2` (`runFromPackage`).
