# misp2sentinel-cs

[![CI](https://github.com/jusso-dev/misp2sentinel-cs/actions/workflows/ci.yml/badge.svg)](https://github.com/jusso-dev/misp2sentinel-cs/actions/workflows/ci.yml)
![.NET 10](https://img.shields.io/badge/.NET-10.0-512BD4)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)

A complete **C# / .NET 10** rewrite of [cudeso/misp2sentinel](https://github.com/cudeso/misp2sentinel) for synchronising threat intelligence indicators from [MISP](https://www.misp-project.org/) to [Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/) via the **STIX 2.1 Objects Upload API** (`api.ti.sentinel.azure.com`) and the **Sentinel Threat Intelligence Management API** (`management.azure.com`).

Run it however fits your environment — all three targets share the exact same core engine (`Misp2Sentinel.Core`):

1. **Standalone single-file binary** — self-contained executable for Linux (`x64`/`arm64`), Windows (`x64`), and macOS (`arm64`) with **zero .NET runtime required**
2. **Azure Function** — `.NET 10 Isolated Worker` timer-triggered function with multi-tenant, Azure Key Vault, and `WEBSITE_RUN_FROM_PACKAGE=1` support
3. **Azure DevOps Pipelines** — scheduled sync pipeline (Microsoft-hosted or self-hosted agents) with native `##vso` logging & output variables, plus full CI/CD + Azure Function deployment pipeline

---

## Table of Contents

- [Architecture](#architecture)
- [Feature Parity & Improvements](#feature-parity--improvements)
- [Prerequisites (Azure & MISP)](#prerequisites-azure--misp)
- [1. Running as a Standalone Binary](#1-running-as-a-standalone-binary)
- [2. Running in Azure DevOps Pipelines](#2-running-in-azure-devops-pipelines)
- [3. Running as an Azure Function](#3-running-as-an-azure-function)
- [Configuration & Environment Variables](#configuration--environment-variables)
- [Supported Indicator Types & Taxonomies](#supported-indicator-types--taxonomies)
- [Docker](#docker)
- [Network Access](#network-access)
- [Troubleshooting](#troubleshooting)
- [Development & Tests](#development--tests)
- [Credits & License](#credits--license)

---

## Architecture

Unlike the original Python repository where the standalone script and Azure Function maintained separate copies of the core code, `misp2sentinel-cs` consolidates all logic into a single shared library:

| Project / File | Purpose |
|----------------|---------|
| [`src/Misp2Sentinel.Core`](src/Misp2Sentinel.Core) | Shared library: MISP REST client, Entra OAuth2 token provider with caching, Sentinel STIX upload/query/delete/revoke client, STIX 2.1 pattern converter & validator, MISP event/object flattener, Decay Model support, Key Vault secret resolution, Azure DevOps logger, and multi-tenant runner. |
| [`src/Misp2Sentinel.Cli`](src/Misp2Sentinel.Cli) | Cross-platform standalone CLI (publishes to a single self-contained executable) replacing `script.py`, `check-config.py`, and `delete-from-azure.py`. |
| [`src/Misp2Sentinel.AzureFunction`](src/Misp2Sentinel.AzureFunction) | Timer-triggered Azure Function on **.NET 10 Isolated Worker** with full multi-tenant, Key Vault, and read-only package support. |
| [`azure-pipelines.yml`](azure-pipelines.yml) | Azure DevOps CI/CD pipeline: builds, tests (`PublishTestResults@2`), packages standalone binaries + Azure Function zip, and optionally deploys via `AzureFunctionApp@2`. |
| [`pipelines/azure-pipelines-sync.yml`](pipelines/azure-pipelines-sync.yml) | Scheduled Azure DevOps Pipeline for running MISP-to-Sentinel sync directly on Microsoft-hosted or self-hosted ADO agents. |
| [`scripts/publish.sh`](scripts/publish.sh) / [`scripts/publish.ps1`](scripts/publish.ps1) | One-command build scripts for all standalone binaries and the Azure Function deployment zip. |
| [`tests/Misp2Sentinel.Tests`](tests/Misp2Sentinel.Tests) | xUnit test suite covering pattern conversion, STIX validation, tag/TLP/kill-chain/confidence precedence, rate-limit retries, cleanup flows, CLI parsing, ADO logging, and configuration loading. |

## Feature Parity & Improvements

- **Full STIX 2.1 Upload API support** (`api.ti.sentinel.azure.com` with `stixobjects`, plus legacy `sentinelus.azure-api.net` toggle)
- **Native MISP REST client** (`/events/restSearch`, `/attributes/restSearch`) with flexible deserialization for MISP's dynamic field types and optional TLS verification bypass
- **All CLI & utility workflows unified**:
  - `sync` (`script.py`) with `--uuid`, `--verify-recent-toids-change`, `--delete-outdated-indicators`, `--dry-run`, `--no-log-file`, `--ado-logging`, and `--verbose` (also runs configured STIX/TAXII sources)
  - `ingest-stix` to ingest STIX 2.1/2.0 bundles, TAXII 2.x envelopes, NDJSON/JSONL logs, STIX/TAXII 1.x XML, directories, HTTP(S) feeds, or `stdin` (`-`) directly into Sentinel
  - `sync-taxii` to poll TAXII 2.1, 2.0, or 1.x servers (discovery, collections, cursor/`Content-Range`/`Poll_Fulfillment` pagination, Basic/Bearer/API-key auth) and upload to Sentinel
  - `check-config` (`check-config.py`) to test MISP, TAXII, and Microsoft Entra connectivity
  - `revoke` (`delete-from-azure.py`) to revoke the latest indicators via STIX `revoked: true`
- **MISP Decay Model integration** across all hosts (CLI, Azure Function, and Azure DevOps) with confidence priority `decay score > misp-confidence tag > default_confidence` and optional score threshold filtering
- **Indicator lifecycle cleanup**: delete indicators flipped to `to_ids=False` in MISP and delete expired indicators (`validUntil <= now`) with `429` backoff and `404` idempotency
- **Multi-tenant & Azure Key Vault support** via `DefaultAzureCredential` + `Azure.Security.KeyVault.Secrets` or Function App `@Microsoft.KeyVault(...)` references
- **Hardened over upstream**:
  - Retries the *same* batch on HTTP `429` instead of slicing past unuploaded indicators
  - Case-insensitive TLP & taxonomy lookups (`TLP:RED` no longer throws)
  - Properly masks secrets in logs (`****abcd`) instead of exposing the secret prefix
  - `O(1)` `HashSet` indicator deduplication and strict IPv4/IPv6 validation

---

## Prerequisites (Azure & MISP)

1. **Microsoft Entra App Registration**:
   - Create an App Registration in Microsoft Entra ID and generate a client secret.
   - Note the **Directory (tenant) ID**, **Application (client) ID**, and **Client secret**.
2. **Microsoft Sentinel Permissions**:
   - Assign the **Microsoft Sentinel Contributor** role to the App Registration on each target Log Analytics workspace (**Access control (IAM)**).
   - Note the **Workspace ID** (GUID). For cleanup (`--verify-recent-toids-change`, `--delete-outdated-indicators`, `revoke`) or duplicate checks (`CheckIfExistInSentinel`), also note the **Subscription ID**, **Resource Group name**, and **Workspace name**.
3. **MISP API Key**:
   - Create a **read-only** Auth Key in MISP (**Global Actions > My Profile > Auth Keys**).

---

## 1. Running as a Standalone Binary

### Option A: Download a Prebuilt Release Binary

Tagging a release (`git tag v1.0.0 && git push --tags`) publishes standalone archives for `linux-x64`, `linux-arm64`, `win-x64`, and `osx-arm64` (plus `misp2sentinel-azurefunction.zip` and `SHA256SUMS.txt`) via [`.github/workflows/release.yml`](.github/workflows/release.yml).

### Option B: Build a Single-File Binary Locally

Requires the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) on the build machine; the resulting binary needs **no .NET runtime** on the target host:

```bash
# Linux x64
dotnet publish src/Misp2Sentinel.Cli/Misp2Sentinel.Cli.csproj -c Release -r linux-x64 -o ./dist/cli-linux-x64

# Linux ARM64
dotnet publish src/Misp2Sentinel.Cli/Misp2Sentinel.Cli.csproj -c Release -r linux-arm64 -o ./dist/cli-linux-arm64

# Windows x64
dotnet publish src/Misp2Sentinel.Cli/Misp2Sentinel.Cli.csproj -c Release -r win-x64 -o ./dist/cli-win-x64

# macOS Apple Silicon
dotnet publish src/Misp2Sentinel.Cli/Misp2Sentinel.Cli.csproj -c Release -r osx-arm64 -o ./dist/cli-osx-arm64
```

Or build all 4 binaries + the Azure Function zip in one step:

```bash
./scripts/publish.sh all          # Linux / macOS
.\scripts\publish.ps1 -Target all # Windows PowerShell
```

### Usage & Scheduling

Copy [`appsettings.example.json`](appsettings.example.json) to `appsettings.json` next to the binary (or pass `--config /path/to/appsettings.json`):

```bash
# Test MISP and Microsoft Entra connectivity
./misp2sentinel check-config

# Dry-run sync
./misp2sentinel sync --dry-run --verbose

# Full sync with cleanup
./misp2sentinel sync --verify-recent-toids-change --delete-outdated-indicators

# Process a single MISP event UUID (same flag syntax as script.py)
./misp2sentinel --uuid 11111111-1111-4111-8111-111111111111

# Ingest STIX 2.1/2.0/1.x or TAXII format log files, directories, URLs, or stdin into Sentinel
./misp2sentinel ingest-stix --input ./threat-logs/ --recursive --source-system ExternalSTIX
cat taxii-envelope.jsonl | ./misp2sentinel ingest-stix --input - --source-system TaxiiLogs

# Poll a TAXII 2.1 / 2.0 / 1.1 server and push STIX objects to Sentinel
./misp2sentinel sync-taxii --taxii-url https://taxii.example.com/taxii2/ --added-after 24h --source-system TaxiiFeed

# Revoke the latest 10 MISP indicators in Sentinel
./misp2sentinel revoke --max-indicators 10
```

**Linux / macOS cron** (the binary checks `./appsettings.json` first, then `appsettings.json` next to the executable):

```cron
0 */2 * * * /opt/misp2sentinel/misp2sentinel sync --verify-recent-toids-change --delete-outdated-indicators
```

**Windows Task Scheduler / PowerShell**:

```powershell
C:\Tools\misp2sentinel\misp2sentinel.exe sync --config C:\Tools\misp2sentinel\appsettings.json --verify-recent-toids-change
```

### CLI Reference

```text
misp2sentinel [command] [options]

COMMANDS:
  sync            Synchronize configured sources (MISP, STIX, and/or TAXII) to Sentinel (default)
  ingest-stix     Ingest STIX 2.1/2.0/1.x or TAXII format logs (files, directories, URLs, stdin) into Sentinel
  sync-taxii      Poll a TAXII 2.1, 2.0, or 1.x server and upload STIX objects to Sentinel
  check-config    Verify connectivity and authentication against configured sources and Microsoft Entra
  revoke          Query the latest indicators in Sentinel and revoke them via the STIX Objects API

OPTIONS:
  -c, --config <path>              Path to JSON configuration file (default: ./appsettings.json if present)
  --uuid <event-uuid>              Process a single MISP event by UUID (sync)
  --verify-recent-toids-change     Find MISP attributes flipped to to_ids=False and delete from Sentinel (sync)
  --delete-outdated-indicators     Delete expired Sentinel indicators whose validUntil is in the past (sync)
  -i, --input <path|url|->         STIX/TAXII log file, directory, HTTP(S) URL, or '-' for stdin (repeatable)
  --recursive                      Recursively scan directories provided to --input
  --source-system <name>           Override the sourceSystem label written to Sentinel
  --indicators-only                Upload only STIX indicator objects (skip non-indicator SDOs/SROs)
  --no-convert-observables         Do not synthesize indicators from standalone STIX Cyber Observables
  --include-expired                Include STIX indicators whose valid_until is in the past
  --skip-revoked                   Skip STIX indicators with revoked=true
  --taxii-url <url>                TAXII 2.x discovery URL or TAXII 1.x poll service URL
  --taxii-api-root <url>           Direct TAXII 2.x API root URL
  --taxii-collection-url <url>     Direct TAXII 2.x collection objects URL
  --collection <id|alias|name>     TAXII collection ID, alias, or name to poll (repeatable)
  --taxii-version <2.1|2.0|1.1>    TAXII protocol version (default: 2.1)
  --added-after <iso|24h|7d>       Only fetch TAXII objects added after this ISO timestamp or window
  --max-indicators <n>             Maximum indicators to revoke (revoke, default: 10)
  --dry-run                        Process indicators / cleanup without modifying Sentinel
  --no-log-file                    Disable file logging (stdout only; useful for CI/CD and containers)
  --ado-logging                    Emit Azure DevOps Pipelines logging commands (auto-enabled on TF_BUILD=True)
  -v, --verbose                    Enable debug-level logging
  --version                        Show version information
  -h, --help                       Show this help message
```

---

## 2. Running in Azure DevOps Pipelines

Two ready-to-use Azure DevOps Pipelines are included in the repository:

### A. Scheduled Sync Pipeline ([`pipelines/azure-pipelines-sync.yml`](pipelines/azure-pipelines-sync.yml))

Runs MISP-to-Sentinel sync directly on a Microsoft-hosted or **self-hosted** Azure DevOps agent (ideal when your MISP server sits on an internal network reachable by a self-hosted agent and you do not want to manage a separate VM or Function App).

1. In Azure DevOps (**Pipelines > Library**), create a **Variable Group** (optionally linked to Azure Key Vault) with:
   - Required: `mispurl`, `mispkey` *(secret)*, `tenant_id`, `client_id`, `client_secret` *(secret)*, `workspace_id` — or `tenants` *(secret JSON array)* for multi-tenant
   - Optional: `misp_event_filters`, `local_mode`, `subscription_id`, `resource_group_name`, `workspace_name`, `sourcesystem`, `timeframe_toids_change`, `misp_decaying_model`, `misp_decaying_score_as_confidence`, `misp_decaying_score_threshold`, `ms_check_if_exist_in_sentinel`, `key_vault_name`
2. Create a pipeline pointing to `pipelines/azure-pipelines-sync.yml` and pass your Variable Group (and optional self-hosted `agentPool`) parameter.
3. Because `TF_BUILD=True` is set automatically in Azure Pipelines (or via `--ado-logging`), `misp2sentinel`:
   - Emits `##vso[task.logissue type=warning|error]` so warnings and failures appear on the pipeline run summary
   - Exports step output variables for downstream tasks/alerts:
     - `MISP2SENTINEL_INDICATORS_PUSHED`
     - `MISP2SENTINEL_INDICATORS_SKIPPED`
     - `MISP2SENTINEL_TOIDS_DELETED`
     - `MISP2SENTINEL_OUTDATED_DELETED`

### B. CI/CD & Azure Function Deployment Pipeline ([`azure-pipelines.yml`](azure-pipelines.yml))

- **Build & Test**: restores, builds Release, runs xUnit tests, and publishes `.trx` results to the Azure DevOps Tests tab (`PublishTestResults@2`).
- **Package**: builds standalone single-file binaries (`linux-x64`, `linux-arm64`, `win-x64`, `osx-arm64`) and packages `misp2sentinel-azurefunction.zip` as pipeline artifacts.
- **Deploy Azure Function (optional)**: run with `deployAzureFunction: true`, `azureSubscription`, and `functionAppName` to deploy the zip directly via `AzureFunctionApp@2` (`runFromPackage`).

---

## 3. Running as an Azure Function

See [`src/Misp2Sentinel.AzureFunction/README.md`](src/Misp2Sentinel.AzureFunction/README.md) for full setup, Key Vault references, multi-tenant configuration, and environment variables.

Quick build & deploy:

```bash
# Publish .NET 10 Isolated Worker output (generates host.json, functions.metadata, worker.config.json)
dotnet publish src/Misp2Sentinel.AzureFunction/Misp2Sentinel.AzureFunction.csproj -c Release -o ./dist/azurefunction

# Option 1: Deploy via Azure Functions Core Tools
cd dist/azurefunction
func azure functionapp publish <your-function-app-name>

# Option 2: Zip deploy via Azure CLI
zip -r ../misp2sentinel-azurefunction.zip .
az functionapp deployment source config-zip \
  --resource-group <rg> \
  --name <your-function-app-name> \
  --src ../misp2sentinel-azurefunction.zip

# Option 3: Deploy automatically via Azure DevOps (azure-pipelines.yml -> deployAzureFunction: true)
```

---

## Configuration & Environment Variables

Configuration is layered in this order (later sources override earlier ones):

1. **JSON file**: `--config <path>`, `./appsettings.json`, or `<binary-dir>/appsettings.json` — see [`appsettings.example.json`](appsettings.example.json)
2. **Hierarchical .NET environment variables**: `Microsoft__Tenant`, `Misp__Domain`, `Integration__DaysToExpire`, `Output__DryRun`, etc.
3. **Flat upstream-compatible environment variables** (works identically in CLI, Azure DevOps, Docker, and Azure Functions):

| Variable | Description | Default |
|----------|-------------|---------|
| `mispurl` / `misp_domain` | Full URL of your MISP instance | *(required)* |
| `mispkey` / `misp_key` | MISP API key (or `@Microsoft.KeyVault(...)` in Azure Functions) | *(required unless Key Vault)* |
| `local_mode` | Set `true` to disable TLS certificate verification for MISP | `false` |
| `misp_event_filters` | JSON object passed to MISP `/events/restSearch` | `{"published":1,"enforceWarninglist":true,"includeEventTags":true,"publish_timestamp":"14d"}` |
| `tenant_id`, `client_id`, `client_secret`, `workspace_id` | Single-tenant Sentinel credentials | *(required unless `tenants` set)* |
| `tenants` | Multi-tenant JSON array (`[{"tenantId","id","secret","workspaceId"}]`) | `[]` |
| `subscription_id`, `resource_group_name`, `workspace_name` | Sentinel ARM workspace identifiers (needed for cleanup, `revoke`, or `ms_check_if_exist_in_sentinel`) | *(empty)* |
| `key_vault_name` | Azure Key Vault name to load `MISP-Key` and `ClientSecret` via `DefaultAzureCredential` | *(empty)* |
| `sourcesystem` | `sourceSystem` label written to Sentinel indicators | `MISP` |
| `days_to_expire` / `days_to_expire_start` | Indicator TTL in days and anchor (`valid_from` or `current_date`) | `50` / `valid_from` (CLI), `current_date` (Function) |
| `misp_decaying_model` | MISP decaying model ID | `1` |
| `misp_decaying_score_as_confidence` | Use MISP decay score as STIX confidence (`0-100`) | `false` |
| `misp_decaying_score_threshold` | Exclude indicators whose decay score `<= threshold` | *(disabled)* |
| `enable_verify_toids_change` / `timeframe_toids_change` | Delete Sentinel indicators flipped to `to_ids=False` in MISP | `false` / `1d` |
| `enable_delete_outdated_indicators` | Delete expired Sentinel indicators (`validUntil <= now`) | `false` |
| `ms_check_if_exist_in_sentinel` | Query Sentinel before uploading each indicator (slower) | `false` |
| `ms_api_version` / `ms_delete_api_version` | Upload API version / ARM query+delete API version | `2024-02-01-preview` / `2025-09-01` |
| `dry_run` / `verbose_log` / `log_file` | Dry-run mode, debug logging, and log file path (set `log_file=""` or `--no-log-file` to disable) | `false` / `false` / `<temp>/misp2sentinel.log` |

4. **Azure Key Vault**: when `KeyVault:VaultName` or `key_vault_name` is set, secrets `MISP-Key` and `ClientSecret` are resolved via `DefaultAzureCredential`.

---

## Supported Indicator Types & Taxonomies

- **Native STIX patterns**: `filename`, file hashes (`md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512`, `sha3-224`, `sha3-256`, `sha3-384`, `sha3-512`, `ssdeep` -> `SSDEEPWHIRLPOOL`), `ja3-fingerprint-md5`, `url`, `domain`, `hostname`, `ip-src`, `ip-dst` (IPv4 & IPv6), plus composite pipe attributes (`filename|sha256`, `domain|ip`, `ip-dst|port`, etc.) when `Misp:RemovePipeFromAttribute` is enabled.
- **Custom attributes**: Configurable via `Integration:CustomAttributes` (defaults to `["iban"]`) and emitted as freetext indicators.
- **Taxonomies**:
  - `tlp:*` -> STIX `object_marking_refs` (attribute overrides event; default `tlp:clear`)
  - `sentinel-threattype:*` -> STIX `indicator_types` (attribute overrides event; default `WatchList`)
  - `kill-chain:*` -> Lockheed Martin Cyber Kill Chain `kill_chain_phases`
  - `misp:confidence-level="*"` -> STIX `confidence` (overridden by MISP Decay Model score when `Misp:DecayingScoreAsConfidence` is enabled)
  - `Integration:TagsIgnore` & `Integration:AllowedTaxonomies` control which tags appear in Sentinel labels (configurable in JSON — no source edits required)

---

## Docker

```bash
docker build -t misp2sentinel-cs .

docker run --rm \
  -v $(pwd)/appsettings.json:/app/appsettings.json:ro \
  misp2sentinel-cs sync --no-log-file --dry-run
```

---

## Network Access

| Host | Required | Purpose |
|------|----------|---------|
| Your MISP instance | Always | Fetching events, attributes, and decay scores via MISP REST API |
| `login.microsoftonline.com` | Always | Microsoft Entra OAuth2 `client_credentials` token acquisition |
| `api.ti.sentinel.azure.com` | Default (`NewUploadApi: true`) | Uploading STIX 2.1 indicator objects to Microsoft Sentinel |
| `sentinelus.azure-api.net` | Legacy (`NewUploadApi: false`) | Uploading indicators via the legacy Upload Indicators API |
| `management.azure.com` | Cleanup / `revoke` / `CheckIfExistInSentinel` | Querying and deleting Sentinel threat intelligence indicators |
| `<vault>.vault.azure.net` | Optional | Reading secrets from Azure Key Vault |

---

## Troubleshooting

- **Indicators not appearing in Sentinel**: verify the MISP event is published, attributes have `to_ids=True`, attribute types are supported, `valid_until` is in the future, and `misp_decaying_score_threshold` is not filtering them out. Run with `--dry-run --verbose` to inspect every skipped indicator.
- **`Key Vault reference for '...' was not resolved`**: confirm the Function App managed identity has the **Key Vault Secrets User** role on the Key Vault and that the reference URI is valid.
- **Read-only filesystem in Azure Functions (`WEBSITE_RUN_FROM_PACKAGE=1`)**: `Misp2SentinelFunction` automatically redirects relative debug output paths (`parsed_indicators.txt`, `sentinel_response.txt`) into the writable temp directory.

---

## Development & Tests

```bash
dotnet build Misp2Sentinel.slnx -c Release
dotnet test Misp2Sentinel.slnx -c Release
```

## Credits & License

Rewritten in C# / .NET 10 from [cudeso/misp2sentinel](https://github.com/cudeso/misp2sentinel) (originally created by Koen Van Impe, with Azure Function contributions by zolderik). Licensed under the [MIT License](LICENSE).
