# misp2sentinel-cs

A complete **C# / .NET 10** rewrite of [cudeso/misp2sentinel](https://github.com/cudeso/misp2sentinel) for synchronising threat intelligence indicators from [MISP](https://www.misp-project.org/) to [Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/) via the **STIX 2.1 Objects Upload API** (`api.ti.sentinel.azure.com`) and the **Sentinel Threat Intelligence Management API** (`management.azure.com`).

Designed to run cleanly across **three first-class deployment targets**:

1. **Standalone single-file binary** (`linux-x64`, `linux-arm64`, `win-x64`, `osx-arm64` — zero .NET runtime required)
2. **Azure Function** (`.NET 10 Isolated Worker`, timer-triggered, multi-tenant + Key Vault)
3. **Azure DevOps Pipelines** (scheduled sync pipeline with native `##vso` logging & output variables, plus full CI/CD + Function deployment pipeline)

## Architecture

Unlike the original Python repository where the standalone script and Azure Function maintained separate copies of the core code, `misp2sentinel-cs` consolidates all logic into a shared library:

| Project / File | Purpose |
|----------------|---------|
| [`src/Misp2Sentinel.Core`](src/Misp2Sentinel.Core) | Shared library: MISP REST client, Entra OAuth2 token provider with caching, Sentinel STIX upload/query/delete/revoke client, STIX 2.1 pattern converter & validator, MISP event/object flattener, Decay Model support, Key Vault secret resolution, Azure DevOps logger, and multi-tenant runner. |
| [`src/Misp2Sentinel.Cli`](src/Misp2Sentinel.Cli) | Cross-platform standalone CLI (publishes to a single self-contained binary) replacing `script.py`, `check-config.py`, and `delete-from-azure.py`. |
| [`src/Misp2Sentinel.AzureFunction`](src/Misp2Sentinel.AzureFunction) | Timer-triggered Azure Function on **.NET 10 Isolated Worker** with full multi-tenant, Key Vault, and `WEBSITE_RUN_FROM_PACKAGE=1` read-only package support. |
| [`azure-pipelines.yml`](azure-pipelines.yml) | Azure DevOps CI/CD pipeline: builds, runs tests (`PublishTestResults@2`), packages standalone binaries + Azure Function zip, and optionally deploys via `AzureFunctionApp@2`. |
| [`pipelines/azure-pipelines-sync.yml`](pipelines/azure-pipelines-sync.yml) | Scheduled Azure DevOps Pipeline for running MISP-to-Sentinel sync directly on Microsoft-hosted or self-hosted ADO agents. |
| [`tests/Misp2Sentinel.Tests`](tests/Misp2Sentinel.Tests) | xUnit test suite covering pattern conversion, STIX validation, tag/TLP/kill-chain/confidence precedence, rate-limit retries, cleanup flows, CLI parsing, ADO logging, and configuration loading. |

## Feature Parity & Improvements

- **Full STIX 2.1 Upload API support** (`api.ti.sentinel.azure.com` with `stixobjects`, plus legacy `sentinelus.azure-api.net` toggle)
- **Native MISP REST client** (`/events/restSearch`, `/attributes/restSearch`) with flexible deserialization for MISP's dynamic field types and optional TLS verification bypass
- **All CLI & utility workflows unified**:
  - `sync` (`script.py`) with `--uuid`, `--verify-recent-toids-change`, `--delete-outdated-indicators`, `--dry-run`, `--no-log-file`, `--ado-logging`, and `--verbose`
  - `check-config` (`check-config.py`) to test MISP + Microsoft Entra connectivity
  - `revoke` (`delete-from-azure.py`) to revoke the latest indicators via STIX `revoked: true`
- **MISP Decay Model integration** in all hosts (decay score as confidence with precedence `decay score > misp-confidence tag > default_confidence`, plus threshold filtering)
- **Indicator lifecycle cleanup**: delete indicators flipped to `to_ids=False` in MISP and delete expired indicators (`validUntil <= now`) with `429` backoff and `404` idempotency
- **Multi-tenant & Azure Key Vault support** via `DefaultAzureCredential` + `Azure.Security.KeyVault.Secrets` or Function App `@Microsoft.KeyVault(...)` references
- **Hardened over upstream**:
  - Retries the *same* batch on HTTP `429` instead of slicing past unuploaded indicators
  - Case-insensitive TLP & taxonomy lookups (`TLP:RED` no longer throws)
  - Properly masks secrets in logs (`****abcd`) instead of exposing the secret prefix
  - `O(1)` `HashSet` indicator deduplication and strict IPv4/IPv6 validation

---

## 1. Standalone Single-File Binary

Publish a self-contained single-file executable that runs with **no .NET runtime installed** on the target machine:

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

Or build all targets plus the Azure Function zip in one command:

```bash
./scripts/publish.sh all          # Linux / macOS
.\scripts\publish.ps1 -Target all # Windows PowerShell
```

Tagging a release (`git tag v1.0.0 && git push --tags`) also triggers [`.github/workflows/release.yml`](.github/workflows/release.yml), which builds and publishes all standalone binaries, the Azure Function zip, and `SHA256SUMS.txt` to GitHub Releases.

### Running the Binary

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

# Revoke the latest 10 MISP indicators in Sentinel
./misp2sentinel revoke --max-indicators 10
```

Cron example (the binary automatically looks for `appsettings.json` in the working directory first, then next to the executable):

```cron
0 */2 * * * /opt/misp2sentinel/misp2sentinel sync --verify-recent-toids-change --delete-outdated-indicators
```

### CLI Reference

```text
misp2sentinel [command] [options]

COMMANDS:
  sync            Fetch MISP events, convert attributes to STIX 2.1, and upload to Sentinel (default)
  check-config    Verify connectivity and authentication against both MISP and Microsoft Entra
  revoke          Query the latest MISP indicators in Sentinel and revoke them via the STIX Objects API

OPTIONS:
  -c, --config <path>              Path to JSON configuration file (default: ./appsettings.json if present)
  --uuid <event-uuid>              Process a single MISP event by UUID (sync)
  --verify-recent-toids-change     Find MISP attributes flipped to to_ids=False and delete from Sentinel (sync)
  --delete-outdated-indicators     Delete expired Sentinel indicators whose validUntil is in the past (sync)
  --max-indicators <n>             Maximum indicators to revoke (revoke, default: 10)
  --dry-run                        Process indicators / cleanup without modifying Sentinel
  --no-log-file                    Disable file logging (stdout only; useful for CI/CD and containers)
  --ado-logging                    Emit Azure DevOps Pipelines logging commands (auto-enabled on TF_BUILD=True)
  -v, --verbose                    Enable debug-level logging
  --version                        Show version information
  -h, --help                       Show this help message
```

---

## 2. Azure DevOps Pipelines

Two ready-to-use Azure DevOps Pipelines are included:

### A. Scheduled Sync Pipeline ([`pipelines/azure-pipelines-sync.yml`](pipelines/azure-pipelines-sync.yml))

Run MISP-to-Sentinel sync directly inside Azure DevOps — ideal for **self-hosted agents** with private network access to an internal MISP instance, or Microsoft-hosted agents without managing a separate VM or Function App.

1. Create an Azure DevOps **Variable Group** (optionally linked to Azure Key Vault) containing `mispurl`, `mispkey`, `tenant_id`, `client_id`, `client_secret`, `workspace_id` (or `tenants` JSON for multi-tenant) plus optional cleanup variables (`subscription_id`, `resource_group_name`, `workspace_name`, `misp_event_filters`).
2. Create a new pipeline pointing to `pipelines/azure-pipelines-sync.yml`.
3. When running under Azure Pipelines (`TF_BUILD=True` or `--ado-logging`), `misp2sentinel` automatically:
   - Surfaces warnings and errors on the pipeline summary via `##vso[task.logissue]`
   - Exports pipeline output variables (`MISP2SENTINEL_INDICATORS_PUSHED`, `MISP2SENTINEL_INDICATORS_SKIPPED`, `MISP2SENTINEL_TOIDS_DELETED`, `MISP2SENTINEL_OUTDATED_DELETED`) for downstream notifications or gates

### B. CI/CD & Azure Function Deployment Pipeline ([`azure-pipelines.yml`](azure-pipelines.yml))

- **Build & Test**: restores, builds Release, runs xUnit tests, and publishes `.trx` results to the Azure DevOps Tests tab (`PublishTestResults@2`).
- **Package**: builds standalone single-file binaries (`linux-x64`, `linux-arm64`, `win-x64`, `osx-arm64`) and packages `misp2sentinel-azurefunction.zip`.
- **Deploy (optional)**: set `deployAzureFunction: true` along with `azureSubscription` and `functionAppName` to deploy the zip directly to Azure Functions (`runFromPackage`) via `AzureFunctionApp@2`.

---

## 3. Azure Function (.NET 10 Isolated Worker)

See [`src/Misp2Sentinel.AzureFunction/README.md`](src/Misp2Sentinel.AzureFunction/README.md) for full setup, Key Vault references, multi-tenant configuration, and environment variables.

Quick build & deploy:

```bash
dotnet publish src/Misp2Sentinel.AzureFunction/Misp2Sentinel.AzureFunction.csproj -c Release -o ./dist/azurefunction

# Deploy via Azure Functions Core Tools
cd dist/azurefunction
func azure functionapp publish <your-function-app-name>

# Or zip deploy via Azure CLI
zip -r ../misp2sentinel-azurefunction.zip .
az functionapp deployment source config-zip \
  --resource-group <rg> \
  --name <your-function-app-name> \
  --src ../misp2sentinel-azurefunction.zip
```

---

## Configuration

Configuration is layered in this order (later sources override earlier ones):

1. JSON file (`--config <path>`, `./appsettings.json`, or `<binary-dir>/appsettings.json`) — see [`appsettings.example.json`](appsettings.example.json)
2. Standard .NET hierarchical environment variables (`Microsoft__Tenant`, `Misp__Domain`, `Integration__DaysToExpire`, etc.)
3. Flat upstream-compatible environment variables (`mispurl`, `mispkey`, `local_mode`, `tenant_id`, `client_id`, `client_secret`, `workspace_id`, `tenants`, `misp_event_filters`, `enable_verify_toids_change`, `enable_delete_outdated_indicators`, `dry_run`, `key_vault_name`, `log_file`, etc.)
4. Azure Key Vault secrets (`MISP-Key`, `ClientSecret`) when `KeyVault:VaultName` or `key_vault_name` is set

### Supported Indicator Types & Tag Mappings

- **Native STIX patterns**: `filename`, file hashes (`md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512`, `sha3-224`, `sha3-256`, `sha3-384`, `sha3-512`, `ssdeep` -> `SSDEEPWHIRLPOOL`), `ja3-fingerprint-md5`, `url`, `domain`, `hostname`, `ip-src`, `ip-dst` (IPv4 & IPv6), plus composite pipe attributes (e.g. `filename|sha256`, `domain|ip`, `ip-dst|port`) when `Misp:RemovePipeFromAttribute` is enabled.
- **Custom attributes**: Configurable via `Integration:CustomAttributes` (defaults to `["iban"]`) and emitted as freetext indicators.
- **Taxonomies**:
  - `tlp:*` -> STIX `object_marking_refs` (attribute overrides event; default `tlp:clear`)
  - `sentinel-threattype:*` -> STIX `indicator_types` (attribute overrides event; default `WatchList`)
  - `kill-chain:*` -> Lockheed Martin Cyber Kill Chain `kill_chain_phases`
  - `misp:confidence-level="*"` -> STIX `confidence` (overridden by MISP Decay Model score when `Misp:DecayingScoreAsConfidence` is enabled)
  - `Integration:TagsIgnore` & `Integration:AllowedTaxonomies` control which tags appear in Sentinel labels (no source edits required)

## Docker

```bash
docker build -t misp2sentinel-cs .

docker run --rm \
  -v $(pwd)/appsettings.json:/app/appsettings.json:ro \
  misp2sentinel-cs sync --no-log-file --dry-run
```

## Development & Tests

```bash
dotnet test Misp2Sentinel.slnx
```

## Credits & License

Rewritten in C# / .NET 10 from [cudeso/misp2sentinel](https://github.com/cudeso/misp2sentinel) (originally created by Koen Van Impe, with Azure Function contributions by zolderik). Licensed under the [MIT License](LICENSE).
