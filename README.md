# misp2sentinel-cs

A complete **C# / .NET 10** rewrite of [cudeso/misp2sentinel](https://github.com/cudeso/misp2sentinel) for synchronising threat intelligence indicators from [MISP](https://www.misp-project.org/) to [Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/) via the **STIX 2.1 Objects Upload API** (`api.ti.sentinel.azure.com`) and the **Sentinel Threat Intelligence Management API** (`management.azure.com`).

## Architecture

Unlike the original Python repository where the standalone script and Azure Function maintained separate copies of the core code, `misp2sentinel-cs` consolidates all logic into a shared library:

| Project | Purpose |
|---------|---------|
| [`src/Misp2Sentinel.Core`](src/Misp2Sentinel.Core) | Shared library: MISP REST client, Entra OAuth2 token provider with caching, Sentinel STIX upload/query/delete/revoke client, STIX 2.1 pattern converter & validator, MISP event/object flattener, Decay Model support, Key Vault secret resolution, and multi-tenant runner. |
| [`src/Misp2Sentinel.Cli`](src/Misp2Sentinel.Cli) | Cross-platform standalone CLI replacing `script.py`, `check-config.py`, and `delete-from-azure.py`. |
| [`src/Misp2Sentinel.AzureFunction`](src/Misp2Sentinel.AzureFunction) | Timer-triggered Azure Function on **.NET 10 Isolated Worker** with full multi-tenant and Key Vault support. |
| [`tests/Misp2Sentinel.Tests`](tests/Misp2Sentinel.Tests) | xUnit test suite covering pattern conversion, STIX validation, tag/TLP/kill-chain/confidence precedence, rate-limit retries, cleanup flows, CLI parsing, and configuration loading. |

## Feature Parity & Improvements

- **Full STIX 2.1 Upload API support** (`api.ti.sentinel.azure.com` with `stixobjects`, plus legacy `sentinelus.azure-api.net` toggle)
- **Native MISP REST client** (`/events/restSearch`, `/attributes/restSearch`) with flexible deserialization for MISP's dynamic field types and optional TLS verification bypass
- **All CLI & utility workflows unified**:
  - `sync` (`script.py`) with `--uuid`, `--verify-recent-toids-change`, `--delete-outdated-indicators`, `--dry-run`, and `--verbose`
  - `check-config` (`check-config.py`) to test MISP + Microsoft Entra connectivity
  - `revoke` (`delete-from-azure.py`) to revoke the latest indicators via STIX `revoked: true`
- **MISP Decay Model integration** in both CLI and Azure Function (decay score as confidence with precedence `decay score > misp-confidence tag > default_confidence`, plus threshold filtering)
- **Indicator lifecycle cleanup**: delete indicators flipped to `to_ids=False` in MISP and delete expired indicators (`validUntil <= now`) with `429` backoff and `404` idempotency
- **Multi-tenant & Azure Key Vault support** via `DefaultAzureCredential` + `Azure.Security.KeyVault.Secrets` or Function App `@Microsoft.KeyVault(...)` references
- **Hardened over upstream**:
  - Retries the *same* batch on HTTP `429` instead of slicing past unuploaded indicators
  - Case-insensitive TLP & taxonomy lookups (`TLP:RED` no longer throws)
  - Properly masks secrets in logs (`****abcd`) instead of exposing the secret prefix
  - `O(1)` `HashSet` indicator deduplication and strict IPv4/IPv6 validation

## Quick Start (CLI)

### Prerequisites

- [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)
- A MISP instance with a read-only API key
- A Microsoft Entra App Registration with **Microsoft Sentinel Contributor** on the target workspace

### Build & Run

```bash
git clone https://github.com/jusso-dev/misp2sentinel-cs.git
cd misp2sentinel-cs

cp appsettings.example.json appsettings.json
# Edit appsettings.json with your MISP and Azure Sentinel settings

# Verify MISP + Azure connectivity
dotnet run --project src/Misp2Sentinel.Cli -- check-config

# Dry-run sync
dotnet run --project src/Misp2Sentinel.Cli -- sync --dry-run --verbose

# Full sync
dotnet run --project src/Misp2Sentinel.Cli -- sync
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
  -v, --verbose                    Enable debug-level logging
  --version                        Show version information
  -h, --help                       Show this help message
```

You can also omit `sync` and pass flags directly, matching `script.py`:

```bash
misp2sentinel --uuid 11111111-1111-4111-8111-111111111111 --verify-recent-toids-change --delete-outdated-indicators
```

### Configuration

Configuration is layered in this order (later sources override earlier ones):

1. JSON file (`appsettings.json` or `--config <path>`) — see [`appsettings.example.json`](appsettings.example.json)
2. Standard .NET hierarchical environment variables (`Microsoft__Tenant`, `Misp__Domain`, `Integration__DaysToExpire`, etc.)
3. Flat upstream-compatible environment variables (`mispurl`, `mispkey`, `local_mode`, `tenant_id`, `client_id`, `client_secret`, `workspace_id`, `tenants`, `misp_event_filters`, `enable_verify_toids_change`, `enable_delete_outdated_indicators`, `dry_run`, `key_vault_name`, etc.)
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

## Azure Function

See [`src/Misp2Sentinel.AzureFunction/README.md`](src/Misp2Sentinel.AzureFunction/README.md) for deployment, Key Vault references, and multi-tenant configuration.

## Docker

```bash
docker build -t misp2sentinel-cs .

docker run --rm \
  -v $(pwd)/appsettings.json:/app/appsettings.json:ro \
  misp2sentinel-cs sync --dry-run
```

## Development & Tests

```bash
dotnet test Misp2Sentinel.slnx
```

## Credits & License

Rewritten in C# / .NET 10 from [cudeso/misp2sentinel](https://github.com/cudeso/misp2sentinel) (originally created by Koen Van Impe, with Azure Function contributions by zolderik). Licensed under the [MIT License](LICENSE).
