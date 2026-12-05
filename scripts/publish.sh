#!/usr/bin/env bash
set -euo pipefail

# Build standalone single-file CLI binaries and the Azure Function deployment zip.
# Usage:
#   ./scripts/publish.sh                  # Builds current host RID + Azure Function zip
#   ./scripts/publish.sh all              # Builds linux-x64, linux-arm64, win-x64, osx-arm64 + Azure Function zip
#   ./scripts/publish.sh linux-x64        # Builds specific RID + Azure Function zip

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/dist"
TARGET="${1:-host}"

mkdir -p "${OUT_DIR}"

publish_cli() {
  local rid="$1"
  echo "==> Publishing standalone CLI binary (${rid})..."
  dotnet publish "${ROOT_DIR}/src/Misp2Sentinel.Cli/Misp2Sentinel.Cli.csproj" \
    -c Release \
    -r "${rid}" \
    -o "${OUT_DIR}/cli-${rid}"
}

publish_function() {
  echo "==> Publishing Azure Function (.NET 10 Isolated Worker)..."
  dotnet publish "${ROOT_DIR}/src/Misp2Sentinel.AzureFunction/Misp2Sentinel.AzureFunction.csproj" \
    -c Release \
    -o "${OUT_DIR}/azurefunction"

  (cd "${OUT_DIR}/azurefunction" && zip -qr "${OUT_DIR}/misp2sentinel-azurefunction.zip" .)
  echo "==> Azure Function zip ready at ${OUT_DIR}/misp2sentinel-azurefunction.zip"
}

if [[ "${TARGET}" == "all" ]]; then
  for rid in linux-x64 linux-arm64 win-x64 osx-arm64; do
    publish_cli "${rid}"
  done
elif [[ "${TARGET}" == "host" ]]; then
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64)   HOST_RID="linux-x64" ;;
    Linux-aarch64)  HOST_RID="linux-arm64" ;;
    Darwin-arm64)   HOST_RID="osx-arm64" ;;
    Darwin-x86_64)  HOST_RID="osx-x64" ;;
    *)              echo "Unsupported host platform; pass an explicit RID (e.g. linux-x64)."; exit 1 ;;
  esac
  publish_cli "${HOST_RID}"
else
  publish_cli "${TARGET}"
fi

publish_function
echo "==> Done. Artifacts written to ${OUT_DIR}"
