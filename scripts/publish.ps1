<#
.SYNOPSIS
    Builds standalone single-file misp2sentinel binaries and the Azure Function deployment zip.
.EXAMPLE
    .\scripts\publish.ps1
    .\scripts\publish.ps1 -Target all
    .\scripts\publish.ps1 -Target linux-x64
#>
param(
    [string]$Target = "win-x64"
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent $PSScriptRoot
$OutDir = Join-Path $RootDir "dist"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

function Publish-Cli([string]$Rid) {
    Write-Host "==> Publishing standalone CLI binary ($Rid)..."
    dotnet publish (Join-Path $RootDir "src/Misp2Sentinel.Cli/Misp2Sentinel.Cli.csproj") `
        -c Release `
        -r $Rid `
        -o (Join-Path $OutDir "cli-$Rid")
}

if ($Target -eq "all") {
    foreach ($rid in @("linux-x64", "linux-arm64", "win-x64", "osx-arm64")) {
        Publish-Cli $rid
    }
} else {
    Publish-Cli $Target
}

Write-Host "==> Publishing Azure Function (.NET 10 Isolated Worker)..."
$FuncDir = Join-Path $OutDir "azurefunction"
dotnet publish (Join-Path $RootDir "src/Misp2Sentinel.AzureFunction/Misp2Sentinel.AzureFunction.csproj") `
    -c Release `
    -o $FuncDir

$ZipPath = Join-Path $OutDir "misp2sentinel-azurefunction.zip"
if (Test-Path $ZipPath) { Remove-Item $ZipPath -Force }
Compress-Archive -Path (Join-Path $FuncDir "*") -DestinationPath $ZipPath

Write-Host "==> Done. Artifacts written to $OutDir"
