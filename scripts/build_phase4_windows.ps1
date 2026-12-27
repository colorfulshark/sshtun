<#
.SYNOPSIS
    Build Phase 4 Windows native WinUI 3 (C# NativeAOT) app, companion Rust `sshtun.exe`,
    exported IPC JSON Schema, and WiX v4 `.msi` installer.
#>
[CmdletBinding()]
param(
    [ValidateSet("x64", "arm64")]
    [string]$Arch = "x64",

    [string]$Version = "0.1.0",

    [switch]$DisableNativeAot
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$DistDir = Join-Path $RepoRoot "dist"
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

# Ensure toolchains are discoverable even in freshly provisioned terminals
$NasmDir = Get-ChildItem "$env:LOCALAPPDATA\bin\NASM", "C:\Program Files\NASM", "C:\Program Files (x86)\NASM" -Filter nasm.exe -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty DirectoryName
$ExtraPaths = @(
    "$env:USERPROFILE\.cargo\bin",
    "$env:USERPROFILE\.dotnet\tools",
    "C:\Program Files\dotnet",
    $NasmDir
) | Where-Object { $_ -and (Test-Path $_) }
$env:PATH = (($ExtraPaths -join ";") + ";" + $env:PATH)

$RustTarget = if ($Arch -eq "arm64") { "aarch64-pc-windows-msvc" } else { "x86_64-pc-windows-msvc" }
$DotnetRid = if ($Arch -eq "arm64") { "win-arm64" } else { "win-x64" }
$DotnetPlatform = if ($Arch -eq "arm64") { "ARM64" } else { "x64" }
$WixArch = if ($Arch -eq "arm64") { "arm64" } else { "x64" }

Write-Host "==> [1/4] Building Rust sshtun.exe ($RustTarget, release)..." -ForegroundColor Cyan
Push-Location $RepoRoot
try {
    cargo build --release -p sshtun-cli --target $RustTarget
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }

    $RustBin = Join-Path $RepoRoot "target\$RustTarget\release\sshtun.exe"
    if (-not (Test-Path $RustBin)) { throw "Expected Rust binary not found at $RustBin" }

    Write-Host "==> [2/4] Exporting unified IPC JSON Schema..." -ForegroundColor Cyan
    $SchemaOut = Join-Path $RepoRoot "apps\windows\Schema\ipc-schema.json"
    if ($Arch -eq "x64") {
        & $RustBin schema --out $SchemaOut
        if ($LASTEXITCODE -ne 0) { throw "sshtun schema export failed" }
    }

    Write-Host "==> [3/4] Publishing WinUI 3 desktop app ($DotnetRid, NativeAOT=$(-not $DisableNativeAot))..." -ForegroundColor Cyan
    $PublishDir = Join-Path $DistDir "stage-windows-$Arch"
    if (Test-Path $PublishDir) { Remove-Item -Recurse -Force $PublishDir }
    New-Item -ItemType Directory -Force -Path $PublishDir | Out-Null

    $AotFlag = if ($DisableNativeAot) { "false" } else { "true" }
    dotnet publish (Join-Path $RepoRoot "apps\windows\SSHTun.App\SSHTun.App.csproj") `
        -c Release `
        -r $DotnetRid `
        -p:Platform=$DotnetPlatform `
        -p:PublishAot=$AotFlag `
        -p:SelfContained=true `
        -p:WindowsAppSDKSelfContained=true `
        -o $PublishDir
    if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed with exit code $LASTEXITCODE" }

    Copy-Item -Force $RustBin (Join-Path $PublishDir "sshtun.exe")
    # Remove debug PDB symbols from installer staging directory to keep MSI lean.
    Get-ChildItem -Path $PublishDir -Filter "*.pdb" -Recurse -ErrorAction SilentlyContinue | Remove-Item -Force

    Write-Host "==> [4/4] Building WiX v4 MSI installer..." -ForegroundColor Cyan
    $MsiOut = Join-Path $DistDir "sshtun-$Version-windows-$Arch.msi"
    $WxsFile = Join-Path $RepoRoot "packaging\windows\SSHTun.wxs"
    $IconPath = Join-Path $RepoRoot "apps\windows\SSHTun.App\Assets\sshtun.ico"

    wix build $WxsFile `
        -arch $WixArch `
        -d "ProductVersion=$Version" `
        -d "PublishDir=$PublishDir" `
        -d "IconPath=$IconPath" `
        -o $MsiOut
    if ($LASTEXITCODE -ne 0) { throw "wix build failed with exit code $LASTEXITCODE" }

    $MsiInfo = Get-Item $MsiOut
    Write-Host "Build succeeded: $($MsiInfo.FullName) ($([Math]::Round($MsiInfo.Length / 1MB, 2)) MiB)" -ForegroundColor Green
}
finally {
    Pop-Location
}
