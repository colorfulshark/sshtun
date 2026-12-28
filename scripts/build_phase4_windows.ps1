<#
.SYNOPSIS
    Build Phase 4/5 Windows native WinUI 3 (C# NativeAOT) app, companion Rust `sshtun.exe`,
    exported IPC JSON Schema, Authenticode signing, WiX v4 `.msi` installer, optional `.msix`,
    and standalone portable CLI `.zip`.
#>
[CmdletBinding()]
param(
    [ValidateSet("x64", "arm64")]
    [string]$Arch = "x64",

    [string]$Version = "0.1.0",

    [string]$DistDir = "",

    [string]$PfxPath = $env:WINDOWS_SIGN_PFX_PATH,

    [string]$PfxPassword = $env:WINDOWS_SIGN_PFX_PASSWORD,

    [string]$TimestampUrl = "http://timestamp.digicert.com",

    [switch]$RequireSigning,

    [switch]$BuildMsix,

    [switch]$DisableNativeAot
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
if ([string]::IsNullOrWhiteSpace($DistDir)) {
    $DistDir = Join-Path $RepoRoot "dist"
}
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

# Ensure toolchains and Windows SDK (signtool / makeappx) are discoverable
$NasmDir = Get-ChildItem "$env:LOCALAPPDATA\bin\NASM", "C:\Program Files\NASM", "C:\Program Files (x86)\NASM" -Filter nasm.exe -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty DirectoryName
$SdkBinRoot = "${env:ProgramFiles(x86)}\Windows Kits\10\bin"
$SdkToolDir = $null
if (Test-Path $SdkBinRoot) {
    $SdkToolDir = Get-ChildItem $SdkBinRoot -Filter signtool.exe -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.DirectoryName -match "\\x64$" -or $_.DirectoryName -match "\\arm64$" } |
        Sort-Object FullName -Descending |
        Select-Object -First 1 -ExpandProperty DirectoryName
}
$ExtraPaths = @(
    "$env:USERPROFILE\.cargo\bin",
    "$env:USERPROFILE\.dotnet\tools",
    "C:\Program Files\dotnet",
    $NasmDir,
    $SdkToolDir
) | Where-Object { $_ -and (Test-Path $_) }
$env:PATH = (($ExtraPaths -join ";") + ";" + $env:PATH)

# Support base64-encoded PFX secret from GitHub Actions
$TempPfx = $null
if ([string]::IsNullOrWhiteSpace($PfxPath) -and -not [string]::IsNullOrWhiteSpace($env:WINDOWS_SIGN_PFX_BASE64)) {
    $TempPfx = Join-Path ([System.IO.Path]::GetTempPath()) ("sshtun-sign-" + [Guid]::NewGuid().ToString("N") + ".pfx")
    [System.IO.File]::WriteAllBytes($TempPfx, [Convert]::FromBase64String($env:WINDOWS_SIGN_PFX_BASE64))
    $PfxPath = $TempPfx
}

$SigningEnabled = -not [string]::IsNullOrWhiteSpace($PfxPath)
if ($RequireSigning -and -not $SigningEnabled) {
    throw "RequireSigning is set, but neither -PfxPath nor WINDOWS_SIGN_PFX_BASE64 was provided."
}

function Invoke-AuthenticodeSign {
    param([Parameter(Mandatory = $true)][string]$FilePath)
    if (-not $SigningEnabled) { return }
    $signtool = Get-Command signtool.exe -ErrorAction Stop
    Write-Host "  Signing $FilePath with Authenticode (SHA-256 + RFC 3161 timestamp)..." -ForegroundColor DarkCyan
    $signArgs = @("sign", "/f", $PfxPath, "/fd", "SHA256", "/tr", $TimestampUrl, "/td", "SHA256")
    if (-not [string]::IsNullOrWhiteSpace($PfxPassword)) {
        $signArgs += @("/p", $PfxPassword)
    }
    $signArgs += $FilePath
    & $signtool.Source @signArgs
    if ($LASTEXITCODE -ne 0) { throw "signtool.exe failed on $FilePath with exit code $LASTEXITCODE" }
    $sig = Get-AuthenticodeSignature -FilePath $FilePath
    if ($sig.Status -eq "NotSigned" -or $sig.Status -eq "HashMismatch") {
        throw "Authenticode signature verification failed on ${FilePath}: $($sig.Status)"
    }
}

$RustTarget = if ($Arch -eq "arm64") { "aarch64-pc-windows-msvc" } else { "x86_64-pc-windows-msvc" }
$DotnetRid = if ($Arch -eq "arm64") { "win-arm64" } else { "win-x64" }
$DotnetPlatform = if ($Arch -eq "arm64") { "ARM64" } else { "x64" }
$WixArch = if ($Arch -eq "arm64") { "arm64" } else { "x64" }

Write-Host "==> [1/5] Building Rust sshtun.exe ($RustTarget, release)..." -ForegroundColor Cyan
Push-Location $RepoRoot
try {
    cargo build --release --locked -p sshtun-cli --target $RustTarget
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }

    $RustBin = Join-Path $RepoRoot "target\$RustTarget\release\sshtun.exe"
    if (-not (Test-Path $RustBin)) { throw "Expected Rust binary not found at $RustBin" }

    Write-Host "==> [2/5] Exporting unified IPC JSON Schema..." -ForegroundColor Cyan
    $SchemaOut = Join-Path $RepoRoot "apps\windows\Schema\ipc-schema.json"
    & $RustBin schema --out $SchemaOut
    if ($LASTEXITCODE -ne 0) { throw "sshtun schema export failed" }

    Write-Host "==> [3/5] Publishing WinUI 3 desktop app ($DotnetRid, NativeAOT=$(-not $DisableNativeAot))..." -ForegroundColor Cyan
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

    $StagedRustBin = Join-Path $PublishDir "sshtun.exe"
    $StagedAppExe = Join-Path $PublishDir "SSHTun.App.exe"
    Copy-Item -Force $RustBin $StagedRustBin
    # Remove debug PDB symbols from installer staging directory to keep MSI lean.
    Get-ChildItem -Path $PublishDir -Filter "*.pdb" -Recurse -ErrorAction SilentlyContinue | Remove-Item -Force

    if ($SigningEnabled) {
        Invoke-AuthenticodeSign -FilePath $StagedRustBin
        Invoke-AuthenticodeSign -FilePath $StagedAppExe
    }

    # Package standalone portable CLI archive
    $CliZipOut = Join-Path $DistDir "sshtun-$Version-windows-$Arch.zip"
    if (Test-Path $CliZipOut) { Remove-Item -Force $CliZipOut }
    Compress-Archive -Path $StagedRustBin -DestinationPath $CliZipOut

    Write-Host "==> [4/5] Building WiX v4 MSI installer..." -ForegroundColor Cyan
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

    if ($SigningEnabled) {
        Invoke-AuthenticodeSign -FilePath $MsiOut
    }

    Write-Host "==> [5/5] Optional MSIX packaging..." -ForegroundColor Cyan
    if ($BuildMsix) {
        $MsixStage = Join-Path $DistDir "stage-msix-$Arch"
        if (Test-Path $MsixStage) { Remove-Item -Recurse -Force $MsixStage }
        Copy-Item -Recurse -Force $PublishDir $MsixStage
        New-Item -ItemType Directory -Force -Path (Join-Path $MsixStage "Assets") | Out-Null
        Copy-Item -Force (Join-Path $RepoRoot "apps\windows\SSHTun.App\Assets\*") (Join-Path $MsixStage "Assets\")

        $ManifestSrc = Get-Content (Join-Path $RepoRoot "packaging\windows\Package.appxmanifest") -Raw
        $MsixVer = if ($Version -match '^\d+\.\d+\.\d+$') { "$Version.0" } else { $Version }
        $ManifestUpdated = $ManifestSrc `
            -creplace 'Version="[^"]+"', "Version=`"$MsixVer`"" `
            -creplace 'ProcessorArchitecture="[^"]+"', "ProcessorArchitecture=`"$Arch`""
        Set-Content -Path (Join-Path $MsixStage "AppxManifest.xml") -Value $ManifestUpdated -Encoding UTF8

        $MsixOut = Join-Path $DistDir "sshtun-$Version-windows-$Arch.msix"
        if (Test-Path $MsixOut) { Remove-Item -Force $MsixOut }
        $makeappx = Get-Command makeappx.exe -ErrorAction Stop
        & $makeappx.Source pack /d $MsixStage /p $MsixOut /o
        if ($LASTEXITCODE -ne 0) { throw "makeappx.exe failed with exit code $LASTEXITCODE" }
        if ($SigningEnabled) {
            Invoke-AuthenticodeSign -FilePath $MsixOut
        }
        Write-Host "MSIX succeeded: $MsixOut" -ForegroundColor Green
    }

    $MsiInfo = Get-Item $MsiOut
    Write-Host "Build succeeded: $($MsiInfo.FullName) ($([Math]::Round($MsiInfo.Length / 1MB, 2)) MiB)" -ForegroundColor Green
}
finally {
    Pop-Location
    if ($TempPfx -and (Test-Path $TempPfx)) {
        Remove-Item -Force -ErrorAction SilentlyContinue $TempPfx
    }
}
