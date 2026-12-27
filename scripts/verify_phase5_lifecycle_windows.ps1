<#
.SYNOPSIS
    Phase 5 Windows Lifecycle Regression Suite (x64 & arm64):
    Verifies Clean Bare-Metal MSI Install (V1) -> Upgrade Overwrite (V1 -> V2 via WiX MajorUpgrade)
    -> Complete Uninstall (msiexec /x) with PATH, Start Menu, Registry & user TOML config checks.
#>
[CmdletBinding()]
param(
    [ValidateSet("x64", "arm64")]
    [string]$Arch = "x64",

    [string]$Version = "0.1.0",

    [string]$UpgradeVersion = "0.1.1"
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$DistDir = Join-Path $RepoRoot "dist"
$MsiV1 = Join-Path $DistDir "sshtun-$Version-windows-$Arch.msi"
$PublishDir = Join-Path $DistDir "stage-windows-$Arch"
$WxsFile = Join-Path $RepoRoot "packaging\windows\SSHTun.wxs"
$IconPath = Join-Path $RepoRoot "apps\windows\SSHTun.App\Assets\sshtun.ico"

if (-not (Test-Path $MsiV1)) { throw "Missing V1 MSI: $MsiV1" }
if (-not (Test-Path $PublishDir)) { throw "Missing staged publish dir: $PublishDir" }

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("sshtun-win-lifecycle-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null
$MsiV2 = Join-Path $TempDir "sshtun-$UpgradeVersion-windows-$Arch.msi"
$InstallDir = Join-Path $env:ProgramFiles "SSHTun"
$StartMenuLnk = Join-Path ([Environment]::GetFolderPath("CommonPrograms")) "SSHTun\SSHTun.lnk"
$UserStartMenuLnk = Join-Path ([Environment]::GetFolderPath("Programs")) "SSHTun\SSHTun.lnk"
$UserCfgDir = Join-Path $env:APPDATA "sshtun"
$UserCfgFile = Join-Path $UserCfgDir "config.toml"
$UserCfgBackup = $null

function Get-SSHTunArpEntries {
    $paths = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )
    Get-ItemProperty -Path $paths -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq "SSHTun" }
}

function Invoke-MsiExec {
    param([string[]]$Arguments, [string]$Label)
    $proc = Start-Process -FilePath "msiexec.exe" -ArgumentList $Arguments -Wait -PassThru
    if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) {
        throw "$Label failed with msiexec exit code $($proc.ExitCode)"
    }
}

try {
    if (Test-Path $UserCfgFile) {
        $UserCfgBackup = Join-Path $TempDir "config.toml.bak"
        Copy-Item -Force $UserCfgFile $UserCfgBackup
    }

    Write-Host "==> [1/4] Building synthetic upgrade MSI ($UpgradeVersion) in temp dir..." -ForegroundColor Cyan
    $WixArch = if ($Arch -eq "arm64") { "arm64" } else { "x64" }
    wix build $WxsFile `
        -arch $WixArch `
        -d "ProductVersion=$UpgradeVersion" `
        -d "PublishDir=$PublishDir" `
        -d "IconPath=$IconPath" `
        -o $MsiV2
    if ($LASTEXITCODE -ne 0) { throw "wix build for V2 failed" }

    Write-Host "==> [2/4] Clean bare-metal silent install of V1 ($Version)..." -ForegroundColor Cyan
    $LogV1 = Join-Path $TempDir "install-v1.log"
    Invoke-MsiExec -Arguments @("/i", "`"$MsiV1`"", "/qn", "/norestart", "/l*v", "`"$LogV1`"") -Label "Clean MSI install V1"

    if (-not (Test-Path (Join-Path $InstallDir "SSHTun.App.exe"))) { throw "SSHTun.App.exe missing after V1 install" }
    if (-not (Test-Path (Join-Path $InstallDir "sshtun.exe"))) { throw "sshtun.exe missing after V1 install" }

    $MachinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
    if ($MachinePath -notlike "*$InstallDir*") { throw "System PATH missing '$InstallDir' after V1 install" }

    $ArpV1 = @(Get-SSHTunArpEntries)
    if ($ArpV1.Count -ne 1 -or $ArpV1[0].DisplayVersion -ne $Version) {
        throw "Unexpected ARP entry after V1 install: count=$($ArpV1.Count), version=$($ArpV1[0].DisplayVersion)"
    }
    if (-not ((Test-Path $StartMenuLnk) -or (Test-Path $UserStartMenuLnk))) {
        throw "Start Menu shortcut missing after V1 install"
    }

    & (Join-Path $InstallDir "sshtun.exe") --version | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Installed sshtun.exe --version failed" }

    # Seed user TOML config to verify upgrade preserves user data
    New-Item -ItemType Directory -Force -Path $UserCfgDir | Out-Null
    @"
version = 1
[[hosts]]
id = "windows-upgrade-sentinel"
hostname = "203.0.113.77"
port = 22
username = "ops"
[hosts.auth]
type = "agent"
"@ | Set-Content -Path $UserCfgFile -Encoding UTF8
    Write-Host "  [OK] V1 installed cleanly (ARP=$Version, PATH & Start Menu verified)" -ForegroundColor Green

    Write-Host "==> [3/4] Upgrade overwrite ($Version -> $UpgradeVersion via WiX MajorUpgrade)..." -ForegroundColor Cyan
    $LogV2 = Join-Path $TempDir "upgrade-v2.log"
    Invoke-MsiExec -Arguments @("/i", "`"$MsiV2`"", "/qn", "/norestart", "/l*v", "`"$LogV2`"") -Label "Upgrade MSI V2"

    $ArpV2 = @(Get-SSHTunArpEntries)
    if ($ArpV2.Count -ne 1 -or $ArpV2[0].DisplayVersion -ne $UpgradeVersion) {
        throw "MajorUpgrade failed: expected 1 ARP entry at $UpgradeVersion, got count=$($ArpV2.Count), version=$($ArpV2[0].DisplayVersion)"
    }
    $CfgContent = Get-Content $UserCfgFile -Raw
    if ($CfgContent -notmatch "windows-upgrade-sentinel") {
        throw "User config.toml was lost during MSI upgrade!"
    }
    & (Join-Path $InstallDir "sshtun.exe") --version | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Upgraded sshtun.exe --version failed" }
    Write-Host "  [OK] Upgraded cleanly to $UpgradeVersion (single ARP entry, user config preserved)" -ForegroundColor Green

    Write-Host "==> [4/4] Complete silent uninstall (msiexec /x) & leftover check..." -ForegroundColor Cyan
    $LogRm = Join-Path $TempDir "uninstall-v2.log"
    Invoke-MsiExec -Arguments @("/x", "`"$MsiV2`"", "/qn", "/norestart", "/l*v", "`"$LogRm`"") -Label "Uninstall MSI V2"

    if (Test-Path (Join-Path $InstallDir "SSHTun.App.exe")) { throw "SSHTun.App.exe still exists after uninstall" }
    if (Test-Path (Join-Path $InstallDir "sshtun.exe")) { throw "sshtun.exe still exists after uninstall" }
    if ((Test-Path $StartMenuLnk) -or (Test-Path $UserStartMenuLnk)) { throw "Start Menu shortcut still exists after uninstall" }

    $MachinePathAfter = [Environment]::GetEnvironmentVariable("Path", "Machine")
    if ($MachinePathAfter -like "*$InstallDir*") { throw "System PATH still contains '$InstallDir' after uninstall" }

    $ArpAfter = @(Get-SSHTunArpEntries)
    if ($ArpAfter.Count -ne 0) { throw "ARP Uninstall registry entry still present after uninstall" }

    Write-Host "ALL PHASE 5 WINDOWS ($Arch) LIFECYCLE REGRESSIONS PASSED!" -ForegroundColor Green
}
finally {
    if ($UserCfgBackup -and (Test-Path $UserCfgBackup)) {
        New-Item -ItemType Directory -Force -Path $UserCfgDir | Out-Null
        Move-Item -Force $UserCfgBackup $UserCfgFile
    }
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $TempDir
}
