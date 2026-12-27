<#
.SYNOPSIS
    End-to-end verification suite for Phase 4 Windows deliverables:
    1. Rust unit & integration tests (Named Pipe SDDL, Credential Manager, Daemon IPC, CLI, TUI)
    2. C# xUnit unit & live-daemon integration tests (Schema, Credential Manager, Auto-Start, Power Monitor, SDDL Pipe)
    3. Published WinUI 3 NativeAOT desktop app live `--smoke-test` (Mica, Tray, Toast, Hide-to-Tray, WM_POWERBROADCAST wakeup reconnect, UI close daemon keep-alive)
    4. WiX v4 `.msi` installer output verification
#>
[CmdletBinding()]
param(
    [ValidateSet("x64", "arm64")]
    [string]$Arch = "x64",
    [string]$Version = "0.1.0"
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$NasmDir = Get-ChildItem "$env:LOCALAPPDATA\bin\NASM", "C:\Program Files\NASM", "C:\Program Files (x86)\NASM" -Filter nasm.exe -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty DirectoryName
$ExtraPaths = @(
    "$env:USERPROFILE\.cargo\bin",
    "$env:USERPROFILE\.dotnet\tools",
    "C:\Program Files\dotnet",
    $NasmDir
) | Where-Object { $_ -and (Test-Path $_) }
$env:PATH = (($ExtraPaths -join ";") + ";" + $env:PATH)

Push-Location $RepoRoot
try {
    Write-Host "==> [1/4] Running Rust workspace tests (SDDL Named Pipe, Credential Manager, Daemon, CLI, TUI)..." -ForegroundColor Cyan
    cargo test --workspace --exclude sshtun-gui-linux
    if ($LASTEXITCODE -ne 0) { throw "Rust workspace tests failed" }

    Write-Host "==> [2/4] Running C# SSHTun.Tests (xUnit + live sshtun.exe Named Pipe E2E)..." -ForegroundColor Cyan
    dotnet test apps\windows\SSHTun.Tests\SSHTun.Tests.csproj -c Release
    if ($LASTEXITCODE -ne 0) { throw "C# tests failed" }

    Write-Host "==> [3/4] Running live WinUI 3 NativeAOT --smoke-test against SDDL Named Pipe daemon..." -ForegroundColor Cyan
    $StageDir = Join-Path $RepoRoot "dist\stage-windows-$Arch"
    $AppExe = Join-Path $StageDir "SSHTun.App.exe"
    $DaemonExe = Join-Path $StageDir "sshtun.exe"
    if (-not (Test-Path $AppExe)) { throw "Published app not found at $AppExe; run scripts/build_phase4_windows.ps1 first." }

    $TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("sshtun-win-smoke-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $TempDir | Out-Null
    $ConfigPath = Join-Path $TempDir "config.toml"
    $ReportPath = Join-Path $TempDir "smoke-report.json"
    $PipeName = "\\.\pipe\sshtun-smoke-$PID-" + [Guid]::NewGuid().ToString("N")

    $DaemonProc = $null
    try {
        $DaemonProc = Start-Process -FilePath $DaemonExe -ArgumentList @("daemon", "--socket", $PipeName, "--config", $ConfigPath) -WindowStyle Hidden -PassThru
        Start-Sleep -Milliseconds 600

        # Seed a host & 4 tunnels via CLI before opening GUI
        & $DaemonExe --socket $PipeName --non-interactive host add smoke-jump --addr 127.0.0.1:2222 --user ops --agent
        if ($LASTEXITCODE -ne 0) { throw "Failed to seed host" }
        & $DaemonExe --socket $PipeName --non-interactive tunnel add t-lr --host smoke-jump --mode l-r --local 127.0.0.1:15432 --remote 10.0.1.5:5432
        & $DaemonExe --socket $PipeName --non-interactive tunnel add t-rl --host smoke-jump --mode r-l --remote 127.0.0.1:18080 --local 127.0.0.1:8080
        & $DaemonExe --socket $PipeName --non-interactive tunnel add t-d --host smoke-jump --mode d --local 127.0.0.1:1080
        & $DaemonExe --socket $PipeName --non-interactive tunnel add t-r --host smoke-jump --mode r-socks --remote 127.0.0.1:10808 --allow-cidr 192.168.50.0/24

        $AppProc = Start-Process -FilePath $AppExe -ArgumentList @("--smoke-test", "--no-spawn-daemon", "--socket", $PipeName, "--report", $ReportPath) -PassThru
        if (-not $AppProc.WaitForExit(30000)) {
            $AppProc.Kill()
            throw "WinUI 3 smoke test timed out after 30s"
        }
        if ($AppProc.ExitCode -ne 0) {
            throw "WinUI 3 smoke test exited with code $($AppProc.ExitCode)"
        }
        if (-not (Test-Path $ReportPath)) {
            throw "Smoke test report was not generated at $ReportPath"
        }

        $Report = Get-Content $ReportPath -Raw | ConvertFrom-Json
        Write-Host "Smoke Test Report:" -ForegroundColor Yellow
        $Report | ConvertTo-Json | Write-Host

        if (-not $Report.connected) { throw "Smoke test failed: daemon not connected" }
        if (-not $Report.sddl.StartsWith("D:P")) { throw "Smoke test failed: unexpected SDDL '$($Report.sddl)'" }
        if (-not $Report.tray_registered) { throw "Smoke test failed: Shell_NotifyIcon tray not registered" }
        if (-not $Report.power_subclass_installed) { throw "Smoke test failed: WM_POWERBROADCAST subclass not installed" }
        if (-not $Report.mica_backdrop) { throw "Smoke test failed: MicaBackdrop not enabled" }
        if (-not $Report.hide_to_tray_ok -or -not $Report.restore_from_tray_ok) { throw "Smoke test failed: hide/restore to tray failed" }
        if (-not $Report.wakeup_reconnect_triggered) { throw "Smoke test failed: WM_POWERBROADCAST did not trigger reconnect" }
        if (-not $Report.notification_dispatched) { throw "Smoke test failed: notification dispatch failed" }
        if ($Report.tunnels_count -ne 4) { throw "Smoke test failed: expected 4 tunnels, got $($Report.tunnels_count)" }

        # Verify daemon is STILL alive after GUI closed (background tunnel keep-alive)
        & $DaemonExe --socket $PipeName ping
        if ($LASTEXITCODE -ne 0) { throw "Daemon did not stay alive after GUI exited" }

        # Verify daemon logged the WM_POWERBROADCAST reconnect event
        $LogsOut = (& $DaemonExe --socket $PipeName logs -n 20) -join "`n"
        if ($LogsOut -notmatch "wm_powerbroadcast_resume_automatic") {
            throw "Daemon logs did not record wm_powerbroadcast_resume_automatic reconnect: $LogsOut"
        }
    }
    finally {
        if ($DaemonProc -and -not $DaemonProc.HasExited) {
            $DaemonProc.Kill()
            $DaemonProc.WaitForExit(3000) | Out-Null
        }
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $TempDir
    }

    Write-Host "==> [4/4] Verifying WiX v4 MSI installer artifact..." -ForegroundColor Cyan
    $MsiPath = Join-Path $RepoRoot "dist\sshtun-$Version-windows-$Arch.msi"
    if (-not (Test-Path $MsiPath)) { throw "MSI artifact missing at $MsiPath" }
    $MsiSize = (Get-Item $MsiPath).Length
    if ($MsiSize -lt 1MB) { throw "MSI artifact unexpectedly small: $MsiSize bytes" }

    Write-Host "ALL PHASE 4 WINDOWS VERIFICATIONS PASSED! MSI: $MsiPath ($([Math]::Round($MsiSize / 1MB, 2)) MiB)" -ForegroundColor Green
}
finally {
    Pop-Location
}
