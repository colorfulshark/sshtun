using System.Diagnostics;
using SSHTun.Core.Ipc;

namespace SSHTun.Core.Services;

/// <summary>
/// Locates and supervises the companion `sshtun.exe` daemon as a hidden background process
/// (`CreateNoWindow = true`) communicating over the user's SDDL-protected Named Pipe.
/// </summary>
public sealed class DaemonProcessManager
{
    private Process? _ownedProcess;

    public string? OwnedDaemonPath { get; private set; }

    public int? OwnedDaemonPid => _ownedProcess is { HasExited: false } p ? p.Id : null;

    /// <summary>
    /// Search order for `sshtun.exe`:
    /// 1. Explicit `SSHTUN_DAEMON_PATH` environment variable
    /// 2. Same directory as the WinUI 3 app binary (production MSI / portable layout)
    /// 3. Repository `target/release/sshtun.exe` or `target/debug/sshtun.exe` (developer workflow)
    /// 4. System `PATH`
    /// </summary>
    public static string? ResolveDaemonExecutable(string? explicitPath = null)
    {
        if (!string.IsNullOrWhiteSpace(explicitPath) && File.Exists(explicitPath))
        {
            return Path.GetFullPath(explicitPath);
        }

        var envPath = Environment.GetEnvironmentVariable("SSHTUN_DAEMON_PATH");
        if (!string.IsNullOrWhiteSpace(envPath) && File.Exists(envPath))
        {
            return Path.GetFullPath(envPath);
        }

        var appDir = AppContext.BaseDirectory;
        var alongside = Path.Combine(appDir, "sshtun.exe");
        if (File.Exists(alongside))
        {
            return alongside;
        }

        // Walk up from app output dir to locate workspace target/{target-triple,release,debug}/sshtun.exe in dev runs.
        var dir = new DirectoryInfo(appDir);
        for (int i = 0; i < 8 && dir is not null; i++)
        {
            foreach (var relPath in new[]
            {
                Path.Combine("target", "release", "sshtun.exe"),
                Path.Combine("target", "x86_64-pc-windows-msvc", "release", "sshtun.exe"),
                Path.Combine("target", "aarch64-pc-windows-msvc", "release", "sshtun.exe"),
                Path.Combine("target", "debug", "sshtun.exe"),
            })
            {
                var candidate = Path.Combine(dir.FullName, relPath);
                if (File.Exists(candidate)) return candidate;
            }
            dir = dir.Parent;
        }

        var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        foreach (var segment in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            var candidate = Path.Combine(segment.Trim(), "sshtun.exe");
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        return null;
    }

    /// <summary>
    /// Ensure a daemon is reachable on <paramref name="endpoint"/>. If none responds, launches
    /// `sshtun.exe daemon --socket <endpoint>` without creating a console window and waits until ready.
    /// </summary>
    public async Task<bool> EnsureDaemonRunningAsync(
        string endpoint,
        string? explicitExePath = null,
        string? configPath = null,
        CancellationToken cancellationToken = default)
    {
        if (await IsDaemonReachableAsync(endpoint, cancellationToken).ConfigureAwait(false))
        {
            return true;
        }

        var exe = ResolveDaemonExecutable(explicitExePath);
        if (exe is null)
        {
            return false;
        }

        var psi = new ProcessStartInfo
        {
            FileName = exe,
            UseShellExecute = false,
            CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden,
            RedirectStandardOutput = false,
            RedirectStandardError = false,
        };
        psi.ArgumentList.Add("daemon");
        psi.ArgumentList.Add("--socket");
        psi.ArgumentList.Add(endpoint);
        if (!string.IsNullOrWhiteSpace(configPath))
        {
            psi.ArgumentList.Add("--config");
            psi.ArgumentList.Add(configPath);
        }

        _ownedProcess = Process.Start(psi);
        OwnedDaemonPath = exe;

        // Poll up to 4 seconds for the Named Pipe to bind.
        for (int i = 0; i < 40; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (await IsDaemonReachableAsync(endpoint, cancellationToken).ConfigureAwait(false))
            {
                return true;
            }
            await Task.Delay(100, cancellationToken).ConfigureAwait(false);
        }

        return false;
    }

    public static async Task<bool> IsDaemonReachableAsync(string endpoint, CancellationToken ct = default)
    {
        try
        {
            await using var client = await NamedPipeIpcClient.ConnectAsync(endpoint, 300, ct).ConfigureAwait(false);
            var ping = await client.PingAsync(ct).ConfigureAwait(false);
            return ping.Ok;
        }
        catch
        {
            return false;
        }
    }

    public void StopOwnedProcessIfRunning()
    {
        try
        {
            if (_ownedProcess is { HasExited: false } proc)
            {
                proc.Kill(entireProcessTree: true);
                proc.WaitForExit(2000);
            }
        }
        catch
        {
            // Best-effort cleanup.
        }
        finally
        {
            _ownedProcess?.Dispose();
            _ownedProcess = null;
        }
    }
}
