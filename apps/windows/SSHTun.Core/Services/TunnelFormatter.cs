using System.Net;
using SSHTun.Core.Models;

namespace SSHTun.Core.Services;

public sealed record AggregateTunnelStats(
    int Total,
    int Active,
    int Reconnecting,
    int Errored,
    ulong TxBytesPerSec,
    ulong RxBytesPerSec);

/// <summary>
/// Shared formatting and validation helpers keeping directional badges and traffic units
/// consistent across Windows, macOS, and Linux native desktops.
/// </summary>
public static class TunnelFormatter
{
    public static string FormatBytes(ulong bytes)
    {
        const double kib = 1024.0;
        const double mib = 1024.0 * 1024.0;
        const double gib = 1024.0 * 1024.0 * 1024.0;
        double b = bytes;
        if (b >= gib) return $"{b / gib:F2} GiB";
        if (b >= mib) return $"{b / mib:F2} MiB";
        if (b >= kib) return $"{b / kib:F1} KiB";
        return $"{bytes} B";
    }

    public static string FormatRate(ulong bytesPerSec) => $"{FormatBytes(bytesPerSec)}/s";

    /// <summary>
    /// Clear directional flow description distinguishing all 4 SSH tunnel modes.
    /// </summary>
    public static string FormatDirectionFlow(TunnelConfigDto cfg)
    {
        return cfg.Mode switch
        {
            TunnelModes.LocalForward =>
                $"Local {cfg.LocalBind ?? "127.0.0.1"}:{cfg.LocalPort ?? 0} ──▶ Remote {cfg.RemoteHost}:{cfg.RemotePort ?? 0}",
            TunnelModes.RemoteForward =>
                $"Remote {cfg.RemoteBind ?? "127.0.0.1"}:{cfg.RemotePort ?? 0} ──▶ Local {cfg.LocalHost}:{cfg.LocalPort ?? 0}",
            TunnelModes.LocalDynamic =>
                $"Local {cfg.LocalBind ?? "127.0.0.1"}:{cfg.LocalPort ?? 0} ──▶ Remote SOCKS5{(cfg.Auth is not null ? " (Auth)" : string.Empty)}",
            TunnelModes.RemoteDynamic => FormatReverseSocksFlow(cfg),
            _ => cfg.Mode,
        };
    }

    private static string FormatReverseSocksFlow(TunnelConfigDto cfg)
    {
        string acl;
        if (cfg.AllowCidrs is { Count: > 0 })
        {
            acl = $"ACL: {string.Join(", ", cfg.AllowCidrs)}";
        }
        else if (cfg.AllowAll == true)
        {
            acl = "ACL: allow-all";
        }
        else
        {
            acl = "ACL: deny-all";
        }
        return $"Remote {cfg.RemoteBind ?? "127.0.0.1"}:{cfg.RemotePort ?? 0} ◀── Local SOCKS5 ({acl})";
    }

    public static string FormatStateBadge(TunnelStateDto state)
    {
        return state.State switch
        {
            "active" => state.BoundPort.HasValue ? $"Active (:{state.BoundPort.Value})" : "Active",
            "connecting" => "Connecting…",
            "reconnecting" => $"Reconnecting (#{state.Attempt ?? 1})",
            "error" => "Error",
            _ => "Stopped",
        };
    }

    public static AggregateTunnelStats AggregateStats(IEnumerable<TunnelStatusDto> tunnels)
    {
        int total = 0, active = 0, reconnecting = 0, errored = 0;
        ulong tx = 0, rx = 0;
        foreach (var t in tunnels)
        {
            total++;
            switch (t.State.State)
            {
                case "active": active++; break;
                case "reconnecting": reconnecting++; break;
                case "error": errored++; break;
            }
            tx += t.Metrics.TxBytesPerSec;
            rx += t.Metrics.RxBytesPerSec;
        }
        return new AggregateTunnelStats(total, active, reconnecting, errored, tx, rx);
    }

    /// <summary>Validate an IPv4 or IPv6 CIDR string (e.g. `192.168.50.0/24` or `fd00::/8`).</summary>
    public static bool TryValidateCidr(string cidr, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(cidr))
        {
            error = "CIDR cannot be empty.";
            return false;
        }

        var parts = cidr.Trim().Split('/');
        if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var ip) || !int.TryParse(parts[1], out var prefix))
        {
            error = $"Invalid CIDR '{cidr}'. Expected format like 192.168.50.0/24.";
            return false;
        }

        int maxPrefix = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
        if (prefix < 0 || prefix > maxPrefix)
        {
            error = $"CIDR prefix '/{prefix}' out of range (0..{maxPrefix}) for '{cidr}'.";
            return false;
        }

        return true;
    }

    public static bool IsLoopbackBind(string? bindAddr)
    {
        if (string.IsNullOrWhiteSpace(bindAddr)) return true;
        var s = bindAddr.Trim();
        return s.Equals("127.0.0.1", StringComparison.OrdinalIgnoreCase)
            || s.Equals("localhost", StringComparison.OrdinalIgnoreCase)
            || s.Equals("::1", StringComparison.OrdinalIgnoreCase);
    }
}
