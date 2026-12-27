import Darwin
import Foundation

/// Human-readable formatting, 4-mode directional labels, CIDR validation, and socket permission checks.
public enum TunnelFormatter {
    public static func defaultSocketPath() -> String {
        if let env = ProcessInfo.processInfo.environment["SSHTUN_SOCKET"],
           !env.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return env
        }
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return "\(home)/Library/Application Support/sshtun/sshtun.sock"
    }

    /// Clear directional flow description for each of the 4 SSH tunnel modes.
    public static func flowSummary(for cfg: TunnelConfigDto) -> String {
        switch cfg.mode {
        case .localForward:
            let lb = cfg.localBind ?? "127.0.0.1"
            let lp = cfg.localPort ?? 0
            let rh = cfg.remoteHost ?? "127.0.0.1"
            let rp = cfg.remotePort ?? 0
            return "Local \(lb):\(lp) ──▶ Remote \(rh):\(rp)"

        case .remoteForward:
            let rb = cfg.remoteBind ?? "127.0.0.1"
            let rp = cfg.remotePort ?? 0
            let lh = cfg.localHost ?? "127.0.0.1"
            let lp = cfg.localPort ?? 0
            return "Remote \(rb):\(rp) ──▶ Local \(lh):\(lp)"

        case .localDynamic:
            let lb = cfg.localBind ?? "127.0.0.1"
            let lp = cfg.localPort ?? 0
            let authTag = cfg.auth != nil ? " [Auth]" : ""
            return "Local \(lb):\(lp) ──▶ Remote SOCKS5\(authTag)"

        case .remoteDynamic:
            let rb = cfg.remoteBind ?? "127.0.0.1"
            let rp = cfg.remotePort ?? 0
            let acl: String
            if cfg.allowAll == true {
                acl = "ACL: ALL"
            } else if let cidrs = cfg.allowCidrs, !cidrs.isEmpty {
                acl = "ACL: \(cidrs.joined(separator: ", "))"
            } else {
                acl = "ACL: Deny All"
            }
            return "Remote \(rb):\(rp) ◀── Local SOCKS5 (\(acl))"
        }
    }

    public static func stateLabel(for state: TunnelStateDto) -> String {
        switch state.state {
        case "active":
            if let port = state.boundPort {
                return "Active (:\(port))"
            }
            return "Active"
        case "connecting":
            return "Connecting…"
        case "reconnecting":
            let attempt = state.attempt ?? 1
            return "Reconnecting (#\(attempt))"
        case "error":
            if let reason = state.reason, !reason.isEmpty {
                return "Error: \(reason)"
            }
            return "Error"
        default:
            return "Stopped"
        }
    }

    public static func formatBytes(_ bytes: UInt64) -> String {
        let units = ["B", "KiB", "MiB", "GiB", "TiB"]
        var value = Double(bytes)
        var idx = 0
        while value >= 1024.0 && idx < units.count - 1 {
            value /= 1024.0
            idx += 1
        }
        if idx == 0 {
            return "\(bytes) B"
        }
        return String(format: "%.1f %@", value, units[idx])
    }

    public static func formatRate(_ bytesPerSec: UInt64) -> String {
        "\(formatBytes(bytesPerSec))/s"
    }

    public static func isLoopbackBind(_ addr: String) -> Bool {
        let trimmed = addr.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return trimmed == "127.0.0.1" || trimmed == "::1" || trimmed == "localhost"
    }

    /// Strict IPv4 or IPv6 CIDR validation (`a.b.c.d/prefix` or `ipv6/prefix`).
    public static func isValidCidr(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2 else { return false }
        let ipStr = String(parts[0])
        guard let prefix = Int(parts[1]), prefix >= 0 else { return false }

        var v4 = in_addr()
        if inet_pton(AF_INET, ipStr, &v4) == 1 {
            return prefix <= 32
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, ipStr, &v6) == 1 {
            return prefix <= 128
        }
        return false
    }

    /// Parse comma/newline-separated CIDRs and return invalid entries if any.
    public static func parseCidrList(_ input: String) -> (cidrs: [String], invalid: [String]) {
        let tokens = input
            .components(separatedBy: CharacterSet(charactersIn: ",;\n"))
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        var valid: [String] = []
        var invalid: [String] = []
        for token in tokens {
            if isValidCidr(token) {
                valid.append(token)
            } else {
                invalid.append(token)
            }
        }
        return (valid, invalid)
    }

    /// Read POSIX permission bits (e.g. `0o600`) of a Unix Domain Socket path.
    public static func inspectUnixSocketPermissions(path: String) -> UInt16? {
        var st = stat()
        guard stat(path, &st) == 0 else { return nil }
        return UInt16(st.st_mode & 0o777)
    }
}
