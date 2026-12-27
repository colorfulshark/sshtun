import Foundation

public enum CliSymlinkStatus: Sendable, Equatable {
    case installed(target: String)
    case pointsElsewhere(currentTarget: String)
    case regularFileExists
    case notInstalled

    public var isInstalled: Bool {
        if case .installed = self { return true }
        return false
    }
}

public enum CliSymlinkError: Error, LocalizedError, Sendable {
    case bundledCliNotFound
    case symlinkFailed(String)

    public var errorDescription: String? {
        switch self {
        case .bundledCliNotFound:
            return "Could not locate the bundled `sshtun` CLI binary."
        case .symlinkFailed(let reason):
            return "Failed to update CLI symlink: \(reason)"
        }
    }
}

/// Manages one-click installation of the bundled `sshtun` CLI symlink into `/usr/local/bin/sshtun`.
public final class CliSymlinkService: Sendable {
    public static let defaultSymlinkPath = "/usr/local/bin/sshtun"

    public let symlinkPath: String

    public init(symlinkPath: String = CliSymlinkService.defaultSymlinkPath) {
        self.symlinkPath = symlinkPath
    }

    public func status(expectedTarget: String? = nil) -> CliSymlinkStatus {
        let fm = FileManager.default
        let expected = expectedTarget ?? DaemonProcessManager.resolveDaemonExecutable()

        guard let attrs = try? fm.attributesOfItem(atPath: symlinkPath) else {
            return .notInstalled
        }
        let fileType = attrs[.type] as? FileAttributeType
        if fileType != .typeSymbolicLink {
            return .regularFileExists
        }
        guard let dest = try? fm.destinationOfSymbolicLink(atPath: symlinkPath) else {
            return .notInstalled
        }
        let resolvedDest = URL(fileURLWithPath: dest).standardizedFileURL.path
        if let expected {
            let resolvedExpected = URL(fileURLWithPath: expected).standardizedFileURL.path
            if resolvedDest == resolvedExpected {
                return .installed(target: resolvedDest)
            }
            return .pointsElsewhere(currentTarget: resolvedDest)
        }
        return .installed(target: resolvedDest)
    }

    /// Create or update the symlink to `sourceBinary`. Uses direct filesystem APIs when the parent
    /// directory is writable, or optionally elevates via AppleScript (`osascript`) for `/usr/local/bin`.
    public func install(sourceBinary: String? = nil, allowAdminElevation: Bool = true) throws {
        guard let source = sourceBinary ?? DaemonProcessManager.resolveDaemonExecutable() else {
            throw CliSymlinkError.bundledCliNotFound
        }
        let fm = FileManager.default
        let linkUrl = URL(fileURLWithPath: symlinkPath)
        let parentDir = linkUrl.deletingLastPathComponent()

        if fm.isWritableFile(atPath: parentDir.path) || !fm.fileExists(atPath: parentDir.path) {
            do {
                try fm.createDirectory(at: parentDir, withIntermediateDirectories: true)
                if fm.fileExists(atPath: symlinkPath) || (try? fm.attributesOfItem(atPath: symlinkPath)) != nil {
                    try fm.removeItem(atPath: symlinkPath)
                }
                try fm.createSymbolicLink(atPath: symlinkPath, withDestinationPath: source)
                return
            } catch {
                if !allowAdminElevation {
                    throw CliSymlinkError.symlinkFailed(error.localizedDescription)
                }
            }
        }

        guard allowAdminElevation else {
            throw CliSymlinkError.symlinkFailed("Directory '\(parentDir.path)' is not writable without administrator privileges.")
        }

        let escapedParent = shellEscape(parentDir.path)
        let escapedSource = shellEscape(source)
        let escapedLink = shellEscape(symlinkPath)
        let shellCmd = "mkdir -p \(escapedParent) && ln -sf \(escapedSource) \(escapedLink)"
        try runElevatedShell(shellCmd)
    }

    public func uninstall(allowAdminElevation: Bool = true) throws {
        let fm = FileManager.default
        guard (try? fm.attributesOfItem(atPath: symlinkPath)) != nil else { return }
        let parentDir = URL(fileURLWithPath: symlinkPath).deletingLastPathComponent()

        if fm.isWritableFile(atPath: parentDir.path) {
            try fm.removeItem(atPath: symlinkPath)
            return
        }

        guard allowAdminElevation else {
            throw CliSymlinkError.symlinkFailed("Directory '\(parentDir.path)' is not writable without administrator privileges.")
        }
        try runElevatedShell("rm -f \(shellEscape(symlinkPath))")
    }

    private func runElevatedShell(_ command: String) throws {
        let escapedForAppleScript = command
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let script = "do shell script \"\(escapedForAppleScript)\" with administrator privileges"

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        proc.arguments = ["-e", script]
        let errPipe = Pipe()
        proc.standardError = errPipe
        try proc.run()
        proc.waitUntilExit()

        guard proc.terminationStatus == 0 else {
            let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            let errMsg = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "elevation cancelled"
            throw CliSymlinkError.symlinkFailed(errMsg)
        }
    }

    private func shellEscape(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}
