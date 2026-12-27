import Foundation
import ServiceManagement

public enum LaunchAtLoginBackend: String, Sendable, Equatable {
    case smAppService = "SMAppService"
    case launchAgentFallback = "LaunchAgent"
}

public struct LaunchAtLoginStatus: Sendable, Equatable {
    public let enabled: Bool
    public let requiresApproval: Bool
    public let backend: LaunchAtLoginBackend
    public let detail: String

    public init(enabled: Bool, requiresApproval: Bool, backend: LaunchAtLoginBackend, detail: String) {
        self.enabled = enabled
        self.requiresApproval = requiresApproval
        self.backend = backend
        self.detail = detail
    }
}

/// macOS Launch-at-Login manager backed by native `SMAppService.mainApp` when running inside a
/// `.app` bundle, with a clean LaunchAgent plist fallback for unbundled/test environments.
public final class LaunchAtLoginService: Sendable {
    public static let defaultLabel = "io.github.sshtun.SSHTun"

    private let forceFallbackDir: URL?
    private let label: String

    public init(label: String = LaunchAtLoginService.defaultLabel, forceFallbackDir: URL? = nil) {
        self.label = label
        self.forceFallbackDir = forceFallbackDir
    }

    private var isAppBundle: Bool {
        if forceFallbackDir != nil { return false }
        return Bundle.main.bundleURL.pathExtension.lowercased() == "app"
    }

    public var fallbackPlistURL: URL {
        let dir = forceFallbackDir ?? FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/LaunchAgents", isDirectory: true)
        return dir.appendingPathComponent("\(label).plist")
    }

    public func currentStatus() -> LaunchAtLoginStatus {
        if isAppBundle {
            let status = SMAppService.mainApp.status
            switch status {
            case .enabled:
                return LaunchAtLoginStatus(
                    enabled: true,
                    requiresApproval: false,
                    backend: .smAppService,
                    detail: "Enabled via macOS Login Items (SMAppService)"
                )
            case .requiresApproval:
                return LaunchAtLoginStatus(
                    enabled: false,
                    requiresApproval: true,
                    backend: .smAppService,
                    detail: "Pending approval in System Settings → General → Login Items"
                )
            case .notRegistered:
                return LaunchAtLoginStatus(
                    enabled: false,
                    requiresApproval: false,
                    backend: .smAppService,
                    detail: "Not registered"
                )
            case .notFound:
                return LaunchAtLoginStatus(
                    enabled: false,
                    requiresApproval: false,
                    backend: .smAppService,
                    detail: "App bundle not registered with SMAppService"
                )
            @unknown default:
                return LaunchAtLoginStatus(
                    enabled: false,
                    requiresApproval: false,
                    backend: .smAppService,
                    detail: "Unknown SMAppService status"
                )
            }
        }

        let exists = FileManager.default.fileExists(atPath: fallbackPlistURL.path)
        return LaunchAtLoginStatus(
            enabled: exists,
            requiresApproval: false,
            backend: .launchAgentFallback,
            detail: exists ? "Enabled via LaunchAgent plist" : "Not registered"
        )
    }

    public func setEnabled(_ enable: Bool, executablePath: String? = nil) throws {
        if isAppBundle {
            if enable {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
            return
        }

        let fm = FileManager.default
        let plistUrl = fallbackPlistURL
        if enable {
            try fm.createDirectory(at: plistUrl.deletingLastPathComponent(), withIntermediateDirectories: true)
            let execPath = executablePath ?? Bundle.main.executablePath ?? CommandLine.arguments.first ?? "/Applications/SSHTun.app/Contents/MacOS/SSHTunApp"
            let plist: [String: Any] = [
                "Label": label,
                "ProgramArguments": [execPath],
                "RunAtLoad": true,
                "ProcessType": "Interactive",
            ]
            let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
            try data.write(to: plistUrl, options: .atomic)
        } else {
            if fm.fileExists(atPath: plistUrl.path) {
                try fm.removeItem(at: plistUrl)
            }
        }
    }
}
