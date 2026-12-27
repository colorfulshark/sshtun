import Foundation

/// Locates and supervises the bundled `sshtun` daemon binary on macOS.
public final class DaemonProcessManager: @unchecked Sendable {
    private let lock = NSLock()
    private var ownedProcess: Process?
    private var ownedPath: String?

    public init() {}

    public var ownedDaemonPid: Int32? {
        lock.withLock {
            guard let proc = ownedProcess, proc.isRunning else { return nil }
            return proc.processIdentifier
        }
    }

    public var ownedDaemonPath: String? {
        lock.withLock { ownedPath }
    }

    /// Search order for `sshtun`:
    /// 1. Explicit path argument
    /// 2. `SSHTUN_DAEMON_PATH` environment variable
    /// 3. Embedded inside `SSHTun.app/Contents/MacOS/sshtun` or `Contents/Resources/sshtun`
    /// 4. Sibling of current executable
    /// 5. Workspace `target/release/sshtun` or `target/debug/sshtun` (dev workflow)
    /// 6. Standard system `PATH` & `/usr/local/bin/sshtun`
    public static func resolveDaemonExecutable(explicitPath: String? = nil) -> String? {
        let fm = FileManager.default

        if let explicitPath, !explicitPath.isEmpty, fm.isExecutableFile(atPath: explicitPath) {
            return URL(fileURLWithPath: explicitPath).standardizedFileURL.path
        }

        if let envPath = ProcessInfo.processInfo.environment["SSHTUN_DAEMON_PATH"],
           !envPath.isEmpty,
           fm.isExecutableFile(atPath: envPath) {
            return URL(fileURLWithPath: envPath).standardizedFileURL.path
        }

        if let bundleExec = Bundle.main.executableURL {
            let macosDir = bundleExec.deletingLastPathComponent()
            let bundledMacOS = macosDir.appendingPathComponent("sshtun").path
            if fm.isExecutableFile(atPath: bundledMacOS) {
                return bundledMacOS
            }
        }

        if let resourceUrl = Bundle.main.resourceURL {
            let bundledRes = resourceUrl.appendingPathComponent("sshtun").path
            if fm.isExecutableFile(atPath: bundledRes) {
                return bundledRes
            }
        }

        // Walk up from current executable & working directory to find Cargo build outputs in dev runs.
        let roots: [URL] = [
            URL(fileURLWithPath: CommandLine.arguments.first ?? fm.currentDirectoryPath).deletingLastPathComponent(),
            URL(fileURLWithPath: fm.currentDirectoryPath),
        ]
        for root in roots {
            var dir = root
            for _ in 0..<8 {
                let releaseBin = dir.appendingPathComponent("target/release/sshtun").path
                if fm.isExecutableFile(atPath: releaseBin) {
                    return releaseBin
                }
                let debugBin = dir.appendingPathComponent("target/debug/sshtun").path
                if fm.isExecutableFile(atPath: debugBin) {
                    return debugBin
                }
                let parent = dir.deletingLastPathComponent()
                if parent.path == dir.path { break }
                dir = parent
            }
        }

        let pathSegments = (ProcessInfo.processInfo.environment["PATH"] ?? "/usr/local/bin:/opt/homebrew/bin:/usr/bin")
            .split(separator: ":")
            .map(String.init)
        for seg in pathSegments + ["/usr/local/bin", "/opt/homebrew/bin"] {
            let candidate = URL(fileURLWithPath: seg).appendingPathComponent("sshtun").path
            if fm.isExecutableFile(atPath: candidate) {
                return candidate
            }
        }

        return nil
    }

    public static func isDaemonReachable(endpoint: String) async -> Bool {
        do {
            let client = try await UnixSocketIpcClient.connect(endpoint: endpoint)
            defer { client.close() }
            let ping = try await client.ping()
            return ping.ok
        } catch {
            return false
        }
    }

    /// Ensure a daemon is listening on `endpoint`. If none responds, spawns `sshtun daemon` in the background.
    @discardableResult
    public func ensureDaemonRunning(
        endpoint: String,
        explicitPath: String? = nil,
        configPath: String? = nil
    ) async -> Bool {
        if await Self.isDaemonReachable(endpoint: endpoint) {
            return true
        }

        guard let exe = Self.resolveDaemonExecutable(explicitPath: explicitPath) else {
            return false
        }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: exe)
        var args = ["daemon", "--socket", endpoint]
        if let configPath, !configPath.isEmpty {
            args.append(contentsOf: ["--config", configPath])
        }
        process.arguments = args
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice

        do {
            try process.run()
        } catch {
            return false
        }

        lock.withLock {
            ownedProcess = process
            ownedPath = exe
        }

        for _ in 0..<40 {
            if await Self.isDaemonReachable(endpoint: endpoint) {
                return true
            }
            try? await Task.sleep(for: .milliseconds(100))
        }

        return false
    }

    public func stopOwnedProcessIfRunning() {
        let proc: Process? = lock.withLock {
            let p = ownedProcess
            ownedProcess = nil
            return p
        }
        guard let proc, proc.isRunning else { return }
        proc.terminate()
        let deadline = Date().addingTimeInterval(2.0)
        while proc.isRunning && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.05)
        }
        if proc.isRunning {
            kill(proc.processIdentifier, SIGKILL)
        }
    }
}
