import AppKit
import Foundation
import Observation
import SSHTunCore

public enum AppearanceMode: String, CaseIterable, Identifiable, Sendable {
    case system = "system"
    case light = "light"
    case dark = "dark"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .system: return "System"
        case .light: return "Light"
        case .dark: return "Dark"
        }
    }

    @MainActor
    func applyToApplication() {
        switch self {
        case .system:
            NSApp.appearance = nil
        case .light:
            NSApp.appearance = NSAppearance(named: .aqua)
        case .dark:
            NSApp.appearance = NSAppearance(named: .darkAqua)
        }
    }
}

public enum SidebarSelection: Hashable, Sendable {
    case allTunnels
    case mode(TunnelModeWire)
    case host(String)
}

@MainActor
@Observable
final class AppStore {
    // Connection & daemon metadata
    let socketEndpoint: String
    let spawnDaemonIfNeeded: Bool
    private(set) var isConnected: Bool = false
    private(set) var connectionStatusText: String = "Connecting…"
    private(set) var daemonVersion: VersionResultDto?
    private(set) var daemonPing: PingResultDto?

    // Domain state
    private(set) var hosts: [HostConfigDto] = []
    private(set) var tunnels: [TunnelStatusDto] = []
    private(set) var logs: [LogEntryDto] = []
    var pendingChallenge: HostKeyChallengeDto?

    // UI state
    var sidebarSelection: SidebarSelection = .allTunnels
    var searchText: String = ""
    var showLogDrawer: Bool = false
    var appearanceMode: AppearanceMode = .system {
        didSet {
            UserDefaults.standard.set(appearanceMode.rawValue, forKey: "sshtun.appearance")
            appearanceMode.applyToApplication()
        }
    }
    var bannerMessage: String?
    var bannerIsError: Bool = false

    // Modal sheet triggers
    var editingHost: HostConfigDto?
    var showHostSheet: Bool = false
    var editingTunnel: TunnelConfigDto?
    var showTunnelSheet: Bool = false
    var showImportSheet: Bool = false
    var showSettingsSheet: Bool = false

    // Services
    let daemonManager = DaemonProcessManager()
    let keychainService: KeychainService
    let launchAtLoginService = LaunchAtLoginService()
    let cliSymlinkService = CliSymlinkService()
    let notifications = NotificationService()

    // Smoke-test instrumentation
    private(set) var lastWakeReconnectReason: String?
    private(set) var wakeupReconnectTriggered: Bool = false

    var onMenuStateChanged: (() -> Void)?
    var onChallengeArrived: (() -> Void)?

    private var client: UnixSocketIpcClient?
    private var connectionLoopTask: Task<Void, Never>?
    private var eventReaderTask: Task<Void, Never>?
    private var powerMonitor: PowerAndNetworkMonitor?
    private var isShuttingDown = false

    init(socketEndpoint: String, spawnDaemonIfNeeded: Bool) {
        self.socketEndpoint = socketEndpoint
        self.spawnDaemonIfNeeded = spawnDaemonIfNeeded
        self.keychainService = KeychainService(
            companionDaemonPath: DaemonProcessManager.resolveDaemonExecutable()
        )
        if let saved = UserDefaults.standard.string(forKey: "sshtun.appearance"),
           let mode = AppearanceMode(rawValue: saved) {
            self.appearanceMode = mode
        }
    }

    // MARK: - Computed Properties

    var activeTunnelCount: Int {
        tunnels.filter { $0.state.state == "active" }.count
    }

    var runningTunnelCount: Int {
        tunnels.filter { $0.state.isRunning }.count
    }

    var totalTxPerSec: UInt64 {
        tunnels.reduce(0) { $0 + $1.metrics.txBytesPerSec }
    }

    var totalRxPerSec: UInt64 {
        tunnels.reduce(0) { $0 + $1.metrics.rxBytesPerSec }
    }

    var filteredTunnels: [TunnelStatusDto] {
        tunnels.filter { item in
            let matchesSidebar: Bool
            switch sidebarSelection {
            case .allTunnels:
                matchesSidebar = true
            case .mode(let m):
                matchesSidebar = item.config.mode == m
            case .host(let hostId):
                matchesSidebar = item.config.hostId == hostId
            }
            guard matchesSidebar else { return false }

            let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if q.isEmpty { return true }
            return item.config.id.lowercased().contains(q)
                || item.config.displayName.lowercased().contains(q)
                || item.config.hostId.lowercased().contains(q)
                || TunnelFormatter.flowSummary(for: item.config).lowercased().contains(q)
        }
    }

    func count(for mode: TunnelModeWire) -> Int {
        tunnels.filter { $0.config.mode == mode }.count
    }

    func count(forHost hostId: String) -> Int {
        tunnels.filter { $0.config.hostId == hostId }.count
    }

    // MARK: - Lifecycle & Connection Loop

    func start() {
        appearanceMode.applyToApplication()
        notifications.requestAuthorizationIfAvailable()

        let monitor = PowerAndNetworkMonitor(debounceInterval: 0.4) { [weak self] reason in
            Task { @MainActor [weak self] in
                await self?.handlePowerOrNetworkTrigger(reason: reason)
            }
        }
        monitor.start()
        self.powerMonitor = monitor

        connectionLoopTask?.cancel()
        connectionLoopTask = Task { [weak self] in
            await self?.runConnectionLoop()
        }
    }

    func stopClientOnly() {
        isShuttingDown = true
        powerMonitor?.stop()
        powerMonitor = nil
        connectionLoopTask?.cancel()
        eventReaderTask?.cancel()
        client?.close()
        client = nil
    }

    func stopDaemonAndClient() async {
        isShuttingDown = true
        powerMonitor?.stop()
        powerMonitor = nil
        connectionLoopTask?.cancel()
        eventReaderTask?.cancel()
        if let activeClient = client {
            _ = try? await activeClient.shutdownDaemon()
            activeClient.close()
        }
        client = nil
        daemonManager.stopOwnedProcessIfRunning()
    }

    func triggerSimulatedWakeForSmokeTest(reason: String = "macos_workspace_did_wake") {
        powerMonitor?.notifyEvent(reason: reason)
    }

    private func runConnectionLoop() async {
        while !Task.isCancelled && !isShuttingDown {
            if spawnDaemonIfNeeded {
                _ = await daemonManager.ensureDaemonRunning(endpoint: socketEndpoint)
            }

            do {
                let ipc = try await UnixSocketIpcClient.connect(endpoint: socketEndpoint)
                self.client = ipc

                let ping = try await ipc.ping()
                let ver = try await ipc.version()
                self.daemonPing = ping
                self.daemonVersion = ver
                self.isConnected = true
                self.connectionStatusText = "Daemon v\(ver.version) (PID \(ping.pid))"

                let stream = ipc.eventsStream()
                _ = try await ipc.subscribeEvents(includeMetrics: true, includeLogs: true)

                await refreshAll()

                self.eventReaderTask?.cancel()
                self.eventReaderTask = Task { [weak self] in
                    for await event in stream {
                        self?.handleEvent(event)
                    }
                }
                await eventReaderTask?.value

                // Stream ended -> disconnected
                ipc.close()
                self.client = nil
                self.isConnected = false
                self.connectionStatusText = "Reconnecting to daemon…"
                onMenuStateChanged?()
            } catch {
                self.isConnected = false
                self.connectionStatusText = "Daemon unavailable — retrying…"
                onMenuStateChanged?()
            }

            if isShuttingDown || Task.isCancelled { break }
            try? await Task.sleep(for: .seconds(1.5))
        }
    }

    func refreshAll() async {
        guard let ipc = client else { return }
        do {
            async let hList = ipc.hostList()
            async let tList = ipc.tunnelList()
            async let tail = ipc.logsTail(lines: 120)

            let (hostsRes, tunnelsRes, logsRes) = try await (hList, tList, tail)
            self.hosts = hostsRes.hosts
            self.tunnels = tunnelsRes.tunnels
            self.logs = logsRes.logs
            onMenuStateChanged?()
        } catch {
            showBanner("Refresh failed: \(error.localizedDescription)", isError: true)
        }
    }

    private func handleEvent(_ event: IpcEventDto) {
        switch event.type {
        case "tunnel_state_changed":
            guard let tid = event.tunnelId, let newState = event.state else { return }
            if let idx = tunnels.firstIndex(where: { $0.config.id == tid }) {
                let oldState = tunnels[idx].state.state
                tunnels[idx].state = newState
                if newState.state == "error", let reason = newState.reason {
                    notifications.send(
                        title: "Tunnel Error: \(tunnels[idx].config.displayName)",
                        body: reason
                    )
                } else if oldState == "reconnecting" && newState.state == "active" {
                    notifications.send(
                        title: "Tunnel Recovered: \(tunnels[idx].config.displayName)",
                        body: TunnelFormatter.flowSummary(for: tunnels[idx].config)
                    )
                }
            } else {
                Task { await refreshAll() }
            }
            onMenuStateChanged?()

        case "metrics_snapshot":
            guard let tid = event.tunnelId, let metrics = event.metrics else { return }
            if let idx = tunnels.firstIndex(where: { $0.config.id == tid }) {
                tunnels[idx].metrics = metrics
            }

        case "log":
            logs.append(event.toLogEntry())
            if logs.count > 1000 {
                logs.removeFirst(logs.count - 1000)
            }

        case "auth.host_key_verify":
            let challenge = event.toHostKeyChallenge()
            pendingChallenge = challenge
            notifications.send(
                title: "Verify SSH Host Key",
                body: "\(challenge.hostname):\(challenge.port) (\(challenge.algorithm))"
            )
            onChallengeArrived?()

        case "auth.challenge_resolved":
            if let cid = event.challengeId, pendingChallenge?.challengeId == cid {
                pendingChallenge = nil
            }

        default:
            break
        }
    }

    private func handlePowerOrNetworkTrigger(reason: String) async {
        lastWakeReconnectReason = reason
        guard let ipc = client else { return }
        do {
            let res = try await ipc.triggerReconnect(reason: reason)
            if res.triggered {
                wakeupReconnectTriggered = true
                notifications.send(
                    title: "SSHTun Wakeup Reprobe",
                    body: "Reconnecting \(res.affectedTunnels) active tunnel(s) (\(reason))"
                )
            }
        } catch {
            // Best-effort during transient wake/network switch.
        }
    }

    // MARK: - User Actions (Hosts, Tunnels, Config, TOFU)

    func saveHost(_ host: HostConfigDto, secretToStore: String?) async throws {
        guard let ipc = client else { throw IpcClientError.disconnected }
        var updated = host

        if let secret = secretToStore, !secret.isEmpty, !KeychainService.isKeyringReference(secret) {
            if updated.auth.type == "password" {
                let key = KeychainService.hostPasswordKey(hostId: updated.id)
                try keychainService.setSecret(key: key, secret: secret)
                updated.auth = .passwordAuth(KeychainService.toKeyringReference(key))
            } else if updated.auth.type == "private_key" {
                let key = KeychainService.hostPassphraseKey(hostId: updated.id)
                try keychainService.setSecret(key: key, secret: secret)
                updated.auth = .privateKey(
                    keyPath: updated.auth.keyPath ?? "~/.ssh/id_ed25519",
                    passphrase: KeychainService.toKeyringReference(key)
                )
            }
        }

        _ = try await ipc.hostUpsert(updated)
        await refreshAll()
        showBanner("Saved host '\(updated.displayName)'", isError: false)
    }

    func deleteHost(id: String) async {
        guard let ipc = client else { return }
        do {
            _ = try await ipc.hostDelete(id: id)
            _ = try? keychainService.deleteSecret(key: KeychainService.hostPasswordKey(hostId: id))
            _ = try? keychainService.deleteSecret(key: KeychainService.hostPassphraseKey(hostId: id))
            if sidebarSelection == .host(id) {
                sidebarSelection = .allTunnels
            }
            await refreshAll()
            showBanner("Deleted host '\(id)'", isError: false)
        } catch {
            showBanner("Delete host failed: \(error.localizedDescription)", isError: true)
        }
    }

    func testHost(id: String) async -> HostTestResultDto? {
        guard let ipc = client else { return nil }
        do {
            let res = try await ipc.hostTest(id: id)
            showBanner(
                res.reachable
                    ? "Host '\(id)' reachable (\(res.latencyMs) ms): \(res.message)"
                    : "Host '\(id)' unreachable: \(res.message)",
                isError: !res.reachable
            )
            return res
        } catch {
            showBanner("Host test error: \(error.localizedDescription)", isError: true)
            return nil
        }
    }

    func saveTunnel(_ tunnel: TunnelConfigDto, socksPasswordToStore: String?) async throws {
        guard let ipc = client else { throw IpcClientError.disconnected }
        var updated = tunnel

        if let auth = updated.auth {
            if let newPass = socksPasswordToStore, !newPass.isEmpty, !KeychainService.isKeyringReference(newPass) {
                let key = KeychainService.tunnelSocksPasswordKey(tunnelId: updated.id)
                try keychainService.setSecret(key: key, secret: newPass)
                updated.auth = Socks5AuthDto(
                    username: auth.username,
                    password: KeychainService.toKeyringReference(key)
                )
            }
        }

        _ = try await ipc.tunnelUpsert(updated)
        await refreshAll()
        showBanner("Saved tunnel '\(updated.displayName)'", isError: false)
    }

    func deleteTunnel(id: String) async {
        guard let ipc = client else { return }
        do {
            _ = try await ipc.tunnelDelete(id: id)
            _ = try? keychainService.deleteSecret(key: KeychainService.tunnelSocksPasswordKey(tunnelId: id))
            await refreshAll()
            showBanner("Deleted tunnel '\(id)'", isError: false)
        } catch {
            showBanner("Delete tunnel failed: \(error.localizedDescription)", isError: true)
        }
    }

    func toggleTunnel(_ status: TunnelStatusDto) async {
        if status.state.isRunning {
            await stopTunnel(id: status.config.id)
        } else {
            await startTunnel(id: status.config.id)
        }
    }

    func startTunnel(id: String) async {
        guard let ipc = client else { return }
        do {
            let res = try await ipc.tunnelStart(id: id)
            if !res.errors.isEmpty {
                showBanner(res.errors.joined(separator: "; "), isError: true)
            }
            await refreshAll()
        } catch {
            showBanner("Start failed: \(error.localizedDescription)", isError: true)
        }
    }

    func stopTunnel(id: String) async {
        guard let ipc = client else { return }
        do {
            let res = try await ipc.tunnelStop(id: id)
            if !res.errors.isEmpty {
                showBanner(res.errors.joined(separator: "; "), isError: true)
            }
            await refreshAll()
        } catch {
            showBanner("Stop failed: \(error.localizedDescription)", isError: true)
        }
    }

    func restartTunnel(id: String) async {
        guard let ipc = client else { return }
        do {
            _ = try await ipc.tunnelRestart(id: id)
            await refreshAll()
        } catch {
            showBanner("Restart failed: \(error.localizedDescription)", isError: true)
        }
    }

    func startAllTunnels() async {
        guard let ipc = client else { return }
        do {
            let res = try await ipc.tunnelStart(all: true)
            if !res.errors.isEmpty {
                showBanner(res.errors.joined(separator: "; "), isError: true)
            } else {
                showBanner("Started \(res.affected.count) tunnel(s)", isError: false)
            }
            await refreshAll()
        } catch {
            showBanner("Start all failed: \(error.localizedDescription)", isError: true)
        }
    }

    func stopAllTunnels() async {
        guard let ipc = client else { return }
        do {
            let res = try await ipc.tunnelStop(all: true)
            showBanner("Stopped \(res.affected.count) tunnel(s)", isError: false)
            await refreshAll()
        } catch {
            showBanner("Stop all failed: \(error.localizedDescription)", isError: true)
        }
    }

    func triggerManualReconnect() async {
        guard let ipc = client else { return }
        do {
            let res = try await ipc.triggerReconnect(reason: "macos_manual_reconnect")
            showBanner("Reprobe triggered for \(res.affectedTunnels) active tunnel(s)", isError: false)
        } catch {
            showBanner("Reconnect failed: \(error.localizedDescription)", isError: true)
        }
    }

    func probePort(bindAddr: String, port: UInt16) async throws -> ProbePortResultDto {
        guard let ipc = client else { throw IpcClientError.disconnected }
        return try await ipc.probePort(bindAddr: bindAddr, port: port)
    }

    func previewSshConfig(path: String?) async throws -> SshConfigImportPreviewDto {
        guard let ipc = client else { throw IpcClientError.disconnected }
        return try await ipc.previewSshConfig(path: path)
    }

    func importSshConfig(
        path: String?,
        hostIds: [String],
        tunnelIds: [String],
        conflictPolicy: ConflictPolicy
    ) async throws -> ImportSshConfigResultDto {
        guard let ipc = client else { throw IpcClientError.disconnected }
        let res = try await ipc.importSshConfig(
            path: path,
            hostIds: hostIds,
            tunnelIds: tunnelIds,
            conflictPolicy: conflictPolicy
        )
        await refreshAll()
        return res
    }

    func reloadConfigFromDisk() async {
        guard let ipc = client else { return }
        do {
            let summary = try await ipc.reloadConfig()
            await refreshAll()
            showBanner(
                "Reloaded TOML: \(summary.hostsCount) host(s), \(summary.tunnelsCount) tunnel(s)",
                isError: false
            )
        } catch {
            showBanner("Reload failed: \(error.localizedDescription)", isError: true)
        }
    }

    func exportTomlString() async throws -> String {
        guard let ipc = client else { throw IpcClientError.disconnected }
        return try await ipc.exportToml().toml
    }

    func respondToChallenge(_ challenge: HostKeyChallengeDto, decision: HostKeyDecision) async {
        guard let ipc = client else { return }
        do {
            _ = try await ipc.respondChallenge(challengeId: challenge.challengeId, decision: decision)
            if pendingChallenge?.challengeId == challenge.challengeId {
                pendingChallenge = nil
            }
        } catch {
            showBanner("Challenge response failed: \(error.localizedDescription)", isError: true)
        }
    }

    func clearLogs() {
        logs.removeAll()
    }

    func showBanner(_ message: String, isError: Bool) {
        bannerMessage = message
        bannerIsError = isError
    }
}
