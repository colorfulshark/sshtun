import Foundation
import XCTest
@testable import SSHTunCore

final class SSHTunCoreTests: XCTestCase {
    func testSchemaAlignmentWithRustIpcSchema() throws {
        let schemaUrl = repoRoot().appendingPathComponent("apps/macos/Schema/ipc-schema.json")
        XCTAssertTrue(FileManager.default.fileExists(atPath: schemaUrl.path), "Missing exported IPC schema at \(schemaUrl.path)")

        let data = try Data(contentsOf: schemaUrl)
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let props = try XCTUnwrap(root["properties"] as? [String: Any])

        // Verify all required top-level schema entries exist
        let expectedRootProps = [
            "request", "response", "notification",
            "ping_result", "version_result",
            "probe_port_params", "probe_port_result",
            "trigger_reconnect_params", "trigger_reconnect_result",
            "host_upsert_params", "host_list_result", "host_test_result",
            "tunnel_upsert_params", "tunnel_list_result",
            "tunnel_control_params", "tunnel_control_result",
            "preview_ssh_config_params", "ssh_config_import_preview",
            "import_ssh_config_params", "import_ssh_config_result",
            "apply_toml_params", "apply_toml_result", "export_toml_result",
            "reload_config_result",
            "respond_challenge_params", "respond_challenge_result",
            "subscribe_events_params", "logs_tail_params", "logs_tail_result",
            "tunnel_mode", "event",
        ]
        for key in expectedRootProps {
            XCTAssertNotNil(props[key], "Schema missing expected property '\(key)'")
        }

        // Verify Swift DTO encoding matches wire snake_case / kebab-case conventions
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        let tunnel = TunnelConfigDto(
            id: "rev-socks",
            name: "Reverse Lab",
            hostId: "jump",
            mode: .remoteDynamic,
            remotePort: 10808,
            remoteBind: "127.0.0.1",
            auth: Socks5AuthDto(username: "u", password: KeychainService.toKeyringReference(KeychainService.tunnelSocksPasswordKey(tunnelId: "rev-socks"))),
            allowCidrs: ["192.168.50.0/24"],
            allowAll: false,
            autoStart: true
        )
        let encoded = try encoder.encode(tunnel)
        let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        XCTAssertEqual(obj["mode"] as? String, "r-socks")
        XCTAssertEqual(obj["host_id"] as? String, "jump")
        XCTAssertEqual(obj["remote_bind"] as? String, "127.0.0.1")
        XCTAssertEqual(obj["remote_port"] as? Int, 10808)
        XCTAssertEqual(obj["allow_cidrs"] as? [String], ["192.168.50.0/24"])
        XCTAssertEqual(obj["auto_start"] as? Bool, true)

        let decoded = try decoder.decode(TunnelConfigDto.self, from: encoded)
        XCTAssertEqual(decoded, tunnel)
    }

    func testTunnelFormatterAndCidrValidation() {
        let lr = TunnelConfigDto(id: "db", hostId: "h", mode: .localForward, localBind: "127.0.0.1", localPort: 5432, remoteHost: "10.0.1.5", remotePort: 5432)
        XCTAssertEqual(TunnelFormatter.flowSummary(for: lr), "Local 127.0.0.1:5432 ──▶ Remote 10.0.1.5:5432")

        let rl = TunnelConfigDto(id: "wh", hostId: "h", mode: .remoteForward, localPort: 8080, remotePort: 18080, remoteBind: "127.0.0.1", localHost: "127.0.0.1")
        XCTAssertEqual(TunnelFormatter.flowSummary(for: rl), "Remote 127.0.0.1:18080 ──▶ Local 127.0.0.1:8080")

        let d = TunnelConfigDto(id: "socks", hostId: "h", mode: .localDynamic, localBind: "127.0.0.1", localPort: 1080)
        XCTAssertEqual(TunnelFormatter.flowSummary(for: d), "Local 127.0.0.1:1080 ──▶ Remote SOCKS5")

        let r = TunnelConfigDto(id: "rsocks", hostId: "h", mode: .remoteDynamic, remotePort: 10808, remoteBind: "127.0.0.1", allowCidrs: ["192.168.50.0/24"], allowAll: false)
        XCTAssertEqual(TunnelFormatter.flowSummary(for: r), "Remote 127.0.0.1:10808 ◀── Local SOCKS5 (ACL: 192.168.50.0/24)")

        XCTAssertTrue(TunnelFormatter.isValidCidr("192.168.50.0/24"))
        XCTAssertTrue(TunnelFormatter.isValidCidr("10.0.0.1/32"))
        XCTAssertTrue(TunnelFormatter.isValidCidr("fd00::/48"))
        XCTAssertFalse(TunnelFormatter.isValidCidr("192.168.50.0/33"))
        XCTAssertFalse(TunnelFormatter.isValidCidr("not-a-cidr"))
        XCTAssertEqual(TunnelFormatter.formatBytes(1536), "1.5 KiB")
        XCTAssertEqual(TunnelFormatter.formatRate(2048), "2.0 KiB/s")
    }

    func testKeychainRoundtripAndCleanup() throws {
        let kc = KeychainService()
        let key = "test/swift-kc-\(UUID().uuidString)"
        let secret = "MacKeychain!Pass#2026-中文"

        _ = try? kc.deleteSecret(key: key)
        XCTAssertNil(try kc.getSecret(key: key))

        try kc.setSecret(key: key, secret: secret)
        XCTAssertEqual(try kc.getSecret(key: key), secret)
        XCTAssertEqual(try kc.getSecret(key: KeychainService.toKeyringReference(key)), secret)

        try kc.setSecret(key: key, secret: "updated-macos-secret")
        XCTAssertEqual(try kc.getSecret(key: key), "updated-macos-secret")

        let accounts = try kc.listManagedAccounts()
        XCTAssertTrue(accounts.contains(KeychainService.toAccountName(key)))

        XCTAssertTrue(try kc.deleteSecret(key: key))
        XCTAssertFalse(try kc.deleteSecret(key: key))
        XCTAssertNil(try kc.getSecret(key: key))
    }

    func testCliSymlinkInstallAndUninstallInTempDir() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("sshtun-symlink-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let fakeBin = tempDir.appendingPathComponent("sshtun-bin")
        try Data("#!/bin/sh\necho ok\n".utf8).write(to: fakeBin)
        let linkPath = tempDir.appendingPathComponent("bin/sshtun").path

        let svc = CliSymlinkService(symlinkPath: linkPath)
        XCTAssertEqual(svc.status(expectedTarget: fakeBin.path), .notInstalled)

        try svc.install(sourceBinary: fakeBin.path, allowAdminElevation: false)
        XCTAssertTrue(svc.status(expectedTarget: fakeBin.path).isInstalled)

        try svc.uninstall(allowAdminElevation: false)
        XCTAssertEqual(svc.status(expectedTarget: fakeBin.path), .notInstalled)
    }

    func testLaunchAtLoginFallbackRoundtrip() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("sshtun-launch-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let svc = LaunchAtLoginService(label: "io.github.sshtun.test", forceFallbackDir: tempDir)
        XCTAssertFalse(svc.currentStatus().enabled)
        XCTAssertEqual(svc.currentStatus().backend, .launchAgentFallback)

        try svc.setEnabled(true, executablePath: "/Applications/SSHTun.app/Contents/MacOS/SSHTunApp")
        XCTAssertTrue(svc.currentStatus().enabled)
        XCTAssertTrue(FileManager.default.fileExists(atPath: svc.fallbackPlistURL.path))

        try svc.setEnabled(false)
        XCTAssertFalse(svc.currentStatus().enabled)
    }

    func testPowerAndNetworkMonitorDebouncesEvents() {
        final class ReasonsBox: @unchecked Sendable {
            private let lock = NSLock()
            private var items: [String] = []
            func append(_ v: String) { lock.withLock { items.append(v) } }
            func snapshot() -> [String] { lock.withLock { items } }
        }

        let exp = expectation(description: "Debounced wake trigger fired once")
        let box = ReasonsBox()

        let monitor = PowerAndNetworkMonitor(debounceInterval: 0.15) { reason in
            box.append(reason)
            exp.fulfill()
        }
        monitor.start()
        defer { monitor.stop() }

        // Fire rapid bursts — debounce should collapse them to a single callback with the latest reason.
        monitor.notifyEvent(reason: "burst_1")
        monitor.notifyEvent(reason: "burst_2")
        monitor.notifyEvent(reason: "macos_workspace_did_wake")

        wait(for: [exp], timeout: 2.0)
        XCTAssertEqual(box.snapshot(), ["macos_workspace_did_wake"])
    }

    func testLiveDaemonUdsFourModesAndEventStream() async throws {
        guard let daemonExe = findBuiltDaemonBinary() else {
            throw XCTSkip("Built `sshtun` binary not found in target/{release,debug}")
        }

        // Use short `/tmp` path to stay well within macOS 104-byte `sockaddr_un.sun_path` limit.
        let shortId = String(UUID().uuidString.prefix(8))
        let tempDir = URL(fileURLWithPath: "/tmp/sshtun-e2e-\(shortId)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let socketPath = tempDir.appendingPathComponent("s.sock").path
        let configPath = tempDir.appendingPathComponent("config.toml").path

        let manager = DaemonProcessManager()
        defer { manager.stopOwnedProcessIfRunning() }

        let started = await manager.ensureDaemonRunning(
            endpoint: socketPath,
            explicitPath: daemonExe,
            configPath: configPath
        )
        XCTAssertTrue(started, "Daemon failed to start at \(socketPath)")

        // Verify strict 0600 UDS permissions on macOS
        let mode = TunnelFormatter.inspectUnixSocketPermissions(path: socketPath)
        XCTAssertEqual(mode, 0o600, "Expected 0600 UDS socket permissions")

        let client = try await UnixSocketIpcClient.connect(endpoint: socketPath)
        defer { client.close() }

        let ping = try await client.ping()
        XCTAssertTrue(ping.ok)
        let version = try await client.version()
        XCTAssertEqual(version.os, "macos")

        // Subscribe to real-time logs before triggering reconnect
        let stream = client.eventsStream()
        let subRes = try await client.subscribeEvents(includeMetrics: true, includeLogs: true)
        XCTAssertTrue(subRes.ok)

        // Upsert Host + all 4 tunnel modes
        let host = HostConfigDto(
            id: "mac-jump",
            name: "macOS Jump",
            hostname: "127.0.0.1",
            port: 2222,
            username: "ops",
            auth: .agent()
        )
        let upsertHostRes = try await client.hostUpsert(host)
        XCTAssertTrue(upsertHostRes.ok)

        let tunnels: [TunnelConfigDto] = [
            TunnelConfigDto(id: "t-lr", name: "DB", hostId: "mac-jump", mode: .localForward, localBind: "127.0.0.1", localPort: 15432, remoteHost: "10.0.1.5", remotePort: 5432),
            TunnelConfigDto(id: "t-rl", name: "Hook", hostId: "mac-jump", mode: .remoteForward, localPort: 8080, remotePort: 18080, remoteBind: "127.0.0.1", localHost: "127.0.0.1"),
            TunnelConfigDto(id: "t-d", name: "SOCKS5", hostId: "mac-jump", mode: .localDynamic, localBind: "127.0.0.1", localPort: 1080),
            TunnelConfigDto(id: "t-r", name: "RevSOCKS", hostId: "mac-jump", mode: .remoteDynamic, remotePort: 10808, remoteBind: "127.0.0.1", allowCidrs: ["192.168.50.0/24"], allowAll: false),
        ]
        for t in tunnels {
            let res = try await client.tunnelUpsert(t)
            XCTAssertTrue(res.ok)
        }

        let listed = try await client.tunnelList()
        XCTAssertEqual(listed.tunnels.count, 4)

        let probe = try await client.probePort(bindAddr: "127.0.0.1", port: 0)
        XCTAssertTrue(probe.available)

        let reconnect = try await client.triggerReconnect(reason: "swift_e2e_wake_test")
        XCTAssertTrue(reconnect.triggered)
        XCTAssertEqual(reconnect.reason, "swift_e2e_wake_test")

        // Verify pushed log event arrives over full-duplex UDS stream
        var gotReconnectLog = false
        for await ev in stream {
            if ev.type == "log", let msg = ev.message, msg.contains("swift_e2e_wake_test") {
                gotReconnectLog = true
                break
            }
        }
        XCTAssertTrue(gotReconnectLog)

        // Export TOML and verify pure-text content
        let exported = try await client.exportToml()
        XCTAssertTrue(exported.toml.contains("mac-jump"))
        XCTAssertTrue(exported.toml.contains("r-socks"))

        let reload = try await client.reloadConfig()
        XCTAssertEqual(reload.hostsCount, 1)
        XCTAssertEqual(reload.tunnelsCount, 4)

        // Cleanup
        for t in tunnels {
            let del = try await client.tunnelDelete(id: t.id)
            XCTAssertTrue(del.deleted)
        }
        let delHost = try await client.hostDelete(id: "mac-jump")
        XCTAssertTrue(delHost.deleted)
    }

    private func repoRoot() -> URL {
        // apps/macos/Tests/SSHTunCoreTests/SSHTunCoreTests.swift -> repo root
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
    }

    private func findBuiltDaemonBinary() -> String? {
        let root = repoRoot()
        for rel in ["target/release/sshtun", "target/debug/sshtun"] {
            let path = root.appendingPathComponent(rel).path
            if FileManager.default.isExecutableFile(atPath: path) {
                return path
            }
        }
        return nil
    }
}
