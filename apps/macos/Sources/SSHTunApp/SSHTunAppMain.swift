import AppKit
import Foundation
import SSHTunCore
import SwiftUI

struct LaunchOptions {
    var socketEndpoint: String = TunnelFormatter.defaultSocketPath()
    var noSpawnDaemon: Bool = false
    var smokeTest: Bool = false
    var reportPath: String?

    static func parse(_ args: [String] = CommandLine.arguments) -> LaunchOptions {
        var opts = LaunchOptions()
        var idx = 1
        while idx < args.count {
            let arg = args[idx]
            switch arg {
            case "--socket":
                if idx + 1 < args.count {
                    opts.socketEndpoint = args[idx + 1]
                    idx += 1
                }
            case "--no-spawn-daemon":
                opts.noSpawnDaemon = true
            case "--smoke-test":
                opts.smokeTest = true
            case "--report":
                if idx + 1 < args.count {
                    opts.reportPath = args[idx + 1]
                    idx += 1
                }
            default:
                break
            }
            idx += 1
        }
        return opts
    }
}

struct SmokeTestReport: Codable {
    let connected: Bool
    let socketPermissionsOctal: String
    let menuBarRegistered: Bool
    let tunnelsCount: Int
    let hideToMenuBarOk: Bool
    let restoreFromMenuBarOk: Bool
    let appearanceSwitchOk: Bool
    let keychainRoundtripOk: Bool
    let launchAtLoginBackend: String
    let wakeupReconnectTriggered: Bool
    let wakeupReason: String
    let notificationDispatched: Bool

    enum CodingKeys: String, CodingKey {
        case connected
        case socketPermissionsOctal = "socket_permissions_octal"
        case menuBarRegistered = "menu_bar_registered"
        case tunnelsCount = "tunnels_count"
        case hideToMenuBarOk = "hide_to_menubar_ok"
        case restoreFromMenuBarOk = "restore_from_menubar_ok"
        case appearanceSwitchOk = "appearance_switch_ok"
        case keychainRoundtripOk = "keychain_roundtrip_ok"
        case launchAtLoginBackend = "launch_at_login_backend"
        case wakeupReconnectTriggered = "wakeup_reconnect_triggered"
        case wakeupReason = "wakeup_reason"
        case notificationDispatched = "notification_dispatched"
    }
}

@main
struct SSHTunMacMain {
    static func main() {
        let app = NSApplication.shared
        let delegate = SSHTunAppDelegate(options: LaunchOptions.parse())
        app.delegate = delegate
        app.setActivationPolicy(.regular)
        app.run()
    }
}

@MainActor
final class SSHTunAppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    private let options: LaunchOptions
    private let store: AppStore
    private var mainWindow: NSWindow?
    private var statusItem: NSStatusItem?
    private var allowWindowClose: Bool = false

    init(options: LaunchOptions) {
        self.options = options
        self.store = AppStore(
            socketEndpoint: options.socketEndpoint,
            spawnDaemonIfNeeded: !options.noSpawnDaemon
        )
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupApplicationMenu()
        setupMenuBarStatusItem()
        setupMainWindow()

        store.onMenuStateChanged = { [weak self] in
            self?.rebuildStatusBarMenu()
        }
        store.onChallengeArrived = { [weak self] in
            self?.showMainWindow()
        }

        store.start()
        rebuildStatusBarMenu()

        if options.smokeTest {
            Task { @MainActor [weak self] in
                await self?.runSmokeTest()
            }
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag {
            showMainWindow()
        }
        return true
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        // Keep running in the macOS menu bar when main window is hidden.
        false
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if allowWindowClose {
            return true
        }
        // Hide to menu bar instead of terminating active SSH tunnels.
        sender.orderOut(nil)
        return false
    }

    // MARK: - Window & Native Menu Bar Setup

    private func setupMainWindow() {
        let contentView = MainWindowView(store: store)
        let hostingController = NSHostingController(rootView: contentView)

        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1060, height: 680),
            styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        window.title = "SSHTun"
        window.minSize = NSSize(width: 820, height: 520)
        window.titlebarAppearsTransparent = false
        window.toolbarStyle = .unified
        window.contentViewController = hostingController
        window.delegate = self
        window.center()
        window.makeKeyAndOrderFront(nil)
        self.mainWindow = window

        if !options.smokeTest {
            NSApp.activate(ignoringOtherApps: true)
        }
    }

    private func setupMenuBarStatusItem() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = item.button {
            button.image = NSImage(
                systemSymbolName: "network",
                accessibilityDescription: "SSHTun"
            )
            button.imagePosition = .imageLeading
            button.title = ""
        }
        self.statusItem = item
    }

    private func rebuildStatusBarMenu() {
        guard let item = statusItem else { return }
        let active = store.activeTunnelCount
        if let button = item.button {
            button.title = active > 0 ? " \(active)" : ""
            button.toolTip = "SSHTun — \(active)/\(store.tunnels.count) tunnels active"
        }

        let menu = NSMenu()

        let header = NSMenuItem(
            title: store.isConnected
                ? "SSHTun • \(active)/\(store.tunnels.count) Active"
                : "SSHTun • Reconnecting…",
            action: nil,
            keyEquivalent: ""
        )
        header.isEnabled = false
        menu.addItem(header)
        menu.addItem(.separator())

        if store.tunnels.isEmpty {
            let empty = NSMenuItem(title: "No tunnels configured", action: nil, keyEquivalent: "")
            empty.isEnabled = false
            menu.addItem(empty)
        } else {
            for t in store.tunnels {
                let title = "[\(t.config.mode.shortLabel)] \(t.config.displayName) — \(TunnelFormatter.stateLabel(for: t.state))"
                let mi = NSMenuItem(
                    title: title,
                    action: #selector(toggleTunnelFromMenu(_:)),
                    keyEquivalent: ""
                )
                mi.target = self
                mi.representedObject = t.config.id
                mi.state = t.state.isRunning ? .on : .off
                menu.addItem(mi)
            }
        }

        menu.addItem(.separator())

        let showItem = NSMenuItem(title: "Show Main Window", action: #selector(showMainWindowAction), keyEquivalent: "o")
        showItem.target = self
        menu.addItem(showItem)

        let reconnectItem = NSMenuItem(title: "Reconnect All Active", action: #selector(reconnectAllAction), keyEquivalent: "r")
        reconnectItem.target = self
        menu.addItem(reconnectItem)

        let stopAllItem = NSMenuItem(title: "Stop All Tunnels", action: #selector(stopAllAction), keyEquivalent: "")
        stopAllItem.target = self
        stopAllItem.isEnabled = store.runningTunnelCount > 0
        menu.addItem(stopAllItem)

        menu.addItem(.separator())

        let quitUiItem = NSMenuItem(title: "Quit UI (Keep Tunnels Running)", action: #selector(quitKeepDaemonAction), keyEquivalent: "q")
        quitUiItem.target = self
        menu.addItem(quitUiItem)

        let quitAllItem = NSMenuItem(title: "Quit Completely (Stop Daemon)", action: #selector(quitStopDaemonAction), keyEquivalent: "")
        quitAllItem.target = self
        menu.addItem(quitAllItem)

        item.menu = menu
    }

    private func setupApplicationMenu() {
        let mainMenu = NSMenu()

        let appMenuItem = NSMenuItem()
        mainMenu.addItem(appMenuItem)
        let appMenu = NSMenu()
        appMenuItem.submenu = appMenu

        let settingsItem = NSMenuItem(title: "Settings…", action: #selector(openSettingsAction), keyEquivalent: ",")
        settingsItem.target = self
        appMenu.addItem(settingsItem)
        appMenu.addItem(.separator())

        let hideItem = NSMenuItem(title: "Hide SSHTun", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        appMenu.addItem(hideItem)
        appMenu.addItem(.separator())

        let quitKeep = NSMenuItem(title: "Quit UI (Keep Tunnels Running)", action: #selector(quitKeepDaemonAction), keyEquivalent: "q")
        quitKeep.target = self
        appMenu.addItem(quitKeep)

        let quitAll = NSMenuItem(title: "Quit Completely (Stop Daemon)", action: #selector(quitStopDaemonAction), keyEquivalent: "")
        quitAll.target = self
        appMenu.addItem(quitAll)

        // Standard Edit menu so Cmd+C / Cmd+V / Cmd+A work in all text fields
        let editMenuItem = NSMenuItem()
        mainMenu.addItem(editMenuItem)
        let editMenu = NSMenu(title: "Edit")
        editMenuItem.submenu = editMenu
        editMenu.addItem(withTitle: "Undo", action: Selector(("undo:")), keyEquivalent: "z")
        editMenu.addItem(withTitle: "Redo", action: Selector(("redo:")), keyEquivalent: "Z")
        editMenu.addItem(.separator())
        editMenu.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")

        NSApp.mainMenu = mainMenu
    }

    // MARK: - Menu Actions

    private func showMainWindow() {
        guard let window = mainWindow else { return }
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func showMainWindowAction() {
        showMainWindow()
    }

    @objc private func openSettingsAction() {
        showMainWindow()
        store.showSettingsSheet = true
    }

    @objc private func toggleTunnelFromMenu(_ sender: NSMenuItem) {
        guard let tid = sender.representedObject as? String,
              let status = store.tunnels.first(where: { $0.config.id == tid }) else {
            return
        }
        Task { await store.toggleTunnel(status) }
    }

    @objc private func reconnectAllAction() {
        Task { await store.triggerManualReconnect() }
    }

    @objc private func stopAllAction() {
        Task { await store.stopAllTunnels() }
    }

    @objc private func quitKeepDaemonAction() {
        allowWindowClose = true
        store.stopClientOnly()
        NSApp.terminate(nil)
    }

    @objc private func quitStopDaemonAction() {
        allowWindowClose = true
        Task {
            await store.stopDaemonAndClient()
            NSApp.terminate(nil)
        }
    }

    // MARK: - Automated Live Smoke Test (`--smoke-test`)

    private func runSmokeTest() async {
        // Wait up to 8s for IPC connection and initial tunnel list load.
        for _ in 0..<80 {
            if store.isConnected && !store.tunnels.isEmpty {
                break
            }
            try? await Task.sleep(for: .milliseconds(100))
        }

        let sockPerm = TunnelFormatter.inspectUnixSocketPermissions(path: options.socketEndpoint)
        let sockOctal = sockPerm.map { String(format: "0%o", $0) } ?? "none"
        let menuRegistered = (statusItem != nil && statusItem?.menu != nil)

        // 1. Test hide-to-menubar via close interception & restore
        var hideOk = false
        var restoreOk = false
        if let window = mainWindow {
            _ = windowShouldClose(window)
            hideOk = !window.isVisible
            window.makeKeyAndOrderFront(nil)
            restoreOk = window.isVisible
        }

        // 2. Test Light / Dark / System appearance switching
        store.appearanceMode = .dark
        let darkOk = NSApp.appearance?.name == .darkAqua
        store.appearanceMode = .light
        let lightOk = NSApp.appearance?.name == .aqua
        store.appearanceMode = .system
        let systemOk = NSApp.appearance == nil
        let appearanceOk = darkOk && lightOk && systemOk

        // 3. Test macOS Keychain roundtrip from inside the live app process
        let kcKey = "smoke/app-\(UUID().uuidString)"
        var kcOk = false
        do {
            try store.keychainService.setSecret(key: kcKey, secret: "SmokeSecret#2026")
            let readBack = try store.keychainService.getSecret(key: kcKey)
            let deleted = try store.keychainService.deleteSecret(key: kcKey)
            kcOk = (readBack == "SmokeSecret#2026" && deleted)
        } catch {
            kcOk = false
        }

        // 4. Test sleep/wake monitor -> system.trigger_reconnect RPC
        store.triggerSimulatedWakeForSmokeTest(reason: "macos_workspace_did_wake")
        for _ in 0..<30 {
            if store.wakeupReconnectTriggered {
                break
            }
            try? await Task.sleep(for: .milliseconds(100))
        }

        let launchStatus = store.launchAtLoginService.currentStatus()
        let report = SmokeTestReport(
            connected: store.isConnected,
            socketPermissionsOctal: sockOctal,
            menuBarRegistered: menuRegistered,
            tunnelsCount: store.tunnels.count,
            hideToMenuBarOk: hideOk,
            restoreFromMenuBarOk: restoreOk,
            appearanceSwitchOk: appearanceOk,
            keychainRoundtripOk: kcOk,
            launchAtLoginBackend: launchStatus.backend.rawValue,
            wakeupReconnectTriggered: store.wakeupReconnectTriggered,
            wakeupReason: store.lastWakeReconnectReason ?? "",
            notificationDispatched: store.notifications.dispatchedCount > 0
        )

        if let reportPath = options.reportPath {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            if let data = try? encoder.encode(report) {
                try? data.write(to: URL(fileURLWithPath: reportPath))
            }
        }

        allowWindowClose = true
        store.stopClientOnly()
        NSApp.terminate(nil)
    }
}
