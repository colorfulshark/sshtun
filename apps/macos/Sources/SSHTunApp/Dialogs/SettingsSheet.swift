import AppKit
import SSHTunCore
import SwiftUI

struct SettingsSheet: View {
    @Bindable var store: AppStore
    @Environment(\.dismiss) private var dismiss

    @State private var launchStatus: LaunchAtLoginStatus?
    @State private var launchEnabled: Bool = false
    @State private var cliStatus: CliSymlinkStatus = .notInstalled
    @State private var statusMessage: String?
    @State private var statusIsError: Bool = false

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("SSHTun Settings")
                    .font(.title3.weight(.semibold))
                Spacer()
            }
            .padding(.horizontal, 20)
            .padding(.top, 18)
            .padding(.bottom, 10)

            Divider()

            Form {
                Section("macOS Integration") {
                    Toggle("Launch SSHTun at Login", isOn: Binding(
                        get: { launchEnabled },
                        set: { newValue in toggleLaunchAtLogin(newValue) }
                    ))
                    if let launchStatus {
                        HStack {
                            Text("Backend: \(launchStatus.backend.rawValue)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Text(launchStatus.detail)
                                .font(.caption)
                                .foregroundStyle(launchStatus.requiresApproval ? .orange : .secondary)
                        }
                    }

                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Command-Line Tool (`/usr/local/bin/sshtun`)")
                            Text(cliStatusDescription)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if cliStatus.isInstalled {
                            Button("Uninstall CLI") { uninstallCliSymlink() }
                        } else {
                            Button("Install CLI Symlink") { installCliSymlink() }
                                .buttonStyle(.borderedProminent)
                        }
                    }

                    Picker("Appearance", selection: $store.appearanceMode) {
                        ForEach(AppearanceMode.allCases) { mode in
                            Text(mode.displayName).tag(mode)
                        }
                    }
                    .pickerStyle(.segmented)
                }

                Section("Daemon & Pure-Text TOML Configuration") {
                    LabeledContent("IPC Socket", value: store.socketEndpoint)
                    if let mode = TunnelFormatter.inspectUnixSocketPermissions(path: store.socketEndpoint) {
                        LabeledContent("Socket Permissions", value: String(format: "0%o (LOCAL_PEERCRED UID enforced)", mode))
                    }
                    if let ver = store.daemonVersion, let ping = store.daemonPing {
                        LabeledContent("Daemon", value: "v\(ver.version) (\(ver.os)/\(ver.arch), PID \(ping.pid))")
                    }

                    HStack {
                        Button("Reload TOML from Disk") {
                            Task { await store.reloadConfigFromDisk() }
                        }
                        Button("Export TOML…") {
                            Task { await exportToml() }
                        }
                        Button("Reveal Config Folder") {
                            revealConfigFolder()
                        }
                    }
                }
            }
            .formStyle(.grouped)

            if let statusMessage {
                Text(statusMessage)
                    .font(.caption)
                    .foregroundStyle(statusIsError ? .red : .green)
                    .padding(.horizontal, 20)
                    .padding(.bottom, 8)
            }

            Divider()

            HStack {
                Spacer()
                Button("Done") { dismiss() }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
            }
            .padding(16)
        }
        .frame(width: 560, height: 470)
        .onAppear { refreshSystemStatus() }
    }

    private var cliStatusDescription: String {
        switch cliStatus {
        case .installed(let target):
            return "Linked to \(target)"
        case .pointsElsewhere(let target):
            return "Currently linked to \(target)"
        case .regularFileExists:
            return "A non-symlink file already exists at /usr/local/bin/sshtun"
        case .notInstalled:
            return "Not installed — click to symlink bundled `sshtun` into PATH"
        }
    }

    private func refreshSystemStatus() {
        let ls = store.launchAtLoginService.currentStatus()
        launchStatus = ls
        launchEnabled = ls.enabled
        cliStatus = store.cliSymlinkService.status()
    }

    private func toggleLaunchAtLogin(_ enable: Bool) {
        do {
            try store.launchAtLoginService.setEnabled(enable)
            refreshSystemStatus()
            statusIsError = false
            statusMessage = enable ? "Launch at Login enabled." : "Launch at Login disabled."
        } catch {
            refreshSystemStatus()
            statusIsError = true
            statusMessage = "Launch at Login error: \(error.localizedDescription)"
        }
    }

    private func installCliSymlink() {
        do {
            try store.cliSymlinkService.install(allowAdminElevation: true)
            refreshSystemStatus()
            statusIsError = false
            statusMessage = "Installed symlink at /usr/local/bin/sshtun."
        } catch {
            statusIsError = true
            statusMessage = error.localizedDescription
        }
    }

    private func uninstallCliSymlink() {
        do {
            try store.cliSymlinkService.uninstall(allowAdminElevation: true)
            refreshSystemStatus()
            statusIsError = false
            statusMessage = "Removed /usr/local/bin/sshtun symlink."
        } catch {
            statusIsError = true
            statusMessage = error.localizedDescription
        }
    }

    private func exportToml() async {
        do {
            let toml = try await store.exportTomlString()
            let panel = NSSavePanel()
            panel.nameFieldStringValue = "sshtun-export.toml"
            panel.allowedContentTypes = [.plainText]
            if panel.runModal() == .OK, let url = panel.url {
                try toml.write(to: url, atomically: true, encoding: .utf8)
                statusIsError = false
                statusMessage = "Exported configuration to \(url.path)."
            }
        } catch {
            statusIsError = true
            statusMessage = "Export failed: \(error.localizedDescription)"
        }
    }

    private func revealConfigFolder() {
        let dir = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/sshtun", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        NSWorkspace.shared.activateFileViewerSelecting([dir])
    }
}
