import AppKit
import SSHTunCore
import SwiftUI

struct MainWindowView: View {
    @Bindable var store: AppStore

    var body: some View {
        NavigationSplitView {
            sidebarView
                .navigationSplitViewColumnWidth(min: 210, ideal: 240, max: 300)
        } detail: {
            VStack(spacing: 0) {
                headerStatusBar
                if let banner = store.bannerMessage {
                    bannerBar(message: banner, isError: store.bannerIsError)
                }
                tunnelListView
                if store.showLogDrawer {
                    Divider()
                    logDrawerView
                        .frame(minHeight: 160, idealHeight: 200, maxHeight: 280)
                }
            }
            .background(.background)
        }
        .searchable(text: $store.searchText, placement: .toolbar, prompt: "Filter tunnels, hosts, ports…")
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    store.editingHost = nil
                    store.showHostSheet = true
                } label: {
                    Label("New Host", systemImage: "server.rack")
                }
                .help("Add SSH Host")

                Button {
                    store.editingTunnel = nil
                    store.showTunnelSheet = true
                } label: {
                    Label("New Tunnel", systemImage: "plus")
                }
                .disabled(store.hosts.isEmpty)
                .help(store.hosts.isEmpty ? "Add an SSH host first" : "Add SSH Tunnel")

                Button {
                    store.showImportSheet = true
                } label: {
                    Label("Import SSH Config", systemImage: "square.and.arrow.down")
                }
                .help("Import from ~/.ssh/config")

                Divider()

                Button {
                    Task { await store.refreshAll() }
                } label: {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
                .help("Refresh Hosts & Tunnels")

                Button {
                    withAnimation(.easeInOut(duration: 0.18)) {
                        store.showLogDrawer.toggle()
                    }
                } label: {
                    Label("Logs", systemImage: store.showLogDrawer ? "terminal.fill" : "terminal")
                }
                .help("Toggle Live Log Drawer")

                Menu {
                    Picker("Appearance", selection: $store.appearanceMode) {
                        ForEach(AppearanceMode.allCases) { mode in
                            Text(mode.displayName).tag(mode)
                        }
                    }
                } label: {
                    Label("Appearance", systemImage: appearanceIcon)
                }
                .help("Switch Appearance (System / Light / Dark)")

                Button {
                    store.showSettingsSheet = true
                } label: {
                    Label("Settings", systemImage: "gearshape")
                }
                .help("Settings, Login Item & CLI Symlink")
            }
        }
        .sheet(isPresented: $store.showHostSheet) {
            HostEditorSheet(store: store, existing: store.editingHost)
        }
        .sheet(isPresented: $store.showTunnelSheet) {
            TunnelEditorSheet(store: store, existing: store.editingTunnel)
        }
        .sheet(isPresented: $store.showImportSheet) {
            SshConfigImportSheet(store: store)
        }
        .sheet(isPresented: $store.showSettingsSheet) {
            SettingsSheet(store: store)
        }
        .sheet(item: $store.pendingChallenge) { challenge in
            TofuChallengeSheet(store: store, challenge: challenge)
        }
    }

    private var appearanceIcon: String {
        switch store.appearanceMode {
        case .system: return "circle.lefthalf.filled"
        case .light: return "sun.max"
        case .dark: return "moon.fill"
        }
    }

    // MARK: - Sidebar

    private var sidebarView: some View {
        List(selection: $store.sidebarSelection) {
            Section("Tunnels") {
                sidebarRow(
                    title: "All Tunnels",
                    systemImage: "point.3.connected.trianglepath.dotted",
                    badge: store.tunnels.count,
                    tag: .allTunnels
                )
                ForEach(TunnelModeWire.allCases) { mode in
                    sidebarRow(
                        title: mode.title,
                        systemImage: iconForMode(mode),
                        badge: store.count(for: mode),
                        tag: .mode(mode)
                    )
                }
            }

            Section {
                if store.hosts.isEmpty {
                    Text("No SSH hosts yet")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(.vertical, 4)
                } else {
                    ForEach(store.hosts) { host in
                        HStack(spacing: 8) {
                            Image(systemName: "desktopcomputer")
                                .foregroundStyle(.secondary)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(host.displayName)
                                    .lineLimit(1)
                                Text("\(host.username)@\(host.hostname):\(host.port)")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                            Spacer()
                            Text("\(store.count(forHost: host.id))")
                                .font(.caption2.monospacedDigit())
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(.quaternary, in: Capsule())
                        }
                        .tag(SidebarSelection.host(host.id))
                        .contextMenu {
                            Button("Test Connection") {
                                Task { _ = await store.testHost(id: host.id) }
                            }
                            Button("Edit Host…") {
                                store.editingHost = host
                                store.showHostSheet = true
                            }
                            Divider()
                            Button("Delete Host", role: .destructive) {
                                Task { await store.deleteHost(id: host.id) }
                            }
                        }
                    }
                }
            } header: {
                HStack {
                    Text("SSH Hosts")
                    Spacer()
                    Button {
                        store.editingHost = nil
                        store.showHostSheet = true
                    } label: {
                        Image(systemName: "plus")
                            .font(.caption)
                    }
                    .buttonStyle(.plain)
                    .help("Add SSH Host")
                }
            }
        }
        .listStyle(.sidebar)
    }

    private func sidebarRow(title: String, systemImage: String, badge: Int, tag: SidebarSelection) -> some View {
        HStack {
            Label(title, systemImage: systemImage)
            Spacer()
            Text("\(badge)")
                .font(.caption2.monospacedDigit())
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(.quaternary, in: Capsule())
        }
        .tag(tag)
    }

    private func iconForMode(_ mode: TunnelModeWire) -> String {
        switch mode {
        case .localForward: return "arrow.right.circle"
        case .remoteForward: return "arrow.left.circle"
        case .localDynamic: return "globe"
        case .remoteDynamic: return "arrow.uturn.backward.circle"
        }
    }

    // MARK: - Header Status Bar

    private var headerStatusBar: some View {
        HStack(spacing: 16) {
            HStack(spacing: 6) {
                Circle()
                    .fill(store.isConnected ? Color.green : Color.orange)
                    .frame(width: 8, height: 8)
                Text(store.connectionStatusText)
                    .font(.callout.weight(.medium))
            }

            Divider().frame(height: 16)

            Label("\(store.activeTunnelCount)/\(store.tunnels.count) Active", systemImage: "bolt.horizontal.fill")
                .font(.callout.monospacedDigit())
                .foregroundStyle(.secondary)

            HStack(spacing: 10) {
                Text("↑ \(TunnelFormatter.formatRate(store.totalTxPerSec))")
                Text("↓ \(TunnelFormatter.formatRate(store.totalRxPerSec))")
            }
            .font(.callout.monospacedDigit())
            .foregroundStyle(.secondary)

            Spacer()

            Button("Reconnect All") {
                Task { await store.triggerManualReconnect() }
            }
            .controlSize(.small)
            .disabled(!store.isConnected)

            Button("Start All") {
                Task { await store.startAllTunnels() }
            }
            .controlSize(.small)
            .disabled(!store.isConnected || store.tunnels.isEmpty)

            Button("Stop All") {
                Task { await store.stopAllTunnels() }
            }
            .controlSize(.small)
            .disabled(!store.isConnected || store.runningTunnelCount == 0)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(.ultraThinMaterial)
        .overlay(alignment: .bottom) { Divider() }
    }

    private func bannerBar(message: String, isError: Bool) -> some View {
        HStack(spacing: 8) {
            Image(systemName: isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                .foregroundStyle(isError ? .red : .green)
            Text(message)
                .font(.caption)
                .lineLimit(2)
            Spacer()
            Button {
                store.bannerMessage = nil
            } label: {
                Image(systemName: "xmark")
                    .font(.caption2)
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 7)
        .background(isError ? Color.red.opacity(0.12) : Color.green.opacity(0.10))
    }

    // MARK: - Tunnel Cards List

    private var tunnelListView: some View {
        Group {
            if store.filteredTunnels.isEmpty {
                ContentUnavailableView {
                    Label(
                        store.tunnels.isEmpty ? "No SSH Tunnels Configured" : "No Matching Tunnels",
                        systemImage: "network"
                    )
                } description: {
                    Text(
                        store.hosts.isEmpty
                            ? "Add an SSH Host or import ~/.ssh/config to create L-R, R-L, -D, or -R tunnels."
                            : "Click \"New Tunnel\" to add a tunnel in L-R, R-L, -D, or -R mode."
                    )
                } actions: {
                    if store.hosts.isEmpty {
                        Button("Add SSH Host") {
                            store.editingHost = nil
                            store.showHostSheet = true
                        }
                        .buttonStyle(.borderedProminent)
                        Button("Import ~/.ssh/config") {
                            store.showImportSheet = true
                        }
                    } else if store.tunnels.isEmpty {
                        Button("New Tunnel") {
                            store.editingTunnel = nil
                            store.showTunnelSheet = true
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 10) {
                        ForEach(store.filteredTunnels) { status in
                            TunnelCardView(store: store, status: status)
                        }
                    }
                    .padding(16)
                }
            }
        }
    }

    // MARK: - Collapsible Log Drawer

    private var logDrawerView: some View {
        VStack(spacing: 0) {
            HStack {
                Label("Live Daemon Logs", systemImage: "terminal")
                    .font(.caption.weight(.semibold))
                Spacer()
                Text("\(store.logs.count) lines")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
                Button("Clear") {
                    store.clearLogs()
                }
                .controlSize(.mini)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .background(.bar)

            Divider()

            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 3) {
                        ForEach(store.logs) { entry in
                            HStack(alignment: .firstTextBaseline, spacing: 8) {
                                Text(shortTimestamp(entry.timestamp))
                                    .foregroundStyle(.secondary)
                                Text(entry.level.uppercased())
                                    .foregroundStyle(colorForLevel(entry.level))
                                    .frame(width: 44, alignment: .leading)
                                if let tid = entry.tunnelId {
                                    Text("[\(tid)]")
                                        .foregroundStyle(.blue)
                                }
                                Text(entry.message)
                                    .textSelection(.enabled)
                                Spacer(minLength: 0)
                            }
                            .font(.system(.caption, design: .monospaced))
                            .id(entry.id)
                        }
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                }
                .onChange(of: store.logs.count) { _, _ in
                    if let last = store.logs.last {
                        proxy.scrollTo(last.id, anchor: .bottom)
                    }
                }
            }
        }
    }

    private func shortTimestamp(_ iso: String) -> String {
        if let tIdx = iso.firstIndex(of: "T") {
            let afterT = iso[iso.index(after: tIdx)...]
            return String(afterT.prefix(8))
        }
        return String(iso.prefix(8))
    }

    private func colorForLevel(_ level: String) -> Color {
        switch level.lowercased() {
        case "error": return .red
        case "warn": return .orange
        case "debug": return .secondary
        default: return .green
        }
    }
}

// MARK: - Tunnel Card

private struct TunnelCardView: View {
    let store: AppStore
    let status: TunnelStatusDto

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 10) {
                modeBadge(status.config.mode)

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(status.config.displayName)
                            .font(.headline)
                        Text("via \(status.config.hostId)")
                            .font(.caption)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(.quaternary, in: Capsule())
                        if status.config.autoStart {
                            Text("Auto")
                                .font(.caption2.weight(.medium))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.accentColor.opacity(0.15), in: Capsule())
                                .foregroundStyle(Color.accentColor)
                        }
                    }
                    Text(TunnelFormatter.flowSummary(for: status.config))
                        .font(.system(.callout, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }

                Spacer()

                statusPill(status.state)

                HStack(spacing: 6) {
                    Button {
                        Task { await store.toggleTunnel(status) }
                    } label: {
                        Image(systemName: status.state.isRunning ? "stop.fill" : "play.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(status.state.isRunning ? .red : .accentColor)
                    .controlSize(.small)
                    .help(status.state.isRunning ? "Stop Tunnel" : "Start Tunnel")

                    Button {
                        Task { await store.restartTunnel(id: status.config.id) }
                    } label: {
                        Image(systemName: "arrow.triangle.2.circlepath")
                    }
                    .controlSize(.small)
                    .disabled(!status.state.isRunning)
                    .help("Restart Tunnel")

                    Button {
                        store.editingTunnel = status.config
                        store.showTunnelSheet = true
                    } label: {
                        Image(systemName: "pencil")
                    }
                    .controlSize(.small)
                    .help("Edit Tunnel")

                    Button(role: .destructive) {
                        Task { await store.deleteTunnel(id: status.config.id) }
                    } label: {
                        Image(systemName: "trash")
                    }
                    .controlSize(.small)
                    .help("Delete Tunnel")
                }
            }

            HStack(spacing: 16) {
                Label("TX \(TunnelFormatter.formatRate(status.metrics.txBytesPerSec)) (\(TunnelFormatter.formatBytes(status.metrics.bytesTx)))", systemImage: "arrow.up")
                Label("RX \(TunnelFormatter.formatRate(status.metrics.rxBytesPerSec)) (\(TunnelFormatter.formatBytes(status.metrics.bytesRx)))", systemImage: "arrow.down")
                Label("Conns \(status.metrics.activeConnections) / \(status.metrics.totalConnections)", systemImage: "link")
                if status.metrics.reconnectCount > 0 {
                    Label("Reconnects \(status.metrics.reconnectCount)", systemImage: "arrow.clockwise")
                        .foregroundStyle(.orange)
                }
                Spacer()
            }
            .font(.caption.monospacedDigit())
            .foregroundStyle(.secondary)
        }
        .padding(14)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(.separator.opacity(0.6), lineWidth: 1)
        )
    }

    private func modeBadge(_ mode: TunnelModeWire) -> some View {
        let color: Color
        switch mode {
        case .localForward: color = .blue
        case .remoteForward: color = .purple
        case .localDynamic: color = .teal
        case .remoteDynamic: color = .orange
        }
        return Text(mode.shortLabel)
            .font(.system(.caption, design: .monospaced).weight(.bold))
            .foregroundStyle(.white)
            .frame(width: 40, height: 24)
            .background(color, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
    }

    private func statusPill(_ state: TunnelStateDto) -> some View {
        let color: Color
        switch state.state {
        case "active": color = .green
        case "connecting", "reconnecting": color = .orange
        case "error": color = .red
        default: color = .secondary
        }
        return HStack(spacing: 5) {
            Circle().fill(color).frame(width: 7, height: 7)
            Text(TunnelFormatter.stateLabel(for: state))
                .font(.caption.weight(.medium))
                .lineLimit(1)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 4)
        .background(color.opacity(0.14), in: Capsule())
    }
}
