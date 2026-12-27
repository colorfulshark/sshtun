import SSHTunCore
import SwiftUI

struct TunnelEditorSheet: View {
    let store: AppStore
    let existing: TunnelConfigDto?
    @Environment(\.dismiss) private var dismiss

    @State private var id: String = ""
    @State private var name: String = ""
    @State private var hostId: String = ""
    @State private var mode: TunnelModeWire = .localForward

    @State private var localBind: String = "127.0.0.1"
    @State private var localPort: String = "15432"
    @State private var remoteHost: String = "127.0.0.1"
    @State private var remotePort: String = "5432"

    @State private var remoteBind: String = "127.0.0.1"
    @State private var localHost: String = "127.0.0.1"

    @State private var enableSocksAuth: Bool = false
    @State private var socksUsername: String = ""
    @State private var socksPassword: String = ""

    @State private var allowCidrsText: String = "192.168.50.0/24"
    @State private var allowAll: Bool = false

    @State private var autoStart: Bool = false
    @State private var reconnectEnabled: Bool = true
    @State private var notes: String = ""

    @State private var portProbeMessage: String?
    @State private var portProbeAvailable: Bool?
    @State private var errorMessage: String?
    @State private var isSaving: Bool = false

    var isEditing: Bool { existing != nil }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text(isEditing ? "Edit Tunnel" : "New SSH Tunnel")
                    .font(.title3.weight(.semibold))
                Spacer()
            }
            .padding(.horizontal, 20)
            .padding(.top, 18)
            .padding(.bottom, 10)

            Divider()

            Form {
                Section("General") {
                    TextField("Tunnel ID", text: $id)
                        .disabled(isEditing)
                    TextField("Display Name", text: $name)
                    Picker("SSH Host", selection: $hostId) {
                        ForEach(store.hosts) { h in
                            Text("\(h.displayName) (\(h.username)@\(h.hostname))").tag(h.id)
                        }
                    }
                    Picker("Tunnel Mode", selection: $mode) {
                        ForEach(TunnelModeWire.allCases) { m in
                            Text(m.title).tag(m)
                        }
                    }
                }

                modeSpecificSection

                Section("Flow Preview") {
                    Text(TunnelFormatter.flowSummary(for: previewConfig))
                        .font(.system(.callout, design: .monospaced))
                        .foregroundStyle(Color.accentColor)
                }

                Section("Lifecycle") {
                    Toggle("Auto-start when daemon launches", isOn: $autoStart)
                    Toggle("Automatic reconnect with exponential backoff", isOn: $reconnectEnabled)
                    TextField("Notes (optional)", text: $notes)
                }
            }
            .formStyle(.grouped)

            if let errorMessage {
                Text(errorMessage)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .padding(.horizontal, 20)
                    .padding(.bottom, 6)
            }

            Divider()

            HStack {
                Button("Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Spacer()
                Button("Save Tunnel") {
                    Task { await save() }
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(isSaving)
            }
            .padding(16)
        }
        .frame(width: 560, height: 610)
        .onAppear { populateFromExisting() }
    }

    @ViewBuilder
    private var modeSpecificSection: some View {
        switch mode {
        case .localForward:
            Section("L-R Local Forward (Local ──▶ Remote)") {
                HStack {
                    TextField("Local Bind", text: $localBind)
                    TextField("Local Port", text: $localPort).frame(width: 90)
                    Button("Probe Port") {
                        Task { await probeCurrentLocalPort() }
                    }
                    .controlSize(.small)
                }
                probeBanner
                if !TunnelFormatter.isLoopbackBind(localBind) {
                    Label("Listening on non-loopback address exposes this port on your LAN.", systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
                HStack {
                    TextField("Remote Target Host", text: $remoteHost)
                    TextField("Remote Port", text: $remotePort).frame(width: 90)
                }
            }

        case .remoteForward:
            Section("R-L Remote Forward (Remote ──▶ Local)") {
                HStack {
                    TextField("Remote Bind", text: $remoteBind)
                    TextField("Remote Port", text: $remotePort).frame(width: 90)
                }
                if !TunnelFormatter.isLoopbackBind(remoteBind) {
                    Label("Non-loopback remote bind requires `GatewayPorts yes/clientspecified` in remote sshd_config.", systemImage: "info.circle.fill")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
                HStack {
                    TextField("Local Target Host", text: $localHost)
                    TextField("Local Port", text: $localPort).frame(width: 90)
                }
            }

        case .localDynamic:
            Section("-D Local Dynamic SOCKS5 Proxy") {
                HStack {
                    TextField("Local Bind", text: $localBind)
                    TextField("Local Port", text: $localPort).frame(width: 90)
                    Button("Probe Port") {
                        Task { await probeCurrentLocalPort() }
                    }
                    .controlSize(.small)
                }
                probeBanner
                if !TunnelFormatter.isLoopbackBind(localBind) && !enableSocksAuth {
                    Label("Non-loopback SOCKS5 proxy without auth allows LAN hosts to proxy traffic!", systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
                socksAuthFields
            }

        case .remoteDynamic:
            Section("-R Reverse Dynamic SOCKS5 Proxy & Local ACL") {
                HStack {
                    TextField("Remote Bind", text: $remoteBind)
                    TextField("Remote Port", text: $remotePort).frame(width: 90)
                }
                if !TunnelFormatter.isLoopbackBind(remoteBind) {
                    Label("Recommended: keep remote bind on 127.0.0.1 unless remote sshd GatewayPorts is explicitly audited.", systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
                TextField("Allowed Local Outbound CIDRs (comma-separated)", text: $allowCidrsText)
                    .disabled(allowAll)
                Toggle("Allow All Local Outbound Destinations (bypass CIDR allowlist)", isOn: $allowAll)
                if allowAll {
                    Label("Warning: Remote side can reach any host reachable from this Mac!", systemImage: "exclamationmark.shield.fill")
                        .font(.caption)
                        .foregroundStyle(.red)
                }
                socksAuthFields
            }
        }
    }

    @ViewBuilder
    private var probeBanner: some View {
        if let msg = portProbeMessage {
            Label(msg, systemImage: portProbeAvailable == true ? "checkmark.circle.fill" : "xmark.octagon.fill")
                .font(.caption)
                .foregroundStyle(portProbeAvailable == true ? .green : .red)
        }
    }

    @ViewBuilder
    private var socksAuthFields: some View {
        Toggle("Require SOCKS5 Username / Password", isOn: $enableSocksAuth)
        if enableSocksAuth {
            TextField("SOCKS5 Username", text: $socksUsername)
            SecureField(
                existing?.auth != nil
                    ? "Password stored in Keychain (leave blank to keep)"
                    : "SOCKS5 Password (stored in macOS Keychain)",
                text: $socksPassword
            )
        }
    }

    private var previewConfig: TunnelConfigDto {
        let lp = UInt16(localPort) ?? 0
        let rp = UInt16(remotePort) ?? 0
        let parsed = TunnelFormatter.parseCidrList(allowCidrsText)
        let auth: Socks5AuthDto? = enableSocksAuth
            ? Socks5AuthDto(username: socksUsername, password: "***")
            : nil

        return TunnelConfigDto(
            id: id.isEmpty ? "preview" : id,
            name: name,
            hostId: hostId,
            mode: mode,
            localBind: (mode == .localForward || mode == .localDynamic) ? localBind : nil,
            localPort: (mode == .localForward || mode == .remoteForward || mode == .localDynamic) ? lp : nil,
            remoteHost: mode == .localForward ? remoteHost : nil,
            remotePort: (mode == .localForward || mode == .remoteForward || mode == .remoteDynamic) ? rp : nil,
            remoteBind: (mode == .remoteForward || mode == .remoteDynamic) ? remoteBind : nil,
            localHost: mode == .remoteForward ? localHost : nil,
            auth: (mode == .localDynamic || mode == .remoteDynamic) ? auth : nil,
            allowCidrs: mode == .remoteDynamic ? parsed.cidrs : nil,
            allowAll: mode == .remoteDynamic ? allowAll : nil,
            autoStart: autoStart
        )
    }

    private func populateFromExisting() {
        if let t = existing {
            id = t.id
            name = t.name
            hostId = t.hostId
            mode = t.mode
            localBind = t.localBind ?? "127.0.0.1"
            if let lp = t.localPort { localPort = String(lp) }
            remoteHost = t.remoteHost ?? "127.0.0.1"
            if let rp = t.remotePort { remotePort = String(rp) }
            remoteBind = t.remoteBind ?? "127.0.0.1"
            localHost = t.localHost ?? "127.0.0.1"
            if let auth = t.auth {
                enableSocksAuth = true
                socksUsername = auth.username
            }
            if let cidrs = t.allowCidrs {
                allowCidrsText = cidrs.joined(separator: ", ")
            }
            allowAll = t.allowAll ?? false
            autoStart = t.autoStart
            reconnectEnabled = t.reconnect.enabled
            notes = t.notes ?? ""
        } else {
            hostId = store.hosts.first?.id ?? ""
        }
    }

    private func probeCurrentLocalPort() async {
        guard let portNum = UInt16(localPort.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            portProbeAvailable = false
            portProbeMessage = "Invalid local port number."
            return
        }
        do {
            let res = try await store.probePort(bindAddr: localBind, port: portNum)
            portProbeAvailable = res.available
            portProbeMessage = res.available
                ? "\(res.bindAddr):\(res.port) is available."
                : "\(res.bindAddr):\(res.port) is already in use!"
        } catch {
            portProbeAvailable = false
            portProbeMessage = "Probe failed: \(error.localizedDescription)"
        }
    }

    private func save() async {
        errorMessage = nil
        let cleanId = id.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanId.isEmpty else {
            errorMessage = "Tunnel ID is required."
            return
        }
        guard !hostId.isEmpty else {
            errorMessage = "Please select an SSH host."
            return
        }

        var socksAuth: Socks5AuthDto?
        var socksPassToStore: String?
        if (mode == .localDynamic || mode == .remoteDynamic) && enableSocksAuth {
            let user = socksUsername.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !user.isEmpty else {
                errorMessage = "SOCKS5 username is required when authentication is enabled."
                return
            }
            if !socksPassword.isEmpty {
                socksPassToStore = socksPassword
                socksAuth = Socks5AuthDto(username: user, password: "")
            } else if let existingPass = existing?.auth?.password, !existingPass.isEmpty {
                socksAuth = Socks5AuthDto(username: user, password: existingPass)
            } else {
                errorMessage = "SOCKS5 password is required."
                return
            }
        }

        let cfg: TunnelConfigDto
        switch mode {
        case .localForward:
            guard let lp = UInt16(localPort), let rp = UInt16(remotePort), rp > 0 else {
                errorMessage = "Valid local and non-zero remote port are required."
                return
            }
            guard !remoteHost.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                errorMessage = "Remote target host is required."
                return
            }
            cfg = TunnelConfigDto(
                id: cleanId,
                name: name.isEmpty ? cleanId : name,
                hostId: hostId,
                mode: .localForward,
                localBind: localBind.trimmingCharacters(in: .whitespacesAndNewlines),
                localPort: lp,
                remoteHost: remoteHost.trimmingCharacters(in: .whitespacesAndNewlines),
                remotePort: rp,
                autoStart: autoStart,
                reconnect: ReconnectConfigDto(enabled: reconnectEnabled),
                notes: notes.isEmpty ? nil : notes
            )

        case .remoteForward:
            guard let rp = UInt16(remotePort), let lp = UInt16(localPort), lp > 0 else {
                errorMessage = "Valid remote and non-zero local port are required."
                return
            }
            guard !localHost.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                errorMessage = "Local target host is required."
                return
            }
            cfg = TunnelConfigDto(
                id: cleanId,
                name: name.isEmpty ? cleanId : name,
                hostId: hostId,
                mode: .remoteForward,
                localPort: lp,
                remotePort: rp,
                remoteBind: remoteBind.trimmingCharacters(in: .whitespacesAndNewlines),
                localHost: localHost.trimmingCharacters(in: .whitespacesAndNewlines),
                autoStart: autoStart,
                reconnect: ReconnectConfigDto(enabled: reconnectEnabled),
                notes: notes.isEmpty ? nil : notes
            )

        case .localDynamic:
            guard let lp = UInt16(localPort) else {
                errorMessage = "Valid local port is required."
                return
            }
            cfg = TunnelConfigDto(
                id: cleanId,
                name: name.isEmpty ? cleanId : name,
                hostId: hostId,
                mode: .localDynamic,
                localBind: localBind.trimmingCharacters(in: .whitespacesAndNewlines),
                localPort: lp,
                auth: socksAuth,
                autoStart: autoStart,
                reconnect: ReconnectConfigDto(enabled: reconnectEnabled),
                notes: notes.isEmpty ? nil : notes
            )

        case .remoteDynamic:
            guard let rp = UInt16(remotePort) else {
                errorMessage = "Valid remote port is required."
                return
            }
            let parsed = TunnelFormatter.parseCidrList(allowCidrsText)
            if !allowAll && !parsed.invalid.isEmpty {
                errorMessage = "Invalid CIDR(s): \(parsed.invalid.joined(separator: ", "))"
                return
            }
            cfg = TunnelConfigDto(
                id: cleanId,
                name: name.isEmpty ? cleanId : name,
                hostId: hostId,
                mode: .remoteDynamic,
                remotePort: rp,
                remoteBind: remoteBind.trimmingCharacters(in: .whitespacesAndNewlines),
                auth: socksAuth,
                allowCidrs: allowAll ? [] : parsed.cidrs,
                allowAll: allowAll,
                autoStart: autoStart,
                reconnect: ReconnectConfigDto(enabled: reconnectEnabled),
                notes: notes.isEmpty ? nil : notes
            )
        }

        isSaving = true
        defer { isSaving = false }
        do {
            try await store.saveTunnel(cfg, socksPasswordToStore: socksPassToStore)
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
