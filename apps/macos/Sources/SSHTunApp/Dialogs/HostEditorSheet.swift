import AppKit
import SSHTunCore
import SwiftUI

struct HostEditorSheet: View {
    let store: AppStore
    let existing: HostConfigDto?
    @Environment(\.dismiss) private var dismiss

    @State private var id: String = ""
    @State private var name: String = ""
    @State private var hostname: String = ""
    @State private var port: String = "22"
    @State private var username: String = NSUserName()
    @State private var authType: String = "agent"
    @State private var keyPath: String = "~/.ssh/id_ed25519"
    @State private var secretInput: String = ""
    @State private var agentSocketPath: String = ""
    @State private var proxyJump: String = ""
    @State private var hostKeyPolicy: HostKeyPolicy = .acceptNew
    @State private var keepaliveInterval: String = "15"
    @State private var keepaliveMaxMissed: String = "3"
    @State private var connectTimeout: String = "15"
    @State private var errorMessage: String?
    @State private var isSaving: Bool = false

    var isEditing: Bool { existing != nil }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text(isEditing ? "Edit SSH Host" : "New SSH Host")
                    .font(.title3.weight(.semibold))
                Spacer()
            }
            .padding(.horizontal, 20)
            .padding(.top, 18)
            .padding(.bottom, 10)

            Divider()

            Form {
                Section("Host Identity") {
                    TextField("Host ID (alias)", text: $id)
                        .disabled(isEditing)
                    TextField("Display Name", text: $name)
                    HStack {
                        TextField("Hostname / IP", text: $hostname)
                        TextField("Port", text: $port)
                            .frame(width: 80)
                    }
                    TextField("SSH Username", text: $username)
                }

                Section("Authentication (Secrets Stored in macOS Keychain)") {
                    Picker("Method", selection: $authType) {
                        Text("SSH Agent (SSH_AUTH_SOCK)").tag("agent")
                        Text("Private Key File").tag("private_key")
                        Text("Password (Keychain)").tag("password")
                    }
                    .pickerStyle(.segmented)

                    if authType == "private_key" {
                        HStack {
                            TextField("Private Key Path", text: $keyPath)
                            Button("Browse…") {
                                pickPrivateKeyFile()
                            }
                        }
                        SecureField(
                            existing?.auth.passphrase != nil
                                ? "Passphrase stored in Keychain (leave blank to keep)"
                                : "Key Passphrase (optional, stored in Keychain)",
                            text: $secretInput
                        )
                    } else if authType == "password" {
                        SecureField(
                            existing?.auth.password != nil
                                ? "Password stored in Keychain (leave blank to keep)"
                                : "SSH Password (stored in macOS Keychain)",
                            text: $secretInput
                        )
                    } else {
                        TextField("Custom Agent Socket (optional)", text: $agentSocketPath)
                    }
                }

                Section("Routing & Security") {
                    Picker("ProxyJump", selection: $proxyJump) {
                        Text("None (Direct)").tag("")
                        ForEach(store.hosts.filter { $0.id != id }) { h in
                            Text("\(h.displayName) (\(h.id))").tag(h.id)
                        }
                    }

                    Picker("Host Key Policy", selection: $hostKeyPolicy) {
                        ForEach(HostKeyPolicy.allCases) { p in
                            Text(p.displayName).tag(p)
                        }
                    }

                    HStack {
                        TextField("Keepalive (s)", text: $keepaliveInterval)
                        TextField("Max Missed", text: $keepaliveMaxMissed)
                        TextField("Timeout (s)", text: $connectTimeout)
                    }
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
                Button("Save & Test") {
                    Task { await save(andTest: true) }
                }
                .disabled(isSaving)
                Button("Save") {
                    Task { await save(andTest: false) }
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(isSaving)
            }
            .padding(16)
        }
        .frame(width: 520, height: 540)
        .onAppear { populateFromExisting() }
    }

    private func populateFromExisting() {
        guard let h = existing else { return }
        id = h.id
        name = h.name
        hostname = h.hostname
        port = String(h.port)
        username = h.username
        authType = h.auth.type
        keyPath = h.auth.keyPath ?? "~/.ssh/id_ed25519"
        agentSocketPath = h.auth.socketPath ?? ""
        proxyJump = h.proxyJump ?? ""
        hostKeyPolicy = h.hostKeyPolicy
        keepaliveInterval = String(h.keepalive.intervalSecs)
        keepaliveMaxMissed = String(h.keepalive.maxMissed)
        connectTimeout = String(h.connectTimeoutSecs)
    }

    private func pickPrivateKeyFile() {
        let panel = NSOpenPanel()
        panel.title = "Select SSH Private Key"
        panel.showsHiddenFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.directoryURL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh")
        if panel.runModal() == .OK, let url = panel.url {
            keyPath = url.path
        }
    }

    private func save(andTest: Bool) async {
        errorMessage = nil
        let cleanId = id.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanHost = hostname.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanUser = username.trimmingCharacters(in: .whitespacesAndNewlines)

        guard !cleanId.isEmpty else {
            errorMessage = "Host ID is required."
            return
        }
        guard !cleanHost.isEmpty else {
            errorMessage = "Hostname is required."
            return
        }
        guard let parsedPort = UInt16(port.trimmingCharacters(in: .whitespacesAndNewlines)), parsedPort > 0 else {
            errorMessage = "Port must be between 1 and 65535."
            return
        }
        guard !cleanUser.isEmpty else {
            errorMessage = "SSH username is required."
            return
        }
        if !proxyJump.isEmpty && proxyJump == cleanId {
            errorMessage = "ProxyJump cannot reference this host itself."
            return
        }

        let auth: AuthMethodDto
        var secretToStore: String?
        switch authType {
        case "private_key":
            let kp = keyPath.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !kp.isEmpty else {
                errorMessage = "Private key path is required."
                return
            }
            if !secretInput.isEmpty {
                secretToStore = secretInput
                auth = .privateKey(keyPath: kp, passphrase: nil)
            } else {
                auth = .privateKey(keyPath: kp, passphrase: existing?.auth.passphrase)
            }
        case "password":
            if !secretInput.isEmpty {
                secretToStore = secretInput
                auth = .passwordAuth("")
            } else if let existingRef = existing?.auth.password, !existingRef.isEmpty {
                auth = .passwordAuth(existingRef)
            } else {
                errorMessage = "Password is required for password authentication."
                return
            }
        default:
            auth = .agent(socketPath: agentSocketPath)
        }

        let hostDto = HostConfigDto(
            id: cleanId,
            name: name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? cleanId : name.trimmingCharacters(in: .whitespacesAndNewlines),
            hostname: cleanHost,
            port: parsedPort,
            username: cleanUser,
            auth: auth,
            proxyJump: proxyJump.isEmpty ? nil : proxyJump,
            hostKeyPolicy: hostKeyPolicy,
            knownHostsPath: existing?.knownHostsPath,
            keepalive: KeepaliveConfigDto(
                intervalSecs: UInt64(keepaliveInterval) ?? 15,
                maxMissed: Int(keepaliveMaxMissed) ?? 3
            ),
            connectTimeoutSecs: UInt64(connectTimeout) ?? 15,
            tags: existing?.tags ?? []
        )

        isSaving = true
        defer { isSaving = false }
        do {
            try await store.saveHost(hostDto, secretToStore: secretToStore)
            if andTest {
                _ = await store.testHost(id: hostDto.id)
            }
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
