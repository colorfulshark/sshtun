import AppKit
import SSHTunCore
import SwiftUI

struct SshConfigImportSheet: View {
    let store: AppStore
    @Environment(\.dismiss) private var dismiss

    @State private var configPath: String = "~/.ssh/config"
    @State private var preview: SshConfigImportPreviewDto?
    @State private var selectedHostIds: Set<String> = []
    @State private var selectedTunnelIds: Set<String> = []
    @State private var conflictPolicy: ConflictPolicy = .skip
    @State private var isLoading: Bool = false
    @State private var errorMessage: String?

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Import from ~/.ssh/config")
                    .font(.title3.weight(.semibold))
                Spacer()
            }
            .padding(.horizontal, 20)
            .padding(.top, 18)
            .padding(.bottom, 10)

            Divider()

            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    TextField("SSH Config Path", text: $configPath)
                    Button("Browse…") { browseConfig() }
                    Button("Scan") {
                        Task { await loadPreview() }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(isLoading)
                }

                Picker("Conflict Policy", selection: $conflictPolicy) {
                    ForEach(ConflictPolicy.allCases) { policy in
                        Text(policy.displayName).tag(policy)
                    }
                }
                .pickerStyle(.segmented)

                if let errorMessage {
                    Text(errorMessage)
                        .font(.caption)
                        .foregroundStyle(.red)
                }

                if let preview {
                    if !preview.warnings.isEmpty {
                        VStack(alignment: .leading, spacing: 2) {
                            ForEach(preview.warnings, id: \.self) { w in
                                Label(w, systemImage: "exclamationmark.triangle")
                                    .font(.caption)
                                    .foregroundStyle(.orange)
                            }
                        }
                    }

                    List {
                        Section("Hosts (\(selectedHostIds.count)/\(preview.hosts.count) selected)") {
                            ForEach(preview.hosts) { h in
                                Toggle(isOn: binding(for: h.id, in: $selectedHostIds)) {
                                    VStack(alignment: .leading) {
                                        Text(h.id).font(.body.weight(.medium))
                                        Text("\(h.username)@\(h.hostname):\(h.port)" + (h.proxyJump.map { " via \($0)" } ?? ""))
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                        }

                        Section("Forwarding Rules (\(selectedTunnelIds.count)/\(preview.tunnels.count) selected)") {
                            ForEach(preview.tunnels) { t in
                                Toggle(isOn: binding(for: t.id, in: $selectedTunnelIds)) {
                                    VStack(alignment: .leading) {
                                        Text("\(t.id) [\(t.mode.shortLabel)] via \(t.hostId)")
                                            .font(.body.weight(.medium))
                                        Text(TunnelFormatter.flowSummary(for: t))
                                            .font(.caption.monospaced())
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                        }
                    }
                    .listStyle(.inset)
                } else {
                    ContentUnavailableView(
                        "Scan OpenSSH Config",
                        systemImage: "doc.text.magnifyingglass",
                        description: Text("Click Scan to preview hosts, ProxyJump hops, and Local/Remote/Dynamic forwarding rules.")
                    )
                }
            }
            .padding(16)

            Divider()

            HStack {
                Button("Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Spacer()
                Button("Import Selected") {
                    Task { await performImport() }
                }
                .buttonStyle(.borderedProminent)
                .disabled(preview == nil || (selectedHostIds.isEmpty && selectedTunnelIds.isEmpty) || isLoading)
            }
            .padding(16)
        }
        .frame(width: 580, height: 520)
        .task { await loadPreview() }
    }

    private func binding(for id: String, in set: Binding<Set<String>>) -> Binding<Bool> {
        Binding(
            get: { set.wrappedValue.contains(id) },
            set: { checked in
                if checked { set.wrappedValue.insert(id) } else { set.wrappedValue.remove(id) }
            }
        )
    }

    private func browseConfig() {
        let panel = NSOpenPanel()
        panel.showsHiddenFiles = true
        panel.canChooseDirectories = false
        panel.directoryURL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh")
        if panel.runModal() == .OK, let url = panel.url {
            configPath = url.path
            Task { await loadPreview() }
        }
    }

    private func loadPreview() async {
        isLoading = true
        errorMessage = nil
        defer { isLoading = false }
        do {
            let trimmed = configPath.trimmingCharacters(in: .whitespacesAndNewlines)
            let res = try await store.previewSshConfig(path: trimmed.isEmpty ? nil : trimmed)
            preview = res
            selectedHostIds = Set(res.hosts.map(\.id))
            selectedTunnelIds = Set(res.tunnels.map(\.id))
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func performImport() async {
        isLoading = true
        errorMessage = nil
        defer { isLoading = false }
        do {
            let trimmed = configPath.trimmingCharacters(in: .whitespacesAndNewlines)
            let res = try await store.importSshConfig(
                path: trimmed.isEmpty ? nil : trimmed,
                hostIds: Array(selectedHostIds),
                tunnelIds: Array(selectedTunnelIds),
                conflictPolicy: conflictPolicy
            )
            store.showBanner(
                "Imported \(res.importedHosts.count) host(s), \(res.importedTunnels.count) tunnel(s), skipped \(res.skipped.count).",
                isError: false
            )
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
