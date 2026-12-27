import SSHTunCore
import SwiftUI

struct TofuChallengeSheet: View {
    let store: AppStore
    let challenge: HostKeyChallengeDto

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                Image(systemName: "key.shield.fill")
                    .font(.largeTitle)
                    .foregroundStyle(.orange)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Verify Unknown SSH Host Key")
                        .font(.title3.weight(.semibold))
                    Text("Trust On First Use (TOFU) verification required for \(challenge.hostId)")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            }

            Divider()

            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 8) {
                GridRow {
                    Text("Host:").foregroundStyle(.secondary)
                    Text("\(challenge.hostname):\(challenge.port)").font(.body.monospaced())
                }
                GridRow {
                    Text("Algorithm:").foregroundStyle(.secondary)
                    Text(challenge.algorithm).font(.body.monospaced())
                }
                GridRow {
                    Text("SHA-256:").foregroundStyle(.secondary)
                    Text(challenge.fingerprintSha256)
                        .font(.body.monospaced().weight(.semibold))
                        .textSelection(.enabled)
                }
            }

            VStack(alignment: .leading, spacing: 4) {
                Text("OpenSSH Public Key")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                ScrollView {
                    Text(challenge.publicKeyOpenSsh)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(8)
                }
                .frame(height: 70)
                .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 6))
            }

            Text("Approving here will automatically dismiss this prompt on any other connected CLI/TUI clients.")
                .font(.caption)
                .foregroundStyle(.secondary)

            Divider()

            HStack {
                Button("Reject", role: .destructive) {
                    Task { await store.respondToChallenge(challenge, decision: .reject) }
                }
                .keyboardShortcut(.cancelAction)

                Spacer()

                Button("Accept Once") {
                    Task { await store.respondToChallenge(challenge, decision: .acceptOnce) }
                }

                Button("Accept & Save to known_hosts") {
                    Task { await store.respondToChallenge(challenge, decision: .acceptAndSave) }
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 540)
    }
}
