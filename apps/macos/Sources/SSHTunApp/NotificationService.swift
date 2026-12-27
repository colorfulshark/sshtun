import Foundation
import UserNotifications

/// Native macOS notification dispatcher backed by `UNUserNotificationCenter`.
/// Safely becomes a no-op recorder when running outside an `.app` bundle (e.g. unbundled dev/CLI runs).
@MainActor
final class NotificationService {
    private let isBundledApp: Bool
    private(set) var dispatchedCount: Int = 0
    private(set) var lastNotificationTitle: String?

    init() {
        self.isBundledApp = Bundle.main.bundleURL.pathExtension.lowercased() == "app"
    }

    func requestAuthorizationIfAvailable() {
        guard isBundledApp else { return }
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    func send(title: String, body: String) {
        dispatchedCount += 1
        lastNotificationTitle = title

        guard isBundledApp else { return }
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default

        let request = UNNotificationRequest(
            identifier: "sshtun-\(UUID().uuidString)",
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(request)
    }
}
