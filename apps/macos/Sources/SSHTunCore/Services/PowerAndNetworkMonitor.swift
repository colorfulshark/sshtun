import AppKit
import Foundation
import Network

/// Monitors macOS system sleep/wake (`NSWorkspace.didWakeNotification`) and network interface
/// transitions (`NWPathMonitor`), emitting debounced reconnect triggers so SSH tunnels recover
/// immediately without waiting for keepalive timeout.
public final class PowerAndNetworkMonitor: @unchecked Sendable {
    public typealias ReconnectCallback = @Sendable (String) -> Void

    private let debounceInterval: TimeInterval
    private let callback: ReconnectCallback
    private let queue = DispatchQueue(label: "io.github.sshtun.power-network-monitor")
    private let queueKey = DispatchSpecificKey<UInt8>()
    private let observerLock = NSLock()

    private var pathMonitor: NWPathMonitor?
    private var lastPathKey: String?
    private var wakeObserver: NSObjectProtocol?
    private var sleepObserver: NSObjectProtocol?
    private var pendingWorkItem: DispatchWorkItem?
    private var started = false

    public init(debounceInterval: TimeInterval = 0.8, onTriggerReconnect: @escaping ReconnectCallback) {
        self.debounceInterval = max(0.05, debounceInterval)
        self.callback = onTriggerReconnect
        self.queue.setSpecific(key: queueKey, value: 1)
    }

    deinit {
        stop()
    }

    public func start() {
        let alreadyStarted: Bool = runOnQueueSync {
            if started { return true }
            started = true

            let monitor = NWPathMonitor()
            monitor.pathUpdateHandler = { [weak self] path in
                guard let self else { return }
                let interfaces = path.availableInterfaces.map { "\($0.name):\($0.type)" }.sorted().joined(separator: ",")
                let key = "\(path.status)|\(interfaces)"
                let previous = self.lastPathKey
                self.lastPathKey = key
                if previous != nil && previous != key && path.status == .satisfied {
                    self.scheduleTrigger(reason: "macos_network_path_changed")
                }
            }
            monitor.start(queue: queue)
            pathMonitor = monitor
            return false
        }
        if alreadyStarted { return }

        let nc = NSWorkspace.shared.notificationCenter
        let wake = nc.addObserver(
            forName: NSWorkspace.didWakeNotification,
            object: nil,
            queue: nil
        ) { [weak self] _ in
            self?.scheduleTrigger(reason: "macos_workspace_did_wake")
        }

        let sleep = nc.addObserver(
            forName: NSWorkspace.willSleepNotification,
            object: nil,
            queue: nil
        ) { _ in
            // Intentionally noted; immediate reconnect fires on didWakeNotification.
        }

        observerLock.withLock {
            self.wakeObserver = wake
            self.sleepObserver = sleep
        }
    }

    public func stop() {
        let (wake, sleep): (NSObjectProtocol?, NSObjectProtocol?) = observerLock.withLock {
            let w = self.wakeObserver
            let s = self.sleepObserver
            self.wakeObserver = nil
            self.sleepObserver = nil
            return (w, s)
        }
        if let wake {
            NSWorkspace.shared.notificationCenter.removeObserver(wake)
        }
        if let sleep {
            NSWorkspace.shared.notificationCenter.removeObserver(sleep)
        }
        runOnQueueSync {
            pendingWorkItem?.cancel()
            pendingWorkItem = nil
            pathMonitor?.cancel()
            pathMonitor = nil
            started = false
        }
    }

    private func runOnQueueSync<T>(_ body: () -> T) -> T {
        if DispatchQueue.getSpecific(key: queueKey) != nil {
            return body()
        }
        return queue.sync(execute: body)
    }

    /// Manually notify a wake/network event (used by tests and `--smoke-test`).
    public func notifyEvent(reason: String) {
        scheduleTrigger(reason: reason)
    }

    private func scheduleTrigger(reason: String) {
        queue.async { [weak self] in
            guard let self else { return }
            self.pendingWorkItem?.cancel()
            let item = DispatchWorkItem { [callback = self.callback] in
                callback(reason)
            }
            self.pendingWorkItem = item
            self.queue.asyncAfter(deadline: .now() + self.debounceInterval, execute: item)
        }
    }
}
