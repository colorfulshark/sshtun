import Darwin
import Foundation

public enum IpcClientError: Error, LocalizedError, Sendable {
    case invalidSocketPath(String)
    case connectionFailed(endpoint: String, errno: Int32)
    case disconnected
    case frameTooLarge(Int)
    case encodingFailed(String)
    case decodingFailed(String)
    case rpcError(RpcErrorObject)
    case missingResult

    public var errorDescription: String? {
        switch self {
        case .invalidSocketPath(let path):
            return "Unix socket path is too long or invalid: \(path)"
        case .connectionFailed(let endpoint, let err):
            return "Failed to connect to '\(endpoint)': \(String(cString: strerror(err))) (errno \(err))"
        case .disconnected:
            return "Disconnected from SSHTun daemon"
        case .frameTooLarge(let size):
            return "IPC frame exceeds maximum size (\(size) > \(IpcProtocolConstants.maxFrameBytes))"
        case .encodingFailed(let msg):
            return "Failed to encode IPC request: \(msg)"
        case .decodingFailed(let msg):
            return "Failed to decode IPC response: \(msg)"
        case .rpcError(let err):
            return err.localizedDescription
        case .missingResult:
            return "IPC response contained neither result nor error"
        }
    }
}

/// Full-duplex Length-Prefixed JSON-RPC 2.0 client over macOS Unix Domain Socket.
/// Wire format strictly matches `crates/sshtun-ipc/src/framing.rs` (4-byte big-endian length + UTF-8 JSON).
public final class UnixSocketIpcClient: @unchecked Sendable {
    public let endpoint: String

    private let fdLock = NSLock()
    private var fd: Int32
    private var isClosed: Bool = false

    private let writeLock = NSLock()
    private let stateLock = NSLock()
    private var nextRequestId: UInt64 = 1
    private var pending: [UInt64: CheckedContinuation<JSONValue, Error>] = [:]
    private var eventSubscribers: [UUID: AsyncStream<IpcEventDto>.Continuation] = [:]
    private var disconnectHandlers: [UUID: @Sendable () -> Void] = [:]

    private let readQueue = DispatchQueue(label: "io.github.sshtun.ipc.reader", qos: .userInitiated)
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()

    private init(endpoint: String, fd: Int32) {
        self.endpoint = endpoint
        self.fd = fd
        startReadLoop()
    }

    deinit {
        close()
    }

    public static func connect(endpoint: String = TunnelFormatter.defaultSocketPath()) async throws -> UnixSocketIpcClient {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let fd = try Self.openUnixSocket(path: endpoint)
                    continuation.resume(returning: UnixSocketIpcClient(endpoint: endpoint, fd: fd))
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private static func openUnixSocket(path: String) throws -> Int32 {
        let sock = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard sock >= 0 else {
            throw IpcClientError.connectionFailed(endpoint: path, errno: errno)
        }

        // Prevent SIGPIPE when writing to a closed daemon socket.
        var noSigPipe: Int32 = 1
        _ = setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(path.utf8)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count < maxLen else {
            Darwin.close(sock)
            throw IpcClientError.invalidSocketPath(path)
        }

        withUnsafeMutableBytes(of: &addr.sun_path) { rawBuf in
            rawBuf.initializeMemory(as: UInt8.self, repeating: 0)
            for (idx, byte) in pathBytes.enumerated() {
                rawBuf[idx] = byte
            }
        }

        let addrLen = socklen_t(MemoryLayout<sa_family_t>.size + pathBytes.count + 1)
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(sock, sockPtr, addrLen)
            }
        }

        guard rc == 0 else {
            let err = errno
            Darwin.close(sock)
            throw IpcClientError.connectionFailed(endpoint: path, errno: err)
        }

        return sock
    }

    public var connected: Bool {
        fdLock.withLock { !isClosed && fd >= 0 }
    }

    /// Subscribe to real-time pushed events (`IpcEventDto`) from this client connection.
    public func eventsStream() -> AsyncStream<IpcEventDto> {
        let token = UUID()
        return AsyncStream { continuation in
            self.stateLock.withLock {
                self.eventSubscribers[token] = continuation
            }
            continuation.onTermination = { [weak self] _ in
                guard let self else { return }
                self.stateLock.withLock {
                    _ = self.eventSubscribers.removeValue(forKey: token)
                }
            }
        }
    }

    @discardableResult
    public func onDisconnect(_ handler: @escaping @Sendable () -> Void) -> UUID {
        let token = UUID()
        stateLock.withLock {
            disconnectHandlers[token] = handler
        }
        return token
    }

    public func close() {
        let oldFd: Int32 = fdLock.withLock {
            if isClosed {
                return -1
            }
            isClosed = true
            let current = fd
            fd = -1
            return current
        }
        if oldFd >= 0 {
            _ = Darwin.shutdown(oldFd, SHUT_RDWR)
            _ = Darwin.close(oldFd)
        }
        failAllPendingAndFinishStreams()
    }

    // MARK: - Core RPC Transport

    public func call<Params: Encodable & Sendable, ResultType: Decodable & Sendable>(
        method: String,
        params: Params
    ) async throws -> ResultType {
        let reqId: UInt64 = stateLock.withLock {
            let id = nextRequestId
            nextRequestId &+= 1
            return id
        }

        let request = RpcRequest(id: reqId, method: method, params: params)
        let payload: Data
        do {
            payload = try encoder.encode(request)
        } catch {
            throw IpcClientError.encodingFailed(error.localizedDescription)
        }

        let rawResult: JSONValue = try await withCheckedThrowingContinuation { continuation in
            let activeFd: Int32 = fdLock.withLock { isClosed ? -1 : fd }
            guard activeFd >= 0 else {
                continuation.resume(throwing: IpcClientError.disconnected)
                return
            }

            stateLock.withLock {
                pending[reqId] = continuation
            }

            do {
                try writeFrame(fd: activeFd, payload: payload)
            } catch {
                let removed = stateLock.withLock { pending.removeValue(forKey: reqId) }
                removed?.resume(throwing: error)
            }
        }

        do {
            let encoded = try encoder.encode(rawResult)
            return try decoder.decode(ResultType.self, from: encoded)
        } catch {
            throw IpcClientError.decodingFailed("\(method): \(error.localizedDescription)")
        }
    }

    private func writeFrame(fd: Int32, payload: Data) throws {
        guard payload.count <= IpcProtocolConstants.maxFrameBytes else {
            throw IpcClientError.frameTooLarge(payload.count)
        }

        var lenBE = UInt32(payload.count).bigEndian
        var frame = Data(capacity: 4 + payload.count)
        withUnsafeBytes(of: &lenBE) { frame.append(contentsOf: $0) }
        frame.append(payload)

        try writeLock.withLock {
            try frame.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return }
                var written = 0
                while written < frame.count {
                    let n = Darwin.write(fd, base.advanced(by: written), frame.count - written)
                    if n < 0 {
                        if errno == EINTR {
                            continue
                        }
                        throw IpcClientError.disconnected
                    }
                    if n == 0 {
                        throw IpcClientError.disconnected
                    }
                    written += n
                }
            }
        }
    }

    private func startReadLoop() {
        readQueue.async { [weak self] in
            guard let self else { return }
            while true {
                let currentFd = self.fdLock.withLock { self.isClosed ? -1 : self.fd }
                guard currentFd >= 0 else { break }

                guard let lenData = Self.readExact(fd: currentFd, count: 4) else {
                    break
                }
                let frameLen = lenData.withUnsafeBytes { ptr -> Int in
                    Int(UInt32(bigEndian: ptr.loadUnaligned(as: UInt32.self)))
                }
                if frameLen == 0 {
                    continue
                }
                if frameLen > IpcProtocolConstants.maxFrameBytes {
                    break
                }
                guard let payload = Self.readExact(fd: currentFd, count: frameLen) else {
                    break
                }
                self.handleIncomingPayload(payload)
            }
            self.close()
        }
    }

    private static func readExact(fd: Int32, count: Int) -> Data? {
        var buffer = Data(count: count)
        var total = 0
        let ok: Bool = buffer.withUnsafeMutableBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return false }
            while total < count {
                let n = Darwin.read(fd, base.advanced(by: total), count - total)
                if n < 0 {
                    if errno == EINTR {
                        continue
                    }
                    return false
                }
                if n == 0 {
                    return false
                }
                total += n
            }
            return true
        }
        return ok ? buffer : nil
    }

    private func handleIncomingPayload(_ payload: Data) {
        guard let envelope = try? decoder.decode(ServerFrameEnvelope.self, from: payload) else {
            return
        }

        if let id = envelope.id {
            let cont = stateLock.withLock { pending.removeValue(forKey: id) }
            guard let cont else { return }
            if let rpcErr = envelope.error {
                cont.resume(throwing: IpcClientError.rpcError(rpcErr))
            } else if let result = envelope.result {
                cont.resume(returning: result)
            } else {
                cont.resume(throwing: IpcClientError.missingResult)
            }
            return
        }

        if envelope.method != nil, let event = envelope.params {
            let subs = stateLock.withLock { Array(eventSubscribers.values) }
            for sub in subs {
                sub.yield(event)
            }
        }
    }

    private func failAllPendingAndFinishStreams() {
        let (pendings, subs, handlers) = stateLock.withLock {
            let p = pending
            let s = eventSubscribers
            let h = Array(disconnectHandlers.values)
            pending.removeAll()
            eventSubscribers.removeAll()
            disconnectHandlers.removeAll()
            return (p, s, h)
        }
        for (_, cont) in pendings {
            cont.resume(throwing: IpcClientError.disconnected)
        }
        for (_, sub) in subs {
            sub.finish()
        }
        for handler in handlers {
            handler()
        }
    }

    // MARK: - Typed RPC Convenience Methods

    public func ping() async throws -> PingResultDto {
        try await call(method: "system.ping", params: EmptyParams())
    }

    public func version() async throws -> VersionResultDto {
        try await call(method: "system.version", params: EmptyParams())
    }

    public func shutdownDaemon() async throws -> OkResultDto {
        try await call(method: "system.shutdown", params: EmptyParams())
    }

    public func probePort(bindAddr: String = "127.0.0.1", port: UInt16) async throws -> ProbePortResultDto {
        try await call(method: "system.probe_port", params: ProbePortParamsDto(bindAddr: bindAddr, port: port))
    }

    public func triggerReconnect(reason: String? = nil) async throws -> TriggerReconnectResultDto {
        try await call(method: "system.trigger_reconnect", params: TriggerReconnectParamsDto(reason: reason))
    }

    public func hostList() async throws -> HostListResultDto {
        try await call(method: "host.list", params: EmptyParams())
    }

    public func hostUpsert(_ host: HostConfigDto) async throws -> OkResultDto {
        try await call(method: "host.upsert", params: HostUpsertParamsDto(host: host))
    }

    public func hostDelete(id: String) async throws -> DeleteResultDto {
        try await call(method: "host.delete", params: IdParamDto(id: id))
    }

    public func hostTest(id: String) async throws -> HostTestResultDto {
        try await call(method: "host.test", params: IdParamDto(id: id))
    }

    public func tunnelList() async throws -> TunnelListResultDto {
        try await call(method: "tunnel.list", params: EmptyParams())
    }

    public func tunnelUpsert(_ tunnel: TunnelConfigDto) async throws -> OkResultDto {
        try await call(method: "tunnel.upsert", params: TunnelUpsertParamsDto(tunnel: tunnel))
    }

    public func tunnelDelete(id: String) async throws -> DeleteResultDto {
        try await call(method: "tunnel.delete", params: IdParamDto(id: id))
    }

    public func tunnelStart(id: String? = nil, all: Bool = false) async throws -> TunnelControlResultDto {
        try await call(method: "tunnel.start", params: TunnelControlParamsDto(id: id, all: all))
    }

    public func tunnelStop(id: String? = nil, all: Bool = false) async throws -> TunnelControlResultDto {
        try await call(method: "tunnel.stop", params: TunnelControlParamsDto(id: id, all: all))
    }

    public func tunnelRestart(id: String) async throws -> TunnelControlResultDto {
        try await call(method: "tunnel.restart", params: TunnelControlParamsDto(id: id, all: false))
    }

    public func previewSshConfig(path: String? = nil) async throws -> SshConfigImportPreviewDto {
        try await call(method: "config.preview_ssh_config", params: PreviewSshConfigParamsDto(path: path))
    }

    public func importSshConfig(
        path: String? = nil,
        hostIds: [String],
        tunnelIds: [String],
        conflictPolicy: ConflictPolicy = .skip
    ) async throws -> ImportSshConfigResultDto {
        try await call(
            method: "config.import_ssh_config",
            params: ImportSshConfigParamsDto(
                path: path,
                hostIds: hostIds,
                tunnelIds: tunnelIds,
                conflictPolicy: conflictPolicy
            )
        )
    }

    public func reloadConfig() async throws -> ReloadSummaryDto {
        try await call(method: "config.reload", params: EmptyParams())
    }

    public func applyToml(_ toml: String, prune: Bool = false, startAuto: Bool = false) async throws -> ApplyTomlResultDto {
        try await call(
            method: "config.apply_toml",
            params: ApplyTomlParamsDto(toml: toml, prune: prune, startAuto: startAuto)
        )
    }

    public func exportToml() async throws -> ExportTomlResultDto {
        try await call(method: "config.export_toml", params: EmptyParams())
    }

    public func respondChallenge(challengeId: String, decision: HostKeyDecision) async throws -> RespondChallengeResultDto {
        try await call(
            method: "auth.respond_challenge",
            params: RespondChallengeParamsDto(challengeId: challengeId, decision: decision)
        )
    }

    public func subscribeEvents(
        includeMetrics: Bool = true,
        includeLogs: Bool = true,
        tunnelId: String? = nil
    ) async throws -> OkResultDto {
        try await call(
            method: "events.subscribe",
            params: SubscribeEventsParamsDto(
                includeMetrics: includeMetrics,
                includeLogs: includeLogs,
                tunnelId: tunnelId
            )
        )
    }

    public func logsTail(tunnelId: String? = nil, lines: Int = 50) async throws -> LogsTailResultDto {
        try await call(method: "logs.tail", params: LogsTailParamsDto(tunnelId: tunnelId, lines: lines))
    }
}
