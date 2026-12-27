import Foundation

// MARK: - Protocol Constants

public enum IpcProtocolConstants {
    public static let jsonRpcVersion = "2.0"
    public static let maxFrameBytes = 16 * 1024 * 1024
}

// MARK: - Dynamic JSON Value

/// Type-safe Sendable representation of arbitrary JSON values for JSON-RPC params/results.
public enum JSONValue: Codable, Sendable, Equatable {
    case null
    case bool(Bool)
    case int(Int64)
    case uint(UInt64)
    case double(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let b = try? container.decode(Bool.self) {
            self = .bool(b)
        } else if let i = try? container.decode(Int64.self) {
            self = .int(i)
        } else if let u = try? container.decode(UInt64.self) {
            self = .uint(u)
        } else if let d = try? container.decode(Double.self) {
            self = .double(d)
        } else if let s = try? container.decode(String.self) {
            self = .string(s)
        } else if let arr = try? container.decode([JSONValue].self) {
            self = .array(arr)
        } else if let obj = try? container.decode([String: JSONValue].self) {
            self = .object(obj)
        } else {
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Unsupported JSON value"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .null:
            try container.encodeNil()
        case .bool(let b):
            try container.encode(b)
        case .int(let i):
            try container.encode(i)
        case .uint(let u):
            try container.encode(u)
        case .double(let d):
            try container.encode(d)
        case .string(let s):
            try container.encode(s)
        case .array(let arr):
            try container.encode(arr)
        case .object(let obj):
            try container.encode(obj)
        }
    }
}

// MARK: - JSON-RPC 2.0 Envelopes

public struct RpcRequest<Params: Encodable & Sendable>: Encodable, Sendable {
    public let jsonrpc: String
    public let id: UInt64
    public let method: String
    public let params: Params

    public init(id: UInt64, method: String, params: Params) {
        self.jsonrpc = IpcProtocolConstants.jsonRpcVersion
        self.id = id
        self.method = method
        self.params = params
    }
}

public struct RpcErrorObject: Codable, Sendable, Equatable, Error, LocalizedError {
    public let code: Int32
    public let message: String
    public let data: JSONValue?

    public init(code: Int32, message: String, data: JSONValue? = nil) {
        self.code = code
        self.message = message
        self.data = data
    }

    public var errorDescription: String? {
        "RPC error (\(code)): \(message)"
    }
}

public struct EmptyParams: Codable, Sendable, Equatable {
    public init() {}
}

/// Raw incoming frame envelope: either an RPC response (`id != nil`) or pushed notification (`method != nil`).
public struct ServerFrameEnvelope: Decodable, Sendable {
    public let jsonrpc: String?
    public let id: UInt64?
    public let method: String?
    public let result: JSONValue?
    public let error: RpcErrorObject?
    public let params: IpcEventDto?
}

// MARK: - Core Domain Models (strictly synced with `apps/macos/Schema/ipc-schema.json`)

public struct AuthMethodDto: Codable, Sendable, Equatable {
    /// `"private_key"`, `"password"`, or `"agent"`.
    public var type: String
    public var keyPath: String?
    public var passphrase: String?
    public var password: String?
    public var socketPath: String?

    enum CodingKeys: String, CodingKey {
        case type
        case keyPath = "key_path"
        case passphrase
        case password
        case socketPath = "socket_path"
    }

    public init(
        type: String,
        keyPath: String? = nil,
        passphrase: String? = nil,
        password: String? = nil,
        socketPath: String? = nil
    ) {
        self.type = type
        self.keyPath = keyPath
        self.passphrase = passphrase
        self.password = password
        self.socketPath = socketPath
    }

    public static func privateKey(keyPath: String, passphrase: String? = nil) -> AuthMethodDto {
        AuthMethodDto(
            type: "private_key",
            keyPath: keyPath,
            passphrase: (passphrase?.isEmpty == false) ? passphrase : nil
        )
    }

    public static func passwordAuth(_ password: String) -> AuthMethodDto {
        AuthMethodDto(type: "password", password: password)
    }

    public static func agent(socketPath: String? = nil) -> AuthMethodDto {
        let trimmed = socketPath?.trimmingCharacters(in: .whitespacesAndNewlines)
        return AuthMethodDto(
            type: "agent",
            socketPath: (trimmed?.isEmpty == false) ? trimmed : nil
        )
    }
}

public enum HostKeyPolicy: String, Codable, Sendable, CaseIterable, Identifiable {
    case strict = "strict"
    case acceptNew = "accept-new"
    case interactive = "interactive"
    case insecureAcceptAll = "insecure-accept-all"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .strict: return "Strict (known_hosts only)"
        case .acceptNew: return "Accept New (TOFU)"
        case .interactive: return "Interactive Prompt"
        case .insecureAcceptAll: return "Insecure Accept All"
        }
    }
}

public struct KeepaliveConfigDto: Codable, Sendable, Equatable {
    public var intervalSecs: UInt64
    public var maxMissed: Int

    enum CodingKeys: String, CodingKey {
        case intervalSecs = "interval_secs"
        case maxMissed = "max_missed"
    }

    public init(intervalSecs: UInt64 = 15, maxMissed: Int = 3) {
        self.intervalSecs = intervalSecs
        self.maxMissed = maxMissed
    }
}

public struct ReconnectConfigDto: Codable, Sendable, Equatable {
    public var enabled: Bool
    public var initialDelayMs: UInt64
    public var maxDelayMs: UInt64
    public var backoffFactor: Double
    public var jitterRatio: Double
    public var maxRetries: UInt32?

    enum CodingKeys: String, CodingKey {
        case enabled
        case initialDelayMs = "initial_delay_ms"
        case maxDelayMs = "max_delay_ms"
        case backoffFactor = "backoff_factor"
        case jitterRatio = "jitter_ratio"
        case maxRetries = "max_retries"
    }

    public init(
        enabled: Bool = true,
        initialDelayMs: UInt64 = 1000,
        maxDelayMs: UInt64 = 30000,
        backoffFactor: Double = 2.0,
        jitterRatio: Double = 0.2,
        maxRetries: UInt32? = nil
    ) {
        self.enabled = enabled
        self.initialDelayMs = initialDelayMs
        self.maxDelayMs = maxDelayMs
        self.backoffFactor = backoffFactor
        self.jitterRatio = jitterRatio
        self.maxRetries = maxRetries
    }
}

public struct HostConfigDto: Codable, Sendable, Equatable, Identifiable {
    public var id: String
    public var name: String
    public var hostname: String
    public var port: UInt16
    public var username: String
    public var auth: AuthMethodDto
    public var proxyJump: String?
    public var hostKeyPolicy: HostKeyPolicy
    public var knownHostsPath: String?
    public var keepalive: KeepaliveConfigDto
    public var connectTimeoutSecs: UInt64
    public var tags: [String]

    enum CodingKeys: String, CodingKey {
        case id
        case name
        case hostname
        case port
        case username
        case auth
        case proxyJump = "proxy_jump"
        case hostKeyPolicy = "host_key_policy"
        case knownHostsPath = "known_hosts_path"
        case keepalive
        case connectTimeoutSecs = "connect_timeout_secs"
        case tags
    }

    public init(
        id: String,
        name: String = "",
        hostname: String,
        port: UInt16 = 22,
        username: String,
        auth: AuthMethodDto = .agent(),
        proxyJump: String? = nil,
        hostKeyPolicy: HostKeyPolicy = .acceptNew,
        knownHostsPath: String? = nil,
        keepalive: KeepaliveConfigDto = KeepaliveConfigDto(),
        connectTimeoutSecs: UInt64 = 15,
        tags: [String] = []
    ) {
        self.id = id
        self.name = name
        self.hostname = hostname
        self.port = port
        self.username = username
        self.auth = auth
        self.proxyJump = proxyJump
        self.hostKeyPolicy = hostKeyPolicy
        self.knownHostsPath = knownHostsPath
        self.keepalive = keepalive
        self.connectTimeoutSecs = connectTimeoutSecs
        self.tags = tags
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        hostname = try c.decode(String.self, forKey: .hostname)
        port = try c.decodeIfPresent(UInt16.self, forKey: .port) ?? 22
        username = try c.decode(String.self, forKey: .username)
        auth = try c.decode(AuthMethodDto.self, forKey: .auth)
        proxyJump = try c.decodeIfPresent(String.self, forKey: .proxyJump)
        hostKeyPolicy = try c.decodeIfPresent(HostKeyPolicy.self, forKey: .hostKeyPolicy) ?? .acceptNew
        knownHostsPath = try c.decodeIfPresent(String.self, forKey: .knownHostsPath)
        keepalive = try c.decodeIfPresent(KeepaliveConfigDto.self, forKey: .keepalive) ?? KeepaliveConfigDto()
        connectTimeoutSecs = try c.decodeIfPresent(UInt64.self, forKey: .connectTimeoutSecs) ?? 15
        tags = try c.decodeIfPresent([String].self, forKey: .tags) ?? []
    }

    public var displayName: String {
        name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? id : name
    }
}

public struct Socks5AuthDto: Codable, Sendable, Equatable {
    public var username: String
    public var password: String

    public init(username: String, password: String) {
        self.username = username
        self.password = password
    }
}

public enum TunnelModeWire: String, Codable, Sendable, CaseIterable, Identifiable {
    case localForward = "l-r"
    case remoteForward = "r-l"
    case localDynamic = "d"
    case remoteDynamic = "r-socks"

    public var id: String { rawValue }

    public var shortLabel: String {
        switch self {
        case .localForward: return "L-R"
        case .remoteForward: return "R-L"
        case .localDynamic: return "-D"
        case .remoteDynamic: return "-R"
        }
    }

    public var title: String {
        switch self {
        case .localForward: return "L-R Local Forward"
        case .remoteForward: return "R-L Remote Forward"
        case .localDynamic: return "-D Local SOCKS5"
        case .remoteDynamic: return "-R Reverse SOCKS5"
        }
    }
}

/// Flattened `TunnelConfig` matching Rust `#[serde(flatten)] pub mode: TunnelMode`.
public struct TunnelConfigDto: Codable, Sendable, Equatable, Identifiable {
    public var id: String
    public var name: String
    public var hostId: String
    public var mode: TunnelModeWire

    // L-R and -D fields
    public var localBind: String?
    public var localPort: UInt16?

    // L-R target and R-L/-R bind port
    public var remoteHost: String?
    public var remotePort: UInt16?

    // R-L and -R bind address
    public var remoteBind: String?

    // R-L local target host
    public var localHost: String?

    // -D and -R optional SOCKS5 auth
    public var auth: Socks5AuthDto?

    // -R local outbound CIDR ACL
    public var allowCidrs: [String]?
    public var allowAll: Bool?

    public var autoStart: Bool
    public var reconnect: ReconnectConfigDto
    public var group: String?
    public var notes: String?

    enum CodingKeys: String, CodingKey {
        case id
        case name
        case hostId = "host_id"
        case mode
        case localBind = "local_bind"
        case localPort = "local_port"
        case remoteHost = "remote_host"
        case remotePort = "remote_port"
        case remoteBind = "remote_bind"
        case localHost = "local_host"
        case auth
        case allowCidrs = "allow_cidrs"
        case allowAll = "allow_all"
        case autoStart = "auto_start"
        case reconnect
        case group
        case notes
    }

    public init(
        id: String,
        name: String = "",
        hostId: String,
        mode: TunnelModeWire,
        localBind: String? = nil,
        localPort: UInt16? = nil,
        remoteHost: String? = nil,
        remotePort: UInt16? = nil,
        remoteBind: String? = nil,
        localHost: String? = nil,
        auth: Socks5AuthDto? = nil,
        allowCidrs: [String]? = nil,
        allowAll: Bool? = nil,
        autoStart: Bool = false,
        reconnect: ReconnectConfigDto = ReconnectConfigDto(),
        group: String? = nil,
        notes: String? = nil
    ) {
        self.id = id
        self.name = name
        self.hostId = hostId
        self.mode = mode
        self.localBind = localBind
        self.localPort = localPort
        self.remoteHost = remoteHost
        self.remotePort = remotePort
        self.remoteBind = remoteBind
        self.localHost = localHost
        self.auth = auth
        self.allowCidrs = allowCidrs
        self.allowAll = allowAll
        self.autoStart = autoStart
        self.reconnect = reconnect
        self.group = group
        self.notes = notes
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        hostId = try c.decode(String.self, forKey: .hostId)
        mode = try c.decode(TunnelModeWire.self, forKey: .mode)
        localBind = try c.decodeIfPresent(String.self, forKey: .localBind)
        localPort = try c.decodeIfPresent(UInt16.self, forKey: .localPort)
        remoteHost = try c.decodeIfPresent(String.self, forKey: .remoteHost)
        remotePort = try c.decodeIfPresent(UInt16.self, forKey: .remotePort)
        remoteBind = try c.decodeIfPresent(String.self, forKey: .remoteBind)
        localHost = try c.decodeIfPresent(String.self, forKey: .localHost)
        auth = try c.decodeIfPresent(Socks5AuthDto.self, forKey: .auth)
        allowCidrs = try c.decodeIfPresent([String].self, forKey: .allowCidrs)
        allowAll = try c.decodeIfPresent(Bool.self, forKey: .allowAll)
        autoStart = try c.decodeIfPresent(Bool.self, forKey: .autoStart) ?? false
        reconnect = try c.decodeIfPresent(ReconnectConfigDto.self, forKey: .reconnect) ?? ReconnectConfigDto()
        group = try c.decodeIfPresent(String.self, forKey: .group)
        notes = try c.decodeIfPresent(String.self, forKey: .notes)
    }

    public var displayName: String {
        name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? id : name
    }
}

public struct TunnelStateDto: Codable, Sendable, Equatable {
    /// `"stopped"`, `"connecting"`, `"active"`, `"reconnecting"`, `"error"`.
    public var state: String
    public var boundPort: UInt16?
    public var connectedAt: String?
    public var attempt: UInt32?
    public var nextRetryAt: String?
    public var lastError: String?
    public var reason: String?

    enum CodingKeys: String, CodingKey {
        case state
        case boundPort = "bound_port"
        case connectedAt = "connected_at"
        case attempt
        case nextRetryAt = "next_retry_at"
        case lastError = "last_error"
        case reason
    }

    public init(
        state: String = "stopped",
        boundPort: UInt16? = nil,
        connectedAt: String? = nil,
        attempt: UInt32? = nil,
        nextRetryAt: String? = nil,
        lastError: String? = nil,
        reason: String? = nil
    ) {
        self.state = state
        self.boundPort = boundPort
        self.connectedAt = connectedAt
        self.attempt = attempt
        self.nextRetryAt = nextRetryAt
        self.lastError = lastError
        self.reason = reason
    }

    public var isRunning: Bool {
        state == "active" || state == "connecting" || state == "reconnecting"
    }
}

public struct TunnelMetricsSnapshotDto: Codable, Sendable, Equatable {
    public var bytesTx: UInt64
    public var bytesRx: UInt64
    public var txBytesPerSec: UInt64
    public var rxBytesPerSec: UInt64
    public var activeConnections: UInt64
    public var totalConnections: UInt64
    public var reconnectCount: UInt64

    enum CodingKeys: String, CodingKey {
        case bytesTx = "bytes_tx"
        case bytesRx = "bytes_rx"
        case txBytesPerSec = "tx_bytes_per_sec"
        case rxBytesPerSec = "rx_bytes_per_sec"
        case activeConnections = "active_connections"
        case totalConnections = "total_connections"
        case reconnectCount = "reconnect_count"
    }

    public init(
        bytesTx: UInt64 = 0,
        bytesRx: UInt64 = 0,
        txBytesPerSec: UInt64 = 0,
        rxBytesPerSec: UInt64 = 0,
        activeConnections: UInt64 = 0,
        totalConnections: UInt64 = 0,
        reconnectCount: UInt64 = 0
    ) {
        self.bytesTx = bytesTx
        self.bytesRx = bytesRx
        self.txBytesPerSec = txBytesPerSec
        self.rxBytesPerSec = rxBytesPerSec
        self.activeConnections = activeConnections
        self.totalConnections = totalConnections
        self.reconnectCount = reconnectCount
    }
}

public struct TunnelStatusDto: Codable, Sendable, Equatable, Identifiable {
    public var config: TunnelConfigDto
    public var state: TunnelStateDto
    public var metrics: TunnelMetricsSnapshotDto

    public var id: String { config.id }

    public init(
        config: TunnelConfigDto,
        state: TunnelStateDto = TunnelStateDto(),
        metrics: TunnelMetricsSnapshotDto = TunnelMetricsSnapshotDto()
    ) {
        self.config = config
        self.state = state
        self.metrics = metrics
    }
}

public struct HostTestResultDto: Codable, Sendable, Equatable {
    public let hostId: String
    public let reachable: Bool
    public let latencyMs: UInt64
    public let message: String

    enum CodingKeys: String, CodingKey {
        case hostId = "host_id"
        case reachable
        case latencyMs = "latency_ms"
        case message
    }
}

public struct HostKeyChallengeDto: Codable, Sendable, Equatable, Identifiable {
    public let challengeId: String
    public let hostId: String
    public let hostname: String
    public let port: UInt16
    public let algorithm: String
    public let fingerprintSha256: String
    public let publicKeyOpenSsh: String

    public var id: String { challengeId }

    enum CodingKeys: String, CodingKey {
        case challengeId = "challenge_id"
        case hostId = "host_id"
        case hostname
        case port
        case algorithm
        case fingerprintSha256 = "fingerprint_sha256"
        case publicKeyOpenSsh = "public_key_openssh"
    }

    public init(
        challengeId: String,
        hostId: String,
        hostname: String,
        port: UInt16,
        algorithm: String,
        fingerprintSha256: String,
        publicKeyOpenSsh: String
    ) {
        self.challengeId = challengeId
        self.hostId = hostId
        self.hostname = hostname
        self.port = port
        self.algorithm = algorithm
        self.fingerprintSha256 = fingerprintSha256
        self.publicKeyOpenSsh = publicKeyOpenSsh
    }
}

public enum HostKeyDecision: String, Codable, Sendable {
    case acceptOnce = "accept_once"
    case acceptAndSave = "accept_and_save"
    case reject = "reject"
}

public enum ConflictPolicy: String, Codable, Sendable, CaseIterable, Identifiable {
    case skip = "skip"
    case overwrite = "overwrite"
    case rename = "rename"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .skip: return "Skip Existing"
        case .overwrite: return "Overwrite Existing"
        case .rename: return "Rename Imported"
        }
    }
}

// MARK: - RPC Parameters & Results

public struct PingResultDto: Codable, Sendable, Equatable {
    public let ok: Bool
    public let pid: UInt32
    public let uptimeSecs: UInt64
    public let socketEndpoint: String

    enum CodingKeys: String, CodingKey {
        case ok
        case pid
        case uptimeSecs = "uptime_secs"
        case socketEndpoint = "socket_endpoint"
    }
}

public struct VersionResultDto: Codable, Sendable, Equatable {
    public let version: String
    public let protocolVersion: String
    public let os: String
    public let arch: String

    enum CodingKeys: String, CodingKey {
        case version
        case protocolVersion = "protocol_version"
        case os
        case arch
    }
}

public struct ProbePortParamsDto: Codable, Sendable, Equatable {
    public let bindAddr: String
    public let port: UInt16

    enum CodingKeys: String, CodingKey {
        case bindAddr = "bind_addr"
        case port
    }

    public init(bindAddr: String = "127.0.0.1", port: UInt16) {
        self.bindAddr = bindAddr
        self.port = port
    }
}

public struct ProbePortResultDto: Codable, Sendable, Equatable {
    public let available: Bool
    public let bindAddr: String
    public let port: UInt16

    enum CodingKeys: String, CodingKey {
        case available
        case bindAddr = "bind_addr"
        case port
    }
}

public struct TriggerReconnectParamsDto: Codable, Sendable, Equatable {
    public let reason: String?

    public init(reason: String? = nil) {
        self.reason = reason
    }
}

public struct TriggerReconnectResultDto: Codable, Sendable, Equatable {
    public let triggered: Bool
    public let affectedTunnels: Int
    public let reason: String

    enum CodingKeys: String, CodingKey {
        case triggered
        case affectedTunnels = "affected_tunnels"
        case reason
    }
}

public struct IdParamDto: Codable, Sendable, Equatable {
    public let id: String

    public init(id: String) {
        self.id = id
    }
}

public struct DeleteResultDto: Codable, Sendable, Equatable {
    public let deleted: Bool
}

public struct OkResultDto: Codable, Sendable, Equatable {
    public let ok: Bool
}

public struct HostUpsertParamsDto: Codable, Sendable, Equatable {
    public let host: HostConfigDto

    public init(host: HostConfigDto) {
        self.host = host
    }
}

public struct HostListResultDto: Codable, Sendable, Equatable {
    public let hosts: [HostConfigDto]
}

public struct TunnelUpsertParamsDto: Codable, Sendable, Equatable {
    public let tunnel: TunnelConfigDto

    public init(tunnel: TunnelConfigDto) {
        self.tunnel = tunnel
    }
}

public struct TunnelListResultDto: Codable, Sendable, Equatable {
    public let tunnels: [TunnelStatusDto]
}

public struct TunnelControlParamsDto: Codable, Sendable, Equatable {
    public let id: String?
    public let all: Bool

    public init(id: String? = nil, all: Bool = false) {
        self.id = id
        self.all = all
    }
}

public struct TunnelControlResultDto: Codable, Sendable, Equatable {
    public let affected: [String]
    public let errors: [String]

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        affected = try c.decodeIfPresent([String].self, forKey: .affected) ?? []
        errors = try c.decodeIfPresent([String].self, forKey: .errors) ?? []
    }
}

public struct PreviewSshConfigParamsDto: Codable, Sendable, Equatable {
    public let path: String?

    public init(path: String? = nil) {
        self.path = path
    }
}

public struct SshConfigImportPreviewDto: Codable, Sendable, Equatable {
    public let hosts: [HostConfigDto]
    public let tunnels: [TunnelConfigDto]
    public let warnings: [String]
}

public struct ImportSshConfigParamsDto: Codable, Sendable, Equatable {
    public let path: String?
    public let hostIds: [String]
    public let tunnelIds: [String]
    public let conflictPolicy: ConflictPolicy

    enum CodingKeys: String, CodingKey {
        case path
        case hostIds = "host_ids"
        case tunnelIds = "tunnel_ids"
        case conflictPolicy = "conflict_policy"
    }

    public init(
        path: String? = nil,
        hostIds: [String],
        tunnelIds: [String],
        conflictPolicy: ConflictPolicy = .skip
    ) {
        self.path = path
        self.hostIds = hostIds
        self.tunnelIds = tunnelIds
        self.conflictPolicy = conflictPolicy
    }
}

public struct ImportSshConfigResultDto: Codable, Sendable, Equatable {
    public let importedHosts: [String]
    public let importedTunnels: [String]
    public let skipped: [String]
    public let warnings: [String]

    enum CodingKeys: String, CodingKey {
        case importedHosts = "imported_hosts"
        case importedTunnels = "imported_tunnels"
        case skipped
        case warnings
    }
}

public struct ApplyTomlParamsDto: Codable, Sendable, Equatable {
    public let toml: String
    public let prune: Bool
    public let startAuto: Bool

    enum CodingKeys: String, CodingKey {
        case toml
        case prune
        case startAuto = "start_auto"
    }

    public init(toml: String, prune: Bool = false, startAuto: Bool = false) {
        self.toml = toml
        self.prune = prune
        self.startAuto = startAuto
    }
}

public struct ApplyTomlResultDto: Codable, Sendable, Equatable {
    public let hostsCount: Int
    public let tunnelsCount: Int

    enum CodingKeys: String, CodingKey {
        case hostsCount = "hosts_count"
        case tunnelsCount = "tunnels_count"
    }
}

public struct ExportTomlResultDto: Codable, Sendable, Equatable {
    public let toml: String
}

public struct ReloadSummaryDto: Codable, Sendable, Equatable {
    public let hostsCount: Int
    public let tunnelsCount: Int
    public let tunnelsStarted: [String]
    public let tunnelsRestarted: [String]
    public let tunnelsStopped: [String]

    enum CodingKeys: String, CodingKey {
        case hostsCount = "hosts_count"
        case tunnelsCount = "tunnels_count"
        case tunnelsStarted = "tunnels_started"
        case tunnelsRestarted = "tunnels_restarted"
        case tunnelsStopped = "tunnels_stopped"
    }
}

public struct RespondChallengeParamsDto: Codable, Sendable, Equatable {
    public let challengeId: String
    public let decision: HostKeyDecision

    enum CodingKeys: String, CodingKey {
        case challengeId = "challenge_id"
        case decision
    }

    public init(challengeId: String, decision: HostKeyDecision) {
        self.challengeId = challengeId
        self.decision = decision
    }
}

public struct RespondChallengeResultDto: Codable, Sendable, Equatable {
    public let resolved: Bool
}

public struct SubscribeEventsParamsDto: Codable, Sendable, Equatable {
    public let includeMetrics: Bool
    public let includeLogs: Bool
    public let tunnelId: String?

    enum CodingKeys: String, CodingKey {
        case includeMetrics = "include_metrics"
        case includeLogs = "include_logs"
        case tunnelId = "tunnel_id"
    }

    public init(includeMetrics: Bool = true, includeLogs: Bool = true, tunnelId: String? = nil) {
        self.includeMetrics = includeMetrics
        self.includeLogs = includeLogs
        self.tunnelId = tunnelId
    }
}

public struct LogEntryDto: Codable, Sendable, Equatable, Identifiable {
    public let id: UUID
    public let timestamp: String
    public let tunnelId: String?
    public let hostId: String?
    public let level: String
    public let message: String

    enum CodingKeys: String, CodingKey {
        case timestamp
        case tunnelId = "tunnel_id"
        case hostId = "host_id"
        case level
        case message
    }

    public init(
        timestamp: String,
        tunnelId: String? = nil,
        hostId: String? = nil,
        level: String = "info",
        message: String
    ) {
        self.id = UUID()
        self.timestamp = timestamp
        self.tunnelId = tunnelId
        self.hostId = hostId
        self.level = level
        self.message = message
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = UUID()
        timestamp = try c.decode(String.self, forKey: .timestamp)
        tunnelId = try c.decodeIfPresent(String.self, forKey: .tunnelId)
        hostId = try c.decodeIfPresent(String.self, forKey: .hostId)
        level = try c.decodeIfPresent(String.self, forKey: .level) ?? "info"
        message = try c.decode(String.self, forKey: .message)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(timestamp, forKey: .timestamp)
        try c.encodeIfPresent(tunnelId, forKey: .tunnelId)
        try c.encodeIfPresent(hostId, forKey: .hostId)
        try c.encode(level, forKey: .level)
        try c.encode(message, forKey: .message)
    }
}

public struct LogsTailParamsDto: Codable, Sendable, Equatable {
    public let tunnelId: String?
    public let lines: Int

    enum CodingKeys: String, CodingKey {
        case tunnelId = "tunnel_id"
        case lines
    }

    public init(tunnelId: String? = nil, lines: Int = 50) {
        self.tunnelId = tunnelId
        self.lines = lines
    }
}

public struct LogsTailResultDto: Codable, Sendable, Equatable {
    public let logs: [LogEntryDto]
}

// MARK: - Real-Time Pushed Events

public struct IpcEventDto: Codable, Sendable, Equatable {
    public let type: String
    public let tunnelId: String?
    public let hostId: String?
    public let state: TunnelStateDto?
    public let metrics: TunnelMetricsSnapshotDto?
    public let timestamp: String?
    public let level: String?
    public let message: String?

    // TOFU Challenge fields
    public let challengeId: String?
    public let hostname: String?
    public let port: UInt16?
    public let algorithm: String?
    public let fingerprintSha256: String?
    public let publicKeyOpenSsh: String?
    public let decision: HostKeyDecision?

    enum CodingKeys: String, CodingKey {
        case type
        case tunnelId = "tunnel_id"
        case hostId = "host_id"
        case state
        case metrics
        case timestamp
        case level
        case message
        case challengeId = "challenge_id"
        case hostname
        case port
        case algorithm
        case fingerprintSha256 = "fingerprint_sha256"
        case publicKeyOpenSsh = "public_key_openssh"
        case decision
    }

    public func toHostKeyChallenge() -> HostKeyChallengeDto {
        HostKeyChallengeDto(
            challengeId: challengeId ?? "",
            hostId: hostId ?? "",
            hostname: hostname ?? "",
            port: port ?? 22,
            algorithm: algorithm ?? "",
            fingerprintSha256: fingerprintSha256 ?? "",
            publicKeyOpenSsh: publicKeyOpenSsh ?? ""
        )
    }

    public func toLogEntry() -> LogEntryDto {
        LogEntryDto(
            timestamp: timestamp ?? ISO8601DateFormatter().string(from: Date()),
            tunnelId: tunnelId,
            hostId: hostId,
            level: level ?? "info",
            message: message ?? ""
        )
    }
}
