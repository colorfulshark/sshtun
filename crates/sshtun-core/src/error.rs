use thiserror::Error;

/// Unified error type for `sshtun-core`.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("SSH protocol error: {0}")]
    Ssh(#[from] russh::Error),

    #[error("SSH key error: {0}")]
    SshKey(#[from] russh::keys::Error),

    #[error("SSH key format error: {0}")]
    SshKeyFormat(String),

    #[error("Authentication failed for host '{host}' as user '{user}': {reason}")]
    AuthFailed {
        host: String,
        user: String,
        reason: String,
    },

    #[error("Host key verification failed for {host}:{port}: {reason}")]
    HostKeyVerification {
        host: String,
        port: u16,
        reason: String,
    },

    #[error("Host key changed for {host}:{port} (known_hosts line {line}); possible MITM attack")]
    HostKeyChanged {
        host: String,
        port: u16,
        line: usize,
    },

    #[error("Host not found: {0}")]
    HostNotFound(String),

    #[error("Tunnel not found: {0}")]
    TunnelNotFound(String),

    #[error("ProxyJump cycle detected: {0}")]
    ProxyJumpCycle(String),

    #[error("Connection timeout connecting to {host}:{port} after {timeout_secs}s")]
    ConnectTimeout {
        host: String,
        port: u16,
        timeout_secs: u64,
    },

    #[error("Remote forward request rejected by server for {bind}:{port}: {hint}")]
    RemoteForwardDenied {
        bind: String,
        port: u16,
        hint: String,
    },

    #[error("SOCKS5 protocol error: {0}")]
    Socks5(String),

    #[error("ACL denied connection to target '{target}': {reason}")]
    AclDenied { target: String, reason: String },

    #[error("Invalid CIDR specification '{cidr}': {reason}")]
    InvalidCidr { cidr: String, reason: String },

    #[error("Invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("Storage error: {0}")]
    Storage(#[from] rusqlite::Error),

    #[error("TOML serialization error: {0}")]
    TomlSerialize(#[from] toml::ser::Error),

    #[error("TOML deserialization error: {0}")]
    TomlDeserialize(#[from] toml::de::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Operation cancelled")]
    Cancelled,
}

pub type CoreResult<T> = Result<T, CoreError>;
