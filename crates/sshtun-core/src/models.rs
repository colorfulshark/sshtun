use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

pub fn default_ssh_port() -> u16 {
    22
}

pub fn default_loopback() -> String {
    "127.0.0.1".to_string()
}

pub fn default_connect_timeout_secs() -> u64 {
    15
}

pub fn default_keepalive_interval_secs() -> u64 {
    15
}

pub fn default_keepalive_max() -> usize {
    3
}

pub fn default_true() -> bool {
    true
}

pub fn default_initial_delay_ms() -> u64 {
    1_000
}

pub fn default_max_delay_ms() -> u64 {
    30_000
}

pub fn default_backoff_factor() -> f64 {
    2.0
}

pub fn default_jitter_ratio() -> f64 {
    0.2
}

/// Host authentication mechanism.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuthMethod {
    /// Authenticate with an Ed25519 / ECDSA / RSA private key file.
    PrivateKey {
        key_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        passphrase: Option<String>,
    },
    /// Authenticate with a username and password.
    Password { password: String },
    /// Authenticate via local SSH Agent (`SSH_AUTH_SOCK` on Unix or OpenSSH pipe on Windows).
    Agent {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        socket_path: Option<String>,
    },
}

/// Policy for verifying remote SSH server host keys (TOFU / known_hosts).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum HostKeyPolicy {
    /// Reject unknown or mismatched host keys.
    Strict,
    /// Trust On First Use: accept unknown keys and persist them to `known_hosts`,
    /// but reject any key that differs from an existing entry.
    #[default]
    AcceptNew,
    /// Delegate unknown host keys to the interactive `HostKeyChallengeHandler`.
    Interactive,
    /// Accept any host key without verifying or recording (intended for ephemeral tests only).
    InsecureAcceptAll,
}

/// SSH protocol-level keepalive settings (`keepalive@openssh.com`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct KeepaliveConfig {
    /// Interval in seconds between keepalive probes. Set to `0` to disable.
    #[serde(default = "default_keepalive_interval_secs")]
    pub interval_secs: u64,
    /// Maximum number of consecutive unanswered keepalives before disconnecting.
    #[serde(default = "default_keepalive_max")]
    pub max_missed: usize,
}

impl Default for KeepaliveConfig {
    fn default() -> Self {
        Self {
            interval_secs: default_keepalive_interval_secs(),
            max_missed: default_keepalive_max(),
        }
    }
}

/// Exponential backoff + jitter configuration for automatic tunnel reconnection.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct ReconnectConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_initial_delay_ms")]
    pub initial_delay_ms: u64,
    #[serde(default = "default_max_delay_ms")]
    pub max_delay_ms: u64,
    #[serde(default = "default_backoff_factor")]
    pub backoff_factor: f64,
    /// Fractional random jitter applied to the computed delay (e.g. 0.2 = +/- 20%).
    #[serde(default = "default_jitter_ratio")]
    pub jitter_ratio: f64,
    /// Optional upper bound on consecutive reconnect attempts (`None` = infinite).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_retries: Option<u32>,
}

impl Default for ReconnectConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            initial_delay_ms: default_initial_delay_ms(),
            max_delay_ms: default_max_delay_ms(),
            backoff_factor: default_backoff_factor(),
            jitter_ratio: default_jitter_ratio(),
            max_retries: None,
        }
    }
}

/// Configuration for a target SSH host (or jump host).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct HostConfig {
    pub id: String,
    #[serde(default)]
    pub name: String,
    pub hostname: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    pub username: String,
    pub auth: AuthMethod,
    /// Optional ID of an upstream jump host (`ProxyJump`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_jump: Option<String>,
    #[serde(default)]
    pub host_key_policy: HostKeyPolicy,
    /// Optional path to a `known_hosts` file; defaults to `~/.ssh/known_hosts`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_hosts_path: Option<String>,
    #[serde(default)]
    pub keepalive: KeepaliveConfig,
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

impl HostConfig {
    pub fn validate(&self) -> CoreResult<()> {
        if self.id.trim().is_empty() {
            return Err(CoreError::InvalidConfig("host id cannot be empty".into()));
        }
        if self.hostname.trim().is_empty() {
            return Err(CoreError::InvalidConfig(format!(
                "host '{}' hostname cannot be empty",
                self.id
            )));
        }
        if self.port == 0 {
            return Err(CoreError::InvalidConfig(format!(
                "host '{}' port cannot be 0",
                self.id
            )));
        }
        if self.username.trim().is_empty() {
            return Err(CoreError::InvalidConfig(format!(
                "host '{}' username cannot be empty",
                self.id
            )));
        }
        if self.proxy_jump.as_deref() == Some(self.id.as_str()) {
            return Err(CoreError::ProxyJumpCycle(format!(
                "{} -> {}",
                self.id, self.id
            )));
        }
        Ok(())
    }

    pub fn display_name(&self) -> &str {
        if self.name.is_empty() {
            &self.id
        } else {
            &self.name
        }
    }
}

/// Optional username/password authentication for SOCKS5 (`-D` and `-R` modes).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct Socks5Auth {
    pub username: String,
    pub password: String,
}

/// The four supported SSH tunnel modes.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum TunnelMode {
    /// `L-R`: Local port forwarding (`ssh -L [local_bind:]local_port:remote_host:remote_port`).
    #[serde(rename = "l-r", alias = "local-forward")]
    LocalForward {
        #[serde(default = "default_loopback")]
        local_bind: String,
        local_port: u16,
        remote_host: String,
        remote_port: u16,
    },
    /// `R-L`: Remote port forwarding (`ssh -R [remote_bind:]remote_port:local_host:local_port`).
    #[serde(rename = "r-l", alias = "remote-forward")]
    RemoteForward {
        #[serde(default = "default_loopback")]
        remote_bind: String,
        remote_port: u16,
        local_host: String,
        local_port: u16,
    },
    /// `-D`: Local dynamic SOCKS5 proxy (`ssh -D [local_bind:]local_port`).
    #[serde(rename = "d", alias = "local-dynamic")]
    LocalDynamic {
        #[serde(default = "default_loopback")]
        local_bind: String,
        local_port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth: Option<Socks5Auth>,
    },
    /// `-R`: Remote dynamic reverse SOCKS5 proxy (`ssh -R [remote_bind:]remote_port`).
    /// Remote traffic arrives over `forwarded-tcpip` and is parsed by the local SOCKS5 engine,
    /// guarded by a local CIDR allowlist ACL before dialing outbound from the local network.
    #[serde(rename = "r-socks", alias = "remote-dynamic")]
    RemoteDynamic {
        #[serde(default = "default_loopback")]
        remote_bind: String,
        remote_port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth: Option<Socks5Auth>,
        /// Outbound target CIDR allowlist enforced on the local side.
        #[serde(default)]
        allow_cidrs: Vec<String>,
        /// Explicitly allow all destinations when `allow_cidrs` is empty (default: false / fail-closed).
        #[serde(default)]
        allow_all: bool,
    },
}

impl TunnelMode {
    pub fn short_label(&self) -> &'static str {
        match self {
            TunnelMode::LocalForward { .. } => "L-R",
            TunnelMode::RemoteForward { .. } => "R-L",
            TunnelMode::LocalDynamic { .. } => "-D",
            TunnelMode::RemoteDynamic { .. } => "-R",
        }
    }

    pub fn validate(&self) -> CoreResult<()> {
        match self {
            TunnelMode::LocalForward {
                local_bind,
                remote_host,
                remote_port,
                ..
            } => {
                if local_bind.trim().is_empty() {
                    return Err(CoreError::InvalidConfig("local_bind cannot be empty".into()));
                }
                if remote_host.trim().is_empty() || *remote_port == 0 {
                    return Err(CoreError::InvalidConfig(
                        "remote_host and non-zero remote_port are required for L-R".into(),
                    ));
                }
            }
            TunnelMode::RemoteForward {
                remote_bind,
                local_host,
                local_port,
                ..
            } => {
                if remote_bind.trim().is_empty() {
                    return Err(CoreError::InvalidConfig(
                        "remote_bind cannot be empty".into(),
                    ));
                }
                if local_host.trim().is_empty() || *local_port == 0 {
                    return Err(CoreError::InvalidConfig(
                        "local_host and non-zero local_port are required for R-L".into(),
                    ));
                }
            }
            TunnelMode::LocalDynamic { local_bind, .. } => {
                if local_bind.trim().is_empty() {
                    return Err(CoreError::InvalidConfig("local_bind cannot be empty".into()));
                }
            }
            TunnelMode::RemoteDynamic {
                remote_bind,
                allow_cidrs,
                ..
            } => {
                if remote_bind.trim().is_empty() {
                    return Err(CoreError::InvalidConfig(
                        "remote_bind cannot be empty".into(),
                    ));
                }
                for cidr in allow_cidrs {
                    cidr.parse::<ipnet::IpNet>()
                        .map_err(|e| CoreError::InvalidCidr {
                            cidr: cidr.clone(),
                            reason: e.to_string(),
                        })?;
                }
            }
        }
        Ok(())
    }
}

/// Complete definition of a managed SSH tunnel.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct TunnelConfig {
    pub id: String,
    #[serde(default)]
    pub name: String,
    pub host_id: String,
    #[serde(flatten)]
    pub mode: TunnelMode,
    #[serde(default)]
    pub auto_start: bool,
    #[serde(default)]
    pub reconnect: ReconnectConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

impl TunnelConfig {
    pub fn validate(&self) -> CoreResult<()> {
        if self.id.trim().is_empty() {
            return Err(CoreError::InvalidConfig("tunnel id cannot be empty".into()));
        }
        if self.host_id.trim().is_empty() {
            return Err(CoreError::InvalidConfig(format!(
                "tunnel '{}' host_id cannot be empty",
                self.id
            )));
        }
        self.mode.validate()
    }

    pub fn display_name(&self) -> &str {
        if self.name.is_empty() {
            &self.id
        } else {
            &self.name
        }
    }
}

/// Runtime state machine for a single tunnel.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Default)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TunnelState {
    #[default]
    Stopped,
    Connecting,
    Active {
        /// Actual bound port (especially useful when configured port is 0).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bound_port: Option<u16>,
        connected_at: DateTime<Utc>,
    },
    Reconnecting {
        attempt: u32,
        next_retry_at: DateTime<Utc>,
        last_error: String,
    },
    Error {
        reason: String,
    },
}

/// Point-in-time traffic and connection metrics for a tunnel.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct TunnelMetricsSnapshot {
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub tx_bytes_per_sec: u64,
    pub rx_bytes_per_sec: u64,
    pub active_connections: u64,
    pub total_connections: u64,
    pub reconnect_count: u64,
}

/// Combined status view of a managed tunnel.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TunnelStatus {
    pub config: TunnelConfig,
    pub state: TunnelState,
    pub metrics: TunnelMetricsSnapshot,
}

/// Log severity for core events.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

/// Interactive TOFU host key verification challenge payload.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct HostKeyChallenge {
    pub challenge_id: String,
    pub host_id: String,
    pub hostname: String,
    pub port: u16,
    pub algorithm: String,
    pub fingerprint_sha256: String,
    pub public_key_openssh: String,
}

/// Decision returned by an interactive host key verifier.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostKeyDecision {
    /// Accept for this session only without persisting to `known_hosts`.
    AcceptOnce,
    /// Accept and persist into `known_hosts`.
    AcceptAndSave,
    /// Reject the connection.
    Reject,
}

/// Asynchronous events broadcast by `TunnelManager` (consumed by IPC / GUI / TUI).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum CoreEvent {
    TunnelStateChanged {
        tunnel_id: String,
        state: TunnelState,
        timestamp: DateTime<Utc>,
    },
    MetricsSnapshot {
        tunnel_id: String,
        metrics: TunnelMetricsSnapshot,
        timestamp: DateTime<Utc>,
    },
    Log {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tunnel_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host_id: Option<String>,
        level: LogLevel,
        message: String,
        timestamp: DateTime<Utc>,
    },
    HostKeyChallenge(HostKeyChallenge),
}

/// Persisted audit record stored in JSON Lines (`.jsonl`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct AuditEvent {
    pub id: i64,
    pub timestamp: DateTime<Utc>,
    pub entity_type: String,
    pub entity_id: String,
    pub action: String,
    pub details: String,
}

/// Summary of a validated smooth-diff TOML hot reload.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct ReloadSummary {
    pub hosts_count: usize,
    pub tunnels_count: usize,
    pub tunnels_started: Vec<String>,
    pub tunnels_restarted: Vec<String>,
    pub tunnels_stopped: Vec<String>,
}

/// Result of testing connectivity to a configured host.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HostTestResult {
    pub host_id: String,
    pub reachable: bool,
    pub latency_ms: u64,
    pub message: String,
}
