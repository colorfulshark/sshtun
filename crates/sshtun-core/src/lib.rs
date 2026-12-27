//! `sshtun-core` — Cross-platform pure-Rust SSH tunneling engine.
//!
//! Supports all four SSH tunnel modes:
//! - `L-R` (`LocalForward`): Local port forwarding via `direct-tcpip`
//! - `R-L` (`RemoteForward`): Remote port forwarding via `tcpip-forward` / `forwarded-tcpip`
//! - `-D` (`LocalDynamic`): Local SOCKS5 proxy forwarding via `direct-tcpip`
//! - `-R` (`RemoteDynamic`): Remote reverse SOCKS5 proxy via `forwarded-tcpip` with local CIDR ACL
//!
//! Additional capabilities:
//! - Multiplexed SSH transport pooling per host (`SshSessionPool`)
//! - Multi-hop `ProxyJump` chaining with cycle detection
//! - Protocol keepalive (`keepalive@openssh.com`) and exponential backoff + jitter reconnection
//! - TOFU `known_hosts` verification (`Strict`, `AcceptNew`, `Interactive`)
//! - Pure-text transparent persistence: atomic TOML config + `conf.d/*.toml` + JSONL audit log
//! - OpenSSH `~/.ssh/config` parser

pub mod acl;
pub mod config;
pub mod credentials;
pub mod error;
pub mod host_key;
pub mod manager;
pub mod models;
pub mod socks5;
pub mod ssh;
pub mod storage;
pub mod tunnel;

pub use acl::{CidrAcl, Socks5Target};
pub use config::ssh_config::{SshConfigImportPreview, parse_ssh_config_file, parse_ssh_config_str};
pub use config::toml_io::DeclarativeConfig;
pub use error::{CoreError, CoreResult};
pub use host_key::HostKeyChallengeHandler;
pub use manager::{TunnelManager, compute_backoff_delay};
pub use models::{
    AuditEvent, AuthMethod, CoreEvent, HostConfig, HostKeyChallenge, HostKeyDecision,
    HostKeyPolicy, HostTestResult, KeepaliveConfig, LogLevel, ReconnectConfig, ReloadSummary,
    Socks5Auth, TunnelConfig, TunnelMetricsSnapshot, TunnelMode, TunnelState, TunnelStatus,
};
pub use storage::{Store, StoreOptions};
