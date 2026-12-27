use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sshtun_core::{
    HostConfig, HostKeyChallenge, HostKeyDecision, HostTestResult, LogLevel, ReloadSummary,
    SshConfigImportPreview, TunnelConfig, TunnelMetricsSnapshot, TunnelState, TunnelStatus,
};

pub const JSONRPC_VERSION: &str = "2.0";

/// Standard JSON-RPC 2.0 error codes + SSHTun domain codes.
pub mod error_codes {
    pub const PARSE_ERROR: i32 = -32700;
    pub const INVALID_REQUEST: i32 = -32600;
    pub const METHOD_NOT_FOUND: i32 = -32601;
    pub const INVALID_PARAMS: i32 = -32602;
    pub const INTERNAL_ERROR: i32 = -32603;
    pub const NOT_FOUND: i32 = -32004;
    pub const VALIDATION_ERROR: i32 = -32005;
    pub const AUTH_ERROR: i32 = -32006;
}

/// JSON-RPC 2.0 request envelope.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RpcRequest {
    pub jsonrpc: String,
    pub id: u64,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

impl RpcRequest {
    pub fn new(id: u64, method: impl Into<String>, params: serde_json::Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            method: method.into(),
            params,
        }
    }
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RpcErrorObject {
    pub code: i32,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

/// JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RpcResponse {
    pub jsonrpc: String,
    pub id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcErrorObject>,
}

impl RpcResponse {
    pub fn ok(id: u64, result: serde_json::Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: u64, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            result: None,
            error: Some(RpcErrorObject {
                code,
                message: message.into(),
                data: None,
            }),
        }
    }
}

/// JSON-RPC 2.0 server-to-client push notification envelope (no `id`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RpcNotification {
    pub jsonrpc: String,
    pub method: String,
    pub params: IpcEvent,
}

impl RpcNotification {
    pub fn event(event: IpcEvent) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            method: "events.push".to_string(),
            params: event,
        }
    }
}

/// Wire message that may be received by an IPC client (either a response or a pushed notification).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ServerMessage {
    Response(RpcResponse),
    Notification(RpcNotification),
}

// ============================================================================
// Method Parameter & Result DTOs
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PingResult {
    pub ok: bool,
    pub pid: u32,
    pub uptime_secs: u64,
    pub socket_endpoint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct VersionResult {
    pub version: String,
    pub protocol_version: String,
    pub os: String,
    pub arch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ProbePortParams {
    #[serde(default = "default_loopback")]
    pub bind_addr: String,
    pub port: u16,
}

fn default_loopback() -> String {
    "127.0.0.1".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ProbePortResult {
    pub available: bool,
    pub bind_addr: String,
    pub port: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct TriggerReconnectParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TriggerReconnectResult {
    pub triggered: bool,
    pub affected_tunnels: usize,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct IdParam {
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeleteResult {
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct OkResult {
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HostUpsertParams {
    pub host: HostConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HostListResult {
    pub hosts: Vec<HostConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TunnelUpsertParams {
    pub tunnel: TunnelConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TunnelListResult {
    pub tunnels: Vec<TunnelStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TunnelControlParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default)]
    pub all: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TunnelControlResult {
    pub affected: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PreviewSshConfigParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    #[default]
    Skip,
    Overwrite,
    Rename,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ImportSshConfigParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default)]
    pub host_ids: Vec<String>,
    #[serde(default)]
    pub tunnel_ids: Vec<String>,
    #[serde(default)]
    pub conflict_policy: ConflictPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ImportSshConfigResult {
    pub imported_hosts: Vec<String>,
    pub imported_tunnels: Vec<String>,
    pub skipped: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ApplyTomlParams {
    pub toml: String,
    #[serde(default)]
    pub prune: bool,
    #[serde(default)]
    pub start_auto: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ApplyTomlResult {
    pub hosts_count: usize,
    pub tunnels_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExportTomlResult {
    pub toml: String,
}

pub type ReloadConfigResult = ReloadSummary;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RespondChallengeParams {
    pub challenge_id: String,
    pub decision: HostKeyDecision,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RespondChallengeResult {
    pub resolved: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, Default)]
pub struct SubscribeEventsParams {
    #[serde(default)]
    pub include_metrics: bool,
    #[serde(default)]
    pub include_logs: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LogEntry {
    pub timestamp: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    pub level: LogLevel,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LogsTailParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_id: Option<String>,
    #[serde(default = "default_log_lines")]
    pub lines: usize,
}

fn default_log_lines() -> usize {
    50
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LogsTailResult {
    pub logs: Vec<LogEntry>,
}

/// Real-time events pushed by Daemon to subscribed IPC clients.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcEvent {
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
    Log(LogEntry),
    /// Server asks connected clients to confirm an unknown TOFU host key fingerprint.
    #[serde(rename = "auth.host_key_verify")]
    AuthHostKeyVerify(HostKeyChallenge),
    /// Broadcast once any client resolves a pending challenge so other clients close their popups.
    #[serde(rename = "auth.challenge_resolved")]
    AuthChallengeResolved {
        challenge_id: String,
        decision: HostKeyDecision,
    },
}

/// Unified schema root referencing every IPC DTO for single-source-of-truth JSON Schema export.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct IpcSchemaCatalog {
    pub request: RpcRequest,
    pub response: RpcResponse,
    pub notification: RpcNotification,
    pub ping_result: PingResult,
    pub version_result: VersionResult,
    pub probe_port_params: ProbePortParams,
    pub probe_port_result: ProbePortResult,
    pub trigger_reconnect_params: TriggerReconnectParams,
    pub trigger_reconnect_result: TriggerReconnectResult,
    pub host_upsert_params: HostUpsertParams,
    pub host_list_result: HostListResult,
    pub host_test_result: HostTestResult,
    pub tunnel_upsert_params: TunnelUpsertParams,
    pub tunnel_list_result: TunnelListResult,
    pub tunnel_control_params: TunnelControlParams,
    pub tunnel_control_result: TunnelControlResult,
    pub preview_ssh_config_params: PreviewSshConfigParams,
    pub ssh_config_import_preview: SshConfigImportPreview,
    pub import_ssh_config_params: ImportSshConfigParams,
    pub import_ssh_config_result: ImportSshConfigResult,
    pub apply_toml_params: ApplyTomlParams,
    pub apply_toml_result: ApplyTomlResult,
    pub export_toml_result: ExportTomlResult,
    pub reload_config_result: ReloadConfigResult,
    pub respond_challenge_params: RespondChallengeParams,
    pub respond_challenge_result: RespondChallengeResult,
    pub subscribe_events_params: SubscribeEventsParams,
    pub logs_tail_params: LogsTailParams,
    pub logs_tail_result: LogsTailResult,
    pub tunnel_mode: sshtun_core::TunnelMode,
    pub event: IpcEvent,
}
