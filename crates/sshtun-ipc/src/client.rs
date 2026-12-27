use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::de::DeserializeOwned;
use serde::Serialize;
use sshtun_core::{HostConfig, HostKeyDecision, HostTestResult, SshConfigImportPreview, TunnelConfig};
use tokio::io::{WriteHalf, split};
use tokio::sync::{Mutex, broadcast, oneshot};
use tracing::debug;

use crate::error::{IpcError, IpcResult};
use crate::framing::{read_json_frame, write_json_frame};
use crate::protocol::{
    ApplyTomlParams, ApplyTomlResult, ConflictPolicy, DeleteResult, ExportTomlResult,
    HostListResult, HostUpsertParams, IdParam, ImportSshConfigParams, ImportSshConfigResult,
    IpcEvent, LogsTailParams, LogsTailResult, OkResult, PingResult, PreviewSshConfigParams,
    ProbePortParams, ProbePortResult, ReloadConfigResult, RespondChallengeParams,
    RespondChallengeResult, RpcRequest,
    RpcResponse, ServerMessage, SubscribeEventsParams, TriggerReconnectParams,
    TriggerReconnectResult, TunnelControlParams, TunnelControlResult, TunnelListResult,
    TunnelUpsertParams, VersionResult,
};
use crate::transport::{self, IpcStream};

/// Full-duplex async JSON-RPC 2.0 IPC client supporting concurrent calls and pushed event streams.
pub struct IpcClient {
    endpoint: String,
    writer: Arc<Mutex<WriteHalf<IpcStream>>>,
    pending: Arc<Mutex<HashMap<u64, oneshot::Sender<RpcResponse>>>>,
    next_id: AtomicU64,
    events_tx: broadcast::Sender<IpcEvent>,
    _reader_task: tokio::task::JoinHandle<()>,
}

impl IpcClient {
    /// Connect to an SSHTun daemon IPC endpoint.
    pub async fn connect(endpoint: impl Into<String>) -> IpcResult<Self> {
        let endpoint = endpoint.into();
        let stream = transport::connect(&endpoint).await?;
        let (mut reader, writer) = split(stream);
        let writer = Arc::new(Mutex::new(writer));
        let pending: Arc<Mutex<HashMap<u64, oneshot::Sender<RpcResponse>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (events_tx, _) = broadcast::channel(512);

        let pending_bg = pending.clone();
        let events_bg = events_tx.clone();
        let reader_task = tokio::spawn(async move {
            loop {
                match read_json_frame::<_, ServerMessage>(&mut reader).await {
                    Ok(Some(ServerMessage::Response(resp))) => {
                        let tx = pending_bg.lock().await.remove(&resp.id);
                        if let Some(tx) = tx {
                            let _ = tx.send(resp);
                        }
                    }
                    Ok(Some(ServerMessage::Notification(notif))) => {
                        let _ = events_bg.send(notif.params);
                    }
                    Ok(None) => {
                        debug!("IPC client read loop closed (EOF)");
                        break;
                    }
                    Err(e) => {
                        debug!(error = %e, "IPC client read loop error");
                        break;
                    }
                }
            }
            // Fail all remaining in-flight RPCs on disconnect.
            pending_bg.lock().await.clear();
        });

        Ok(Self {
            endpoint,
            writer,
            pending,
            next_id: AtomicU64::new(1),
            events_tx,
            _reader_task: reader_task,
        })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Subscribe to server-pushed events received on this connection.
    /// Remember to call [`Self::events_subscribe`] to tell the daemon to start pushing events.
    pub fn subscribe_local_events(&self) -> broadcast::Receiver<IpcEvent> {
        self.events_tx.subscribe()
    }

    /// Invoke any JSON-RPC 2.0 method and deserialize its typed result.
    pub async fn call<P, R>(&self, method: &str, params: &P) -> IpcResult<R>
    where
        P: Serialize,
        R: DeserializeOwned,
    {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = RpcRequest::new(id, method, serde_json::to_value(params)?);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().await.insert(id, tx);

        {
            let mut w = self.writer.lock().await;
            if let Err(e) = write_json_frame(&mut *w, &req).await {
                self.pending.lock().await.remove(&id);
                return Err(e);
            }
        }

        let resp = rx.await.map_err(|_| IpcError::ConnectionClosed)?;
        if let Some(err) = resp.error {
            return Err(IpcError::Rpc {
                code: err.code,
                message: err.message,
                data: err.data,
            });
        }
        let val = resp.result.unwrap_or(serde_json::Value::Null);
        Ok(serde_json::from_value(val)?)
    }

    // ========================================================================
    // High-level typed RPC wrappers
    // ========================================================================

    pub async fn ping(&self) -> IpcResult<PingResult> {
        self.call("system.ping", &serde_json::json!({})).await
    }

    pub async fn version(&self) -> IpcResult<VersionResult> {
        self.call("system.version", &serde_json::json!({})).await
    }

    pub async fn shutdown(&self) -> IpcResult<OkResult> {
        self.call("system.shutdown", &serde_json::json!({})).await
    }

    pub async fn probe_port(&self, bind_addr: &str, port: u16) -> IpcResult<ProbePortResult> {
        self.call(
            "system.probe_port",
            &ProbePortParams {
                bind_addr: bind_addr.to_string(),
                port,
            },
        )
        .await
    }

    pub async fn trigger_reconnect(
        &self,
        reason: Option<String>,
    ) -> IpcResult<TriggerReconnectResult> {
        self.call(
            "system.trigger_reconnect",
            &TriggerReconnectParams { reason },
        )
        .await
    }

    pub async fn host_list(&self) -> IpcResult<HostListResult> {
        self.call("host.list", &serde_json::json!({})).await
    }

    pub async fn host_upsert(&self, host: HostConfig) -> IpcResult<OkResult> {
        self.call("host.upsert", &HostUpsertParams { host }).await
    }

    pub async fn host_delete(&self, id: &str) -> IpcResult<DeleteResult> {
        self.call("host.delete", &IdParam { id: id.to_string() })
            .await
    }

    pub async fn host_test(&self, id: &str) -> IpcResult<HostTestResult> {
        self.call("host.test", &IdParam { id: id.to_string() })
            .await
    }

    pub async fn tunnel_list(&self) -> IpcResult<TunnelListResult> {
        self.call("tunnel.list", &serde_json::json!({})).await
    }

    pub async fn tunnel_upsert(&self, tunnel: TunnelConfig) -> IpcResult<OkResult> {
        self.call("tunnel.upsert", &TunnelUpsertParams { tunnel })
            .await
    }

    pub async fn tunnel_delete(&self, id: &str) -> IpcResult<DeleteResult> {
        self.call("tunnel.delete", &IdParam { id: id.to_string() })
            .await
    }

    pub async fn tunnel_start(
        &self,
        id: Option<String>,
        all: bool,
    ) -> IpcResult<TunnelControlResult> {
        self.call("tunnel.start", &TunnelControlParams { id, all })
            .await
    }

    pub async fn tunnel_stop(
        &self,
        id: Option<String>,
        all: bool,
    ) -> IpcResult<TunnelControlResult> {
        self.call("tunnel.stop", &TunnelControlParams { id, all })
            .await
    }

    pub async fn tunnel_restart(&self, id: &str) -> IpcResult<TunnelControlResult> {
        self.call(
            "tunnel.restart",
            &TunnelControlParams {
                id: Some(id.to_string()),
                all: false,
            },
        )
        .await
    }

    pub async fn preview_ssh_config(&self, path: Option<String>) -> IpcResult<SshConfigImportPreview> {
        self.call("config.preview_ssh_config", &PreviewSshConfigParams { path })
            .await
    }

    pub async fn import_ssh_config(
        &self,
        path: Option<String>,
        host_ids: Vec<String>,
        tunnel_ids: Vec<String>,
        conflict_policy: ConflictPolicy,
    ) -> IpcResult<ImportSshConfigResult> {
        self.call(
            "config.import_ssh_config",
            &ImportSshConfigParams {
                path,
                host_ids,
                tunnel_ids,
                conflict_policy,
            },
        )
        .await
    }

    pub async fn apply_toml(
        &self,
        toml: String,
        prune: bool,
        start_auto: bool,
    ) -> IpcResult<ApplyTomlResult> {
        self.call(
            "config.apply_toml",
            &ApplyTomlParams {
                toml,
                prune,
                start_auto,
            },
        )
        .await
    }

    pub async fn export_toml(&self) -> IpcResult<ExportTomlResult> {
        self.call("config.export_toml", &serde_json::json!({}))
            .await
    }

    pub async fn reload_config(&self) -> IpcResult<ReloadConfigResult> {
        self.call("config.reload", &serde_json::json!({})).await
    }

    pub async fn respond_challenge(
        &self,
        challenge_id: String,
        decision: HostKeyDecision,
    ) -> IpcResult<RespondChallengeResult> {
        self.call(
            "auth.respond_challenge",
            &RespondChallengeParams {
                challenge_id,
                decision,
            },
        )
        .await
    }

    pub async fn events_subscribe(&self, params: SubscribeEventsParams) -> IpcResult<OkResult> {
        self.call("events.subscribe", &params).await
    }

    pub async fn logs_tail(
        &self,
        tunnel_id: Option<String>,
        lines: usize,
    ) -> IpcResult<LogsTailResult> {
        self.call("logs.tail", &LogsTailParams { tunnel_id, lines })
            .await
    }
}
