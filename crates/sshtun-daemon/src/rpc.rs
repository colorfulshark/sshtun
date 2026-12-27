use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use chrono::Utc;
use sshtun_core::{CoreError, DeclarativeConfig, LogLevel, TunnelManager, TunnelState, parse_ssh_config_file};
use sshtun_ipc::framing::{read_json_frame, write_json_frame};
use sshtun_ipc::{
    ApplyTomlParams, ApplyTomlResult, ConflictPolicy, DeleteResult, ExportTomlResult,
    HostListResult, HostUpsertParams, IdParam, ImportSshConfigParams, ImportSshConfigResult,
    IpcEvent, IpcStream, LogEntry, LogsTailParams, LogsTailResult, OkResult, PingResult,
    PreviewSshConfigParams, ProbePortParams, ProbePortResult, RespondChallengeParams,
    RespondChallengeResult, RpcNotification, RpcRequest, RpcResponse, SubscribeEventsParams,
    TriggerReconnectParams, TriggerReconnectResult, TunnelControlParams, TunnelControlResult,
    TunnelListResult, TunnelUpsertParams, VersionResult, error_codes,
};
use tokio::io::split;
use tokio::sync::{Mutex, broadcast};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::challenge::ChallengeBroker;
use crate::logs::LogRingBuffer;

/// Shared state accessible by all concurrent IPC client connection handlers.
pub struct DaemonState {
    pub endpoint: String,
    pub started_at: Instant,
    pub manager: Arc<TunnelManager>,
    pub challenges: Arc<ChallengeBroker>,
    pub logs: Arc<LogRingBuffer>,
    pub ipc_events_tx: broadcast::Sender<IpcEvent>,
    pub shutdown: CancellationToken,
}

/// Handle a single authenticated IPC client connection (full-duplex RPC + optional event push).
pub async fn handle_ipc_connection(stream: IpcStream, state: Arc<DaemonState>) {
    let (mut reader, writer) = split(stream);
    let writer = Arc::new(Mutex::new(writer));
    let conn_cancel = CancellationToken::new();
    let mut sub_task: Option<tokio::task::JoinHandle<()>> = None;

    loop {
        let req_opt = tokio::select! {
            _ = state.shutdown.cancelled() => break,
            res = read_json_frame::<_, RpcRequest>(&mut reader) => match res {
                Ok(v) => v,
                Err(e) => {
                    debug!(error = %e, "IPC connection read error");
                    break;
                }
            }
        };

        let Some(req) = req_opt else {
            break;
        };

        // Special handling for `events.subscribe` to attach a push stream to this connection.
        if req.method == "events.subscribe" {
            let params: SubscribeEventsParams = match serde_json::from_value(req.params) {
                Ok(p) => p,
                Err(e) => {
                    let resp = RpcResponse::err(
                        req.id,
                        error_codes::INVALID_PARAMS,
                        format!("invalid subscribe params: {e}"),
                    );
                    let mut w = writer.lock().await;
                    let _ = write_json_frame(&mut *w, &resp).await;
                    continue;
                }
            };

            if let Some(prev) = sub_task.take() {
                prev.abort();
            }

            let mut rx = state.ipc_events_tx.subscribe();
            let w_push = writer.clone();
            let cancel_push = conn_cancel.clone();
            let shutdown_push = state.shutdown.clone();

            sub_task = Some(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel_push.cancelled() => break,
                        _ = shutdown_push.cancelled() => break,
                        msg = rx.recv() => {
                            match msg {
                                Ok(ev) => {
                                    if !matches_subscription(&ev, &params) {
                                        continue;
                                    }
                                    let notif = RpcNotification::event(ev);
                                    let mut w = w_push.lock().await;
                                    if write_json_frame(&mut *w, &notif).await.is_err() {
                                        break;
                                    }
                                }
                                Err(broadcast::error::RecvError::Lagged(n)) => {
                                    debug!(lagged = n, "IPC subscriber lagged behind event stream");
                                }
                                Err(broadcast::error::RecvError::Closed) => break,
                            }
                        }
                    }
                }
            }));

            let resp = RpcResponse::ok(
                req.id,
                serde_json::to_value(OkResult { ok: true }).unwrap_or_default(),
            );
            let mut w = writer.lock().await;
            if write_json_frame(&mut *w, &resp).await.is_err() {
                break;
            }
            continue;
        }

        // Dispatch standard RPC calls concurrently so long operations (`host.test` waiting on
        // an interactive TOFU challenge!) never block `auth.respond_challenge` on the same socket.
        let state_call = state.clone();
        let writer_call = writer.clone();
        tokio::spawn(async move {
            let resp = dispatch_rpc(req, &state_call).await;
            let mut w = writer_call.lock().await;
            if let Err(e) = write_json_frame(&mut *w, &resp).await {
                debug!(error = %e, "Failed writing RPC response");
            }
        });
    }

    conn_cancel.cancel();
    if let Some(t) = sub_task {
        t.abort();
    }
}

fn matches_subscription(ev: &IpcEvent, filter: &SubscribeEventsParams) -> bool {
    match ev {
        IpcEvent::MetricsSnapshot { tunnel_id, .. } => {
            if !filter.include_metrics {
                return false;
            }
            filter
                .tunnel_id
                .as_deref()
                .is_none_or(|t| t == tunnel_id.as_str())
        }
        IpcEvent::Log(entry) => {
            if !filter.include_logs {
                return false;
            }
            filter
                .tunnel_id
                .as_deref()
                .is_none_or(|t| entry.tunnel_id.as_deref() == Some(t))
        }
        IpcEvent::TunnelStateChanged { tunnel_id, .. } => filter
            .tunnel_id
            .as_deref()
            .is_none_or(|t| t == tunnel_id.as_str()),
        IpcEvent::AuthHostKeyVerify(_) | IpcEvent::AuthChallengeResolved { .. } => true,
    }
}

async fn dispatch_rpc(req: RpcRequest, state: &DaemonState) -> RpcResponse {
    let id = req.id;
    let res = dispatch_inner(&req.method, req.params, state).await;
    match res {
        Ok(val) => RpcResponse::ok(id, val),
        Err((code, msg)) => {
            warn!(method = %req.method, code, error = %msg, "RPC call failed");
            RpcResponse::err(id, code, msg)
        }
    }
}

fn map_core_err(err: CoreError) -> (i32, String) {
    let code = match &err {
        CoreError::HostNotFound(_) | CoreError::TunnelNotFound(_) => error_codes::NOT_FOUND,
        CoreError::InvalidConfig(_)
        | CoreError::InvalidCidr { .. }
        | CoreError::ProxyJumpCycle(_)
        | CoreError::TomlDeserialize(_) => error_codes::VALIDATION_ERROR,
        CoreError::AuthFailed { .. }
        | CoreError::HostKeyVerification { .. }
        | CoreError::HostKeyChanged { .. } => error_codes::AUTH_ERROR,
        _ => error_codes::INTERNAL_ERROR,
    };
    (code, err.to_string())
}

fn parse_params<T: serde::de::DeserializeOwned>(val: serde_json::Value) -> Result<T, (i32, String)> {
    serde_json::from_value(val).map_err(|e| (error_codes::INVALID_PARAMS, format!("invalid params: {e}")))
}

fn to_json<T: serde::Serialize>(val: T) -> Result<serde_json::Value, (i32, String)> {
    serde_json::to_value(val).map_err(|e| (error_codes::INTERNAL_ERROR, e.to_string()))
}

async fn dispatch_inner(
    method: &str,
    params: serde_json::Value,
    state: &DaemonState,
) -> Result<serde_json::Value, (i32, String)> {
    match method {
        "system.ping" => to_json(PingResult {
            ok: true,
            pid: std::process::id(),
            uptime_secs: state.started_at.elapsed().as_secs(),
            socket_endpoint: state.endpoint.clone(),
        }),
        "system.version" => to_json(VersionResult {
            version: env!("CARGO_PKG_VERSION").to_string(),
            protocol_version: "1.0".to_string(),
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
        }),
        "system.shutdown" => {
            state.shutdown.cancel();
            to_json(OkResult { ok: true })
        }
        "system.probe_port" => {
            let p: ProbePortParams = parse_params(params)?;
            let available = TunnelManager::probe_local_port(&p.bind_addr, p.port)
                .map_err(map_core_err)?;
            to_json(ProbePortResult {
                available,
                bind_addr: p.bind_addr,
                port: p.port,
            })
        }
        "system.trigger_reconnect" => {
            let p: TriggerReconnectParams = parse_params(params)?;
            let reason = p
                .reason
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "manual_or_os_wakeup".to_string());
            let statuses = state.manager.list_tunnel_statuses().await;
            let affected_tunnels = statuses
                .iter()
                .filter(|t| !matches!(t.state, TunnelState::Stopped))
                .count();
            state.manager.trigger_reconnect_all().await;
            let entry = LogEntry {
                timestamp: Utc::now(),
                tunnel_id: None,
                host_id: None,
                level: LogLevel::Info,
                message: format!(
                    "Triggered immediate reconnect for {affected_tunnels} running tunnel(s) (reason: {reason})"
                ),
            };
            state.logs.push(entry.clone());
            let _ = state.ipc_events_tx.send(IpcEvent::Log(entry));
            to_json(TriggerReconnectResult {
                triggered: true,
                affected_tunnels,
                reason,
            })
        }
        "host.list" => {
            let hosts = state.manager.list_hosts().await;
            to_json(HostListResult { hosts })
        }
        "host.upsert" => {
            let p: HostUpsertParams = parse_params(params)?;
            state.manager.upsert_host(p.host).await.map_err(map_core_err)?;
            to_json(OkResult { ok: true })
        }
        "host.delete" => {
            let p: IdParam = parse_params(params)?;
            let deleted = state.manager.delete_host(&p.id).await.map_err(map_core_err)?;
            to_json(DeleteResult { deleted })
        }
        "host.test" => {
            let p: IdParam = parse_params(params)?;
            let result = state.manager.test_host(&p.id).await;
            to_json(result)
        }
        "tunnel.list" => {
            let tunnels = state.manager.list_tunnel_statuses().await;
            to_json(TunnelListResult { tunnels })
        }
        "tunnel.upsert" => {
            let p: TunnelUpsertParams = parse_params(params)?;
            state
                .manager
                .upsert_tunnel(p.tunnel)
                .await
                .map_err(map_core_err)?;
            to_json(OkResult { ok: true })
        }
        "tunnel.delete" => {
            let p: IdParam = parse_params(params)?;
            let deleted = state
                .manager
                .delete_tunnel(&p.id)
                .await
                .map_err(map_core_err)?;
            to_json(DeleteResult { deleted })
        }
        "tunnel.start" => {
            let p: TunnelControlParams = parse_params(params)?;
            let mut affected = Vec::new();
            let mut errors = Vec::new();
            if p.all {
                for t in state.manager.list_tunnels().await {
                    match state.manager.start_tunnel(&t.id).await {
                        Ok(()) => affected.push(t.id),
                        Err(e) => errors.push(format!("{}: {e}", t.id)),
                    }
                }
            } else if let Some(tid) = p.id {
                state.manager.start_tunnel(&tid).await.map_err(map_core_err)?;
                affected.push(tid);
            } else {
                return Err((
                    error_codes::INVALID_PARAMS,
                    "either 'id' or 'all: true' must be specified".into(),
                ));
            }
            to_json(TunnelControlResult { affected, errors })
        }
        "tunnel.stop" => {
            let p: TunnelControlParams = parse_params(params)?;
            let mut affected = Vec::new();
            let mut errors = Vec::new();
            if p.all {
                for t in state.manager.list_tunnels().await {
                    match state.manager.stop_tunnel(&t.id).await {
                        Ok(()) => affected.push(t.id),
                        Err(e) => errors.push(format!("{}: {e}", t.id)),
                    }
                }
            } else if let Some(tid) = p.id {
                state.manager.stop_tunnel(&tid).await.map_err(map_core_err)?;
                affected.push(tid);
            } else {
                return Err((
                    error_codes::INVALID_PARAMS,
                    "either 'id' or 'all: true' must be specified".into(),
                ));
            }
            to_json(TunnelControlResult { affected, errors })
        }
        "tunnel.restart" => {
            let p: TunnelControlParams = parse_params(params)?;
            let Some(tid) = p.id else {
                return Err((error_codes::INVALID_PARAMS, "'id' is required".into()));
            };
            state
                .manager
                .restart_tunnel(&tid)
                .await
                .map_err(map_core_err)?;
            to_json(TunnelControlResult {
                affected: vec![tid],
                errors: Vec::new(),
            })
        }
        "config.preview_ssh_config" => {
            let p: PreviewSshConfigParams = parse_params(params)?;
            let path = resolve_ssh_config_path(p.path.as_deref())?;
            let preview = parse_ssh_config_file(&path).map_err(map_core_err)?;
            to_json(preview)
        }
        "config.import_ssh_config" => {
            let p: ImportSshConfigParams = parse_params(params)?;
            let path = resolve_ssh_config_path(p.path.as_deref())?;
            let preview = parse_ssh_config_file(&path).map_err(map_core_err)?;

            let selected_hosts: HashSet<String> = p.host_ids.into_iter().collect();
            let selected_tunnels: HashSet<String> = p.tunnel_ids.into_iter().collect();

            let mut existing_hosts: HashSet<String> = state
                .manager
                .list_hosts()
                .await
                .into_iter()
                .map(|h| h.id)
                .collect();
            let mut existing_tunnels: HashSet<String> = state
                .manager
                .list_tunnels()
                .await
                .into_iter()
                .map(|t| t.id)
                .collect();

            let mut host_id_map: std::collections::HashMap<String, String> =
                std::collections::HashMap::new();
            let mut imported_hosts = Vec::new();
            let mut imported_tunnels = Vec::new();
            let mut skipped = Vec::new();
            let warnings = preview.warnings;

            for mut host in preview.hosts {
                if !selected_hosts.is_empty() && !selected_hosts.contains(&host.id) {
                    continue;
                }
                let orig_id = host.id.clone();
                if existing_hosts.contains(&host.id) {
                    match p.conflict_policy {
                        ConflictPolicy::Skip => {
                            skipped.push(format!("host:{}", host.id));
                            host_id_map.insert(orig_id.clone(), orig_id);
                            continue;
                        }
                        ConflictPolicy::Overwrite => {}
                        ConflictPolicy::Rename => {
                            let new_id = unique_id(&host.id, &existing_hosts);
                            host.id = new_id.clone();
                            host.name = new_id;
                        }
                    }
                }
                if let Some(pj) = &host.proxy_jump
                    && let Some(mapped) = host_id_map.get(pj)
                {
                    host.proxy_jump = Some(mapped.clone());
                }
                let final_id = host.id.clone();
                state
                    .manager
                    .upsert_host(host)
                    .await
                    .map_err(map_core_err)?;
                existing_hosts.insert(final_id.clone());
                host_id_map.insert(orig_id, final_id.clone());
                imported_hosts.push(final_id);
            }

            for mut tunnel in preview.tunnels {
                if !selected_tunnels.is_empty() && !selected_tunnels.contains(&tunnel.id) {
                    continue;
                }
                if let Some(mapped_host) = host_id_map.get(&tunnel.host_id) {
                    tunnel.host_id = mapped_host.clone();
                }
                if !existing_hosts.contains(&tunnel.host_id) {
                    skipped.push(format!("tunnel:{} (host '{}' missing)", tunnel.id, tunnel.host_id));
                    continue;
                }
                if existing_tunnels.contains(&tunnel.id) {
                    match p.conflict_policy {
                        ConflictPolicy::Skip => {
                            skipped.push(format!("tunnel:{}", tunnel.id));
                            continue;
                        }
                        ConflictPolicy::Overwrite => {}
                        ConflictPolicy::Rename => {
                            let new_id = unique_id(&tunnel.id, &existing_tunnels);
                            tunnel.id = new_id.clone();
                            tunnel.name = new_id;
                        }
                    }
                }
                let final_id = tunnel.id.clone();
                state
                    .manager
                    .upsert_tunnel(tunnel)
                    .await
                    .map_err(map_core_err)?;
                existing_tunnels.insert(final_id.clone());
                imported_tunnels.push(final_id);
            }

            to_json(ImportSshConfigResult {
                imported_hosts,
                imported_tunnels,
                skipped,
                warnings,
            })
        }
        "config.reload" => {
            let summary = state
                .manager
                .reload_from_disk()
                .await
                .map_err(map_core_err)?;
            let entry = sshtun_ipc::LogEntry {
                timestamp: chrono::Utc::now(),
                tunnel_id: None,
                host_id: None,
                level: sshtun_core::LogLevel::Info,
                message: format!(
                    "Hot-reloaded TOML config (hosts={}, tunnels={}, started={}, restarted={}, stopped={})",
                    summary.hosts_count,
                    summary.tunnels_count,
                    summary.tunnels_started.len(),
                    summary.tunnels_restarted.len(),
                    summary.tunnels_stopped.len(),
                ),
            };
            state.logs.push(entry.clone());
            let _ = state.ipc_events_tx.send(IpcEvent::Log(entry));
            to_json(summary)
        }
        "config.apply_toml" => {
            let p: ApplyTomlParams = parse_params(params)?;
            let cfg = DeclarativeConfig::from_toml_str(&p.toml).map_err(map_core_err)?;
            let hosts_count = cfg.hosts.len();
            let tunnels_count = cfg.tunnels.len();
            state
                .manager
                .apply_declarative(&cfg, p.prune)
                .await
                .map_err(map_core_err)?;
            if p.start_auto {
                let _ = state.manager.start_auto_tunnels().await;
            }
            to_json(ApplyTomlResult {
                hosts_count,
                tunnels_count,
            })
        }
        "config.export_toml" => {
            let cfg = state.manager.export_declarative().await;
            let toml = cfg.to_toml_string().map_err(map_core_err)?;
            to_json(ExportTomlResult { toml })
        }
        "auth.respond_challenge" => {
            let p: RespondChallengeParams = parse_params(params)?;
            let resolved = state.challenges.respond(&p.challenge_id, p.decision);
            to_json(RespondChallengeResult { resolved })
        }
        "logs.tail" => {
            let p: LogsTailParams = parse_params(params)?;
            let logs = state.logs.tail(p.tunnel_id.as_deref(), p.lines);
            to_json(LogsTailResult { logs })
        }
        other => Err((
            error_codes::METHOD_NOT_FOUND,
            format!("unknown RPC method '{other}'"),
        )),
    }
}

fn resolve_ssh_config_path(custom: Option<&str>) -> Result<PathBuf, (i32, String)> {
    if let Some(p) = custom {
        let expanded = shellexpand::tilde(p);
        return Ok(PathBuf::from(expanded.as_ref()));
    }
    let home = dirs::home_dir().ok_or_else(|| {
        (
            error_codes::INTERNAL_ERROR,
            "unable to determine home directory for ~/.ssh/config".into(),
        )
    })?;
    Ok(home.join(".ssh").join("config"))
}

fn unique_id(base: &str, existing: &HashSet<String>) -> String {
    let mut n = 2usize;
    loop {
        let candidate = format!("{base}-{n}");
        if !existing.contains(&candidate) {
            return candidate;
        }
        n += 1;
    }
}
