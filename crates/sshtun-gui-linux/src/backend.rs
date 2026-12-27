use std::sync::Arc;
use std::time::Duration;

use ksni::TrayMethods;
use sshtun_core::{
    HostConfig, HostKeyChallenge, HostKeyDecision, HostTestResult, SshConfigImportPreview,
    TunnelConfig, TunnelState, TunnelStatus,
};
use sshtun_ipc::{
    ConflictPolicy, ImportSshConfigResult, IpcClient, IpcEvent, LogEntry, ProbePortResult,
    SubscribeEventsParams,
};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::tray::{SshtunTray, TrayAction, TrayTunnelItem};

/// Commands sent from the GTK main thread to the background Tokio IPC/Tray runtime.
#[derive(Debug)]
pub enum UiCommand {
    Refresh,
    UpsertHost(HostConfig),
    DeleteHost(String),
    TestHost(String),
    UpsertTunnel(TunnelConfig),
    DeleteTunnel(String),
    StartTunnel(String),
    StopTunnel(String),
    RestartTunnel(String),
    StopAllTunnels,
    ProbePort {
        bind_addr: String,
        port: u16,
    },
    PreviewSshConfig(Option<String>),
    ImportSshConfig {
        path: Option<String>,
        host_ids: Vec<String>,
        tunnel_ids: Vec<String>,
        conflict_policy: ConflictPolicy,
    },
    RespondHostKeyChallenge {
        challenge_id: String,
        decision: HostKeyDecision,
    },
    ShutdownDaemonAndQuit,
    TriggerTrayAction(TrayAction),
}

/// Events pushed from the background Tokio runtime back to the GTK main thread.
#[derive(Debug)]
pub enum UiUpdate {
    DaemonConnected {
        endpoint: String,
        version: String,
        pid: u32,
    },
    DaemonDisconnected {
        endpoint: String,
        error: String,
    },
    TrayReady {
        available: bool,
    },
    Snapshot {
        hosts: Vec<HostConfig>,
        tunnels: Vec<TunnelStatus>,
    },
    InitialLogs(Vec<LogEntry>),
    IpcEvent(IpcEvent),
    HostTestFinished(HostTestResult),
    PortProbeResult(ProbePortResult),
    SshConfigPreview(Result<SshConfigImportPreview, String>),
    SshConfigImported(Result<ImportSshConfigResult, String>),
    Toast(String),
    ErrorToast(String),
    ShowMainWindow,
    ForceQuitApp,
    /// Forwarded when an interactive challenge arrives (also inside `IpcEvent`).
    HostKeyChallenge(HostKeyChallenge),
}

/// Spawn the dedicated Tokio worker thread handling IPC connectivity, live events, and `ksni` tray.
pub fn spawn_backend(
    endpoint: String,
    update_tx: std::sync::mpsc::Sender<UiUpdate>,
) -> mpsc::UnboundedSender<UiCommand> {
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<UiCommand>();

    std::thread::Builder::new()
        .name("sshtun-gui-backend".to_string())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("failed to build tokio runtime for GUI backend");
            rt.block_on(backend_loop(endpoint, cmd_rx, update_tx));
        })
        .expect("failed to spawn GUI backend thread");

    cmd_tx
}

async fn backend_loop(
    endpoint: String,
    mut cmd_rx: mpsc::UnboundedReceiver<UiCommand>,
    update_tx: std::sync::mpsc::Sender<UiUpdate>,
) {
    let (tray_action_tx, mut tray_action_rx) = mpsc::unbounded_channel::<TrayAction>();

    // Spawn StatusNotifierItem tray via ksni (gracefully degrades if session D-Bus is unavailable).
    let tray_handle = match SshtunTray::new(tray_action_tx)
        .assume_sni_available(true)
        .spawn()
        .await
    {
        Ok(handle) => {
            info!("StatusNotifierItem system tray registered on D-Bus");
            let _ = update_tx.send(UiUpdate::TrayReady { available: true });
            Some(handle)
        }
        Err(e) => {
            warn!(error = %e, "Unable to register StatusNotifierItem tray (continuing without tray)");
            let _ = update_tx.send(UiUpdate::TrayReady { available: false });
            None
        }
    };

    let mut client: Option<Arc<IpcClient>> = None;
    let mut events_rx: Option<tokio::sync::broadcast::Receiver<IpcEvent>> = None;
    let mut cached_tunnels: Vec<TunnelStatus> = Vec::new();
    let mut reconnect_tick = tokio::time::interval(Duration::from_secs(2));
    reconnect_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // Try immediate initial connection before entering select loop.
    try_connect(
        &endpoint,
        &mut client,
        &mut events_rx,
        &mut cached_tunnels,
        tray_handle.as_ref(),
        &update_tx,
    )
    .await;

    loop {
        tokio::select! {
            _ = reconnect_tick.tick() => {
                if client.is_none() {
                    try_connect(
                        &endpoint,
                        &mut client,
                        &mut events_rx,
                        &mut cached_tunnels,
                        tray_handle.as_ref(),
                        &update_tx,
                    )
                    .await;
                }
            }
            maybe_tray = tray_action_rx.recv() => {
                if let Some(action) = maybe_tray {
                    handle_tray_action(action, &client, &update_tx).await;
                }
            }
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    break;
                };
                if let UiCommand::TriggerTrayAction(action) = cmd {
                    handle_tray_action(action, &client, &update_tx).await;
                    continue;
                }
                let disconnected = handle_ui_command(
                    cmd,
                    &client,
                    &mut cached_tunnels,
                    tray_handle.as_ref(),
                    &update_tx,
                )
                .await;
                if disconnected {
                    client = None;
                    events_rx = None;
                    update_tray_state(tray_handle.as_ref(), false, &[]).await;
                    let _ = update_tx.send(UiUpdate::DaemonDisconnected {
                        endpoint: endpoint.clone(),
                        error: "Lost connection to local sshtun daemon".into(),
                    });
                }
            }
            ev = async {
                if let Some(rx) = events_rx.as_mut() {
                    rx.recv().await
                } else {
                    std::future::pending().await
                }
            } => {
                match ev {
                    Ok(ipc_ev) => {
                        if let IpcEvent::TunnelStateChanged { ref tunnel_id, ref state, .. } = ipc_ev {
                            if let Some(t) = cached_tunnels.iter_mut().find(|t| &t.config.id == tunnel_id) {
                                t.state = state.clone();
                            }
                            update_tray_state(tray_handle.as_ref(), true, &cached_tunnels).await;
                        }
                        if let IpcEvent::AuthHostKeyVerify(ref ch) = ipc_ev {
                            let _ = update_tx.send(UiUpdate::HostKeyChallenge(ch.clone()));
                        }
                        let _ = update_tx.send(UiUpdate::IpcEvent(ipc_ev));
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        debug!(lagged = n, "GUI event receiver lagged");
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        client = None;
                        events_rx = None;
                        update_tray_state(tray_handle.as_ref(), false, &[]).await;
                        let _ = update_tx.send(UiUpdate::DaemonDisconnected {
                            endpoint: endpoint.clone(),
                            error: "IPC event stream closed".into(),
                        });
                    }
                }
            }
        }
    }

    if let Some(handle) = tray_handle {
        handle.shutdown().await;
    }
}

async fn try_connect(
    endpoint: &str,
    client_slot: &mut Option<Arc<IpcClient>>,
    events_slot: &mut Option<tokio::sync::broadcast::Receiver<IpcEvent>>,
    cached_tunnels: &mut Vec<TunnelStatus>,
    tray_handle: Option<&ksni::Handle<SshtunTray>>,
    update_tx: &std::sync::mpsc::Sender<UiUpdate>,
) {
    match IpcClient::connect(endpoint).await {
        Ok(c) => {
            let c = Arc::new(c);
            let rx = c.subscribe_local_events();
            if let Err(e) = c
                .events_subscribe(SubscribeEventsParams {
                    include_metrics: true,
                    include_logs: true,
                    tunnel_id: None,
                })
                .await
            {
                let _ = update_tx.send(UiUpdate::DaemonDisconnected {
                    endpoint: endpoint.to_string(),
                    error: e.to_string(),
                });
                return;
            }

            let ping = c.ping().await;
            let ver = c.version().await;
            if let (Ok(p), Ok(v)) = (ping, ver) {
                let _ = update_tx.send(UiUpdate::DaemonConnected {
                    endpoint: p.socket_endpoint,
                    version: v.version,
                    pid: p.pid,
                });
            }

            if let (Ok(h), Ok(t)) = (c.host_list().await, c.tunnel_list().await) {
                *cached_tunnels = t.tunnels.clone();
                update_tray_state(tray_handle, true, cached_tunnels).await;
                let _ = update_tx.send(UiUpdate::Snapshot {
                    hosts: h.hosts,
                    tunnels: t.tunnels,
                });
            }

            if let Ok(logs) = c.logs_tail(None, 100).await {
                let _ = update_tx.send(UiUpdate::InitialLogs(logs.logs));
            }

            *client_slot = Some(c);
            *events_slot = Some(rx);
        }
        Err(e) => {
            let _ = update_tx.send(UiUpdate::DaemonDisconnected {
                endpoint: endpoint.to_string(),
                error: e.to_string(),
            });
            update_tray_state(tray_handle, false, &[]).await;
        }
    }
}

async fn handle_tray_action(
    action: TrayAction,
    client: &Option<Arc<IpcClient>>,
    update_tx: &std::sync::mpsc::Sender<UiUpdate>,
) {
    match action {
        TrayAction::ShowWindow => {
            let _ = update_tx.send(UiUpdate::ShowMainWindow);
        }
        TrayAction::ToggleTunnel { id, start } => {
            let Some(c) = client else {
                let _ = update_tx.send(UiUpdate::ErrorToast("Daemon is not connected".into()));
                return;
            };
            let res = if start {
                c.tunnel_start(Some(id.clone()), false).await
            } else {
                c.tunnel_stop(Some(id.clone()), false).await
            };
            match res {
                Ok(_) => {
                    let _ = update_tx.send(UiUpdate::Toast(format!(
                        "{} tunnel '{}'",
                        if start { "Started" } else { "Stopped" },
                        id
                    )));
                }
                Err(e) => {
                    let _ = update_tx.send(UiUpdate::ErrorToast(format!("Failed: {e}")));
                }
            }
        }
        TrayAction::StopAllTunnels => {
            if let Some(c) = client {
                match c.tunnel_stop(None, true).await {
                    Ok(_) => {
                        let _ = update_tx.send(UiUpdate::Toast("Stopped all tunnels".into()));
                    }
                    Err(e) => {
                        let _ = update_tx.send(UiUpdate::ErrorToast(format!("Stop all failed: {e}")));
                    }
                }
            }
        }
        TrayAction::QuitCompletely => {
            if let Some(c) = client {
                let _ = c.shutdown().await;
            }
            let _ = update_tx.send(UiUpdate::ForceQuitApp);
        }
    }
}

/// Returns `true` if the IPC connection dropped during the command.
async fn handle_ui_command(
    cmd: UiCommand,
    client_opt: &Option<Arc<IpcClient>>,
    cached_tunnels: &mut Vec<TunnelStatus>,
    tray_handle: Option<&ksni::Handle<SshtunTray>>,
    update_tx: &std::sync::mpsc::Sender<UiUpdate>,
) -> bool {
    if matches!(cmd, UiCommand::ShutdownDaemonAndQuit) {
        if let Some(c) = client_opt {
            let _ = c.shutdown().await;
        }
        let _ = update_tx.send(UiUpdate::ForceQuitApp);
        return false;
    }

    let Some(c) = client_opt else {
        let _ = update_tx.send(UiUpdate::ErrorToast(
            "Daemon is disconnected — start `sshtun daemon` or `systemctl --user start sshtun`"
                .into(),
        ));
        return false;
    };

    match cmd {
        UiCommand::Refresh => {
            return refresh_snapshot(c, cached_tunnels, tray_handle, update_tx).await;
        }
        UiCommand::UpsertHost(host) => {
            let hid = host.id.clone();
            match c.host_upsert(host).await {
                Ok(_) => {
                    let _ = update_tx.send(UiUpdate::Toast(format!("Saved host '{hid}'")));
                    return refresh_snapshot(c, cached_tunnels, tray_handle, update_tx).await;
                }
                Err(e) => {
                    let _ = update_tx.send(UiUpdate::ErrorToast(format!("Save host failed: {e}")));
                }
            }
        }
        UiCommand::DeleteHost(id) => match c.host_delete(&id).await {
            Ok(_) => {
                let _ = update_tx.send(UiUpdate::Toast(format!("Deleted host '{id}'")));
                return refresh_snapshot(c, cached_tunnels, tray_handle, update_tx).await;
            }
            Err(e) => {
                let _ = update_tx.send(UiUpdate::ErrorToast(format!("Delete host failed: {e}")));
            }
        },
        UiCommand::TestHost(id) => {
            // Spawn concurrently so TOFU `RespondHostKeyChallenge` commands aren't blocked!
            let c_bg = c.clone();
            let tx_bg = update_tx.clone();
            tokio::spawn(async move {
                match c_bg.host_test(&id).await {
                    Ok(res) => {
                        let _ = tx_bg.send(UiUpdate::HostTestFinished(res));
                    }
                    Err(e) => {
                        let _ = tx_bg.send(UiUpdate::ErrorToast(format!("Host test error: {e}")));
                    }
                }
            });
        }
        UiCommand::UpsertTunnel(tunnel) => {
            let tid = tunnel.id.clone();
            match c.tunnel_upsert(tunnel).await {
                Ok(_) => {
                    let _ = update_tx.send(UiUpdate::Toast(format!("Saved tunnel '{tid}'")));
                    return refresh_snapshot(c, cached_tunnels, tray_handle, update_tx).await;
                }
                Err(e) => {
                    let _ = update_tx.send(UiUpdate::ErrorToast(format!("Save tunnel failed: {e}")));
                }
            }
        }
        UiCommand::DeleteTunnel(id) => match c.tunnel_delete(&id).await {
            Ok(_) => {
                let _ = update_tx.send(UiUpdate::Toast(format!("Deleted tunnel '{id}'")));
                return refresh_snapshot(c, cached_tunnels, tray_handle, update_tx).await;
            }
            Err(e) => {
                let _ = update_tx.send(UiUpdate::ErrorToast(format!("Delete tunnel failed: {e}")));
            }
        },
        UiCommand::StartTunnel(id) => match c.tunnel_start(Some(id.clone()), false).await {
            Ok(_) => {
                let _ = update_tx.send(UiUpdate::Toast(format!("Started tunnel '{id}'")));
                return refresh_snapshot(c, cached_tunnels, tray_handle, update_tx).await;
            }
            Err(e) => {
                let _ = update_tx.send(UiUpdate::ErrorToast(format!("Start failed: {e}")));
            }
        },
        UiCommand::StopTunnel(id) => match c.tunnel_stop(Some(id.clone()), false).await {
            Ok(_) => {
                let _ = update_tx.send(UiUpdate::Toast(format!("Stopped tunnel '{id}'")));
                return refresh_snapshot(c, cached_tunnels, tray_handle, update_tx).await;
            }
            Err(e) => {
                let _ = update_tx.send(UiUpdate::ErrorToast(format!("Stop failed: {e}")));
            }
        },
        UiCommand::RestartTunnel(id) => match c.tunnel_restart(&id).await {
            Ok(_) => {
                let _ = update_tx.send(UiUpdate::Toast(format!("Restarted tunnel '{id}'")));
                return refresh_snapshot(c, cached_tunnels, tray_handle, update_tx).await;
            }
            Err(e) => {
                let _ = update_tx.send(UiUpdate::ErrorToast(format!("Restart failed: {e}")));
            }
        },
        UiCommand::StopAllTunnels => match c.tunnel_stop(None, true).await {
            Ok(_) => {
                let _ = update_tx.send(UiUpdate::Toast("Stopped all tunnels".into()));
                return refresh_snapshot(c, cached_tunnels, tray_handle, update_tx).await;
            }
            Err(e) => {
                let _ = update_tx.send(UiUpdate::ErrorToast(format!("Stop all failed: {e}")));
            }
        },
        UiCommand::ProbePort { bind_addr, port } => match c.probe_port(&bind_addr, port).await {
            Ok(res) => {
                let _ = update_tx.send(UiUpdate::PortProbeResult(res));
            }
            Err(e) => {
                let _ = update_tx.send(UiUpdate::ErrorToast(format!("Port probe failed: {e}")));
            }
        },
        UiCommand::PreviewSshConfig(path) => match c.preview_ssh_config(path).await {
            Ok(preview) => {
                let _ = update_tx.send(UiUpdate::SshConfigPreview(Ok(preview)));
            }
            Err(e) => {
                let _ = update_tx.send(UiUpdate::SshConfigPreview(Err(e.to_string())));
            }
        },
        UiCommand::ImportSshConfig {
            path,
            host_ids,
            tunnel_ids,
            conflict_policy,
        } => match c
            .import_ssh_config(path, host_ids, tunnel_ids, conflict_policy)
            .await
        {
            Ok(res) => {
                let _ = update_tx.send(UiUpdate::SshConfigImported(Ok(res)));
                return refresh_snapshot(c, cached_tunnels, tray_handle, update_tx).await;
            }
            Err(e) => {
                let _ = update_tx.send(UiUpdate::SshConfigImported(Err(e.to_string())));
            }
        },
        UiCommand::RespondHostKeyChallenge {
            challenge_id,
            decision,
        } => match c.respond_challenge(challenge_id, decision).await {
            Ok(_) => {
                let _ = update_tx.send(UiUpdate::Toast(format!(
                    "Host key decision sent: {decision:?}"
                )));
            }
            Err(e) => {
                let _ = update_tx.send(UiUpdate::ErrorToast(format!(
                    "Challenge response failed: {e}"
                )));
            }
        },
        UiCommand::ShutdownDaemonAndQuit | UiCommand::TriggerTrayAction(_) => unreachable!(),
    }

    false
}

async fn refresh_snapshot(
    c: &Arc<IpcClient>,
    cached_tunnels: &mut Vec<TunnelStatus>,
    tray_handle: Option<&ksni::Handle<SshtunTray>>,
    update_tx: &std::sync::mpsc::Sender<UiUpdate>,
) -> bool {
    match (c.host_list().await, c.tunnel_list().await) {
        (Ok(h), Ok(t)) => {
            *cached_tunnels = t.tunnels.clone();
            update_tray_state(tray_handle, true, cached_tunnels).await;
            let _ = update_tx.send(UiUpdate::Snapshot {
                hosts: h.hosts,
                tunnels: t.tunnels,
            });
            false
        }
        (Err(e), _) | (_, Err(e)) => {
            warn!(error = %e, "IPC refresh failed");
            matches!(e, sshtun_ipc::IpcError::ConnectionClosed | sshtun_ipc::IpcError::Io(_))
        }
    }
}

async fn update_tray_state(
    tray_handle: Option<&ksni::Handle<SshtunTray>>,
    connected: bool,
    tunnels: &[TunnelStatus],
) {
    let Some(handle) = tray_handle else {
        return;
    };
    let items: Vec<TrayTunnelItem> = tunnels
        .iter()
        .map(|t| TrayTunnelItem {
            id: t.config.id.clone(),
            mode_label: t.config.mode.short_label().to_string(),
            active: matches!(t.state, TunnelState::Active { .. }),
        })
        .collect();
    let _ = handle
        .update(move |tray| {
            tray.connected = connected;
            tray.tunnels = items;
        })
        .await;
}
