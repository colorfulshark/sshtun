//! `sshtun-daemon` — Background daemon hosting `TunnelManager`, local IPC server,
//! pure-text TOML+JSONL persistence, TOFU challenge broker, and `systemd` `sd-notify` integration.

pub mod challenge;
pub mod logs;
pub mod rpc;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use sshtun_core::{CoreEvent, LogLevel, Store, StoreOptions, TunnelManager};
use sshtun_ipc::{
    IpcEvent, IpcListener, LogEntry, PeerAuthPolicy, SYSTEM_LINUX_SOCKET, default_daemon_endpoint,
};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::challenge::ChallengeBroker;
use crate::logs::LogRingBuffer;
use crate::rpc::{DaemonState, handle_ipc_connection};

/// Runtime configuration for the SSHTun daemon.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub socket: String,
    /// Primary TOML configuration file (e.g. `/etc/sshtun/config.toml`).
    pub config_path: PathBuf,
    /// JSON Lines (`.jsonl`) audit log path (e.g. `/var/lib/sshtun/audit.jsonl`).
    pub audit_path: PathBuf,
    pub metrics_interval_secs: u64,
    pub log_buffer_capacity: usize,
    pub challenge_timeout_secs: u64,
    /// When `true`, install process-level SIGTERM/SIGINT/SIGHUP handlers and send systemd `sd-notify`.
    pub install_os_signals: bool,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        let socket = default_daemon_endpoint();
        let config_path = default_config_path(&socket);
        let audit_path = default_audit_path(&socket);
        Self {
            socket,
            config_path,
            audit_path,
            metrics_interval_secs: 1,
            log_buffer_capacity: 2000,
            challenge_timeout_secs: 120,
            install_os_signals: true,
        }
    }
}

/// Resolve the default primary TOML config path based on the daemon endpoint/user context.
pub fn default_config_path(socket: &str) -> PathBuf {
    if socket == SYSTEM_LINUX_SOCKET || socket.starts_with("/run/sshtun/") {
        return PathBuf::from("/etc/sshtun/config.toml");
    }
    if let Some(cfg_dir) = dirs::config_dir() {
        return cfg_dir.join("sshtun").join("config.toml");
    }
    PathBuf::from("/tmp/sshtun-config.toml")
}

/// Resolve the default JSONL audit log path based on the daemon endpoint/user context.
pub fn default_audit_path(socket: &str) -> PathBuf {
    if socket == SYSTEM_LINUX_SOCKET || socket.starts_with("/run/sshtun/") {
        return PathBuf::from("/var/lib/sshtun/audit.jsonl");
    }
    if let Some(data_dir) = dirs::data_local_dir() {
        return data_dir.join("sshtun").join("audit.jsonl");
    }
    PathBuf::from("/tmp/sshtun-audit.jsonl")
}

/// Handle to a running background `DaemonServer` (used by tests and embedded desktop apps).
pub struct DaemonHandle {
    pub endpoint: String,
    pub shutdown: CancellationToken,
    pub join_handle: JoinHandle<Result<(), Box<dyn std::error::Error + Send + Sync>>>,
}

impl DaemonHandle {
    pub async fn stop(self) {
        self.shutdown.cancel();
        let _ = self.join_handle.await;
    }
}

/// Start the daemon and return a `DaemonHandle` once the IPC socket is bound and accepting.
pub async fn start_daemon(
    config: DaemonConfig,
) -> Result<DaemonHandle, Box<dyn std::error::Error + Send + Sync>> {
    let store_opts = StoreOptions::from_config_path(
        config.config_path.clone(),
        Some(config.audit_path.clone()),
    );
    let store = Arc::new(Store::open_with_options(store_opts)?);
    let (ipc_events_tx, _) = broadcast::channel::<IpcEvent>(1024);
    let challenges = Arc::new(ChallengeBroker::new(
        ipc_events_tx.clone(),
        Duration::from_secs(config.challenge_timeout_secs.max(5)),
    ));
    let manager = Arc::new(TunnelManager::new(
        Some(store),
        Some(challenges.clone()),
    )?);
    let logs = Arc::new(LogRingBuffer::new(config.log_buffer_capacity));

    // Bind IPC listener BEFORE starting auto-tunnels or signaling READY=1.
    let policy = PeerAuthPolicy::for_endpoint(&config.socket);
    let listener = IpcListener::bind(&config.socket, policy)?;
    let endpoint = listener.endpoint();

    let shutdown = CancellationToken::new();
    let state = Arc::new(DaemonState {
        endpoint: endpoint.clone(),
        started_at: Instant::now(),
        manager: manager.clone(),
        challenges,
        logs: logs.clone(),
        ipc_events_tx: ipc_events_tx.clone(),
        shutdown: shutdown.clone(),
    });

    // Bridge CoreEvent -> IpcEvent + LogRingBuffer.
    let mut core_rx = manager.subscribe_events();
    let bridge_tx = ipc_events_tx.clone();
    let bridge_logs = logs.clone();
    let bridge_shutdown = shutdown.clone();
    let bridge_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = bridge_shutdown.cancelled() => break,
                ev = core_rx.recv() => {
                    match ev {
                        Ok(CoreEvent::TunnelStateChanged { tunnel_id, state, timestamp }) => {
                            let _ = bridge_tx.send(IpcEvent::TunnelStateChanged {
                                tunnel_id,
                                state,
                                timestamp,
                            });
                        }
                        Ok(CoreEvent::MetricsSnapshot { tunnel_id, metrics, timestamp }) => {
                            let _ = bridge_tx.send(IpcEvent::MetricsSnapshot {
                                tunnel_id,
                                metrics,
                                timestamp,
                            });
                        }
                        Ok(CoreEvent::Log { tunnel_id, host_id, level, message, timestamp }) => {
                            let entry = LogEntry {
                                timestamp,
                                tunnel_id,
                                host_id,
                                level,
                                message,
                            };
                            bridge_logs.push(entry.clone());
                            let _ = bridge_tx.send(IpcEvent::Log(entry));
                        }
                        Ok(CoreEvent::HostKeyChallenge(ch)) => {
                            let _ = bridge_tx.send(IpcEvent::AuthHostKeyVerify(ch));
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    // Periodic metrics snapshot broadcaster (default 1s).
    let metrics_mgr = manager.clone();
    let metrics_shutdown = shutdown.clone();
    let metrics_interval = Duration::from_secs(config.metrics_interval_secs.max(1));
    let metrics_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(metrics_interval);
        loop {
            tokio::select! {
                _ = metrics_shutdown.cancelled() => break,
                _ = ticker.tick() => {
                    metrics_mgr.broadcast_metrics_snapshots().await;
                }
            }
        }
    });

    // Start auto-start tunnels.
    let auto_results = manager.start_auto_tunnels().await;
    for (tid, res) in auto_results {
        if let Err(e) = res {
            warn!(tunnel = %tid, error = %e, "Failed to auto-start tunnel");
        }
    }

    // Record daemon startup log.
    let start_log = LogEntry {
        timestamp: Utc::now(),
        tunnel_id: None,
        host_id: None,
        level: LogLevel::Info,
        message: format!("SSHTun daemon listening on {endpoint}"),
    };
    logs.push(start_log.clone());
    let _ = ipc_events_tx.send(IpcEvent::Log(start_log));
    info!(
        %endpoint,
        config = %config.config_path.display(),
        audit = %config.audit_path.display(),
        "SSHTun daemon started"
    );

    // Optional systemd sd-notify + watchdog + OS signal handlers.
    #[cfg(target_os = "linux")]
    let watchdog_task = if config.install_os_signals {
        notify_systemd_ready();
        spawn_systemd_watchdog(shutdown.clone())
    } else {
        None
    };

    let signal_task = if config.install_os_signals {
        Some(spawn_signal_handlers(
            shutdown.clone(),
            manager.clone(),
            config.config_path.clone(),
            logs.clone(),
            ipc_events_tx.clone(),
        ))
    } else {
        None
    };

    let shutdown_ret = shutdown.clone();
    let join_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = state.shutdown.cancelled() => {
                    info!("Daemon shutdown requested");
                    break;
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok(stream) => {
                            let st = state.clone();
                            tokio::spawn(async move {
                                handle_ipc_connection(stream, st).await;
                            });
                        }
                        Err(e) => {
                            error!(error = %e, "IPC accept error");
                        }
                    }
                }
            }
        }

        #[cfg(target_os = "linux")]
        if config.install_os_signals {
            notify_systemd_stopping();
        }

        state.manager.shutdown().await;
        bridge_task.abort();
        metrics_task.abort();
        if let Some(t) = signal_task {
            t.abort();
        }
        #[cfg(target_os = "linux")]
        if let Some(t) = watchdog_task {
            t.abort();
        }
        drop(listener);
        info!("SSHTun daemon stopped cleanly");
        Ok(())
    });

    Ok(DaemonHandle {
        endpoint,
        shutdown: shutdown_ret,
        join_handle,
    })
}

/// Run the daemon in the foreground until terminated by signal or `system.shutdown`.
pub async fn run_daemon_foreground(
    config: DaemonConfig,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let handle = start_daemon(config).await?;
    handle.join_handle.await??;
    Ok(())
}

#[cfg(target_os = "linux")]
fn notify_systemd_ready() {
    let _ = sd_notify::notify(&[sd_notify::NotifyState::Ready]);
}

#[cfg(target_os = "linux")]
fn notify_systemd_reloading() {
    let _ = sd_notify::notify(&[sd_notify::NotifyState::Reloading]);
}

#[cfg(target_os = "linux")]
fn notify_systemd_stopping() {
    let _ = sd_notify::notify(&[sd_notify::NotifyState::Stopping]);
}

#[cfg(target_os = "linux")]
fn spawn_systemd_watchdog(shutdown: CancellationToken) -> Option<JoinHandle<()>> {
    let watchdog = sd_notify::watchdog_enabled()?;
    if watchdog.is_zero() {
        return None;
    }
    let interval = (watchdog / 2).max(Duration::from_secs(1));
    info!(interval_ms = interval.as_millis() as u64, "systemd watchdog enabled");
    Some(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = ticker.tick() => {
                    let _ = sd_notify::notify(&[sd_notify::NotifyState::Watchdog]);
                }
            }
        }
    }))
}

fn spawn_signal_handlers(
    shutdown: CancellationToken,
    manager: Arc<TunnelManager>,
    config_path: PathBuf,
    logs: Arc<LogRingBuffer>,
    ipc_events_tx: broadcast::Sender<IpcEvent>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            let mut sighup = signal(SignalKind::hangup()).ok();

            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = tokio::signal::ctrl_c() => {
                        info!("Received SIGINT; shutting down");
                        shutdown.cancel();
                        break;
                    }
                    _ = async {
                        if let Some(s) = sigterm.as_mut() {
                            s.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        info!("Received SIGTERM; shutting down");
                        shutdown.cancel();
                        break;
                    }
                    _ = async {
                        if let Some(s) = sighup.as_mut() {
                            s.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        info!(path = %config_path.display(), "Received SIGHUP; reloading pure-text TOML configuration");
                        #[cfg(target_os = "linux")]
                        notify_systemd_reloading();
                        match manager.reload_from_disk().await {
                            Ok(summary) => {
                                let entry = LogEntry {
                                    timestamp: Utc::now(),
                                    tunnel_id: None,
                                    host_id: None,
                                    level: LogLevel::Info,
                                    message: format!(
                                        "Reloaded TOML config from {} (hosts={}, tunnels={}, started={}, restarted={}, stopped={})",
                                        config_path.display(),
                                        summary.hosts_count,
                                        summary.tunnels_count,
                                        summary.tunnels_started.len(),
                                        summary.tunnels_restarted.len(),
                                        summary.tunnels_stopped.len(),
                                    ),
                                };
                                logs.push(entry.clone());
                                let _ = ipc_events_tx.send(IpcEvent::Log(entry));
                            }
                            Err(e) => {
                                warn!(path = %config_path.display(), error = %e, "TOML validation failed during SIGHUP reload; keeping active configuration");
                                let entry = LogEntry {
                                    timestamp: Utc::now(),
                                    tunnel_id: None,
                                    host_id: None,
                                    level: LogLevel::Warn,
                                    message: format!("SIGHUP reload rejected: {e}"),
                                };
                                logs.push(entry.clone());
                                let _ = ipc_events_tx.send(IpcEvent::Log(entry));
                            }
                        }
                        #[cfg(target_os = "linux")]
                        notify_systemd_ready();
                    }
                }
            }
        }

        #[cfg(not(unix))]
        {
            let _ = (manager, config_path, logs, ipc_events_tx);
            tokio::select! {
                _ = shutdown.cancelled() => {}
                _ = tokio::signal::ctrl_c() => {
                    shutdown.cancel();
                }
            }
        }
    })
}
