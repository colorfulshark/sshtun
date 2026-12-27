use std::collections::HashMap;
use std::net::TcpListener as StdTcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use chrono::Utc;
use rand::RngExt;
use tokio::sync::{Notify, RwLock, broadcast, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::acl::CidrAcl;
use crate::config::toml_io::DeclarativeConfig;
use crate::credentials::{delete_secret, is_keyring_reference};
use crate::error::{CoreError, CoreResult};
use crate::host_key::HostKeyChallengeHandler;
use crate::models::{
    AuthMethod, CoreEvent, HostConfig, HostTestResult, LogLevel, ReconnectConfig, ReloadSummary,
    TunnelConfig, TunnelMetricsSnapshot, TunnelMode, TunnelState, TunnelStatus,
};
use crate::ssh::pool::SshSessionPool;
use crate::storage::Store;
use crate::tunnel::TunnelMetrics;
use crate::tunnel::local_dynamic::run_local_dynamic;
use crate::tunnel::local_forward::run_local_forward;
use crate::tunnel::remote_dynamic::run_remote_dynamic;
use crate::tunnel::remote_forward::run_remote_forward;

struct RunningTunnelEntry {
    state: Arc<RwLock<TunnelState>>,
    metrics: Arc<TunnelMetrics>,
    cancel: CancellationToken,
    wake_notify: Arc<Notify>,
    task: JoinHandle<()>,
}

/// Top-level orchestrator for SSH hosts, multiplexed SSH transports, and tunnel lifecycles.
pub struct TunnelManager {
    store: Option<Arc<Store>>,
    hosts: Arc<RwLock<HashMap<String, HostConfig>>>,
    tunnels: Arc<RwLock<HashMap<String, TunnelConfig>>>,
    running: Arc<RwLock<HashMap<String, RunningTunnelEntry>>>,
    pool: Arc<SshSessionPool>,
    events_tx: broadcast::Sender<CoreEvent>,
}

impl TunnelManager {
    /// Create a new `TunnelManager` optionally backed by a pure-text TOML/JSONL `Store`
    /// and interactive host key challenge handler.
    pub fn new(
        store: Option<Arc<Store>>,
        interactive_handler: Option<Arc<dyn HostKeyChallengeHandler>>,
    ) -> CoreResult<Self> {
        let mut initial_hosts = HashMap::new();
        let mut initial_tunnels = HashMap::new();

        if let Some(st) = &store {
            for h in st.list_hosts()? {
                initial_hosts.insert(h.id.clone(), h);
            }
            for t in st.list_tunnels()? {
                initial_tunnels.insert(t.id.clone(), t);
            }
        }

        let hosts = Arc::new(RwLock::new(initial_hosts));
        let tunnels = Arc::new(RwLock::new(initial_tunnels));
        let pool = Arc::new(SshSessionPool::new(hosts.clone(), interactive_handler));
        let (events_tx, _) = broadcast::channel(512);

        Ok(Self {
            store,
            hosts,
            tunnels,
            running: Arc::new(RwLock::new(HashMap::new())),
            pool,
            events_tx,
        })
    }

    /// Subscribe to real-time core events (state transitions, metrics snapshots, logs, challenges).
    pub fn subscribe_events(&self) -> broadcast::Receiver<CoreEvent> {
        self.events_tx.subscribe()
    }

    /// Add or update a host configuration.
    pub async fn upsert_host(&self, host: HostConfig) -> CoreResult<()> {
        host.validate()?;
        if let Some(st) = &self.store {
            st.upsert_host(&host)?;
        }
        let mut map = self.hosts.write().await;
        map.insert(host.id.clone(), host);
        Ok(())
    }

    /// Get a host configuration by ID.
    pub async fn get_host(&self, host_id: &str) -> Option<HostConfig> {
        self.hosts.read().await.get(host_id).cloned()
    }

    /// List all configured hosts sorted by ID.
    pub async fn list_hosts(&self) -> Vec<HostConfig> {
        let mut list: Vec<HostConfig> = self.hosts.read().await.values().cloned().collect();
        list.sort_by(|a, b| a.id.cmp(&b.id));
        list
    }

    /// Delete a host, disconnecting its SSH transport and stopping any tunnels using it.
    pub async fn delete_host(&self, host_id: &str) -> CoreResult<bool> {
        let dependent_tunnels: Vec<String> = {
            let map = self.tunnels.read().await;
            map.values()
                .filter(|t| t.host_id == host_id)
                .map(|t| t.id.clone())
                .collect()
        };
        for tid in dependent_tunnels {
            let _ = self.stop_tunnel(&tid).await;
            self.tunnels.write().await.remove(&tid);
        }
        self.pool.disconnect_host(host_id).await;
        if let Some(st) = &self.store {
            st.delete_host(host_id)?;
        }
        let removed = self.hosts.write().await.remove(host_id);
        if let Some(ref host) = removed {
            match &host.auth {
                AuthMethod::Password { password } if is_keyring_reference(password) => {
                    let _ = delete_secret(password);
                }
                AuthMethod::PrivateKey {
                    passphrase: Some(pp),
                    ..
                } if is_keyring_reference(pp) => {
                    let _ = delete_secret(pp);
                }
                _ => {}
            }
        }
        Ok(removed.is_some())
    }

    /// Add or update a tunnel configuration.
    pub async fn upsert_tunnel(&self, tunnel: TunnelConfig) -> CoreResult<()> {
        tunnel.validate()?;
        if !self.hosts.read().await.contains_key(&tunnel.host_id) {
            return Err(CoreError::HostNotFound(tunnel.host_id.clone()));
        }
        if let Some(st) = &self.store {
            st.upsert_tunnel(&tunnel)?;
        }
        self.tunnels
            .write()
            .await
            .insert(tunnel.id.clone(), tunnel);
        Ok(())
    }

    /// Get a tunnel configuration by ID.
    pub async fn get_tunnel(&self, tunnel_id: &str) -> Option<TunnelConfig> {
        self.tunnels.read().await.get(tunnel_id).cloned()
    }

    /// List all configured tunnels sorted by ID.
    pub async fn list_tunnels(&self) -> Vec<TunnelConfig> {
        let mut list: Vec<TunnelConfig> = self.tunnels.read().await.values().cloned().collect();
        list.sort_by(|a, b| a.id.cmp(&b.id));
        list
    }

    /// Delete a tunnel (stopping it first if running).
    pub async fn delete_tunnel(&self, tunnel_id: &str) -> CoreResult<bool> {
        let _ = self.stop_tunnel(tunnel_id).await;
        if let Some(st) = &self.store {
            st.delete_tunnel(tunnel_id)?;
        }
        let removed = self.tunnels.write().await.remove(tunnel_id);
        if let Some(ref tunnel) = removed {
            match &tunnel.mode {
                TunnelMode::LocalDynamic { auth: Some(a), .. }
                | TunnelMode::RemoteDynamic { auth: Some(a), .. }
                    if is_keyring_reference(&a.password) =>
                {
                    let _ = delete_secret(&a.password);
                }
                _ => {}
            }
        }
        Ok(removed.is_some())
    }

    /// Apply a declarative TOML configuration into both the optional pure-text store and runtime state.
    pub async fn apply_declarative(&self, cfg: &DeclarativeConfig, prune: bool) -> CoreResult<()> {
        cfg.validate()?;
        if let Some(st) = &self.store {
            st.apply_declarative(cfg, prune)?;
        }

        {
            let mut hosts = self.hosts.write().await;
            if prune {
                let keep: std::collections::HashSet<&str> =
                    cfg.hosts.iter().map(|h| h.id.as_str()).collect();
                hosts.retain(|id, _| keep.contains(id.as_str()));
            }
            for h in &cfg.hosts {
                hosts.insert(h.id.clone(), h.clone());
            }
        }

        let to_stop: Vec<String> = {
            let mut tunnels = self.tunnels.write().await;
            let mut stop_ids = Vec::new();
            if prune {
                let keep: std::collections::HashSet<&str> =
                    cfg.tunnels.iter().map(|t| t.id.as_str()).collect();
                for id in tunnels.keys() {
                    if !keep.contains(id.as_str()) {
                        stop_ids.push(id.clone());
                    }
                }
                tunnels.retain(|id, _| keep.contains(id.as_str()));
            }
            for t in &cfg.tunnels {
                tunnels.insert(t.id.clone(), t.clone());
            }
            stop_ids
        };

        for id in to_stop {
            let _ = self.stop_tunnel(&id).await;
        }

        Ok(())
    }

    /// Export all current hosts and tunnels as a `DeclarativeConfig`.
    pub async fn export_declarative(&self) -> DeclarativeConfig {
        DeclarativeConfig {
            version: 1,
            hosts: self.list_hosts().await,
            tunnels: self.list_tunnels().await,
        }
    }

    /// Pre-validate and smoothly hot-reload pure-text TOML files from disk (`config.toml`,
    /// optional sibling `hosts.toml` / `tunnels.toml`, and `conf.d/*.toml`).
    ///
    /// - Rejects syntax or validation errors without disrupting any active tunnel.
    /// - Leaves unchanged running tunnels completely untouched.
    /// - Restarts running tunnels whose definition or parent host changed.
    /// - Stops removed tunnels and starts newly added `auto_start = true` tunnels.
    pub async fn reload_from_disk(&self) -> CoreResult<ReloadSummary> {
        let Some(store) = &self.store else {
            let cur = self.export_declarative().await;
            return Ok(ReloadSummary {
                hosts_count: cur.hosts.len(),
                tunnels_count: cur.tunnels.len(),
                ..Default::default()
            });
        };

        let next = store.reload_from_disk()?;

        let mut changed_hosts = std::collections::HashSet::new();
        let mut removed_hosts = Vec::new();
        {
            let mut hosts = self.hosts.write().await;
            let next_map: HashMap<String, HostConfig> = next
                .hosts
                .iter()
                .map(|h| (h.id.clone(), h.clone()))
                .collect();

            for (id, old) in hosts.iter() {
                match next_map.get(id) {
                    None => removed_hosts.push(id.clone()),
                    Some(new_h) if new_h != old => {
                        changed_hosts.insert(id.clone());
                    }
                    _ => {}
                }
            }
            *hosts = next_map;
        }

        for hid in &removed_hosts {
            self.pool.disconnect_host(hid).await;
        }
        for hid in &changed_hosts {
            self.pool.disconnect_host(hid).await;
        }

        let running_ids: std::collections::HashSet<String> = {
            let running = self.running.read().await;
            running
                .iter()
                .filter(|(_, e)| !e.task.is_finished())
                .map(|(id, _)| id.clone())
                .collect()
        };

        let mut to_stop = Vec::new();
        let mut to_restart = Vec::new();
        let mut to_start = Vec::new();
        {
            let mut tunnels = self.tunnels.write().await;
            let next_map: HashMap<String, TunnelConfig> = next
                .tunnels
                .iter()
                .map(|t| (t.id.clone(), t.clone()))
                .collect();

            for id in tunnels.keys() {
                if !next_map.contains_key(id) && running_ids.contains(id) {
                    to_stop.push(id.clone());
                }
            }

            for (id, new_t) in &next_map {
                match tunnels.get(id) {
                    None => {
                        if new_t.auto_start {
                            to_start.push(id.clone());
                        }
                    }
                    Some(old_t) => {
                        let changed = old_t != new_t || changed_hosts.contains(&new_t.host_id);
                        if changed && running_ids.contains(id) {
                            to_restart.push(id.clone());
                        } else if !running_ids.contains(id) && new_t.auto_start && !old_t.auto_start
                        {
                            to_start.push(id.clone());
                        }
                    }
                }
            }

            *tunnels = next_map;
        }

        for id in &to_stop {
            let _ = self.stop_tunnel(id).await;
        }
        for id in &to_restart {
            let _ = self.restart_tunnel(id).await;
        }
        for id in &to_start {
            let _ = self.start_tunnel(id).await;
        }

        Ok(ReloadSummary {
            hosts_count: next.hosts.len(),
            tunnels_count: next.tunnels.len(),
            tunnels_started: to_start,
            tunnels_restarted: to_restart,
            tunnels_stopped: to_stop,
        })
    }

    /// Test SSH connectivity and authentication for a host.
    pub async fn test_host(&self, host_id: &str) -> HostTestResult {
        self.pool.test_host(host_id).await
    }

    /// Start a managed tunnel. If already running, this is a no-op.
    pub async fn start_tunnel(&self, tunnel_id: &str) -> CoreResult<()> {
        let tunnel = self
            .tunnels
            .read()
            .await
            .get(tunnel_id)
            .cloned()
            .ok_or_else(|| CoreError::TunnelNotFound(tunnel_id.to_string()))?;

        // Validate host exists before spawning.
        if !self.hosts.read().await.contains_key(&tunnel.host_id) {
            return Err(CoreError::HostNotFound(tunnel.host_id.clone()));
        }

        // Pre-validate ACL for RemoteDynamic so invalid configs fail synchronously.
        if let TunnelMode::RemoteDynamic {
            allow_cidrs,
            allow_all,
            ..
        } = &tunnel.mode
        {
            CidrAcl::from_config(allow_cidrs, *allow_all)?;
        }

        let mut running_map = self.running.write().await;
        if let Some(existing) = running_map.get(tunnel_id)
            && !existing.task.is_finished()
        {
            return Ok(());
        }

        let state = Arc::new(RwLock::new(TunnelState::Connecting));
        let metrics = Arc::new(TunnelMetrics::new());
        let cancel = CancellationToken::new();
        let wake_notify = Arc::new(Notify::new());

        let pool = self.pool.clone();
        let events_tx = self.events_tx.clone();
        let state_clone = state.clone();
        let metrics_clone = metrics.clone();
        let cancel_clone = cancel.clone();
        let wake_clone = wake_notify.clone();
        let tunnel_clone = tunnel.clone();

        let task = tokio::spawn(async move {
            supervise_tunnel(
                tunnel_clone,
                pool,
                state_clone,
                metrics_clone,
                cancel_clone,
                wake_clone,
                events_tx,
            )
            .await;
        });

        running_map.insert(
            tunnel_id.to_string(),
            RunningTunnelEntry {
                state,
                metrics,
                cancel,
                wake_notify,
                task,
            },
        );

        if let Some(st) = &self.store {
            let _ = st.record_audit("tunnel", tunnel_id, "start", tunnel.mode.short_label());
        }

        Ok(())
    }

    /// Start all tunnels marked with `auto_start = true`.
    pub async fn start_auto_tunnels(&self) -> Vec<(String, CoreResult<()>)> {
        let auto_ids: Vec<String> = self
            .tunnels
            .read()
            .await
            .values()
            .filter(|t| t.auto_start)
            .map(|t| t.id.clone())
            .collect();
        let mut results = Vec::with_capacity(auto_ids.len());
        for id in auto_ids {
            let res = self.start_tunnel(&id).await;
            results.push((id, res));
        }
        results
    }

    /// Stop a running tunnel and wait for its supervisor task to finish cleanly.
    pub async fn stop_tunnel(&self, tunnel_id: &str) -> CoreResult<()> {
        let entry = {
            let mut map = self.running.write().await;
            map.remove(tunnel_id)
        };
        if let Some(entry) = entry {
            entry.cancel.cancel();
            let _ = entry.task.await;
            if let Some(st) = &self.store {
                let _ = st.record_audit("tunnel", tunnel_id, "stop", "");
            }
        }
        Ok(())
    }

    /// Stop and restart a tunnel.
    pub async fn restart_tunnel(&self, tunnel_id: &str) -> CoreResult<()> {
        self.stop_tunnel(tunnel_id).await?;
        self.start_tunnel(tunnel_id).await
    }

    /// Trigger immediate reconnection across all active/reconnecting tunnels
    /// (designed for OS wake-from-sleep and network interface change hooks).
    pub async fn trigger_reconnect_all(&self) {
        self.pool.disconnect_all().await;
        let running = self.running.read().await;
        for entry in running.values() {
            entry.wake_notify.notify_one();
        }
    }

    /// Force a specific tunnel to wake from backoff or reconnect immediately.
    pub async fn force_reconnect_tunnel(&self, tunnel_id: &str) -> CoreResult<()> {
        let host_id = self
            .tunnels
            .read()
            .await
            .get(tunnel_id)
            .map(|t| t.host_id.clone())
            .ok_or_else(|| CoreError::TunnelNotFound(tunnel_id.to_string()))?;

        self.pool.disconnect_host(&host_id).await;
        if let Some(entry) = self.running.read().await.get(tunnel_id) {
            entry.wake_notify.notify_one();
        }
        Ok(())
    }

    /// Stop all running tunnels and disconnect all pooled SSH transports.
    pub async fn shutdown(&self) {
        let entries: Vec<(String, RunningTunnelEntry)> = {
            let mut map = self.running.write().await;
            map.drain().collect()
        };
        for (_, entry) in &entries {
            entry.cancel.cancel();
        }
        for (_, entry) in entries {
            let _ = entry.task.await;
        }
        self.pool.disconnect_all().await;
    }

    /// Get the current runtime status (config, state, and metrics snapshot) of a tunnel.
    pub async fn tunnel_status(&self, tunnel_id: &str) -> CoreResult<TunnelStatus> {
        let config = self
            .tunnels
            .read()
            .await
            .get(tunnel_id)
            .cloned()
            .ok_or_else(|| CoreError::TunnelNotFound(tunnel_id.to_string()))?;

        let (state, metrics) = {
            let running = self.running.read().await;
            if let Some(entry) = running.get(tunnel_id) {
                (entry.state.read().await.clone(), entry.metrics.snapshot())
            } else {
                (TunnelState::Stopped, TunnelMetricsSnapshot::default())
            }
        };

        Ok(TunnelStatus {
            config,
            state,
            metrics,
        })
    }

    /// List statuses of all configured tunnels sorted by tunnel ID.
    pub async fn list_tunnel_statuses(&self) -> Vec<TunnelStatus> {
        let configs = self.list_tunnels().await;
        let mut statuses = Vec::with_capacity(configs.len());
        let running = self.running.read().await;
        for config in configs {
            let (state, metrics) = if let Some(entry) = running.get(&config.id) {
                (entry.state.read().await.clone(), entry.metrics.snapshot())
            } else {
                (TunnelState::Stopped, TunnelMetricsSnapshot::default())
            };
            statuses.push(TunnelStatus {
                config,
                state,
                metrics,
            });
        }
        statuses
    }

    /// Emit metrics snapshots for all currently tracked tunnels to event subscribers.
    pub async fn broadcast_metrics_snapshots(&self) {
        let running = self.running.read().await;
        let now = Utc::now();
        for (tunnel_id, entry) in running.iter() {
            let metrics = entry.metrics.snapshot();
            let _ = self.events_tx.send(CoreEvent::MetricsSnapshot {
                tunnel_id: tunnel_id.clone(),
                metrics,
                timestamp: now,
            });
        }
    }

    /// Inspect the active multiplexed SSH transport UUID for a host (if connected).
    pub fn active_session_id(&self, host_id: &str) -> Option<Uuid> {
        self.pool.active_session_id(host_id)
    }

    /// Count of currently active multiplexed SSH transports in the pool.
    pub fn active_session_count(&self) -> usize {
        self.pool.active_session_count()
    }

    /// Check whether a local `(bind_addr, port)` is currently free to bind.
    pub fn probe_local_port(bind_addr: &str, port: u16) -> CoreResult<bool> {
        match StdTcpListener::bind((bind_addr, port)) {
            Ok(listener) => {
                drop(listener);
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => Ok(false),
            Err(e) => Err(CoreError::Io(e)),
        }
    }
}

/// Compute exponential backoff delay with symmetric random jitter.
pub fn compute_backoff_delay(cfg: &ReconnectConfig, attempt: u32) -> Duration {
    let base = cfg.initial_delay_ms.max(50) as f64;
    let max = cfg.max_delay_ms.max(cfg.initial_delay_ms.max(50)) as f64;
    let factor = cfg.backoff_factor.max(1.0);
    let exp = attempt.saturating_sub(1).min(20) as i32;
    let raw = (base * factor.powi(exp)).min(max);

    let jitter = cfg.jitter_ratio.clamp(0.0, 0.9);
    let delay_ms = if jitter > 0.0 {
        let mut rng = rand::rng();
        let mult = rng.random_range((1.0 - jitter)..=(1.0 + jitter));
        (raw * mult).clamp(50.0, max)
    } else {
        raw
    };
    Duration::from_millis(delay_ms.round() as u64)
}

async fn set_state(
    tunnel_id: &str,
    state_lock: &Arc<RwLock<TunnelState>>,
    events_tx: &broadcast::Sender<CoreEvent>,
    new_state: TunnelState,
) {
    *state_lock.write().await = new_state.clone();
    let _ = events_tx.send(CoreEvent::TunnelStateChanged {
        tunnel_id: tunnel_id.to_string(),
        state: new_state,
        timestamp: Utc::now(),
    });
}

fn emit_log(
    events_tx: &broadcast::Sender<CoreEvent>,
    tunnel_id: Option<&str>,
    host_id: Option<&str>,
    level: LogLevel,
    message: impl Into<String>,
) {
    let _ = events_tx.send(CoreEvent::Log {
        tunnel_id: tunnel_id.map(String::from),
        host_id: host_id.map(String::from),
        level,
        message: message.into(),
        timestamp: Utc::now(),
    });
}

async fn supervise_tunnel(
    tunnel: TunnelConfig,
    pool: Arc<SshSessionPool>,
    state: Arc<RwLock<TunnelState>>,
    metrics: Arc<TunnelMetrics>,
    cancel: CancellationToken,
    wake_notify: Arc<Notify>,
    events_tx: broadcast::Sender<CoreEvent>,
) {
    let mut attempt: u32 = 0;

    loop {
        if cancel.is_cancelled() {
            set_state(&tunnel.id, &state, &events_tx, TunnelState::Stopped).await;
            return;
        }

        if attempt == 0 {
            set_state(&tunnel.id, &state, &events_tx, TunnelState::Connecting).await;
        }

        emit_log(
            &events_tx,
            Some(&tunnel.id),
            Some(&tunnel.host_id),
            LogLevel::Info,
            format!(
                "Connecting tunnel '{}' ({}) via host '{}'",
                tunnel.id,
                tunnel.mode.short_label(),
                tunnel.host_id
            ),
        );

        let transport_res = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                set_state(&tunnel.id, &state, &events_tx, TunnelState::Stopped).await;
                return;
            }
            res = pool.get_or_connect(&tunnel.host_id) => res,
        };

        let run_result: CoreResult<()> = match transport_res {
            Ok(transport) => {
                let (ready_tx, ready_rx) = oneshot::channel::<u16>();
                let became_active = Arc::new(AtomicBool::new(false));

                let ready_active_flag = became_active.clone();
                let ready_state = state.clone();
                let ready_events = events_tx.clone();
                let ready_tid = tunnel.id.clone();
                let ready_hid = tunnel.host_id.clone();
                let mode_label = tunnel.mode.short_label();

                let ready_watcher = tokio::spawn(async move {
                    if let Ok(bound_port) = ready_rx.await {
                        ready_active_flag.store(true, Ordering::SeqCst);
                        set_state(
                            &ready_tid,
                            &ready_state,
                            &ready_events,
                            TunnelState::Active {
                                bound_port: Some(bound_port),
                                connected_at: Utc::now(),
                            },
                        )
                        .await;
                        emit_log(
                            &ready_events,
                            Some(&ready_tid),
                            Some(&ready_hid),
                            LogLevel::Info,
                            format!(
                                "Tunnel '{ready_tid}' ({mode_label}) is active on port {bound_port}"
                            ),
                        );
                    }
                });

                let res = match &tunnel.mode {
                    TunnelMode::LocalForward {
                        local_bind,
                        local_port,
                        remote_host,
                        remote_port,
                    } => {
                        run_local_forward(
                            tunnel.id.clone(),
                            transport,
                            local_bind.clone(),
                            *local_port,
                            remote_host.clone(),
                            *remote_port,
                            metrics.clone(),
                            cancel.clone(),
                            ready_tx,
                        )
                        .await
                    }
                    TunnelMode::RemoteForward {
                        remote_bind,
                        remote_port,
                        local_host,
                        local_port,
                    } => {
                        run_remote_forward(
                            tunnel.id.clone(),
                            transport,
                            remote_bind.clone(),
                            *remote_port,
                            local_host.clone(),
                            *local_port,
                            metrics.clone(),
                            cancel.clone(),
                            ready_tx,
                        )
                        .await
                    }
                    TunnelMode::LocalDynamic {
                        local_bind,
                        local_port,
                        auth,
                    } => {
                        run_local_dynamic(
                            tunnel.id.clone(),
                            transport,
                            local_bind.clone(),
                            *local_port,
                            auth.clone(),
                            metrics.clone(),
                            cancel.clone(),
                            ready_tx,
                        )
                        .await
                    }
                    TunnelMode::RemoteDynamic {
                        remote_bind,
                        remote_port,
                        auth,
                        allow_cidrs,
                        allow_all,
                    } => match CidrAcl::from_config(allow_cidrs, *allow_all) {
                        Ok(acl) => {
                            run_remote_dynamic(
                                tunnel.id.clone(),
                                transport,
                                remote_bind.clone(),
                                *remote_port,
                                auth.clone(),
                                acl,
                                metrics.clone(),
                                cancel.clone(),
                                ready_tx,
                            )
                            .await
                        }
                        Err(e) => Err(e),
                    },
                };

                let _ = ready_watcher.await;
                if became_active.load(Ordering::SeqCst) {
                    attempt = 0;
                }
                res
            }
            Err(e) => Err(e),
        };

        if cancel.is_cancelled() {
            set_state(&tunnel.id, &state, &events_tx, TunnelState::Stopped).await;
            info!(tunnel = %tunnel.id, "Tunnel stopped");
            return;
        }

        match run_result {
            Ok(()) => {
                set_state(&tunnel.id, &state, &events_tx, TunnelState::Stopped).await;
                return;
            }
            Err(err) => {
                let err_str = err.to_string();
                let next_attempt = attempt.saturating_add(1);
                let exceeded_retries = tunnel
                    .reconnect
                    .max_retries
                    .is_some_and(|max| next_attempt > max);

                if !tunnel.reconnect.enabled || exceeded_retries {
                    error!(
                        tunnel = %tunnel.id,
                        error = %err_str,
                        "Tunnel entered Error state (reconnect disabled or max retries exceeded)"
                    );
                    emit_log(
                        &events_tx,
                        Some(&tunnel.id),
                        Some(&tunnel.host_id),
                        LogLevel::Error,
                        format!("Tunnel '{}' failed: {err_str}", tunnel.id),
                    );
                    set_state(
                        &tunnel.id,
                        &state,
                        &events_tx,
                        TunnelState::Error { reason: err_str },
                    )
                    .await;
                    return;
                }

                attempt = next_attempt;
                metrics.inc_reconnect();
                let delay = compute_backoff_delay(&tunnel.reconnect, attempt);
                let next_retry_at =
                    Utc::now() + chrono::Duration::from_std(delay).unwrap_or_default();

                warn!(
                    tunnel = %tunnel.id,
                    attempt,
                    delay_ms = delay.as_millis() as u64,
                    error = %err_str,
                    "Tunnel disconnected/failed; scheduling reconnect"
                );
                emit_log(
                    &events_tx,
                    Some(&tunnel.id),
                    Some(&tunnel.host_id),
                    LogLevel::Warn,
                    format!(
                        "Tunnel '{}' reconnecting (attempt #{attempt}) in {}ms: {err_str}",
                        tunnel.id,
                        delay.as_millis()
                    ),
                );
                set_state(
                    &tunnel.id,
                    &state,
                    &events_tx,
                    TunnelState::Reconnecting {
                        attempt,
                        next_retry_at,
                        last_error: err_str,
                    },
                )
                .await;

                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        set_state(&tunnel.id, &state, &events_tx, TunnelState::Stopped).await;
                        return;
                    }
                    _ = wake_notify.notified() => {
                        info!(tunnel = %tunnel.id, "Immediate reconnect triggered");
                    }
                    _ = tokio::time::sleep(delay) => {}
                }
            }
        }
    }
}
