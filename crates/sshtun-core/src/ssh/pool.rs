use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use russh::Channel;
use russh::client::{self, Handle, Msg};
use tokio::sync::{Mutex as AsyncMutex, RwLock, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::error::{CoreError, CoreResult};
use crate::host_key::HostKeyChallengeHandler;
use crate::models::{HostConfig, HostTestResult};
use crate::ssh::auth::authenticate_session;
use crate::ssh::handler::{ForwardRegistry, IncomingForwardedChannel, SshClientHandler};

/// A live, multiplexed SSH transport connection to a single `HostConfig`.
/// Multiple tunnels targeting the same host share one `Arc<SshTransport>`.
pub struct SshTransport {
    pub session_id: Uuid,
    pub host_id: String,
    handle: Handle<SshClientHandler>,
    forward_registry: ForwardRegistry,
    disconnect_token: CancellationToken,
    /// Keeps any upstream ProxyJump transport alive while this transport is active.
    _parent: Option<Arc<SshTransport>>,
}

impl SshTransport {
    /// Returns `true` if the underlying SSH transport is still open and connected.
    pub fn is_alive(&self) -> bool {
        !self.disconnect_token.is_cancelled() && !self.handle.is_closed()
    }

    /// Wait until this SSH transport disconnects.
    pub async fn wait_disconnected(&self) {
        self.disconnect_token.cancelled().await;
    }

    /// Open a `direct-tcpip` channel through this SSH transport (`L-R`, `-D`, or `ProxyJump`).
    pub async fn open_direct_tcpip(
        &self,
        target_host: &str,
        target_port: u16,
        originator_addr: &str,
        originator_port: u16,
    ) -> CoreResult<Channel<Msg>> {
        let ch = self
            .handle
            .channel_open_direct_tcpip(
                target_host,
                u32::from(target_port),
                originator_addr,
                u32::from(originator_port),
            )
            .await?;
        Ok(ch)
    }

    /// Request remote port forwarding (`tcpip-forward`) and return `(bound_port, incoming_rx)`.
    pub async fn start_remote_forward(
        &self,
        remote_bind: &str,
        remote_port: u16,
    ) -> CoreResult<(u16, mpsc::UnboundedReceiver<IncomingForwardedChannel>)> {
        // When port != 0, register before sending tcpip_forward so early connections aren't missed.
        let mut pre_registered = if remote_port != 0 {
            Some(self.forward_registry.register(remote_bind, remote_port))
        } else {
            None
        };

        let result = self
            .handle
            .tcpip_forward(remote_bind, u32::from(remote_port))
            .await;

        match result {
            Ok(assigned_port) => {
                let actual_port = if remote_port == 0 {
                    u16::try_from(assigned_port).unwrap_or(0)
                } else {
                    remote_port
                };
                let rx = match pre_registered.take() {
                    Some(rx) => rx,
                    None => self.forward_registry.register(remote_bind, actual_port),
                };
                Ok((actual_port, rx))
            }
            Err(e) => {
                if pre_registered.is_some() {
                    self.forward_registry.unregister(remote_bind, remote_port);
                }
                let non_loopback = remote_bind != "127.0.0.1"
                    && remote_bind != "localhost"
                    && remote_bind != "::1";
                let hint = if non_loopback {
                    format!(
                        "{e}. Note: binding non-loopback address '{remote_bind}' on the remote host requires `GatewayPorts yes` (or `clientspecified`) and `AllowTcpForwarding yes` in remote `sshd_config`."
                    )
                } else {
                    format!(
                        "{e}. Check that remote port {remote_port} is free and `AllowTcpForwarding yes` is enabled in remote `sshd_config`."
                    )
                };
                Err(CoreError::RemoteForwardDenied {
                    bind: remote_bind.to_string(),
                    port: remote_port,
                    hint,
                })
            }
        }
    }

    /// Cancel an active remote port forwarding (`cancel-tcpip-forward`) and unregister its router.
    pub async fn stop_remote_forward(&self, remote_bind: &str, remote_port: u16) {
        self.forward_registry.unregister(remote_bind, remote_port);
        if self.is_alive()
            && let Err(e) = self
                .handle
                .cancel_tcpip_forward(remote_bind, u32::from(remote_port))
                .await
        {
            debug!(
                host = %self.host_id,
                remote_bind,
                remote_port,
                error = ?e,
                "cancel_tcpip_forward returned error (transport may be closing)"
            );
        }
    }

    /// Explicitly send a protocol keepalive probe.
    pub async fn send_keepalive(&self) -> CoreResult<()> {
        self.handle.send_keepalive(true).await?;
        Ok(())
    }

    /// Gracefully disconnect this SSH transport.
    pub async fn disconnect(&self) {
        self.disconnect_token.cancel();
        let _ = self
            .handle
            .disconnect(russh::Disconnect::ByApplication, "sshtun disconnect", "en")
            .await;
    }
}

/// Multiplexed SSH transport pool supporting `ProxyJump` chains and single-flight connection setup.
pub struct SshSessionPool {
    hosts: Arc<RwLock<HashMap<String, HostConfig>>>,
    sessions: Arc<Mutex<HashMap<String, Arc<SshTransport>>>>,
    connect_locks: Mutex<HashMap<String, Arc<AsyncMutex<()>>>>,
    interactive_handler: Option<Arc<dyn HostKeyChallengeHandler>>,
}

impl SshSessionPool {
    pub fn new(
        hosts: Arc<RwLock<HashMap<String, HostConfig>>>,
        interactive_handler: Option<Arc<dyn HostKeyChallengeHandler>>,
    ) -> Self {
        Self {
            hosts,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            connect_locks: Mutex::new(HashMap::new()),
            interactive_handler,
        }
    }

    fn per_host_lock(&self, host_id: &str) -> Arc<AsyncMutex<()>> {
        let mut locks = self.connect_locks.lock().expect("connect_locks poisoned");
        locks
            .entry(host_id.to_string())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }

    /// Obtain an active multiplexed `SshTransport` for `host_id`, connecting (and chaining any
    /// `ProxyJump` hops) if no live transport exists.
    pub async fn get_or_connect(&self, host_id: &str) -> CoreResult<Arc<SshTransport>> {
        self.get_or_connect_with_visited(host_id, Vec::new()).await
    }

    fn get_or_connect_with_visited<'a>(
        &'a self,
        host_id: &'a str,
        mut visited: Vec<String>,
    ) -> Pin<Box<dyn Future<Output = CoreResult<Arc<SshTransport>>> + Send + 'a>> {
        Box::pin(async move {
            if visited.iter().any(|h| h == host_id) {
                visited.push(host_id.to_string());
                return Err(CoreError::ProxyJumpCycle(visited.join(" -> ")));
            }
            visited.push(host_id.to_string());

            // Fast path: return an already-alive multiplexed transport.
            if let Some(existing) = self.get_live_session(host_id) {
                return Ok(existing);
            }

            // Single-flight lock per host so concurrent tunnels share one SSH handshake.
            let host_lock = self.per_host_lock(host_id);
            let _guard = host_lock.lock().await;

            // Re-check after acquiring the per-host lock.
            if let Some(existing) = self.get_live_session(host_id) {
                return Ok(existing);
            }

            let host = {
                let map = self.hosts.read().await;
                map.get(host_id)
                    .cloned()
                    .ok_or_else(|| CoreError::HostNotFound(host_id.to_string()))?
            };

            let transport = self.establish_transport(&host, visited).await?;
            let session_id = transport.session_id;
            {
                let mut map = self.sessions.lock().expect("sessions mutex poisoned");
                map.insert(host_id.to_string(), transport.clone());
            }

            // Spawn eviction watcher when this transport disconnects.
            let sessions_weak = Arc::downgrade(&self.sessions);
            let hid = host_id.to_string();
            let token = transport.disconnect_token.clone();
            tokio::spawn(async move {
                token.cancelled().await;
                if let Some(sessions) = sessions_weak.upgrade() {
                    let mut map = sessions.lock().expect("sessions mutex poisoned");
                    if let Some(cur) = map.get(&hid)
                        && cur.session_id == session_id
                    {
                        map.remove(&hid);
                    }
                }
            });

            Ok(transport)
        })
    }

    fn get_live_session(&self, host_id: &str) -> Option<Arc<SshTransport>> {
        let mut map = self.sessions.lock().expect("sessions mutex poisoned");
        if let Some(t) = map.get(host_id) {
            if t.is_alive() {
                return Some(t.clone());
            }
            map.remove(host_id);
        }
        None
    }

    async fn establish_transport(
        &self,
        host: &HostConfig,
        visited: Vec<String>,
    ) -> CoreResult<Arc<SshTransport>> {
        let mut ssh_cfg = client::Config::default();
        ssh_cfg.nodelay = true;
        if host.keepalive.interval_secs > 0 {
            ssh_cfg.keepalive_interval = Some(Duration::from_secs(host.keepalive.interval_secs));
            ssh_cfg.keepalive_max = host.keepalive.max_missed.max(1);
        }
        let ssh_cfg = Arc::new(ssh_cfg);

        let forward_registry = ForwardRegistry::new();
        let disconnect_token = CancellationToken::new();
        let handler = SshClientHandler::new(
            host.clone(),
            self.interactive_handler.clone(),
            forward_registry.clone(),
            disconnect_token.clone(),
        );

        let timeout = Duration::from_secs(host.connect_timeout_secs.max(1));

        let (mut handle, parent) = if let Some(jump_id) = &host.proxy_jump {
            debug!(host = %host.id, jump = %jump_id, "Connecting via ProxyJump");
            let jump_transport = self
                .get_or_connect_with_visited(jump_id, visited)
                .await?;
            let jump_channel = tokio::time::timeout(
                timeout,
                jump_transport.open_direct_tcpip(&host.hostname, host.port, "127.0.0.1", 0),
            )
            .await
            .map_err(|_| CoreError::ConnectTimeout {
                host: host.hostname.clone(),
                port: host.port,
                timeout_secs: host.connect_timeout_secs,
            })??;

            let stream = jump_channel.into_stream();
            let handle = tokio::time::timeout(
                timeout,
                client::connect_stream(ssh_cfg, stream, handler),
            )
            .await
            .map_err(|_| CoreError::ConnectTimeout {
                host: host.hostname.clone(),
                port: host.port,
                timeout_secs: host.connect_timeout_secs,
            })??;

            // Propagate parent disconnect into child disconnect token.
            let parent_token = jump_transport.disconnect_token.clone();
            let child_token = disconnect_token.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = parent_token.cancelled() => {
                        child_token.cancel();
                    }
                    _ = child_token.cancelled() => {}
                }
            });

            (handle, Some(jump_transport))
        } else {
            let addr = (host.hostname.as_str(), host.port);
            let handle = tokio::time::timeout(timeout, client::connect(ssh_cfg, addr, handler))
                .await
                .map_err(|_| CoreError::ConnectTimeout {
                    host: host.hostname.clone(),
                    port: host.port,
                    timeout_secs: host.connect_timeout_secs,
                })??;
            (handle, None)
        };

        tokio::time::timeout(timeout, authenticate_session(&mut handle, host))
            .await
            .map_err(|_| CoreError::ConnectTimeout {
                host: host.hostname.clone(),
                port: host.port,
                timeout_secs: host.connect_timeout_secs,
            })??;

        let session_id = Uuid::new_v4();
        info!(
            host = %host.id,
            hostname = %host.hostname,
            port = host.port,
            proxy_jump = ?host.proxy_jump,
            %session_id,
            "Established multiplexed SSH transport"
        );

        Ok(Arc::new(SshTransport {
            session_id,
            host_id: host.id.clone(),
            handle,
            forward_registry,
            disconnect_token,
            _parent: parent,
        }))
    }

    /// Return the currently cached session ID for a host (useful for verifying multiplexing).
    pub fn active_session_id(&self, host_id: &str) -> Option<Uuid> {
        self.get_live_session(host_id).map(|t| t.session_id)
    }

    /// Number of currently live multiplexed SSH transports in the pool.
    pub fn active_session_count(&self) -> usize {
        let mut map = self.sessions.lock().expect("sessions mutex poisoned");
        map.retain(|_, t| t.is_alive());
        map.len()
    }

    /// Disconnect and evict a specific host's cached transport.
    pub async fn disconnect_host(&self, host_id: &str) {
        let removed = {
            let mut map = self.sessions.lock().expect("sessions mutex poisoned");
            map.remove(host_id)
        };
        if let Some(transport) = removed {
            transport.disconnect().await;
        }
    }

    /// Disconnect and evict all cached transports (e.g. on shutdown or network change).
    pub async fn disconnect_all(&self) {
        let all: Vec<Arc<SshTransport>> = {
            let mut map = self.sessions.lock().expect("sessions mutex poisoned");
            map.drain().map(|(_, v)| v).collect()
        };
        for transport in all {
            transport.disconnect().await;
        }
    }

    /// Perform an isolated connectivity and authentication test for a host without polluting
    /// or disrupting existing multiplexed transports.
    pub async fn test_host(&self, host_id: &str) -> HostTestResult {
        let start = Instant::now();
        let host = {
            let map = self.hosts.read().await;
            match map.get(host_id) {
                Some(h) => h.clone(),
                None => {
                    return HostTestResult {
                        host_id: host_id.to_string(),
                        reachable: false,
                        latency_ms: 0,
                        message: format!("Host '{host_id}' not found"),
                    };
                }
            }
        };

        match self
            .establish_transport(&host, vec![host.id.clone()])
            .await
        {
            Ok(transport) => {
                let latency_ms = start.elapsed().as_millis() as u64;
                transport.disconnect().await;
                HostTestResult {
                    host_id: host_id.to_string(),
                    reachable: true,
                    latency_ms,
                    message: format!(
                        "Connected and authenticated to {}:{} in {}ms",
                        host.hostname, host.port, latency_ms
                    ),
                }
            }
            Err(e) => {
                warn!(host = %host_id, error = %e, "Host connectivity test failed");
                HostTestResult {
                    host_id: host_id.to_string(),
                    reachable: false,
                    latency_ms: start.elapsed().as_millis() as u64,
                    message: e.to_string(),
                }
            }
        }
    }
}
