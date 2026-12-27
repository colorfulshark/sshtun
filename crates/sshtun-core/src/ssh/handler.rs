use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use russh::client::{ChannelOpenHandle, DisconnectReason, Handler, Msg, Session};
use russh::keys::PublicKeyOrCertificate;
use russh::{Channel, ChannelOpenFailure};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::error::CoreError;
use crate::host_key::{HostKeyChallengeHandler, verify_server_host_key};
use crate::models::HostConfig;

/// An incoming `forwarded-tcpip` channel accepted from the remote SSH server.
pub struct IncomingForwardedChannel {
    pub channel: Channel<Msg>,
    pub connected_address: String,
    pub connected_port: u32,
    pub originator_address: String,
    pub originator_port: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ForwardKey {
    pub bind_address: String,
    pub port: u16,
}

/// Normalize bind addresses returned by OpenSSH servers so registry matching is resilient.
pub fn normalize_bind_address(addr: &str) -> String {
    let trimmed = addr.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed == "0.0.0.0" || trimmed == "::" {
        "0.0.0.0".to_string()
    } else if trimmed.eq_ignore_ascii_case("localhost") || trimmed == "127.0.0.1" || trimmed == "::1"
    {
        "127.0.0.1".to_string()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

/// Thread-safe registry mapping remote forwarded listeners on a single multiplexed SSH transport
/// to the tunnel task owning that remote port.
#[derive(Clone, Default)]
pub struct ForwardRegistry {
    inner: Arc<RwLock<HashMap<ForwardKey, mpsc::UnboundedSender<IncomingForwardedChannel>>>>,
}

impl ForwardRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a receiver channel for incoming `forwarded-tcpip` connections on `(bind_address, port)`.
    pub fn register(
        &self,
        bind_address: &str,
        port: u16,
    ) -> mpsc::UnboundedReceiver<IncomingForwardedChannel> {
        let (tx, rx) = mpsc::unbounded_channel();
        let key = ForwardKey {
            bind_address: normalize_bind_address(bind_address),
            port,
        };
        let mut map = self.inner.write().expect("forward registry lock poisoned");
        map.insert(key, tx);
        rx
    }

    /// Remove a remote forward handler from the registry.
    pub fn unregister(&self, bind_address: &str, port: u16) {
        let key = ForwardKey {
            bind_address: normalize_bind_address(bind_address),
            port,
        };
        let mut map = self.inner.write().expect("forward registry lock poisoned");
        map.remove(&key);
    }

    /// Find the sender for an incoming `forwarded-tcpip` connection.
    /// First checks exact `(normalized_addr, port)`, then falls back to unique port match
    /// (handles OpenSSH servers reporting `localhost` vs `127.0.0.1` vs `::1` vs `0.0.0.0`).
    pub fn lookup(
        &self,
        connected_address: &str,
        connected_port: u16,
    ) -> Option<mpsc::UnboundedSender<IncomingForwardedChannel>> {
        let map = self.inner.read().expect("forward registry lock poisoned");
        let exact = ForwardKey {
            bind_address: normalize_bind_address(connected_address),
            port: connected_port,
        };
        if let Some(tx) = map.get(&exact) {
            return Some(tx.clone());
        }
        // Fallback: match by port if registered on wildcard or unique listener on that port.
        let mut matches = map.iter().filter(|(k, _)| k.port == connected_port);
        if let Some((_, first)) = matches.next() {
            if matches.next().is_none() {
                return Some(first.clone());
            }
            // If multiple bindings share the port, prefer wildcard 0.0.0.0.
            let wildcard = ForwardKey {
                bind_address: "0.0.0.0".to_string(),
                port: connected_port,
            };
            if let Some(tx) = map.get(&wildcard) {
                return Some(tx.clone());
            }
        }
        None
    }
}

/// `russh::client::Handler` implementation shared by all tunnels multiplexed on an SSH transport.
pub struct SshClientHandler {
    host: HostConfig,
    interactive_handler: Option<Arc<dyn HostKeyChallengeHandler>>,
    forward_registry: ForwardRegistry,
    disconnect_token: CancellationToken,
}

impl SshClientHandler {
    pub fn new(
        host: HostConfig,
        interactive_handler: Option<Arc<dyn HostKeyChallengeHandler>>,
        forward_registry: ForwardRegistry,
        disconnect_token: CancellationToken,
    ) -> Self {
        Self {
            host,
            interactive_handler,
            forward_registry,
            disconnect_token,
        }
    }
}

impl Handler for SshClientHandler {
    type Error = CoreError;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let pubkey = server_public_key.public_key();
        verify_server_host_key(&self.host, &pubkey, self.interactive_handler.as_ref()).await
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        connected_address: &str,
        connected_port: u32,
        originator_address: &str,
        originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let port_u16 = u16::try_from(connected_port).unwrap_or(0);
        if let Some(tx) = self.forward_registry.lookup(connected_address, port_u16) {
            reply.accept().await;
            let incoming = IncomingForwardedChannel {
                channel,
                connected_address: connected_address.to_string(),
                connected_port,
                originator_address: originator_address.to_string(),
                originator_port,
            };
            if tx.send(incoming).is_err() {
                warn!(
                    host = %self.host.id,
                    connected_address,
                    connected_port,
                    "Forwarded-tcpip receiver dropped before channel dispatch"
                );
            }
        } else {
            warn!(
                host = %self.host.id,
                connected_address,
                connected_port,
                originator_address,
                originator_port,
                "Rejecting unexpected forwarded-tcpip channel (no registered tunnel)"
            );
            reply.reject(ChannelOpenFailure::ConnectFailed).await;
        }
        Ok(())
    }

    async fn disconnected(
        &mut self,
        reason: DisconnectReason<Self::Error>,
    ) -> Result<(), Self::Error> {
        debug!(host = %self.host.id, ?reason, "SSH transport disconnected");
        self.disconnect_token.cancel();
        match reason {
            DisconnectReason::ReceivedDisconnect(_) => Ok(()),
            DisconnectReason::Error(e) => Err(e),
        }
    }
}
