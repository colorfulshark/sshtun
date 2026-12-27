use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;

use russh::ChannelStream;
use russh::client::Msg;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::acl::Socks5Target;
use crate::credentials::resolve_secret;
use crate::error::{CoreError, CoreResult};
use crate::models::Socks5Auth;
use crate::socks5::{Socks5Connector, serve_socks5_connection};
use crate::ssh::pool::SshTransport;
use crate::tunnel::TunnelMetrics;

/// Connector for `-D` (Local Dynamic SOCKS5): opens SSH `direct-tcpip` channels so domain names
/// are resolved on the remote SSH server (preventing local DNS leaks).
struct DirectTcpIpConnector {
    transport: Arc<SshTransport>,
    originator: SocketAddr,
}

impl Socks5Connector for DirectTcpIpConnector {
    type Outbound = ChannelStream<Msg>;

    fn connect(
        &self,
        target: Socks5Target,
    ) -> Pin<Box<dyn Future<Output = CoreResult<(Self::Outbound, SocketAddr)>> + Send + '_>> {
        Box::pin(async move {
            let host = target.host_string();
            let port = target.port();
            let channel = self
                .transport
                .open_direct_tcpip(
                    &host,
                    port,
                    &self.originator.ip().to_string(),
                    self.originator.port(),
                )
                .await?;
            let bound = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
            Ok((channel.into_stream(), bound))
        })
    }
}

/// Run a `-D` (Local Dynamic SOCKS5 Proxy) tunnel session until `cancel` is triggered
/// or the underlying `SshTransport` disconnects.
#[allow(clippy::too_many_arguments)]
pub async fn run_local_dynamic(
    tunnel_id: String,
    transport: Arc<SshTransport>,
    local_bind: String,
    local_port: u16,
    auth: Option<Socks5Auth>,
    metrics: Arc<TunnelMetrics>,
    cancel: CancellationToken,
    ready_tx: oneshot::Sender<u16>,
) -> CoreResult<()> {
    let auth = match auth {
        Some(a) => Some(Socks5Auth {
            username: a.username,
            password: resolve_secret(&a.password)?,
        }),
        None => None,
    };

    let listener = TcpListener::bind((local_bind.as_str(), local_port)).await?;
    let bound_port = listener.local_addr()?.port();
    let _ = ready_tx.send(bound_port);

    let conn_cancel = cancel.child_token();

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                conn_cancel.cancel();
                return Ok(());
            }
            _ = transport.wait_disconnected() => {
                conn_cancel.cancel();
                return Err(CoreError::Ssh(russh::Error::Disconnect));
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((tcp_stream, peer_addr)) => {
                        let _ = tcp_stream.set_nodelay(true);
                        let transport = transport.clone();
                        let auth = auth.clone();
                        let metrics = metrics.clone();
                        let tid = tunnel_id.clone();
                        let child_cancel = conn_cancel.clone();

                        tokio::spawn(async move {
                            let connector = DirectTcpIpConnector {
                                transport,
                                originator: peer_addr,
                            };
                            tokio::select! {
                                res = serve_socks5_connection(tcp_stream, auth.as_ref(), &connector, metrics) => {
                                    if let Err(e) = res {
                                        debug!(tunnel = %tid, %peer_addr, error = %e, "-D SOCKS5 session ended");
                                    }
                                }
                                _ = child_cancel.cancelled() => {}
                            }
                        });
                    }
                    Err(e) => {
                        warn!(tunnel = %tunnel_id, error = %e, "-D accept error");
                    }
                }
            }
        }
    }
}
