use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::acl::{CidrAcl, Socks5Target};
use crate::credentials::resolve_secret;
use crate::error::{CoreError, CoreResult};
use crate::models::Socks5Auth;
use crate::socks5::{Socks5Connector, serve_socks5_connection};
use crate::ssh::pool::SshTransport;
use crate::tunnel::TunnelMetrics;

/// Connector for `-R` (Remote Dynamic Reverse SOCKS5): validates target against the local
/// CIDR allowlist ACL (including DNS resolution verification) and dials out from the local network.
struct LocalAclTcpConnector {
    acl: Arc<CidrAcl>,
}

impl Socks5Connector for LocalAclTcpConnector {
    type Outbound = TcpStream;

    fn connect(
        &self,
        target: Socks5Target,
    ) -> Pin<Box<dyn Future<Output = CoreResult<(Self::Outbound, SocketAddr)>> + Send + '_>> {
        Box::pin(async move {
            let allowed_addrs = self.acl.resolve_and_authorize(&target).await?;
            let mut last_err = None;
            for addr in allowed_addrs {
                match TcpStream::connect(addr).await {
                    Ok(stream) => {
                        let _ = stream.set_nodelay(true);
                        let local_bound = stream.local_addr().unwrap_or(addr);
                        return Ok((stream, local_bound));
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            Err(CoreError::Io(last_err.unwrap_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::HostUnreachable,
                    format!("unable to connect to {target}"),
                )
            })))
        })
    }
}

/// Run a `-R` (Remote Dynamic Reverse SOCKS5) tunnel session until `cancel` is triggered
/// or the underlying `SshTransport` disconnects.
#[allow(clippy::too_many_arguments)]
pub async fn run_remote_dynamic(
    tunnel_id: String,
    transport: Arc<SshTransport>,
    remote_bind: String,
    remote_port: u16,
    auth: Option<Socks5Auth>,
    acl: CidrAcl,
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

    let (actual_port, mut incoming_rx) = transport
        .start_remote_forward(&remote_bind, remote_port)
        .await?;
    let _ = ready_tx.send(actual_port);

    let acl = Arc::new(acl);
    let conn_cancel = cancel.child_token();

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                conn_cancel.cancel();
                transport.stop_remote_forward(&remote_bind, actual_port).await;
                return Ok(());
            }
            _ = transport.wait_disconnected() => {
                conn_cancel.cancel();
                transport.stop_remote_forward(&remote_bind, actual_port).await;
                return Err(CoreError::Ssh(russh::Error::Disconnect));
            }
            maybe_inc = incoming_rx.recv() => {
                let Some(incoming) = maybe_inc else {
                    conn_cancel.cancel();
                    return Err(CoreError::Ssh(russh::Error::Disconnect));
                };

                let acl = acl.clone();
                let auth = auth.clone();
                let metrics = metrics.clone();
                let tid = tunnel_id.clone();
                let child_cancel = conn_cancel.clone();

                tokio::spawn(async move {
                    let connector = LocalAclTcpConnector { acl };
                    let ssh_stream = incoming.channel.into_stream();
                    tokio::select! {
                        res = serve_socks5_connection(ssh_stream, auth.as_ref(), &connector, metrics) => {
                            if let Err(e) = res {
                                debug!(
                                    tunnel = %tid,
                                    originator = %format!("{}:{}", incoming.originator_address, incoming.originator_port),
                                    error = %e,
                                    "-R reverse SOCKS5 session ended"
                                );
                            }
                        }
                        _ = child_cancel.cancelled() => {}
                    }
                });
            }
        }
    }
}
