use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::error::{CoreError, CoreResult};
use crate::ssh::pool::SshTransport;
use crate::tunnel::{TunnelMetrics, pump_bidirectional};

/// Run an `L-R` (Local Port Forwarding) tunnel session until `cancel` is triggered
/// or the underlying `SshTransport` disconnects.
#[allow(clippy::too_many_arguments)]
pub async fn run_local_forward(
    tunnel_id: String,
    transport: Arc<SshTransport>,
    local_bind: String,
    local_port: u16,
    remote_host: String,
    remote_port: u16,
    metrics: Arc<TunnelMetrics>,
    cancel: CancellationToken,
    ready_tx: oneshot::Sender<u16>,
) -> CoreResult<()> {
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
                        let remote_host = remote_host.clone();
                        let metrics = metrics.clone();
                        let tid = tunnel_id.clone();
                        let child_cancel = conn_cancel.clone();

                        tokio::spawn(async move {
                            let _guard = metrics.track_connection();
                            let channel = match transport
                                .open_direct_tcpip(
                                    &remote_host,
                                    remote_port,
                                    &peer_addr.ip().to_string(),
                                    peer_addr.port(),
                                )
                                .await
                            {
                                Ok(ch) => ch,
                                Err(e) => {
                                    warn!(
                                        tunnel = %tid,
                                        %peer_addr,
                                        target = %format!("{remote_host}:{remote_port}"),
                                        error = %e,
                                        "L-R failed to open direct-tcpip channel"
                                    );
                                    return;
                                }
                            };

                            let ssh_stream = channel.into_stream();
                            tokio::select! {
                                res = pump_bidirectional(tcp_stream, ssh_stream, metrics.clone()) => {
                                    if let Err(e) = res {
                                        debug!(tunnel = %tid, %peer_addr, error = %e, "L-R connection closed with error");
                                    }
                                }
                                _ = child_cancel.cancelled() => {}
                            }
                        });
                    }
                    Err(e) => {
                        warn!(tunnel = %tunnel_id, error = %e, "L-R accept error");
                    }
                }
            }
        }
    }
}
