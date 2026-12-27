use std::sync::Arc;

use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::error::{CoreError, CoreResult};
use crate::ssh::pool::SshTransport;
use crate::tunnel::{TunnelMetrics, pump_bidirectional};

/// Run an `R-L` (Remote Port Forwarding) tunnel session until `cancel` is triggered
/// or the underlying `SshTransport` disconnects.
#[allow(clippy::too_many_arguments)]
pub async fn run_remote_forward(
    tunnel_id: String,
    transport: Arc<SshTransport>,
    remote_bind: String,
    remote_port: u16,
    local_host: String,
    local_port: u16,
    metrics: Arc<TunnelMetrics>,
    cancel: CancellationToken,
    ready_tx: oneshot::Sender<u16>,
) -> CoreResult<()> {
    let (actual_port, mut incoming_rx) = transport
        .start_remote_forward(&remote_bind, remote_port)
        .await?;
    let _ = ready_tx.send(actual_port);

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

                let local_host = local_host.clone();
                let metrics = metrics.clone();
                let tid = tunnel_id.clone();
                let child_cancel = conn_cancel.clone();

                tokio::spawn(async move {
                    let _guard = metrics.track_connection();
                    let local_stream = match TcpStream::connect((local_host.as_str(), local_port)).await {
                        Ok(s) => {
                            let _ = s.set_nodelay(true);
                            s
                        }
                        Err(e) => {
                            warn!(
                                tunnel = %tid,
                                originator = %format!("{}:{}", incoming.originator_address, incoming.originator_port),
                                local_target = %format!("{local_host}:{local_port}"),
                                error = %e,
                                "R-L failed to dial local target"
                            );
                            return;
                        }
                    };

                    let ssh_stream = incoming.channel.into_stream();
                    tokio::select! {
                        res = pump_bidirectional(ssh_stream, local_stream, metrics.clone()) => {
                            if let Err(e) = res {
                                debug!(tunnel = %tid, error = %e, "R-L connection closed with error");
                            }
                        }
                        _ = child_cancel.cancelled() => {}
                    }
                });
            }
        }
    }
}
