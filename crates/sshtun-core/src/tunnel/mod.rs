pub mod local_dynamic;
pub mod local_forward;
pub mod remote_dynamic;
pub mod remote_forward;

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::error::CoreResult;
use crate::models::TunnelMetricsSnapshot;

/// Atomic per-tunnel traffic, connection, and reconnect metrics collector.
pub struct TunnelMetrics {
    bytes_tx: AtomicU64,
    bytes_rx: AtomicU64,
    active_connections: AtomicU64,
    total_connections: AtomicU64,
    reconnect_count: AtomicU64,
    rate_state: Mutex<RateWindow>,
}

struct RateWindow {
    last_time: Instant,
    last_tx: u64,
    last_rx: u64,
}

impl Default for TunnelMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl TunnelMetrics {
    pub fn new() -> Self {
        Self {
            bytes_tx: AtomicU64::new(0),
            bytes_rx: AtomicU64::new(0),
            active_connections: AtomicU64::new(0),
            total_connections: AtomicU64::new(0),
            reconnect_count: AtomicU64::new(0),
            rate_state: Mutex::new(RateWindow {
                last_time: Instant::now(),
                last_tx: 0,
                last_rx: 0,
            }),
        }
    }

    pub fn add_tx(&self, n: u64) {
        self.bytes_tx.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_rx(&self, n: u64) {
        self.bytes_rx.fetch_add(n, Ordering::Relaxed);
    }

    pub fn inc_reconnect(&self) {
        self.reconnect_count.fetch_add(1, Ordering::Relaxed);
    }

    pub fn track_connection(self: &Arc<Self>) -> ActiveConnectionGuard {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
        self.total_connections.fetch_add(1, Ordering::Relaxed);
        ActiveConnectionGuard {
            metrics: self.clone(),
        }
    }

    /// Take a point-in-time metrics snapshot and update the sliding rate baseline.
    pub fn snapshot(&self) -> TunnelMetricsSnapshot {
        let tx = self.bytes_tx.load(Ordering::Relaxed);
        let rx = self.bytes_rx.load(Ordering::Relaxed);
        let active = self.active_connections.load(Ordering::Relaxed);
        let total = self.total_connections.load(Ordering::Relaxed);
        let reconnects = self.reconnect_count.load(Ordering::Relaxed);

        let (tx_rate, rx_rate) = {
            let mut win = self.rate_state.lock().expect("rate_state lock poisoned");
            let now = Instant::now();
            let elapsed = now.duration_since(win.last_time).as_secs_f64();
            if elapsed >= 0.05 {
                let d_tx = tx.saturating_sub(win.last_tx);
                let d_rx = rx.saturating_sub(win.last_rx);
                win.last_time = now;
                win.last_tx = tx;
                win.last_rx = rx;
                (
                    (d_tx as f64 / elapsed) as u64,
                    (d_rx as f64 / elapsed) as u64,
                )
            } else {
                (0, 0)
            }
        };

        TunnelMetricsSnapshot {
            bytes_tx: tx,
            bytes_rx: rx,
            tx_bytes_per_sec: tx_rate,
            rx_bytes_per_sec: rx_rate,
            active_connections: active,
            total_connections: total,
            reconnect_count: reconnects,
        }
    }
}

/// RAII guard that tracks an active forwarded connection and decrements on drop.
pub struct ActiveConnectionGuard {
    metrics: Arc<TunnelMetrics>,
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.metrics
            .active_connections
            .fetch_sub(1, Ordering::Relaxed);
    }
}

/// Stream wrapper that counts read bytes as `bytes_tx` (client -> outbound) and written bytes as
/// `bytes_rx` (outbound -> client) while preserving `AsyncRead` / `AsyncWrite` half-close semantics.
struct MeteredStream<S> {
    inner: S,
    metrics: Arc<TunnelMetrics>,
}

impl<S: AsyncRead + Unpin> AsyncRead for MeteredStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let read_bytes = buf.filled().len().saturating_sub(before) as u64;
            if read_bytes > 0 {
                self.metrics.add_tx(read_bytes);
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MeteredStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = &res
            && *written > 0
        {
            self.metrics.add_rx(*written as u64);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Bidirectionally copy between `client` and `outbound` while recording live byte metrics.
pub async fn pump_bidirectional<A, B>(
    client: A,
    mut outbound: B,
    metrics: Arc<TunnelMetrics>,
) -> CoreResult<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let mut metered_client = MeteredStream {
        inner: client,
        metrics,
    };
    let (a_to_b, b_to_a) = tokio::io::copy_bidirectional(&mut metered_client, &mut outbound).await?;
    Ok((a_to_b, b_to_a))
}
