use sshtun_core::{TunnelMode, TunnelState, TunnelStatus};

/// Format a byte counter into human-readable units.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Format a tunnel's directional endpoint mapping.
pub fn format_mode_endpoints(mode: &TunnelMode) -> String {
    match mode {
        TunnelMode::LocalForward {
            local_bind,
            local_port,
            remote_host,
            remote_port,
        } => format!("L {local_bind}:{local_port} --> R {remote_host}:{remote_port}"),
        TunnelMode::RemoteForward {
            remote_bind,
            remote_port,
            local_host,
            local_port,
        } => format!("R {remote_bind}:{remote_port} --> L {local_host}:{local_port}"),
        TunnelMode::LocalDynamic {
            local_bind,
            local_port,
            auth,
        } => {
            let a = if auth.is_some() { " [auth]" } else { "" };
            format!("L SOCKS5 {local_bind}:{local_port} --> Remote{a}")
        }
        TunnelMode::RemoteDynamic {
            remote_bind,
            remote_port,
            allow_cidrs,
            allow_all,
            ..
        } => {
            let acl = if !allow_cidrs.is_empty() {
                format!("ACL={}", allow_cidrs.join(","))
            } else if *allow_all {
                "ACL=allow-all".to_string()
            } else {
                "ACL=deny-all".to_string()
            };
            format!("R SOCKS5 {remote_bind}:{remote_port} --> Local ({acl})")
        }
    }
}

/// Print a clean aligned status table for `sshtun status`.
pub fn print_status_table(tunnels: &[TunnelStatus]) {
    if tunnels.is_empty() {
        println!("No tunnels configured.");
        return;
    }

    println!(
        "{:<18} {:<5} {:<14} {:<16} {:<38} {:<18} {:<16} {:<6}",
        "ID", "MODE", "HOST", "STATE", "ENDPOINTS", "RATE (TX/RX)", "TRAFFIC (TX/RX)", "RECON"
    );
    println!("{}", "-".repeat(138));

    for t in tunnels {
        let state = match &t.state {
            TunnelState::Stopped => "Stopped".to_string(),
            TunnelState::Connecting => "Connecting".to_string(),
            TunnelState::Active { bound_port, .. } => match bound_port {
                Some(p) => format!("Active(:{p})"),
                None => "Active".to_string(),
            },
            TunnelState::Reconnecting { attempt, .. } => format!("Reconn(#{attempt})"),
            TunnelState::Error { .. } => "Error".to_string(),
        };

        let rate = format!(
            "{}/{}",
            format_bytes(t.metrics.tx_bytes_per_sec),
            format_bytes(t.metrics.rx_bytes_per_sec)
        );
        let traffic = format!(
            "{}/{}",
            format_bytes(t.metrics.bytes_tx),
            format_bytes(t.metrics.bytes_rx)
        );
        println!(
            "{:<18} {:<5} {:<14} {:<16} {:<38} {:<18} {:<16} {:<6}",
            truncate(&t.config.id, 18),
            t.config.mode.short_label(),
            truncate(&t.config.host_id, 14),
            truncate(&state, 16),
            truncate(&format_mode_endpoints(&t.config.mode), 38),
            truncate(&rate, 18),
            truncate(&traffic, 16),
            t.metrics.reconnect_count,
        );
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else if max > 1 {
        let mut out: String = s.chars().take(max - 1).collect();
        out.push('~');
        out
    } else {
        s.chars().take(max).collect()
    }
}
