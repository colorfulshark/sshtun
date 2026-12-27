use sshtun_core::{TunnelMode, TunnelState, TunnelStatus};

/// Format byte sizes into human-readable units.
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

/// Format a human-clear directional flow string distinguishing all four tunnel modes.
pub fn format_direction_flow(mode: &TunnelMode) -> String {
    match mode {
        TunnelMode::LocalForward {
            local_bind,
            local_port,
            remote_host,
            remote_port,
        } => format!("Local {local_bind}:{local_port} ──▶ Remote {remote_host}:{remote_port}"),
        TunnelMode::RemoteForward {
            remote_bind,
            remote_port,
            local_host,
            local_port,
        } => format!("Remote {remote_bind}:{remote_port} ──▶ Local {local_host}:{local_port}"),
        TunnelMode::LocalDynamic {
            local_bind,
            local_port,
            auth,
        } => {
            let suffix = if auth.is_some() { " (Auth)" } else { "" };
            format!("Local {local_bind}:{local_port} ──▶ Remote SOCKS5{suffix}")
        }
        TunnelMode::RemoteDynamic {
            remote_bind,
            remote_port,
            allow_cidrs,
            allow_all,
            ..
        } => {
            let acl = if !allow_cidrs.is_empty() {
                format!("ACL: {}", allow_cidrs.join(", "))
            } else if *allow_all {
                "ACL: allow-all".to_string()
            } else {
                "ACL: deny-all".to_string()
            };
            format!("Remote {remote_bind}:{remote_port} ◀── Local SOCKS5 ({acl})")
        }
    }
}

/// Return `(label, css_class)` for a tunnel's current state badge.
pub fn format_state_badge(state: &TunnelState) -> (String, &'static str) {
    match state {
        TunnelState::Active { bound_port, .. } => {
            let label = match bound_port {
                Some(p) => format!("Active (:{p})"),
                None => "Active".to_string(),
            };
            (label, "badge-active")
        }
        TunnelState::Connecting => ("Connecting…".to_string(), "badge-connecting"),
        TunnelState::Reconnecting { attempt, .. } => {
            (format!("Reconnecting (#{attempt})"), "badge-reconnecting")
        }
        TunnelState::Error { .. } => ("Error".to_string(), "badge-error"),
        TunnelState::Stopped => ("Stopped".to_string(), "badge-stopped"),
    }
}

/// CSS class for each of the four tunnel mode badges.
pub fn mode_badge_css(mode: &TunnelMode) -> &'static str {
    match mode {
        TunnelMode::LocalForward { .. } => "mode-lr",
        TunnelMode::RemoteForward { .. } => "mode-rl",
        TunnelMode::LocalDynamic { .. } => "mode-d",
        TunnelMode::RemoteDynamic { .. } => "mode-rsocks",
    }
}

/// Aggregate `(active, reconnecting, errored, tx_rate, rx_rate)` across a slice of tunnels.
pub fn aggregate_stats(tunnels: &[TunnelStatus]) -> (usize, usize, usize, u64, u64) {
    let mut active = 0usize;
    let mut reconnecting = 0usize;
    let mut errored = 0usize;
    let mut tx_rate = 0u64;
    let mut rx_rate = 0u64;
    for t in tunnels {
        match t.state {
            TunnelState::Active { .. } => active += 1,
            TunnelState::Reconnecting { .. } => reconnecting += 1,
            TunnelState::Error { .. } => errored += 1,
            _ => {}
        }
        tx_rate = tx_rate.saturating_add(t.metrics.tx_bytes_per_sec);
        rx_rate = rx_rate.saturating_add(t.metrics.rx_bytes_per_sec);
    }
    (active, reconnecting, errored, tx_rate, rx_rate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_all_four_tunnel_directions_clearly() {
        let lr = TunnelMode::LocalForward {
            local_bind: "127.0.0.1".into(),
            local_port: 5432,
            remote_host: "10.0.1.5".into(),
            remote_port: 5432,
        };
        assert!(format_direction_flow(&lr).contains("──▶"));

        let rl = TunnelMode::RemoteForward {
            remote_bind: "127.0.0.1".into(),
            remote_port: 18080,
            local_host: "127.0.0.1".into(),
            local_port: 8080,
        };
        assert!(format_direction_flow(&rl).contains("Remote 127.0.0.1:18080"));

        let d = TunnelMode::LocalDynamic {
            local_bind: "127.0.0.1".into(),
            local_port: 1080,
            auth: None,
        };
        assert!(format_direction_flow(&d).contains("SOCKS5"));

        let r = TunnelMode::RemoteDynamic {
            remote_bind: "127.0.0.1".into(),
            remote_port: 10808,
            auth: None,
            allow_cidrs: vec!["192.168.50.0/24".into()],
            allow_all: false,
        };
        let r_str = format_direction_flow(&r);
        assert!(r_str.contains("◀──"));
        assert!(r_str.contains("192.168.50.0/24"));
    }

    #[test]
    fn formats_byte_units() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KiB");
        assert_eq!(format_bytes(2 * 1024 * 1024), "2.00 MiB");
    }
}
