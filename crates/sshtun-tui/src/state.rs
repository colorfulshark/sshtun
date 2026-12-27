use std::collections::VecDeque;

use sshtun_core::{
    HostConfig, HostKeyChallenge, ReconnectConfig, TunnelConfig, TunnelMode, TunnelState,
    TunnelStatus,
};
use sshtun_ipc::{IpcEvent, LogEntry};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidebarFilter {
    All,
    Mode(&'static str),
    Host(String),
}

impl SidebarFilter {
    pub fn label(&self) -> String {
        match self {
            SidebarFilter::All => "All Tunnels".to_string(),
            SidebarFilter::Mode(m) => format!("Mode: {m}"),
            SidebarFilter::Host(h) => format!("Host: {h}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusPane {
    Sidebar,
    Tunnels,
}

#[derive(Debug, Clone)]
pub struct TunnelFormState {
    pub is_edit: bool,
    pub field_idx: usize,
    pub id: String,
    pub host_idx: usize,
    pub mode_idx: usize, // 0=L-R, 1=R-L, 2=-D, 3=-R
    pub bind_addr: String,
    pub listen_port: String,
    pub target_host: String,
    pub target_port: String,
    pub allow_cidrs: String,
    pub auto_start: bool,
    pub error: Option<String>,
}

impl TunnelFormState {
    pub const FIELD_COUNT: usize = 9;

    pub fn new_empty() -> Self {
        Self {
            is_edit: false,
            field_idx: 0,
            id: String::new(),
            host_idx: 0,
            mode_idx: 0,
            bind_addr: "127.0.0.1".to_string(),
            listen_port: "15432".to_string(),
            target_host: "127.0.0.1".to_string(),
            target_port: "5432".to_string(),
            allow_cidrs: "192.168.50.0/24".to_string(),
            auto_start: false,
            error: None,
        }
    }

    pub fn from_existing(cfg: &TunnelConfig, hosts: &[HostConfig]) -> Self {
        let host_idx = hosts
            .iter()
            .position(|h| h.id == cfg.host_id)
            .unwrap_or(0);
        let (mode_idx, bind_addr, listen_port, target_host, target_port, allow_cidrs) =
            match &cfg.mode {
                TunnelMode::LocalForward {
                    local_bind,
                    local_port,
                    remote_host,
                    remote_port,
                } => (
                    0,
                    local_bind.clone(),
                    local_port.to_string(),
                    remote_host.clone(),
                    remote_port.to_string(),
                    String::new(),
                ),
                TunnelMode::RemoteForward {
                    remote_bind,
                    remote_port,
                    local_host,
                    local_port,
                } => (
                    1,
                    remote_bind.clone(),
                    remote_port.to_string(),
                    local_host.clone(),
                    local_port.to_string(),
                    String::new(),
                ),
                TunnelMode::LocalDynamic {
                    local_bind,
                    local_port,
                    ..
                } => (
                    2,
                    local_bind.clone(),
                    local_port.to_string(),
                    String::new(),
                    String::new(),
                    String::new(),
                ),
                TunnelMode::RemoteDynamic {
                    remote_bind,
                    remote_port,
                    allow_cidrs,
                    ..
                } => (
                    3,
                    remote_bind.clone(),
                    remote_port.to_string(),
                    String::new(),
                    String::new(),
                    allow_cidrs.join(","),
                ),
            };

        Self {
            is_edit: true,
            field_idx: 0,
            id: cfg.id.clone(),
            host_idx,
            mode_idx,
            bind_addr,
            listen_port,
            target_host,
            target_port,
            allow_cidrs,
            auto_start: cfg.auto_start,
            error: None,
        }
    }

    pub fn mode_label(&self) -> &'static str {
        match self.mode_idx {
            0 => "L-R (Local Forward)",
            1 => "R-L (Remote Forward)",
            2 => "-D  (Local SOCKS5)",
            _ => "-R  (Reverse SOCKS5)",
        }
    }

    pub fn build_config(&self, hosts: &[HostConfig]) -> Result<TunnelConfig, String> {
        let id = self.id.trim().to_string();
        if id.is_empty() {
            return Err("Tunnel ID cannot be empty".into());
        }
        let host = hosts
            .get(self.host_idx)
            .ok_or_else(|| "No SSH host configured — add a host first via `sshtun host add`".to_string())?;
        let bind = if self.bind_addr.trim().is_empty() {
            "127.0.0.1".to_string()
        } else {
            self.bind_addr.trim().to_string()
        };
        let lport: u16 = self
            .listen_port
            .trim()
            .parse()
            .map_err(|_| "Listen port must be a valid u16 (0..65535)".to_string())?;

        let mode = match self.mode_idx {
            0 => {
                let rport: u16 = self
                    .target_port
                    .trim()
                    .parse()
                    .map_err(|_| "Target port must be a valid u16 (1..65535)".to_string())?;
                TunnelMode::LocalForward {
                    local_bind: bind,
                    local_port: lport,
                    remote_host: self.target_host.trim().to_string(),
                    remote_port: rport,
                }
            }
            1 => {
                let tport: u16 = self
                    .target_port
                    .trim()
                    .parse()
                    .map_err(|_| "Local target port must be a valid u16 (1..65535)".to_string())?;
                TunnelMode::RemoteForward {
                    remote_bind: bind,
                    remote_port: lport,
                    local_host: self.target_host.trim().to_string(),
                    local_port: tport,
                }
            }
            2 => TunnelMode::LocalDynamic {
                local_bind: bind,
                local_port: lport,
                auth: None,
            },
            _ => {
                let cidrs: Vec<String> = self
                    .allow_cidrs
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                TunnelMode::RemoteDynamic {
                    remote_bind: bind,
                    remote_port: lport,
                    auth: None,
                    allow_cidrs: cidrs,
                    allow_all: false,
                }
            }
        };

        let cfg = TunnelConfig {
            id: id.clone(),
            name: id,
            host_id: host.id.clone(),
            mode,
            auto_start: self.auto_start,
            reconnect: ReconnectConfig::default(),
            group: None,
            notes: None,
        };
        cfg.validate().map_err(|e| e.to_string())?;
        Ok(cfg)
    }
}

#[derive(Debug, Clone)]
pub enum ActiveModal {
    None,
    Help,
    ConfirmDelete { tunnel_id: String },
    TunnelForm(TunnelFormState),
    HostKeyChallenge(HostKeyChallenge),
}

/// Complete reactive state for the SSHTun TUI dashboard.
pub struct AppState {
    pub endpoint: String,
    pub hosts: Vec<HostConfig>,
    pub tunnels: Vec<TunnelStatus>,
    pub logs: VecDeque<LogEntry>,
    pub focus: FocusPane,
    pub sidebar_items: Vec<SidebarFilter>,
    pub sidebar_idx: usize,
    pub selected_idx: usize,
    pub filter_query: String,
    pub searching: bool,
    pub show_logs: bool,
    pub modal: ActiveModal,
    pub status_banner: Option<String>,
    pub no_color: bool,
    pub ascii_only: bool,
    pub should_quit: bool,
}

impl AppState {
    pub fn new(endpoint: String, no_color: bool, ascii_only: bool) -> Self {
        Self {
            endpoint,
            hosts: Vec::new(),
            tunnels: Vec::new(),
            logs: VecDeque::with_capacity(512),
            focus: FocusPane::Tunnels,
            sidebar_items: vec![
                SidebarFilter::All,
                SidebarFilter::Mode("L-R"),
                SidebarFilter::Mode("R-L"),
                SidebarFilter::Mode("-D"),
                SidebarFilter::Mode("-R"),
            ],
            sidebar_idx: 0,
            selected_idx: 0,
            filter_query: String::new(),
            searching: false,
            show_logs: false,
            modal: ActiveModal::None,
            status_banner: None,
            no_color,
            ascii_only,
            should_quit: false,
        }
    }

    pub fn rebuild_sidebar(&mut self) {
        let mut items = vec![
            SidebarFilter::All,
            SidebarFilter::Mode("L-R"),
            SidebarFilter::Mode("R-L"),
            SidebarFilter::Mode("-D"),
            SidebarFilter::Mode("-R"),
        ];
        for h in &self.hosts {
            items.push(SidebarFilter::Host(h.id.clone()));
        }
        self.sidebar_items = items;
        if self.sidebar_idx >= self.sidebar_items.len() {
            self.sidebar_idx = 0;
        }
    }

    pub fn filtered_tunnels(&self) -> Vec<&TunnelStatus> {
        let active_filter = self
            .sidebar_items
            .get(self.sidebar_idx)
            .unwrap_or(&SidebarFilter::All);
        let query = self.filter_query.trim().to_ascii_lowercase();

        self.tunnels
            .iter()
            .filter(|t| match active_filter {
                SidebarFilter::All => true,
                SidebarFilter::Mode(m) => t.config.mode.short_label() == *m,
                SidebarFilter::Host(h) => t.config.host_id == *h,
            })
            .filter(|t| {
                if query.is_empty() {
                    true
                } else {
                    t.config.id.to_ascii_lowercase().contains(&query)
                        || t.config.host_id.to_ascii_lowercase().contains(&query)
                        || t.config.mode.short_label().to_ascii_lowercase().contains(&query)
                        || format_endpoints(&t.config.mode)
                            .to_ascii_lowercase()
                            .contains(&query)
                }
            })
            .collect()
    }

    pub fn selected_tunnel(&self) -> Option<&TunnelStatus> {
        let list = self.filtered_tunnels();
        if list.is_empty() {
            None
        } else {
            list.get(self.selected_idx.min(list.len() - 1)).copied()
        }
    }

    pub fn clamp_selection(&mut self) {
        let len = self.filtered_tunnels().len();
        if len == 0 {
            self.selected_idx = 0;
        } else if self.selected_idx >= len {
            self.selected_idx = len - 1;
        }
    }

    pub fn apply_event(&mut self, ev: IpcEvent) {
        match ev {
            IpcEvent::TunnelStateChanged {
                tunnel_id, state, ..
            } => {
                if let Some(t) = self.tunnels.iter_mut().find(|t| t.config.id == tunnel_id) {
                    t.state = state;
                }
            }
            IpcEvent::MetricsSnapshot {
                tunnel_id, metrics, ..
            } => {
                if let Some(t) = self.tunnels.iter_mut().find(|t| t.config.id == tunnel_id) {
                    t.metrics = metrics;
                }
            }
            IpcEvent::Log(entry) => {
                if self.logs.len() >= 500 {
                    self.logs.pop_front();
                }
                self.logs.push_back(entry);
            }
            IpcEvent::AuthHostKeyVerify(ch) => {
                self.modal = ActiveModal::HostKeyChallenge(ch);
            }
            IpcEvent::AuthChallengeResolved { challenge_id, .. } => {
                if let ActiveModal::HostKeyChallenge(cur) = &self.modal
                    && cur.challenge_id == challenge_id
                {
                    self.modal = ActiveModal::None;
                    self.status_banner = Some("Host key challenge resolved".into());
                }
            }
        }
    }

    pub fn counts(&self) -> (usize, usize, usize, u64, u64) {
        let mut active = 0usize;
        let mut reconnecting = 0usize;
        let mut errored = 0usize;
        let mut tx_rate = 0u64;
        let mut rx_rate = 0u64;
        for t in &self.tunnels {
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
}

pub fn format_endpoints(mode: &TunnelMode) -> String {
    match mode {
        TunnelMode::LocalForward {
            local_bind,
            local_port,
            remote_host,
            remote_port,
        } => format!("{local_bind}:{local_port} -> {remote_host}:{remote_port}"),
        TunnelMode::RemoteForward {
            remote_bind,
            remote_port,
            local_host,
            local_port,
        } => format!("R {remote_bind}:{remote_port} -> L {local_host}:{local_port}"),
        TunnelMode::LocalDynamic {
            local_bind,
            local_port,
            ..
        } => format!("SOCKS5 {local_bind}:{local_port} -> Remote"),
        TunnelMode::RemoteDynamic {
            remote_bind,
            remote_port,
            allow_cidrs,
            ..
        } => {
            let acl = if allow_cidrs.is_empty() {
                "ACL:deny-all".to_string()
            } else {
                format!("ACL:{}", allow_cidrs.join(","))
            };
            format!("R SOCKS5 {remote_bind}:{remote_port} -> Local ({acl})")
        }
    }
}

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
