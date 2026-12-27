use ksni::menu::{CheckmarkItem, MenuItem, StandardItem};
use ksni::{Category, Status, ToolTip, Tray};
use tokio::sync::mpsc;

/// Snapshot of a single tunnel displayed inside the system tray quick-toggle menu.
#[derive(Debug, Clone)]
pub struct TrayTunnelItem {
    pub id: String,
    pub mode_label: String,
    pub active: bool,
}

/// Actions dispatched from the StatusNotifierItem tray back into the app coordinator.
#[derive(Debug, Clone)]
pub enum TrayAction {
    ShowWindow,
    ToggleTunnel { id: String, start: bool },
    StopAllTunnels,
    QuitCompletely,
}

/// Freedesktop/KDE StatusNotifierItem tray (compatible with both KDE Plasma and GNOME AppIndicator).
pub struct SshtunTray {
    pub connected: bool,
    pub tunnels: Vec<TrayTunnelItem>,
    pub action_tx: mpsc::UnboundedSender<TrayAction>,
}

impl SshtunTray {
    pub fn new(action_tx: mpsc::UnboundedSender<TrayAction>) -> Self {
        Self {
            connected: false,
            tunnels: Vec::new(),
            action_tx,
        }
    }

    fn active_count(&self) -> usize {
        self.tunnels.iter().filter(|t| t.active).count()
    }
}

impl Tray for SshtunTray {
    fn id(&self) -> String {
        "io.github.sshtun.SSHTun".to_string()
    }

    fn category(&self) -> Category {
        Category::ApplicationStatus
    }

    fn status(&self) -> Status {
        if self.active_count() > 0 {
            Status::Active
        } else {
            Status::Passive
        }
    }

    fn icon_name(&self) -> String {
        if self.active_count() > 0 {
            "network-vpn-symbolic".to_string()
        } else {
            "network-vpn-disconnected-symbolic".to_string()
        }
    }

    fn title(&self) -> String {
        let active = self.active_count();
        if !self.connected {
            "SSHTun (Daemon Disconnected)".to_string()
        } else if active > 0 {
            format!("SSHTun ({active} active)")
        } else {
            "SSHTun (Idle)".to_string()
        }
    }

    fn tool_tip(&self) -> ToolTip {
        let active = self.active_count();
        let total = self.tunnels.len();
        ToolTip {
            icon_name: self.icon_name(),
            title: self.title(),
            description: if self.connected {
                format!("{active} of {total} SSH tunnel(s) active")
            } else {
                "Waiting for local sshtun daemon…".to_string()
            },
            ..Default::default()
        }
    }

    fn activate(&mut self, _x: i32, _y: i32, _xdg_token: Option<String>) {
        let _ = self.action_tx.send(TrayAction::ShowWindow);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let mut items: Vec<MenuItem<Self>> = Vec::new();

        items.push(
            StandardItem {
                label: "Show SSHTun Window".to_string(),
                icon_name: "window-new-symbolic".to_string(),
                activate: Box::new(|this: &mut Self, _| {
                    let _ = this.action_tx.send(TrayAction::ShowWindow);
                }),
                ..Default::default()
            }
            .into(),
        );

        items.push(MenuItem::Separator);

        if self.tunnels.is_empty() {
            items.push(
                StandardItem {
                    label: "No tunnels configured".to_string(),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        } else {
            for t in &self.tunnels {
                let tid = t.id.clone();
                let next_start = !t.active;
                items.push(
                    CheckmarkItem {
                        label: format!("[{}] {}", t.mode_label, t.id),
                        checked: t.active,
                        activate: Box::new(move |this: &mut Self, _| {
                            let _ = this.action_tx.send(TrayAction::ToggleTunnel {
                                id: tid.clone(),
                                start: next_start,
                            });
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }
        }

        items.push(MenuItem::Separator);

        items.push(
            StandardItem {
                label: "Stop All Tunnels".to_string(),
                icon_name: "media-playback-stop-symbolic".to_string(),
                enabled: self.active_count() > 0,
                activate: Box::new(|this: &mut Self, _| {
                    let _ = this.action_tx.send(TrayAction::StopAllTunnels);
                }),
                ..Default::default()
            }
            .into(),
        );

        items.push(
            StandardItem {
                label: "Quit Completely (Stop Daemon)".to_string(),
                icon_name: "application-exit-symbolic".to_string(),
                activate: Box::new(|this: &mut Self, _| {
                    let _ = this.action_tx.send(TrayAction::QuitCompletely);
                }),
                ..Default::default()
            }
            .into(),
        );

        items
    }
}
