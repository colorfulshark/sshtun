use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

use adw::prelude::*;
use gtk4 as gtk;
use gtk4::glib;
use libadwaita as adw;
use sshtun_core::{HostConfig, TunnelState, TunnelStatus};
use sshtun_ipc::{IpcEvent, LogEntry};
use tokio::sync::mpsc;

use crate::backend::{UiCommand, UiUpdate};
use crate::dialogs::{
    open_host_dialog, open_import_dialog, open_preferences_dialog, open_tofu_dialog,
    open_tunnel_dialog,
};
use crate::format::{
    aggregate_stats, format_bytes, format_direction_flow, format_state_badge, mode_badge_css,
};

#[derive(Debug, Clone, PartialEq, Eq)]
enum NavFilter {
    All,
    Mode(&'static str),
    Host(String),
}

/// Shared UI state managed exclusively on the GTK main thread.
pub struct MainWindowState {
    pub app: adw::Application,
    pub window: adw::ApplicationWindow,
    pub toast_overlay: adw::ToastOverlay,
    pub banner: adw::Banner,
    pub stats_label: gtk::Label,
    pub host_listbox: gtk::ListBox,
    pub tunnel_listbox: gtk::ListBox,
    pub log_revealer: gtk::Revealer,
    pub log_buffer: gtk::TextBuffer,
    pub cmd_tx: mpsc::UnboundedSender<UiCommand>,
    pub endpoint: String,
    pub daemon_info: RefCell<String>,
    pub daemon_connected: Cell<bool>,
    pub tray_available: Cell<bool>,
    pub force_quit: Cell<bool>,
    pub hosts: RefCell<Vec<HostConfig>>,
    pub tunnels: RefCell<Vec<TunnelStatus>>,
    pub logs: RefCell<VecDeque<LogEntry>>,
    active_filter: RefCell<NavFilter>,
    pub active_challenge: Rc<RefCell<Option<(String, adw::AlertDialog)>>>,
}

impl MainWindowState {
    pub fn build(
        app: &adw::Application,
        endpoint: String,
        cmd_tx: mpsc::UnboundedSender<UiCommand>,
    ) -> Rc<Self> {
        let window = adw::ApplicationWindow::builder()
            .application(app)
            .title("SSHTun")
            .default_width(1080)
            .default_height(700)
            .build();

        let toast_overlay = adw::ToastOverlay::new();
        let split_view = adw::NavigationSplitView::builder()
            .min_sidebar_width(240.0)
            .max_sidebar_width(320.0)
            .build();

        // ================= LEFT SIDEBAR =================
        let sidebar_toolbar = adw::ToolbarView::new();
        let sidebar_header = adw::HeaderBar::new();
        let add_host_btn = gtk::Button::builder()
            .icon_name("list-add-symbolic")
            .tooltip_text("Add SSH Host")
            .build();
        sidebar_header.pack_end(&add_host_btn);
        sidebar_toolbar.add_top_bar(&sidebar_header);

        let sidebar_scroll = gtk::ScrolledWindow::builder().vexpand(true).build();
        let sidebar_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .margin_top(10)
            .margin_bottom(10)
            .margin_start(10)
            .margin_end(10)
            .build();

        let views_label = gtk::Label::builder()
            .label("VIEWS")
            .xalign(0.0)
            .css_classes(["caption-heading", "dim-label"])
            .build();
        sidebar_box.append(&views_label);

        let filter_list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::Single)
            .css_classes(["navigation-sidebar"])
            .build();
        for (title, icon) in [
            ("All Tunnels", "view-list-symbolic"),
            ("L-R  Local Forward", "go-next-symbolic"),
            ("R-L  Remote Forward", "go-previous-symbolic"),
            ("-D   Local SOCKS5", "network-transmit-symbolic"),
            ("-R   Reverse SOCKS5", "network-receive-symbolic"),
        ] {
            let row_box = gtk::Box::builder()
                .orientation(gtk::Orientation::Horizontal)
                .spacing(8)
                .margin_top(6)
                .margin_bottom(6)
                .margin_start(6)
                .margin_end(6)
                .build();
            row_box.append(&gtk::Image::from_icon_name(icon));
            row_box.append(&gtk::Label::new(Some(title)));
            filter_list.append(&row_box);
        }
        if let Some(first) = filter_list.row_at_index(0) {
            filter_list.select_row(Some(&first));
        }
        sidebar_box.append(&filter_list);

        let hosts_label = gtk::Label::builder()
            .label("SSH HOSTS")
            .xalign(0.0)
            .margin_top(8)
            .css_classes(["caption-heading", "dim-label"])
            .build();
        sidebar_box.append(&hosts_label);

        let host_listbox = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::Single)
            .css_classes(["navigation-sidebar"])
            .build();
        sidebar_box.append(&host_listbox);

        sidebar_scroll.set_child(Some(&sidebar_box));
        sidebar_toolbar.set_content(Some(&sidebar_scroll));
        let sidebar_page = adw::NavigationPage::builder()
            .title("SSHTun")
            .child(&sidebar_toolbar)
            .build();
        split_view.set_sidebar(Some(&sidebar_page));

        // ================= MAIN CONTENT =================
        let content_toolbar = adw::ToolbarView::new();
        let content_header = adw::HeaderBar::new();

        let add_tunnel_btn = gtk::Button::builder()
            .label("New Tunnel")
            .css_classes(["suggested-action"])
            .build();
        let import_btn = gtk::Button::builder()
            .icon_name("document-open-symbolic")
            .tooltip_text("Import from ~/.ssh/config")
            .build();
        let logs_toggle_btn = gtk::ToggleButton::builder()
            .icon_name("utilities-terminal-symbolic")
            .tooltip_text("Toggle Live Log Drawer")
            .build();
        let theme_btn = gtk::Button::builder()
            .icon_name("weather-clear-night-symbolic")
            .tooltip_text("Toggle Light / Dark Theme")
            .build();
        let prefs_btn = gtk::Button::builder()
            .icon_name("preferences-system-symbolic")
            .tooltip_text("Preferences")
            .build();

        content_header.pack_start(&add_tunnel_btn);
        content_header.pack_start(&import_btn);
        content_header.pack_end(&prefs_btn);
        content_header.pack_end(&theme_btn);
        content_header.pack_end(&logs_toggle_btn);
        content_toolbar.add_top_bar(&content_header);

        let main_vbox = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(0)
            .build();

        let banner = adw::Banner::builder()
            .title("Disconnected from sshtun daemon — retrying automatically…")
            .button_label("Retry Now")
            .revealed(true)
            .build();
        main_vbox.append(&banner);

        // Live stats summary strip
        let stats_bar = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(12)
            .margin_top(10)
            .margin_bottom(6)
            .margin_start(16)
            .margin_end(16)
            .build();
        let stats_label = gtk::Label::builder()
            .label("Active: 0/0  ·  Reconnecting: 0  ·  Errors: 0  ·  ↑ 0 B/s  ↓ 0 B/s")
            .xalign(0.0)
            .hexpand(true)
            .css_classes(["caption", "dim-label"])
            .build();
        stats_bar.append(&stats_label);
        main_vbox.append(&stats_bar);

        // Scrollable Tunnel List
        let tunnel_scroll = gtk::ScrolledWindow::builder()
            .vexpand(true)
            .margin_top(4)
            .margin_bottom(8)
            .margin_start(16)
            .margin_end(16)
            .build();
        let tunnel_listbox = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(["boxed-list"])
            .build();
        tunnel_scroll.set_child(Some(&tunnel_listbox));
        main_vbox.append(&tunnel_scroll);

        // Collapsible Bottom Live Log Drawer
        let log_revealer = gtk::Revealer::builder()
            .transition_type(gtk::RevealerTransitionType::SlideUp)
            .reveal_child(false)
            .build();
        let log_frame = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(4)
            .margin_start(16)
            .margin_end(16)
            .margin_bottom(12)
            .build();
        let log_hdr = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(8)
            .build();
        log_hdr.append(
            &gtk::Label::builder()
                .label("Live Daemon & Tunnel Logs")
                .xalign(0.0)
                .hexpand(true)
                .css_classes(["caption-heading", "dim-label"])
                .build(),
        );
        let clear_logs_btn = gtk::Button::builder()
            .label("Clear")
            .css_classes(["flat"])
            .build();
        log_hdr.append(&clear_logs_btn);
        log_frame.append(&log_hdr);

        let log_buffer = gtk::TextBuffer::new(None);
        let log_view = gtk::TextView::builder()
            .buffer(&log_buffer)
            .editable(false)
            .cursor_visible(false)
            .monospace(true)
            .wrap_mode(gtk::WrapMode::WordChar)
            .build();
        let log_scroll = gtk::ScrolledWindow::builder()
            .min_content_height(160)
            .max_content_height(220)
            .child(&log_view)
            .css_classes(["card"])
            .build();
        log_frame.append(&log_scroll);
        log_revealer.set_child(Some(&log_frame));
        main_vbox.append(&log_revealer);

        content_toolbar.set_content(Some(&main_vbox));
        let content_page = adw::NavigationPage::builder()
            .title("Tunnels")
            .child(&content_toolbar)
            .build();
        split_view.set_content(Some(&content_page));

        toast_overlay.set_child(Some(&split_view));
        window.set_content(Some(&toast_overlay));

        let state = Rc::new(Self {
            app: app.clone(),
            window,
            toast_overlay,
            banner,
            stats_label,
            host_listbox,
            tunnel_listbox,
            log_revealer,
            log_buffer,
            cmd_tx,
            endpoint,
            daemon_info: RefCell::new("Connecting…".to_string()),
            daemon_connected: Cell::new(false),
            tray_available: Cell::new(false),
            force_quit: Cell::new(false),
            hosts: RefCell::new(Vec::new()),
            tunnels: RefCell::new(Vec::new()),
            logs: RefCell::new(VecDeque::with_capacity(256)),
            active_filter: RefCell::new(NavFilter::All),
            active_challenge: Rc::new(RefCell::new(None)),
        });

        // Wire close-request: hide window to tray to keep tunnels alive!
        {
            let st = state.clone();
            state.window.connect_close_request(move |win| {
                if st.force_quit.get() {
                    glib::Propagation::Proceed
                } else {
                    win.set_visible(false);
                    glib::Propagation::Stop
                }
            });
        }

        // Wire sidebar filter selection
        {
            let st = state.clone();
            let host_lb = state.host_listbox.clone();
            filter_list.connect_row_selected(move |_, row| {
                let Some(row) = row else { return };
                host_lb.unselect_all();
                let filter = match row.index() {
                    1 => NavFilter::Mode("L-R"),
                    2 => NavFilter::Mode("R-L"),
                    3 => NavFilter::Mode("-D"),
                    4 => NavFilter::Mode("-R"),
                    _ => NavFilter::All,
                };
                *st.active_filter.borrow_mut() = filter;
                st.rebuild_tunnel_list();
            });
        }

        // Wire host selection filter
        {
            let st = state.clone();
            let fl = filter_list.clone();
            state.host_listbox.connect_row_selected(move |_, row| {
                let Some(row) = row else { return };
                let idx = row.index() as usize;
                let host_id = st.hosts.borrow().get(idx).map(|h| h.id.clone());
                if let Some(hid) = host_id {
                    fl.unselect_all();
                    *st.active_filter.borrow_mut() = NavFilter::Host(hid);
                    st.rebuild_tunnel_list();
                }
            });
        }

        // Wire HeaderBar actions
        {
            let st = state.clone();
            add_host_btn.connect_clicked(move |_| {
                open_host_dialog(
                    &st.window,
                    None,
                    st.hosts.borrow().clone(),
                    st.cmd_tx.clone(),
                );
            });
        }
        {
            let st = state.clone();
            add_tunnel_btn.connect_clicked(move |_| {
                let hosts = st.hosts.borrow().clone();
                if hosts.is_empty() {
                    st.show_toast("Please add an SSH host first.");
                    open_host_dialog(&st.window, None, hosts, st.cmd_tx.clone());
                } else {
                    open_tunnel_dialog(&st.window, None, hosts, st.cmd_tx.clone());
                }
            });
        }
        {
            let st = state.clone();
            import_btn.connect_clicked(move |_| {
                let _ = st.cmd_tx.send(UiCommand::PreviewSshConfig(None));
            });
        }
        {
            let rev = state.log_revealer.clone();
            logs_toggle_btn.connect_toggled(move |btn| {
                rev.set_reveal_child(btn.is_active());
            });
        }
        {
            let st = state.clone();
            clear_logs_btn.connect_clicked(move |_| {
                st.logs.borrow_mut().clear();
                st.log_buffer.set_text("");
            });
        }
        {
            theme_btn.connect_clicked(|_| {
                let sm = adw::StyleManager::default();
                if sm.is_dark() {
                    sm.set_color_scheme(adw::ColorScheme::ForceLight);
                } else {
                    sm.set_color_scheme(adw::ColorScheme::ForceDark);
                }
            });
        }
        {
            let st = state.clone();
            prefs_btn.connect_clicked(move |_| {
                open_preferences_dialog(
                    &st.window,
                    &st.endpoint,
                    &st.daemon_info.borrow(),
                    st.cmd_tx.clone(),
                );
            });
        }
        {
            let st = state.clone();
            state.banner.connect_button_clicked(move |_| {
                let _ = st.cmd_tx.send(UiCommand::Refresh);
            });
        }

        state.rebuild_tunnel_list();
        state
    }

    pub fn show_toast(&self, msg: &str) {
        let toast = adw::Toast::builder().title(msg).timeout(3).build();
        self.toast_overlay.add_toast(toast);
    }

    pub fn send_desktop_notification(&self, id: &str, title: &str, body: &str) {
        let notif = gtk::gio::Notification::new(title);
        notif.set_body(Some(body));
        self.app.send_notification(Some(id), &notif);
    }

    pub fn apply_update(self: &Rc<Self>, upd: UiUpdate) {
        match upd {
            UiUpdate::DaemonConnected {
                endpoint,
                version,
                pid,
            } => {
                self.daemon_connected.set(true);
                self.banner.set_revealed(false);
                *self.daemon_info.borrow_mut() =
                    format!("Connected (v{version}, PID {pid}) on {endpoint}");
            }
            UiUpdate::DaemonDisconnected { endpoint, error } => {
                self.daemon_connected.set(false);
                self.banner.set_title(&format!(
                    "Disconnected from {endpoint} ({error}) — retrying…"
                ));
                self.banner.set_revealed(true);
                *self.daemon_info.borrow_mut() = format!("Disconnected: {error}");
            }
            UiUpdate::TrayReady { available } => {
                self.tray_available.set(available);
            }
            UiUpdate::Snapshot { hosts, tunnels } => {
                *self.hosts.borrow_mut() = hosts;
                *self.tunnels.borrow_mut() = tunnels;
                self.rebuild_host_list();
                self.rebuild_tunnel_list();
                self.update_stats_bar();
            }
            UiUpdate::InitialLogs(entries) => {
                let mut buf = self.logs.borrow_mut();
                buf.clear();
                for e in entries {
                    buf.push_back(e);
                }
                drop(buf);
                self.refresh_log_view();
            }
            UiUpdate::IpcEvent(ev) => match ev {
                IpcEvent::TunnelStateChanged {
                    tunnel_id, state, ..
                } => {
                    if let TunnelState::Error { ref reason } = state {
                        self.send_desktop_notification(
                            &format!("tunnel-err-{tunnel_id}"),
                            &format!("Tunnel '{tunnel_id}' Error"),
                            reason,
                        );
                    }
                    {
                        let mut tunnels = self.tunnels.borrow_mut();
                        if let Some(t) = tunnels.iter_mut().find(|t| t.config.id == tunnel_id) {
                            t.state = state;
                        }
                    }
                    self.rebuild_tunnel_list();
                    self.update_stats_bar();
                }
                IpcEvent::MetricsSnapshot {
                    tunnel_id, metrics, ..
                } => {
                    {
                        let mut tunnels = self.tunnels.borrow_mut();
                        if let Some(t) = tunnels.iter_mut().find(|t| t.config.id == tunnel_id) {
                            t.metrics = metrics;
                        }
                    }
                    self.rebuild_tunnel_list();
                    self.update_stats_bar();
                }
                IpcEvent::Log(entry) => {
                    {
                        let mut logs = self.logs.borrow_mut();
                        if logs.len() >= 300 {
                            logs.pop_front();
                        }
                        logs.push_back(entry);
                    }
                    self.refresh_log_view();
                }
                IpcEvent::AuthHostKeyVerify(_) => {
                    // Handled via UiUpdate::HostKeyChallenge
                }
                IpcEvent::AuthChallengeResolved {
                    challenge_id,
                    decision,
                } => {
                    let mut slot = self.active_challenge.borrow_mut();
                    if let Some((cur_id, dlg)) = slot.as_ref()
                        && cur_id == &challenge_id
                    {
                        dlg.force_close();
                        *slot = None;
                        self.show_toast(&format!(
                            "Host key challenge resolved ({decision:?})"
                        ));
                    }
                }
            },
            UiUpdate::HostKeyChallenge(ch) => {
                self.window.set_visible(true);
                self.window.present();
                self.send_desktop_notification(
                    "tofu-verify",
                    "SSH Host Key Verification Required",
                    &format!("{}:{} ({})", ch.hostname, ch.port, ch.fingerprint_sha256),
                );
                open_tofu_dialog(
                    &self.window,
                    ch,
                    self.cmd_tx.clone(),
                    self.active_challenge.clone(),
                );
            }
            UiUpdate::HostTestFinished(res) => {
                let msg = if res.reachable {
                    format!("Host '{}': OK ({}ms)", res.host_id, res.latency_ms)
                } else {
                    format!("Host '{}' failed: {}", res.host_id, res.message)
                };
                self.show_toast(&msg);
            }
            UiUpdate::PortProbeResult(res) => {
                let msg = if res.available {
                    format!("Port {}:{} is available", res.bind_addr, res.port)
                } else {
                    format!("Warning: {}:{} is already in use!", res.bind_addr, res.port)
                };
                self.show_toast(&msg);
            }
            UiUpdate::SshConfigPreview(Ok(preview)) => {
                open_import_dialog(&self.window, None, preview, self.cmd_tx.clone());
            }
            UiUpdate::SshConfigPreview(Err(err)) => {
                self.show_toast(&format!("Could not read ~/.ssh/config: {err}"));
            }
            UiUpdate::SshConfigImported(Ok(res)) => {
                self.show_toast(&format!(
                    "Imported {} host(s), {} tunnel(s), skipped {}",
                    res.imported_hosts.len(),
                    res.imported_tunnels.len(),
                    res.skipped.len()
                ));
            }
            UiUpdate::SshConfigImported(Err(err)) => {
                self.show_toast(&format!("Import failed: {err}"));
            }
            UiUpdate::Toast(msg) | UiUpdate::ErrorToast(msg) => {
                self.show_toast(&msg);
            }
            UiUpdate::ShowMainWindow => {
                self.window.set_visible(true);
                self.window.present();
            }
            UiUpdate::ForceQuitApp => {
                self.force_quit.set(true);
                self.window.close();
                self.app.quit();
            }
        }
    }

    fn update_stats_bar(&self) {
        let tunnels = self.tunnels.borrow();
        let (active, reconn, err, tx_rate, rx_rate) = aggregate_stats(&tunnels);
        self.stats_label.set_text(&format!(
            "Active: {}/{}  ·  Reconnecting: {}  ·  Errors: {}  ·  ↑ {}/s  ↓ {}/s",
            active,
            tunnels.len(),
            reconn,
            err,
            format_bytes(tx_rate),
            format_bytes(rx_rate),
        ));
    }

    fn rebuild_host_list(self: &Rc<Self>) {
        while let Some(child) = self.host_listbox.first_child() {
            self.host_listbox.remove(&child);
        }
        let hosts = self.hosts.borrow().clone();
        for host in hosts {
            let row_box = gtk::Box::builder()
                .orientation(gtk::Orientation::Horizontal)
                .spacing(6)
                .margin_top(4)
                .margin_bottom(4)
                .margin_start(6)
                .margin_end(4)
                .build();

            let text_box = gtk::Box::builder()
                .orientation(gtk::Orientation::Vertical)
                .hexpand(true)
                .build();
            let title = gtk::Label::builder()
                .label(&host.id)
                .xalign(0.0)
                .css_classes(["heading"])
                .build();
            let sub = if let Some(pj) = &host.proxy_jump {
                format!("{}@{}:{} via {}", host.username, host.hostname, host.port, pj)
            } else {
                format!("{}@{}:{}", host.username, host.hostname, host.port)
            };
            let subtitle = gtk::Label::builder()
                .label(&sub)
                .xalign(0.0)
                .ellipsize(gtk::pango::EllipsizeMode::End)
                .css_classes(["caption", "dim-label"])
                .build();
            text_box.append(&title);
            text_box.append(&subtitle);
            row_box.append(&text_box);

            let test_btn = gtk::Button::builder()
                .icon_name("network-transmit-receive-symbolic")
                .tooltip_text("Test SSH Connection")
                .css_classes(["flat"])
                .valign(gtk::Align::Center)
                .build();
            {
                let tx = self.cmd_tx.clone();
                let hid = host.id.clone();
                test_btn.connect_clicked(move |_| {
                    let _ = tx.send(UiCommand::TestHost(hid.clone()));
                });
            }

            let edit_btn = gtk::Button::builder()
                .icon_name("document-edit-symbolic")
                .tooltip_text("Edit Host")
                .css_classes(["flat"])
                .valign(gtk::Align::Center)
                .build();
            {
                let st = self.clone();
                let h_clone = host.clone();
                edit_btn.connect_clicked(move |_| {
                    open_host_dialog(
                        &st.window,
                        Some(h_clone.clone()),
                        st.hosts.borrow().clone(),
                        st.cmd_tx.clone(),
                    );
                });
            }

            let del_btn = gtk::Button::builder()
                .icon_name("user-trash-symbolic")
                .tooltip_text("Delete Host")
                .css_classes(["flat"])
                .valign(gtk::Align::Center)
                .build();
            {
                let tx = self.cmd_tx.clone();
                let hid = host.id.clone();
                del_btn.connect_clicked(move |_| {
                    let _ = tx.send(UiCommand::DeleteHost(hid.clone()));
                });
            }

            row_box.append(&test_btn);
            row_box.append(&edit_btn);
            row_box.append(&del_btn);
            self.host_listbox.append(&row_box);
        }
    }

    fn rebuild_tunnel_list(self: &Rc<Self>) {
        while let Some(child) = self.tunnel_listbox.first_child() {
            self.tunnel_listbox.remove(&child);
        }

        let filter = self.active_filter.borrow().clone();
        let tunnels: Vec<TunnelStatus> = self
            .tunnels
            .borrow()
            .iter()
            .filter(|t| match &filter {
                NavFilter::All => true,
                NavFilter::Mode(m) => t.config.mode.short_label() == *m,
                NavFilter::Host(h) => &t.config.host_id == h,
            })
            .cloned()
            .collect();

        if tunnels.is_empty() {
            let empty = adw::StatusPage::builder()
                .title("No Tunnels")
                .description("Click 'New Tunnel' or import your ~/.ssh/config to get started.")
                .icon_name("network-vpn-symbolic")
                .build();
            self.tunnel_listbox.append(&empty);
            return;
        }

        for t in tunnels {
            let row = gtk::Box::builder()
                .orientation(gtk::Orientation::Horizontal)
                .spacing(12)
                .margin_top(10)
                .margin_bottom(10)
                .margin_start(14)
                .margin_end(14)
                .build();

            // Mode badge pill
            let mode_pill = gtk::Label::builder()
                .label(t.config.mode.short_label())
                .valign(gtk::Align::Center)
                .width_chars(4)
                .css_classes(["pill-badge", mode_badge_css(&t.config.mode)])
                .build();
            row.append(&mode_pill);

            // Center details column
            let info_col = gtk::Box::builder()
                .orientation(gtk::Orientation::Vertical)
                .spacing(3)
                .hexpand(true)
                .build();

            let top_line = gtk::Box::builder()
                .orientation(gtk::Orientation::Horizontal)
                .spacing(8)
                .build();
            top_line.append(
                &gtk::Label::builder()
                    .label(&t.config.id)
                    .css_classes(["heading"])
                    .build(),
            );
            top_line.append(
                &gtk::Label::builder()
                    .label(format!("@ {}", t.config.host_id))
                    .css_classes(["dim-label", "caption"])
                    .build(),
            );
            let (state_text, state_css) = format_state_badge(&t.state);
            top_line.append(
                &gtk::Label::builder()
                    .label(&state_text)
                    .css_classes(["pill-badge", state_css])
                    .build(),
            );
            info_col.append(&top_line);

            let flow_label = gtk::Label::builder()
                .label(format_direction_flow(&t.config.mode))
                .xalign(0.0)
                .css_classes(["monospace"])
                .build();
            info_col.append(&flow_label);

            let mut metrics_text = format!(
                "↑ {}/s  ↓ {}/s  ·  Total: {} / {}  ·  Active conns: {}  ·  Reconnects: {}",
                format_bytes(t.metrics.tx_bytes_per_sec),
                format_bytes(t.metrics.rx_bytes_per_sec),
                format_bytes(t.metrics.bytes_tx),
                format_bytes(t.metrics.bytes_rx),
                t.metrics.active_connections,
                t.metrics.reconnect_count,
            );
            if let TunnelState::Error { ref reason } = t.state {
                metrics_text.push_str(&format!("  ·  Error: {reason}"));
            } else if let TunnelState::Reconnecting { ref last_error, .. } = t.state {
                metrics_text.push_str(&format!("  ·  Last error: {last_error}"));
            }
            info_col.append(
                &gtk::Label::builder()
                    .label(&metrics_text)
                    .xalign(0.0)
                    .ellipsize(gtk::pango::EllipsizeMode::End)
                    .css_classes(["caption", "dim-label"])
                    .build(),
            );

            row.append(&info_col);

            // Right actions
            let is_running = !matches!(t.state, TunnelState::Stopped | TunnelState::Error { .. });
            let toggle_btn = gtk::Button::builder()
                .icon_name(if is_running {
                    "media-playback-stop-symbolic"
                } else {
                    "media-playback-start-symbolic"
                })
                .tooltip_text(if is_running {
                    "Stop Tunnel"
                } else {
                    "Start Tunnel"
                })
                .valign(gtk::Align::Center)
                .build();
            if !is_running {
                toggle_btn.add_css_class("suggested-action");
            }
            {
                let tx = self.cmd_tx.clone();
                let tid = t.config.id.clone();
                toggle_btn.connect_clicked(move |_| {
                    let cmd = if is_running {
                        UiCommand::StopTunnel(tid.clone())
                    } else {
                        UiCommand::StartTunnel(tid.clone())
                    };
                    let _ = tx.send(cmd);
                });
            }

            let restart_btn = gtk::Button::builder()
                .icon_name("view-refresh-symbolic")
                .tooltip_text("Restart / Force Reconnect")
                .css_classes(["flat"])
                .valign(gtk::Align::Center)
                .build();
            {
                let tx = self.cmd_tx.clone();
                let tid = t.config.id.clone();
                restart_btn.connect_clicked(move |_| {
                    let _ = tx.send(UiCommand::RestartTunnel(tid.clone()));
                });
            }

            let edit_btn = gtk::Button::builder()
                .icon_name("document-edit-symbolic")
                .tooltip_text("Edit Tunnel")
                .css_classes(["flat"])
                .valign(gtk::Align::Center)
                .build();
            {
                let st = self.clone();
                let cfg = t.config.clone();
                edit_btn.connect_clicked(move |_| {
                    open_tunnel_dialog(
                        &st.window,
                        Some(cfg.clone()),
                        st.hosts.borrow().clone(),
                        st.cmd_tx.clone(),
                    );
                });
            }

            let del_btn = gtk::Button::builder()
                .icon_name("user-trash-symbolic")
                .tooltip_text("Delete Tunnel")
                .css_classes(["flat"])
                .valign(gtk::Align::Center)
                .build();
            {
                let tx = self.cmd_tx.clone();
                let tid = t.config.id.clone();
                del_btn.connect_clicked(move |_| {
                    let _ = tx.send(UiCommand::DeleteTunnel(tid.clone()));
                });
            }

            row.append(&toggle_btn);
            row.append(&restart_btn);
            row.append(&edit_btn);
            row.append(&del_btn);
            self.tunnel_listbox.append(&row);
        }
    }

    fn refresh_log_view(&self) {
        let logs = self.logs.borrow();
        let mut text = String::new();
        for e in logs.iter() {
            let scope = e
                .tunnel_id
                .as_deref()
                .or(e.host_id.as_deref())
                .unwrap_or("daemon");
            text.push_str(&format!(
                "{} [{:?}] ({scope}) {}\n",
                e.timestamp.format("%H:%M:%S"),
                e.level,
                e.message
            ));
        }
        self.log_buffer.set_text(&text);
    }
}
