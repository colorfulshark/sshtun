use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols::border;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, List, ListItem, Paragraph, Row, Table, Wrap};
use sshtun_core::{LogLevel, TunnelState};

use crate::state::{
    ActiveModal, AppState, FocusPane, HostFormState, TunnelFormState, format_bytes,
    format_endpoints,
};

const ASCII_BORDER: border::Set = border::Set {
    top_left: "+",
    top_right: "+",
    bottom_left: "+",
    bottom_right: "+",
    vertical_left: "|",
    vertical_right: "|",
    horizontal_top: "-",
    horizontal_bottom: "-",
};

fn make_block<'a>(title: impl Into<String>, focused: bool, app: &AppState) -> Block<'a> {
    let border_style = if app.no_color {
        if focused {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        }
    } else if focused {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };

    let b = Block::default()
        .borders(Borders::ALL)
        .title(title.into())
        .border_style(border_style);
    if app.ascii_only {
        b.border_set(ASCII_BORDER)
    } else {
        b
    }
}

fn color_or_plain(color: Color, no_color: bool) -> Style {
    if no_color {
        Style::default()
    } else {
        Style::default().fg(color)
    }
}

/// Render the full SSHTun TUI dashboard into a `ratatui::Frame`.
pub fn render(frame: &mut Frame, app: &AppState) {
    let area = frame.area();
    let log_height = if app.show_logs { 9 } else { 0 };
    let v_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),          // Top status bar
            Constraint::Min(8),             // Main workspace
            Constraint::Length(3),          // Selected detail / search / banner bar
            Constraint::Length(log_height), // Collapsible log drawer
            Constraint::Length(1),          // Keybind footer
        ])
        .split(area);

    render_header(frame, v_chunks[0], app);
    render_workspace(frame, v_chunks[1], app);
    render_detail_bar(frame, v_chunks[2], app);
    if app.show_logs && v_chunks[3].height > 0 {
        render_logs(frame, v_chunks[3], app);
    }
    render_footer(frame, v_chunks[4], app);

    match &app.modal {
        ActiveModal::None => {}
        ActiveModal::Help => render_help_modal(frame, area, app),
        ActiveModal::AddChoice { selected } => render_add_choice_modal(frame, area, *selected, app),
        ActiveModal::ConfirmDelete { tunnel_id } => {
            render_delete_modal(frame, area, tunnel_id, app)
        }
        ActiveModal::ConfirmDeleteHost { host_id } => {
            render_delete_host_modal(frame, area, host_id, app)
        }
        ActiveModal::HostForm(form) => render_host_form_modal(frame, area, form, app),
        ActiveModal::TunnelForm(form) => render_form_modal(frame, area, form, app),
        ActiveModal::HostKeyChallenge(ch) => render_challenge_modal(frame, area, ch, app),
    }
}

fn render_header(frame: &mut Frame, area: Rect, app: &AppState) {
    let (active, reconnecting, errored, tx_rate, rx_rate) = app.counts();
    let total = app.tunnels.len();
    let arrow_up = if app.ascii_only { "TX:" } else { "↑" };
    let arrow_dn = if app.ascii_only { "RX:" } else { "↓" };

    let line = Line::from(vec![
        Span::styled(
            " SSHTun ",
            Style::default().add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!("| IPC: {} | ", app.endpoint)),
        Span::styled(
            format!("Active: {active}/{total}"),
            color_or_plain(Color::Green, app.no_color),
        ),
        Span::raw(" | "),
        Span::styled(
            format!("Reconn: {reconnecting}"),
            color_or_plain(Color::Yellow, app.no_color),
        ),
        Span::raw(" | "),
        Span::styled(
            format!("Err: {errored}"),
            color_or_plain(Color::Red, app.no_color),
        ),
        Span::raw(format!(
            " | {arrow_up}{}/s {arrow_dn}{}/s",
            format_bytes(tx_rate),
            format_bytes(rx_rate)
        )),
    ]);

    let p = Paragraph::new(line).block(make_block("Dashboard", false, app));
    frame.render_widget(p, area);
}

fn render_workspace(frame: &mut Frame, area: Rect, app: &AppState) {
    // Auto-collapse sidebar on narrow terminals (< 96 cols).
    if area.width >= 96 {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(22), Constraint::Min(60)])
            .split(area);
        render_sidebar(frame, cols[0], app);
        render_tunnel_table(frame, cols[1], app);
    } else {
        render_tunnel_table(frame, area, app);
    }
}

fn render_sidebar(frame: &mut Frame, area: Rect, app: &AppState) {
    let items: Vec<ListItem> = app
        .sidebar_items
        .iter()
        .enumerate()
        .map(|(idx, item)| {
            let prefix = if idx == app.sidebar_idx { "> " } else { "  " };
            let style = if idx == app.sidebar_idx {
                if app.no_color {
                    Style::default().add_modifier(Modifier::REVERSED)
                } else {
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD)
                }
            } else {
                Style::default()
            };
            ListItem::new(format!("{prefix}{}", item.label())).style(style)
        })
        .collect();

    let list = List::new(items).block(make_block(
        "Groups [Tab]",
        app.focus == FocusPane::Sidebar,
        app,
    ));
    frame.render_widget(list, area);
}

fn render_tunnel_table(frame: &mut Frame, area: Rect, app: &AppState) {
    let filtered = app.filtered_tunnels();
    let header_cells = ["ID", "Mode", "Host", "Endpoints", "State", "Rate", "Traffic", "Conn"]
        .into_iter()
        .map(|h| Cell::from(h).style(Style::default().add_modifier(Modifier::BOLD)));
    let header = Row::new(header_cells).height(1);

    let rows: Vec<Row> = filtered
        .iter()
        .enumerate()
        .map(|(idx, t)| {
            let (state_text, state_style) = match &t.state {
                TunnelState::Active { bound_port, .. } => (
                    match bound_port {
                        Some(p) => format!("Active(:{p})"),
                        None => "Active".into(),
                    },
                    color_or_plain(Color::Green, app.no_color),
                ),
                TunnelState::Connecting => (
                    "Connecting".into(),
                    color_or_plain(Color::Cyan, app.no_color),
                ),
                TunnelState::Reconnecting { attempt, .. } => (
                    format!("Reconn(#{attempt})"),
                    color_or_plain(Color::Yellow, app.no_color),
                ),
                TunnelState::Error { .. } => (
                    "Error".into(),
                    color_or_plain(Color::Red, app.no_color),
                ),
                TunnelState::Stopped => (
                    "Stopped".into(),
                    color_or_plain(Color::DarkGray, app.no_color),
                ),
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
            let conn = format!("{}/r{}", t.metrics.active_connections, t.metrics.reconnect_count);

            let row_style = if idx == app.selected_idx {
                if app.no_color {
                    Style::default().add_modifier(Modifier::REVERSED)
                } else {
                    Style::default()
                        .bg(Color::DarkGray)
                        .add_modifier(Modifier::BOLD)
                }
            } else {
                Style::default()
            };

            Row::new(vec![
                Cell::from(t.config.id.clone()),
                Cell::from(t.config.mode.short_label()),
                Cell::from(t.config.host_id.clone()),
                Cell::from(format_endpoints(&t.config.mode)),
                Cell::from(state_text).style(state_style),
                Cell::from(rate),
                Cell::from(traffic),
                Cell::from(conn),
            ])
            .style(row_style)
        })
        .collect();

    let widths = [
        Constraint::Min(12),
        Constraint::Length(5),
        Constraint::Length(10),
        Constraint::Min(16),
        Constraint::Length(14),
        Constraint::Length(11),
        Constraint::Length(11),
        Constraint::Length(6),
    ];

    let title = if app.filter_query.is_empty() {
        format!("Tunnels ({})", filtered.len())
    } else {
        format!("Tunnels ({}) [filter: '{}']", filtered.len(), app.filter_query)
    };

    let table = Table::new(rows, widths)
        .header(header)
        .block(make_block(title, app.focus == FocusPane::Tunnels, app));
    frame.render_widget(table, area);
}

fn render_detail_bar(frame: &mut Frame, area: Rect, app: &AppState) {
    let text = if app.searching {
        format!("Filter: {}_", app.filter_query)
    } else if let Some(msg) = &app.status_banner {
        msg.clone()
    } else if let Some(t) = app.selected_tunnel() {
        let extra = match &t.state {
            TunnelState::Error { reason } => format!(" | Error: {reason}"),
            TunnelState::Reconnecting {
                attempt,
                last_error,
                ..
            } => format!(" | Retry #{attempt}: {last_error}"),
            _ => String::new(),
        };
        format!(
            "[{}] {} via {} | {}{}",
            t.config.mode.short_label(),
            t.config.id,
            t.config.host_id,
            format_endpoints(&t.config.mode),
            extra
        )
    } else {
        "No tunnels configured. Press 'a' to add a tunnel or use `sshtun tunnel add`.".to_string()
    };

    let title = if app.searching { "Search [/]" } else { "Status" };
    let p = Paragraph::new(text).block(make_block(title, app.searching, app));
    frame.render_widget(p, area);
}

fn render_logs(frame: &mut Frame, area: Rect, app: &AppState) {
    let max_lines = area.height.saturating_sub(2) as usize;
    let start = app.logs.len().saturating_sub(max_lines);
    let lines: Vec<Line> = app
        .logs
        .iter()
        .skip(start)
        .map(|entry| {
            let level_style = match entry.level {
                LogLevel::Error => color_or_plain(Color::Red, app.no_color),
                LogLevel::Warn => color_or_plain(Color::Yellow, app.no_color),
                LogLevel::Info => color_or_plain(Color::Green, app.no_color),
                LogLevel::Debug => color_or_plain(Color::DarkGray, app.no_color),
            };
            let ts = entry.timestamp.format("%H:%M:%S");
            let scope = entry
                .tunnel_id
                .as_deref()
                .or(entry.host_id.as_deref())
                .unwrap_or("daemon");
            Line::from(vec![
                Span::raw(format!("{ts} ")),
                Span::styled(format!("[{:?}] ", entry.level), level_style),
                Span::raw(format!("({scope}) {}", entry.message)),
            ])
        })
        .collect();

    let p = Paragraph::new(lines)
        .wrap(Wrap { trim: true })
        .block(make_block("Live Logs [L]", false, app));
    frame.render_widget(p, area);
}

fn render_footer(frame: &mut Frame, area: Rect, app: &AppState) {
    let bar = " [j/k] Nav  [Space/Enter] Start/Stop  [a/e/d] Add/Edit/Del  [r] Reconnect  [t] Test Host  [/] Filter  [L] Logs  [?] Help  [q] Quit ";
    let style = if app.no_color {
        Style::default().add_modifier(Modifier::REVERSED)
    } else {
        Style::default().fg(Color::Black).bg(Color::Cyan)
    };
    frame.render_widget(Paragraph::new(bar).style(style), area);
}

fn centered_rect(percent_x: u16, height: u16, area: Rect) -> Rect {
    let popup_w = (area.width.saturating_mul(percent_x) / 100)
        .max(40)
        .min(area.width);
    let popup_h = height.min(area.height);
    let x = area.x + area.width.saturating_sub(popup_w) / 2;
    let y = area.y + area.height.saturating_sub(popup_h) / 2;
    Rect::new(x, y, popup_w, popup_h)
}

fn render_help_modal(frame: &mut Frame, area: Rect, app: &AppState) {
    let popup = centered_rect(68, 17, area);
    frame.render_widget(Clear, popup);
    let text = vec![
        Line::from("SSHTun TUI Keyboard Shortcuts"),
        Line::from(""),
        Line::from("  j / k or Up / Down : Move selection"),
        Line::from("  Tab                : Switch focus (Groups/Hosts <-> Tunnels)"),
        Line::from("  Space / Enter      : Start or stop selected tunnel"),
        Line::from("  a                  : Add SSH Host or Tunnel (opens chooser)"),
        Line::from("  e / d              : Edit / Delete selected Tunnel (or Host in sidebar)"),
        Line::from("  r                  : Restart / force reconnect tunnel"),
        Line::from("  t                  : Test SSH connectivity of selected Host"),
        Line::from("  /                  : Filter tunnels interactively"),
        Line::from("  L                  : Toggle bottom live log drawer"),
        Line::from("  q / Ctrl-C         : Quit TUI (daemon & tunnels stay running)"),
        Line::from(""),
        Line::from("Press Esc or ? to close."),
    ];
    let p = Paragraph::new(text).block(make_block("Help", true, app));
    frame.render_widget(p, popup);
}

fn render_add_choice_modal(frame: &mut Frame, area: Rect, selected: usize, app: &AppState) {
    let popup = centered_rect(58, 11, area);
    frame.render_widget(Clear, popup);

    let options = [
        (
            "[1] Add SSH Host  (h)",
            "Configure a new SSH server or ProxyJump bastion",
        ),
        (
            "[2] Add Tunnel    (t)",
            "Create a new L-R / R-L / -D / -R forwarding rule",
        ),
    ];

    let mut lines = vec![Line::from("What would you like to add?"), Line::from("")];
    for (idx, (title, desc)) in options.iter().enumerate() {
        let active = idx == selected;
        let prefix = if active { "> " } else { "  " };
        let style = if active {
            if app.no_color {
                Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
            } else {
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            }
        } else {
            Style::default()
        };
        lines.push(Line::styled(format!("{prefix}{title}"), style));
        lines.push(Line::from(format!("    {desc}")));
    }
    lines.push(Line::from(""));
    if app.hosts.is_empty() {
        lines.push(Line::styled(
            "Tip: No SSH hosts yet — add a host before creating tunnels.",
            color_or_plain(Color::Yellow, app.no_color),
        ));
    } else {
        lines.push(Line::from(
            "Up/Down: Choose | Enter: Confirm | h/t: Quick pick | Esc: Cancel",
        ));
    }

    let p = Paragraph::new(lines).block(make_block("Add Resource [a]", true, app));
    frame.render_widget(p, popup);
}

fn render_delete_host_modal(frame: &mut Frame, area: Rect, host_id: &str, app: &AppState) {
    let popup = centered_rect(58, 7, area);
    frame.render_widget(Clear, popup);
    let text = vec![
        Line::from(format!("Delete SSH host '{host_id}'?")),
        Line::from("Any tunnels using this host will also be stopped and removed."),
        Line::from(""),
        Line::from("Press [y] to confirm, or [n / Esc] to cancel."),
    ];
    let p = Paragraph::new(text).block(make_block("Confirm Delete Host", true, app));
    frame.render_widget(p, popup);
}

fn render_host_form_modal(frame: &mut Frame, area: Rect, form: &HostFormState, app: &AppState) {
    let popup = centered_rect(74, 17, area);
    frame.render_widget(Clear, popup);

    let masked_pass = "*".repeat(form.password.chars().count());
    let masked_passphrase = "*".repeat(form.passphrase.chars().count());

    let (cred_label, cred_val) = match form.auth_idx {
        0 => ("Private Key Path", form.key_path.as_str()),
        1 => ("SSH_AUTH_SOCK (opt)", form.agent_socket.as_str()),
        _ => ("SSH Password", masked_pass.as_str()),
    };
    let (extra_label, extra_val) = if form.auth_idx == 0 {
        ("Key Passphrase (opt)", masked_passphrase.as_str())
    } else {
        ("Key Passphrase (opt)", "(not applicable)")
    };

    let fields = [
        ("Host ID", form.id.as_str()),
        ("Hostname / IP", form.hostname.as_str()),
        ("SSH Port", form.port.as_str()),
        ("Username", form.username.as_str()),
        ("Auth Method (<-/->)", form.auth_label()),
        (cred_label, cred_val),
        (extra_label, extra_val),
        ("ProxyJump (<-/->)", form.jump_label()),
        ("HostKeyPolicy (<-/->)", form.policy_label()),
    ];

    let mut lines: Vec<Line> = fields
        .iter()
        .enumerate()
        .map(|(idx, (label, val))| {
            let active = idx == form.field_idx;
            let cursor = if active { "_" } else { "" };
            let prefix = if active { "> " } else { "  " };
            let style = if active {
                if app.no_color {
                    Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
                } else {
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD)
                }
            } else {
                Style::default()
            };
            Line::styled(format!("{prefix}{label:<22}: {val}{cursor}"), style)
        })
        .collect();

    lines.push(Line::from(""));
    if let Some(err) = &form.error {
        lines.push(Line::styled(
            format!("Error: {err}"),
            color_or_plain(Color::Red, app.no_color),
        ));
    } else {
        lines.push(Line::from(
            "Tab/Up/Down: Move | Left/Right: Cycle | Enter: Save | Esc: Cancel",
        ));
    }

    let title = if form.is_edit {
        "Edit SSH Host"
    } else {
        "Add SSH Host"
    };
    let p = Paragraph::new(lines).block(make_block(title, true, app));
    frame.render_widget(p, popup);
}

fn render_delete_modal(frame: &mut Frame, area: Rect, tunnel_id: &str, app: &AppState) {
    let popup = centered_rect(55, 7, area);
    frame.render_widget(Clear, popup);
    let text = vec![
        Line::from(format!("Delete tunnel '{tunnel_id}'?")),
        Line::from("If running, it will be stopped immediately."),
        Line::from(""),
        Line::from("Press [y] to confirm, or [n / Esc] to cancel."),
    ];
    let p = Paragraph::new(text).block(make_block("Confirm Delete", true, app));
    frame.render_widget(p, popup);
}

fn render_form_modal(frame: &mut Frame, area: Rect, form: &TunnelFormState, app: &AppState) {
    let popup = centered_rect(72, 17, area);
    frame.render_widget(Clear, popup);

    let host_name = app
        .hosts
        .get(form.host_idx)
        .map(|h| format!("{} ({}@{}:{})", h.id, h.username, h.hostname, h.port))
        .unwrap_or_else(|| "<no hosts configured>".to_string());

    let fields = [
        ("Tunnel ID", form.id.as_str()),
        ("SSH Host (<-/->)", host_name.as_str()),
        ("Mode (<-/->)", form.mode_label()),
        ("Bind Address", form.bind_addr.as_str()),
        ("Listen Port", form.listen_port.as_str()),
        ("Target Host (L-R/R-L)", form.target_host.as_str()),
        ("Target Port (L-R/R-L)", form.target_port.as_str()),
        ("Allow CIDRs (-R)", form.allow_cidrs.as_str()),
        (
            "Auto Start (Space)",
            if form.auto_start { "true" } else { "false" },
        ),
    ];

    let mut lines: Vec<Line> = fields
        .iter()
        .enumerate()
        .map(|(idx, (label, val))| {
            let active = idx == form.field_idx;
            let cursor = if active { "_" } else { "" };
            let prefix = if active { "> " } else { "  " };
            let style = if active {
                if app.no_color {
                    Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
                } else {
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD)
                }
            } else {
                Style::default()
            };
            Line::styled(format!("{prefix}{label:<22}: {val}{cursor}"), style)
        })
        .collect();

    lines.push(Line::from(""));
    if let Some(err) = &form.error {
        lines.push(Line::styled(
            format!("Error: {err}"),
            color_or_plain(Color::Red, app.no_color),
        ));
    } else {
        lines.push(Line::from(
            "Tab/Up/Down: Move | Left/Right: Cycle | Enter: Save | Esc: Cancel",
        ));
    }

    let title = if form.is_edit {
        "Edit Tunnel"
    } else {
        "Add Tunnel"
    };
    let p = Paragraph::new(lines).block(make_block(title, true, app));
    frame.render_widget(p, popup);
}

fn render_challenge_modal(
    frame: &mut Frame,
    area: Rect,
    ch: &sshtun_core::HostKeyChallenge,
    app: &AppState,
) {
    let popup = centered_rect(76, 12, area);
    frame.render_widget(Clear, popup);
    let lines = vec![
        Line::styled(
            "Unknown SSH Host Key — TOFU Confirmation Required",
            Style::default().add_modifier(Modifier::BOLD),
        ),
        Line::from(""),
        Line::from(format!("Host        : {} ({}:{})", ch.host_id, ch.hostname, ch.port)),
        Line::from(format!("Algorithm   : {}", ch.algorithm)),
        Line::from(format!("Fingerprint : {}", ch.fingerprint_sha256)),
        Line::from(""),
        Line::from("[a] Accept & Save to known_hosts   [o] Accept Once   [r / Esc] Reject"),
    ];
    let p = Paragraph::new(lines)
        .wrap(Wrap { trim: true })
        .block(make_block("Host Key Verification", true, app));
    frame.render_widget(p, popup);
}
