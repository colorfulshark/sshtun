//! `sshtun-tui` — Full-screen `ratatui` console communicating with `sshtun daemon` via local IPC.

pub mod state;
pub mod terminal;
pub mod ui;

use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyModifiers};
use sshtun_core::{HostKeyDecision, TunnelState};
use sshtun_ipc::{IpcClient, SubscribeEventsParams};

use crate::state::{ActiveModal, AppState, FocusPane, TunnelFormState};
use crate::terminal::{TerminalGuard, install_panic_hook, is_ascii_only, is_no_color};

/// Launch the interactive full-screen TUI connected to `endpoint`.
/// Restores terminal raw mode and alternate screen unconditionally on exit, panic, or SIGTERM.
pub async fn run_tui(endpoint: String) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let client = IpcClient::connect(&endpoint).await?;
    let mut ipc_events = client.subscribe_local_events();
    client
        .events_subscribe(SubscribeEventsParams {
            include_metrics: true,
            include_logs: true,
            tunnel_id: None,
        })
        .await?;

    let mut app = AppState::new(endpoint, is_no_color(), is_ascii_only());
    refresh_state(&client, &mut app).await?;
    if let Ok(tail) = client.logs_tail(None, 50).await {
        for entry in tail.logs {
            app.logs.push_back(entry);
        }
    }

    install_panic_hook();

    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    let mut guard = TerminalGuard::enter()?;

    let mut refresh_ticker = tokio::time::interval(Duration::from_secs(5));
    let mut render_ticker = tokio::time::interval(Duration::from_millis(50));

    loop {
        guard.terminal.draw(|f| ui::render(f, &app))?;
        if app.should_quit {
            break;
        }

        // Drain any non-blocking terminal input events.
        while event::poll(Duration::from_millis(0))? {
            if let Event::Key(key) = event::read()? {
                handle_key(&client, &mut app, key).await;
                if app.should_quit {
                    break;
                }
            }
        }
        if app.should_quit {
            break;
        }

        tokio::select! {
            _ = render_ticker.tick() => {}
            _ = refresh_ticker.tick() => {
                let _ = refresh_state(&client, &mut app).await;
            }
            ev = ipc_events.recv() => {
                if let Ok(ev) = ev {
                    app.apply_event(ev);
                }
            }
            _ = tokio::signal::ctrl_c() => {
                app.should_quit = true;
            }
            _ = async {
                #[cfg(unix)]
                {
                    if let Some(s) = sigterm.as_mut() {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }
                #[cfg(not(unix))]
                {
                    std::future::pending::<()>().await;
                }
            } => {
                app.should_quit = true;
            }
        }
    }

    drop(guard);
    Ok(())
}

async fn refresh_state(client: &IpcClient, app: &mut AppState) -> Result<(), sshtun_ipc::IpcError> {
    let hosts = client.host_list().await?.hosts;
    let tunnels = client.tunnel_list().await?.tunnels;
    app.hosts = hosts;
    app.tunnels = tunnels;
    app.rebuild_sidebar();
    app.clamp_selection();
    Ok(())
}

async fn handle_key(client: &IpcClient, app: &mut AppState, key: KeyEvent) {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        app.should_quit = true;
        return;
    }

    // Modal key handling takes precedence.
    match &app.modal {
        ActiveModal::Help => {
            if matches!(key.code, KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q')) {
                app.modal = ActiveModal::None;
            }
            return;
        }
        ActiveModal::ConfirmDelete { tunnel_id } => {
            let tid = tunnel_id.clone();
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    match client.tunnel_delete(&tid).await {
                        Ok(_) => {
                            app.status_banner = Some(format!("Deleted tunnel '{tid}'"));
                            let _ = refresh_state(client, app).await;
                        }
                        Err(e) => app.status_banner = Some(format!("Delete failed: {e}")),
                    }
                    app.modal = ActiveModal::None;
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    app.modal = ActiveModal::None;
                }
                _ => {}
            }
            return;
        }
        ActiveModal::HostKeyChallenge(ch) => {
            let cid = ch.challenge_id.clone();
            let decision = match key.code {
                KeyCode::Char('a') | KeyCode::Char('A') => Some(HostKeyDecision::AcceptAndSave),
                KeyCode::Char('o') | KeyCode::Char('O') => Some(HostKeyDecision::AcceptOnce),
                KeyCode::Char('r') | KeyCode::Char('R') | KeyCode::Esc => {
                    Some(HostKeyDecision::Reject)
                }
                _ => None,
            };
            if let Some(d) = decision {
                let _ = client.respond_challenge(cid, d).await;
                app.modal = ActiveModal::None;
            }
            return;
        }
        ActiveModal::TunnelForm(_) => {
            handle_form_key(client, app, key).await;
            return;
        }
        ActiveModal::None => {}
    }

    // Search bar input mode.
    if app.searching {
        match key.code {
            KeyCode::Esc => {
                app.searching = false;
                app.filter_query.clear();
                app.clamp_selection();
            }
            KeyCode::Enter => {
                app.searching = false;
            }
            KeyCode::Backspace => {
                app.filter_query.pop();
                app.clamp_selection();
            }
            KeyCode::Char(c) => {
                app.filter_query.push(c);
                app.clamp_selection();
            }
            _ => {}
        }
        return;
    }

    // Normal dashboard shortcuts.
    app.status_banner = None;
    match key.code {
        KeyCode::Char('q') => app.should_quit = true,
        KeyCode::Char('?') => app.modal = ActiveModal::Help,
        KeyCode::Char('L') | KeyCode::Char('l') => app.show_logs = !app.show_logs,
        KeyCode::Char('/') => app.searching = true,
        KeyCode::Tab => {
            app.focus = match app.focus {
                FocusPane::Sidebar => FocusPane::Tunnels,
                FocusPane::Tunnels => FocusPane::Sidebar,
            };
        }
        KeyCode::Down | KeyCode::Char('j') => match app.focus {
            FocusPane::Sidebar => {
                if !app.sidebar_items.is_empty() {
                    app.sidebar_idx = (app.sidebar_idx + 1) % app.sidebar_items.len();
                    app.clamp_selection();
                }
            }
            FocusPane::Tunnels => {
                let len = app.filtered_tunnels().len();
                if len > 0 {
                    app.selected_idx = (app.selected_idx + 1) % len;
                }
            }
        },
        KeyCode::Up | KeyCode::Char('k') => match app.focus {
            FocusPane::Sidebar => {
                if !app.sidebar_items.is_empty() {
                    app.sidebar_idx = app
                        .sidebar_idx
                        .checked_sub(1)
                        .unwrap_or(app.sidebar_items.len() - 1);
                    app.clamp_selection();
                }
            }
            FocusPane::Tunnels => {
                let len = app.filtered_tunnels().len();
                if len > 0 {
                    app.selected_idx = app.selected_idx.checked_sub(1).unwrap_or(len - 1);
                }
            }
        },
        KeyCode::Char(' ') | KeyCode::Enter => {
            if app.focus == FocusPane::Sidebar {
                app.focus = FocusPane::Tunnels;
                return;
            }
            if let Some(t) = app.selected_tunnel() {
                let tid = t.config.id.clone();
                let is_running = !matches!(t.state, TunnelState::Stopped | TunnelState::Error { .. });
                let res = if is_running {
                    client.tunnel_stop(Some(tid.clone()), false).await
                } else {
                    client.tunnel_start(Some(tid.clone()), false).await
                };
                match res {
                    Ok(_) => {
                        app.status_banner = Some(format!(
                            "{} tunnel '{tid}'",
                            if is_running { "Stopped" } else { "Started" }
                        ));
                        let _ = refresh_state(client, app).await;
                    }
                    Err(e) => app.status_banner = Some(format!("Action failed: {e}")),
                }
            }
        }
        KeyCode::Char('r') => {
            if let Some(t) = app.selected_tunnel() {
                let tid = t.config.id.clone();
                match client.tunnel_restart(&tid).await {
                    Ok(_) => app.status_banner = Some(format!("Restarting tunnel '{tid}'")),
                    Err(e) => app.status_banner = Some(format!("Restart failed: {e}")),
                }
            }
        }
        KeyCode::Char('t') => {
            if let Some(t) = app.selected_tunnel() {
                let hid = t.config.host_id.clone();
                app.status_banner = Some(format!("Testing SSH connectivity for host '{hid}'..."));
                match client.host_test(&hid).await {
                    Ok(res) => {
                        app.status_banner = Some(format!(
                            "Host '{hid}': {} ({}ms) - {}",
                            if res.reachable { "OK" } else { "FAIL" },
                            res.latency_ms,
                            res.message
                        ));
                    }
                    Err(e) => app.status_banner = Some(format!("Host test failed: {e}")),
                }
            }
        }
        KeyCode::Char('a') => {
            app.modal = ActiveModal::TunnelForm(TunnelFormState::new_empty());
        }
        KeyCode::Char('e') => {
            if let Some(t) = app.selected_tunnel() {
                let form = TunnelFormState::from_existing(&t.config, &app.hosts);
                app.modal = ActiveModal::TunnelForm(form);
            }
        }
        KeyCode::Char('d') => {
            if let Some(t) = app.selected_tunnel() {
                app.modal = ActiveModal::ConfirmDelete {
                    tunnel_id: t.config.id.clone(),
                };
            }
        }
        _ => {}
    }
}

async fn handle_form_key(client: &IpcClient, app: &mut AppState, key: KeyEvent) {
    let ActiveModal::TunnelForm(mut form) = std::mem::replace(&mut app.modal, ActiveModal::None)
    else {
        return;
    };

    match key.code {
        KeyCode::Esc => {
            // Cancel without saving.
            return;
        }
        KeyCode::Tab | KeyCode::Down => {
            form.field_idx = (form.field_idx + 1) % TunnelFormState::FIELD_COUNT;
        }
        KeyCode::BackTab | KeyCode::Up => {
            form.field_idx = form
                .field_idx
                .checked_sub(1)
                .unwrap_or(TunnelFormState::FIELD_COUNT - 1);
        }
        KeyCode::Left => match form.field_idx {
            1 if !app.hosts.is_empty() => {
                form.host_idx = form.host_idx.checked_sub(1).unwrap_or(app.hosts.len() - 1);
            }
            2 => {
                form.mode_idx = form.mode_idx.checked_sub(1).unwrap_or(3);
            }
            8 => form.auto_start = !form.auto_start,
            _ => {}
        },
        KeyCode::Right => match form.field_idx {
            1 if !app.hosts.is_empty() => {
                form.host_idx = (form.host_idx + 1) % app.hosts.len();
            }
            2 => {
                form.mode_idx = (form.mode_idx + 1) % 4;
            }
            8 => form.auto_start = !form.auto_start,
            _ => {}
        },
        KeyCode::Char(' ') if form.field_idx == 8 => {
            form.auto_start = !form.auto_start;
        }
        KeyCode::Backspace => {
            if let Some(field) = editable_field_mut(&mut form) {
                field.pop();
            }
        }
        KeyCode::Char(c) => {
            if let Some(field) = editable_field_mut(&mut form) {
                field.push(c);
            }
        }
        KeyCode::Enter => match form.build_config(&app.hosts) {
            Ok(cfg) => {
                let tid = cfg.id.clone();
                match client.tunnel_upsert(cfg).await {
                    Ok(_) => {
                        app.status_banner = Some(format!("Saved tunnel '{tid}'"));
                        let _ = refresh_state(client, app).await;
                        return;
                    }
                    Err(e) => form.error = Some(e.to_string()),
                }
            }
            Err(e) => form.error = Some(e),
        },
        _ => {}
    }

    app.modal = ActiveModal::TunnelForm(form);
}

fn editable_field_mut(form: &mut TunnelFormState) -> Option<&mut String> {
    match form.field_idx {
        0 if !form.is_edit => Some(&mut form.id),
        3 => Some(&mut form.bind_addr),
        4 => Some(&mut form.listen_port),
        5 => Some(&mut form.target_host),
        6 => Some(&mut form.target_port),
        7 => Some(&mut form.allow_cidrs),
        _ => None,
    }
}
