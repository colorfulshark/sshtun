use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use gtk4 as gtk;
use ipnet::IpNet;
use libadwaita as adw;
use sshtun_core::{
    AuthMethod, HostConfig, HostKeyChallenge, HostKeyDecision, HostKeyPolicy, Socks5Auth,
    SshConfigImportPreview, TunnelConfig, TunnelMode,
};
use sshtun_ipc::ConflictPolicy;
use tokio::sync::mpsc;

use crate::backend::UiCommand;

/// Open native Add/Edit SSH Host dialog.
pub fn open_host_dialog(
    parent: &adw::ApplicationWindow,
    existing: Option<HostConfig>,
    all_hosts: Vec<HostConfig>,
    cmd_tx: mpsc::UnboundedSender<UiCommand>,
) {
    let is_edit = existing.is_some();
    let dlg = adw::Dialog::builder()
        .title(if is_edit {
            "Edit SSH Host"
        } else {
            "Add SSH Host"
        })
        .content_width(480)
        .build();

    let toolbar = adw::ToolbarView::new();
    let header = adw::HeaderBar::new();
    let cancel_btn = gtk::Button::with_label("Cancel");
    let save_btn = gtk::Button::with_label("Save");
    save_btn.add_css_class("suggested-action");
    header.pack_start(&cancel_btn);
    header.pack_end(&save_btn);
    toolbar.add_top_bar(&header);

    let scroll = gtk::ScrolledWindow::builder()
        .vexpand(true)
        .min_content_height(380)
        .build();
    let content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(12)
        .margin_top(16)
        .margin_bottom(16)
        .margin_start(16)
        .margin_end(16)
        .build();

    let err_label = gtk::Label::builder()
        .visible(false)
        .wrap(true)
        .xalign(0.0)
        .css_classes(["error"])
        .build();
    content.append(&err_label);

    let basic_group = adw::PreferencesGroup::builder()
        .title("Connection")
        .build();

    let id_row = adw::EntryRow::builder()
        .title("Host ID (Alias)")
        .editable(!is_edit)
        .text(existing.as_ref().map(|h| h.id.as_str()).unwrap_or(""))
        .build();
    let host_row = adw::EntryRow::builder()
        .title("Hostname / IP")
        .text(existing.as_ref().map(|h| h.hostname.as_str()).unwrap_or(""))
        .build();
    let port_row = adw::EntryRow::builder()
        .title("Port")
        .text(
            existing
                .as_ref()
                .map(|h| h.port.to_string())
                .unwrap_or_else(|| "22".to_string()),
        )
        .build();
    let default_user = std::env::var("USER").unwrap_or_else(|_| "root".to_string());
    let user_row = adw::EntryRow::builder()
        .title("Username")
        .text(
            existing
                .as_ref()
                .map(|h| h.username.as_str())
                .unwrap_or(&default_user),
        )
        .build();

    basic_group.add(&id_row);
    basic_group.add(&host_row);
    basic_group.add(&port_row);
    basic_group.add(&user_row);
    content.append(&basic_group);

    let auth_group = adw::PreferencesGroup::builder()
        .title("Authentication & Security")
        .build();

    let auth_model = gtk::StringList::new(&["Private Key", "SSH Agent", "Password"]);
    let auth_idx = match existing.as_ref().map(|h| &h.auth) {
        Some(AuthMethod::Agent { .. }) => 1,
        Some(AuthMethod::Password { .. }) => 2,
        _ => 0,
    };
    let auth_combo = adw::ComboRow::builder()
        .title("Auth Method")
        .model(&auth_model)
        .selected(auth_idx)
        .build();

    let (init_key, init_pass, init_pwd, init_sock) = match existing.as_ref().map(|h| &h.auth) {
        Some(AuthMethod::PrivateKey {
            key_path,
            passphrase,
        }) => (
            key_path.clone(),
            passphrase.clone().unwrap_or_default(),
            String::new(),
            String::new(),
        ),
        Some(AuthMethod::Password { password }) => (
            "~/.ssh/id_ed25519".to_string(),
            String::new(),
            password.clone(),
            String::new(),
        ),
        Some(AuthMethod::Agent { socket_path }) => (
            "~/.ssh/id_ed25519".to_string(),
            String::new(),
            String::new(),
            socket_path.clone().unwrap_or_default(),
        ),
        None => (
            "~/.ssh/id_ed25519".to_string(),
            String::new(),
            String::new(),
            String::new(),
        ),
    };

    let key_row = adw::EntryRow::builder()
        .title("Private Key Path")
        .text(&init_key)
        .visible(auth_idx == 0)
        .build();
    let passphrase_row = adw::PasswordEntryRow::builder()
        .title("Key Passphrase (optional)")
        .text(&init_pass)
        .visible(auth_idx == 0)
        .build();
    let agent_row = adw::EntryRow::builder()
        .title("Custom SSH_AUTH_SOCK (optional)")
        .text(&init_sock)
        .visible(auth_idx == 1)
        .build();
    let password_row = adw::PasswordEntryRow::builder()
        .title("SSH Password")
        .text(&init_pwd)
        .visible(auth_idx == 2)
        .build();

    {
        let key_row = key_row.clone();
        let passphrase_row = passphrase_row.clone();
        let agent_row = agent_row.clone();
        let password_row = password_row.clone();
        auth_combo.connect_selected_notify(move |c| {
            let sel = c.selected();
            key_row.set_visible(sel == 0);
            passphrase_row.set_visible(sel == 0);
            agent_row.set_visible(sel == 1);
            password_row.set_visible(sel == 2);
        });
    }

    // ProxyJump choices
    let cur_id = existing.as_ref().map(|h| h.id.as_str()).unwrap_or("");
    let mut jump_names = vec!["(None)".to_string()];
    let mut selected_jump = 0u32;
    for h in &all_hosts {
        if h.id != cur_id {
            if existing
                .as_ref()
                .and_then(|e| e.proxy_jump.as_deref())
                == Some(h.id.as_str())
            {
                selected_jump = jump_names.len() as u32;
            }
            jump_names.push(h.id.clone());
        }
    }
    let jump_refs: Vec<&str> = jump_names.iter().map(|s| s.as_str()).collect();
    let jump_combo = adw::ComboRow::builder()
        .title("ProxyJump Host")
        .model(&gtk::StringList::new(&jump_refs))
        .selected(selected_jump)
        .build();

    let policy_model = gtk::StringList::new(&[
        "Accept New (TOFU)",
        "Interactive Prompt",
        "Strict (known_hosts only)",
        "Insecure Accept All",
    ]);
    let policy_idx = match existing.as_ref().map(|h| h.host_key_policy) {
        Some(HostKeyPolicy::Interactive) => 1,
        Some(HostKeyPolicy::Strict) => 2,
        Some(HostKeyPolicy::InsecureAcceptAll) => 3,
        _ => 0,
    };
    let policy_combo = adw::ComboRow::builder()
        .title("Host Key Policy")
        .model(&policy_model)
        .selected(policy_idx)
        .build();

    auth_group.add(&auth_combo);
    auth_group.add(&key_row);
    auth_group.add(&passphrase_row);
    auth_group.add(&agent_row);
    auth_group.add(&password_row);
    auth_group.add(&jump_combo);
    auth_group.add(&policy_combo);
    content.append(&auth_group);

    scroll.set_child(Some(&content));
    toolbar.set_content(Some(&scroll));
    dlg.set_child(Some(&toolbar));

    let dlg_cancel = dlg.clone();
    cancel_btn.connect_clicked(move |_| {
        dlg_cancel.close();
    });

    let dlg_save = dlg.clone();
    save_btn.connect_clicked(move |_| {
        let id = id_row.text().trim().to_string();
        let hostname = host_row.text().trim().to_string();
        let port = match port_row.text().trim().parse::<u16>() {
            Ok(p) if p > 0 => p,
            _ => {
                err_label.set_text("Port must be a number between 1 and 65535.");
                err_label.set_visible(true);
                return;
            }
        };
        let username = user_row.text().trim().to_string();
        let auth = match auth_combo.selected() {
            0 => {
                let kp = key_row.text().trim().to_string();
                let pp = passphrase_row.text().to_string();
                AuthMethod::PrivateKey {
                    key_path: kp,
                    passphrase: if pp.is_empty() { None } else { Some(pp) },
                }
            }
            1 => {
                let sp = agent_row.text().trim().to_string();
                AuthMethod::Agent {
                    socket_path: if sp.is_empty() { None } else { Some(sp) },
                }
            }
            _ => AuthMethod::Password {
                password: password_row.text().to_string(),
            },
        };
        let proxy_jump = if jump_combo.selected() == 0 {
            None
        } else {
            jump_names.get(jump_combo.selected() as usize).cloned()
        };
        let host_key_policy = match policy_combo.selected() {
            1 => HostKeyPolicy::Interactive,
            2 => HostKeyPolicy::Strict,
            3 => HostKeyPolicy::InsecureAcceptAll,
            _ => HostKeyPolicy::AcceptNew,
        };

        let cfg = HostConfig {
            id: id.clone(),
            name: id,
            hostname,
            port,
            username,
            auth,
            proxy_jump,
            host_key_policy,
            known_hosts_path: existing.as_ref().and_then(|h| h.known_hosts_path.clone()),
            keepalive: existing
                .as_ref()
                .map(|h| h.keepalive.clone())
                .unwrap_or_default(),
            connect_timeout_secs: existing
                .as_ref()
                .map(|h| h.connect_timeout_secs)
                .unwrap_or(15),
            tags: existing.as_ref().map(|h| h.tags.clone()).unwrap_or_default(),
        };

        if let Err(e) = cfg.validate() {
            err_label.set_text(&e.to_string());
            err_label.set_visible(true);
            return;
        }

        let _ = cmd_tx.send(UiCommand::UpsertHost(cfg));
        dlg_save.close();
    });

    dlg.present(Some(parent));
}

/// Open native Add/Edit Tunnel dialog supporting all 4 tunnel modes with live validation.
pub fn open_tunnel_dialog(
    parent: &adw::ApplicationWindow,
    existing: Option<TunnelConfig>,
    hosts: Vec<HostConfig>,
    cmd_tx: mpsc::UnboundedSender<UiCommand>,
) {
    let is_edit = existing.is_some();
    let dlg = adw::Dialog::builder()
        .title(if is_edit {
            "Edit Tunnel"
        } else {
            "Add Tunnel"
        })
        .content_width(520)
        .build();

    let toolbar = adw::ToolbarView::new();
    let header = adw::HeaderBar::new();
    let cancel_btn = gtk::Button::with_label("Cancel");
    let save_btn = gtk::Button::with_label("Save");
    save_btn.add_css_class("suggested-action");
    header.pack_start(&cancel_btn);
    header.pack_end(&save_btn);
    toolbar.add_top_bar(&header);

    let scroll = gtk::ScrolledWindow::builder()
        .vexpand(true)
        .min_content_height(420)
        .build();
    let content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(12)
        .margin_top(16)
        .margin_bottom(16)
        .margin_start(16)
        .margin_end(16)
        .build();

    let err_label = gtk::Label::builder()
        .visible(false)
        .wrap(true)
        .xalign(0.0)
        .css_classes(["error"])
        .build();
    content.append(&err_label);

    let info_label = gtk::Label::builder()
        .visible(false)
        .wrap(true)
        .xalign(0.0)
        .css_classes(["dim-label"])
        .build();
    content.append(&info_label);

    let general_group = adw::PreferencesGroup::builder()
        .title("General")
        .build();

    let id_row = adw::EntryRow::builder()
        .title("Tunnel ID")
        .editable(!is_edit)
        .text(existing.as_ref().map(|t| t.id.as_str()).unwrap_or(""))
        .build();

    let host_ids: Vec<String> = hosts.iter().map(|h| h.id.clone()).collect();
    let host_labels: Vec<String> = hosts
        .iter()
        .map(|h| format!("{} ({}@{}:{})", h.id, h.username, h.hostname, h.port))
        .collect();
    let host_refs: Vec<&str> = host_labels.iter().map(|s| s.as_str()).collect();
    let init_host_idx = existing
        .as_ref()
        .and_then(|t| host_ids.iter().position(|id| id == &t.host_id))
        .unwrap_or(0) as u32;
    let host_combo = adw::ComboRow::builder()
        .title("SSH Host")
        .model(&gtk::StringList::new(&host_refs))
        .selected(init_host_idx)
        .build();

    let mode_model = gtk::StringList::new(&[
        "L-R  Local Forward (Local ──▶ Remote)",
        "R-L  Remote Forward (Remote ──▶ Local)",
        "-D   Local Dynamic SOCKS5",
        "-R   Remote Reverse SOCKS5 (w/ CIDR ACL)",
    ]);
    let (init_mode, init_bind, init_lport, init_thost, init_tport, init_suser, init_spass, init_cidrs) =
        match existing.as_ref().map(|t| &t.mode) {
            Some(TunnelMode::LocalForward {
                local_bind,
                local_port,
                remote_host,
                remote_port,
            }) => (
                0u32,
                local_bind.clone(),
                local_port.to_string(),
                remote_host.clone(),
                remote_port.to_string(),
                String::new(),
                String::new(),
                "192.168.50.0/24".to_string(),
            ),
            Some(TunnelMode::RemoteForward {
                remote_bind,
                remote_port,
                local_host,
                local_port,
            }) => (
                1,
                remote_bind.clone(),
                remote_port.to_string(),
                local_host.clone(),
                local_port.to_string(),
                String::new(),
                String::new(),
                "192.168.50.0/24".to_string(),
            ),
            Some(TunnelMode::LocalDynamic {
                local_bind,
                local_port,
                auth,
            }) => (
                2,
                local_bind.clone(),
                local_port.to_string(),
                "127.0.0.1".to_string(),
                "5432".to_string(),
                auth.as_ref().map(|a| a.username.clone()).unwrap_or_default(),
                auth.as_ref().map(|a| a.password.clone()).unwrap_or_default(),
                "192.168.50.0/24".to_string(),
            ),
            Some(TunnelMode::RemoteDynamic {
                remote_bind,
                remote_port,
                auth,
                allow_cidrs,
                ..
            }) => (
                3,
                remote_bind.clone(),
                remote_port.to_string(),
                "127.0.0.1".to_string(),
                "5432".to_string(),
                auth.as_ref().map(|a| a.username.clone()).unwrap_or_default(),
                auth.as_ref().map(|a| a.password.clone()).unwrap_or_default(),
                allow_cidrs.join(", "),
            ),
            None => (
                0,
                "127.0.0.1".to_string(),
                "15432".to_string(),
                "127.0.0.1".to_string(),
                "5432".to_string(),
                String::new(),
                String::new(),
                "192.168.50.0/24".to_string(),
            ),
        };

    let mode_combo = adw::ComboRow::builder()
        .title("Tunnel Mode")
        .model(&mode_model)
        .selected(init_mode)
        .build();

    let auto_start_row = adw::SwitchRow::builder()
        .title("Auto-Start on Daemon Launch")
        .active(existing.as_ref().map(|t| t.auto_start).unwrap_or(false))
        .build();

    general_group.add(&id_row);
    general_group.add(&host_combo);
    general_group.add(&mode_combo);
    general_group.add(&auto_start_row);
    content.append(&general_group);

    let endpoint_group = adw::PreferencesGroup::builder()
        .title("Endpoints & Security")
        .build();

    let bind_row = adw::EntryRow::builder()
        .title("Bind Address (default 127.0.0.1)")
        .text(&init_bind)
        .build();
    let listen_port_row = adw::EntryRow::builder()
        .title("Listen Port")
        .text(&init_lport)
        .build();
    let probe_btn = gtk::Button::builder()
        .label("Probe Local Port")
        .valign(gtk::Align::Center)
        .visible(init_mode == 0 || init_mode == 2)
        .build();
    listen_port_row.add_suffix(&probe_btn);

    let target_host_row = adw::EntryRow::builder()
        .title("Target Host")
        .text(&init_thost)
        .visible(init_mode == 0 || init_mode == 1)
        .build();
    let target_port_row = adw::EntryRow::builder()
        .title("Target Port")
        .text(&init_tport)
        .visible(init_mode == 0 || init_mode == 1)
        .build();
    let socks_user_row = adw::EntryRow::builder()
        .title("SOCKS5 Username (optional)")
        .text(&init_suser)
        .visible(init_mode == 2 || init_mode == 3)
        .build();
    let socks_pass_row = adw::PasswordEntryRow::builder()
        .title("SOCKS5 Password (optional)")
        .text(&init_spass)
        .visible(init_mode == 2 || init_mode == 3)
        .build();
    let cidrs_row = adw::EntryRow::builder()
        .title("Allowed Local CIDRs (comma-separated)")
        .text(&init_cidrs)
        .visible(init_mode == 3)
        .build();

    {
        let probe_btn = probe_btn.clone();
        let target_host_row = target_host_row.clone();
        let target_port_row = target_port_row.clone();
        let socks_user_row = socks_user_row.clone();
        let socks_pass_row = socks_pass_row.clone();
        let cidrs_row = cidrs_row.clone();
        let info_label = info_label.clone();

        let update_hint = move |m: u32| {
            probe_btn.set_visible(m == 0 || m == 2);
            target_host_row.set_visible(m == 0 || m == 1);
            target_port_row.set_visible(m == 0 || m == 1);
            socks_user_row.set_visible(m == 2 || m == 3);
            socks_pass_row.set_visible(m == 2 || m == 3);
            cidrs_row.set_visible(m == 3);
            match m {
                1 => {
                    info_label.set_text(
                        "Note: Non-loopback remote bind requires `GatewayPorts yes` in remote sshd_config.",
                    );
                    info_label.set_visible(true);
                }
                3 => {
                    info_label.set_text(
                        "Security: Remote reverse SOCKS5 defaults to 127.0.0.1 and enforces the local CIDR allowlist (fail-closed).",
                    );
                    info_label.set_visible(true);
                }
                _ => info_label.set_visible(false),
            }
        };
        update_hint(init_mode);
        mode_combo.connect_selected_notify(move |c| update_hint(c.selected()));
    }

    {
        let bind_row = bind_row.clone();
        let listen_port_row = listen_port_row.clone();
        let cmd_probe = cmd_tx.clone();
        let err_label = err_label.clone();
        probe_btn.connect_clicked(move |_| {
            let bind_addr = bind_row.text().trim().to_string();
            match listen_port_row.text().trim().parse::<u16>() {
                Ok(port) => {
                    err_label.set_visible(false);
                    let _ = cmd_probe.send(UiCommand::ProbePort { bind_addr, port });
                }
                Err(_) => {
                    err_label.set_text("Enter a valid port number before probing.");
                    err_label.set_visible(true);
                }
            }
        });
    }

    endpoint_group.add(&bind_row);
    endpoint_group.add(&listen_port_row);
    endpoint_group.add(&target_host_row);
    endpoint_group.add(&target_port_row);
    endpoint_group.add(&socks_user_row);
    endpoint_group.add(&socks_pass_row);
    endpoint_group.add(&cidrs_row);
    content.append(&endpoint_group);

    scroll.set_child(Some(&content));
    toolbar.set_content(Some(&scroll));
    dlg.set_child(Some(&toolbar));

    let dlg_cancel = dlg.clone();
    cancel_btn.connect_clicked(move |_| {
        dlg_cancel.close();
    });

    let dlg_save = dlg.clone();
    save_btn.connect_clicked(move |_| {
        if host_ids.is_empty() {
            err_label.set_text("Add an SSH host first before creating a tunnel.");
            err_label.set_visible(true);
            return;
        }
        let id = id_row.text().trim().to_string();
        let host_id = host_ids[host_combo.selected() as usize].clone();
        let bind = {
            let s = bind_row.text().trim().to_string();
            if s.is_empty() {
                "127.0.0.1".to_string()
            } else {
                s
            }
        };
        let listen_port = match listen_port_row.text().trim().parse::<u16>() {
            Ok(p) => p,
            Err(_) => {
                err_label.set_text("Listen port must be a valid integer (0-65535).");
                err_label.set_visible(true);
                return;
            }
        };

        let socks_auth = {
            let u = socks_user_row.text().trim().to_string();
            let p = socks_pass_row.text().to_string();
            if u.is_empty() && p.is_empty() {
                None
            } else if !u.is_empty() && !p.is_empty() {
                Some(Socks5Auth {
                    username: u,
                    password: p,
                })
            } else {
                err_label.set_text("Provide both SOCKS5 username and password, or leave both empty.");
                err_label.set_visible(true);
                return;
            }
        };

        let mode = match mode_combo.selected() {
            0 => {
                let rport = match target_port_row.text().trim().parse::<u16>() {
                    Ok(p) if p > 0 => p,
                    _ => {
                        err_label.set_text("Remote target port must be 1-65535.");
                        err_label.set_visible(true);
                        return;
                    }
                };
                TunnelMode::LocalForward {
                    local_bind: bind,
                    local_port: listen_port,
                    remote_host: target_host_row.text().trim().to_string(),
                    remote_port: rport,
                }
            }
            1 => {
                let lport = match target_port_row.text().trim().parse::<u16>() {
                    Ok(p) if p > 0 => p,
                    _ => {
                        err_label.set_text("Local target port must be 1-65535.");
                        err_label.set_visible(true);
                        return;
                    }
                };
                TunnelMode::RemoteForward {
                    remote_bind: bind,
                    remote_port: listen_port,
                    local_host: target_host_row.text().trim().to_string(),
                    local_port: lport,
                }
            }
            2 => TunnelMode::LocalDynamic {
                local_bind: bind,
                local_port: listen_port,
                auth: socks_auth,
            },
            _ => {
                let cidrs: Vec<String> = cidrs_row
                    .text()
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                for c in &cidrs {
                    if c.parse::<IpNet>().is_err() {
                        err_label.set_text(&format!("Invalid CIDR entry: '{c}'"));
                        err_label.set_visible(true);
                        return;
                    }
                }
                TunnelMode::RemoteDynamic {
                    remote_bind: bind,
                    remote_port: listen_port,
                    auth: socks_auth,
                    allow_cidrs: cidrs,
                    allow_all: false,
                }
            }
        };

        let cfg = TunnelConfig {
            id: id.clone(),
            name: id,
            host_id,
            mode,
            auto_start: auto_start_row.is_active(),
            reconnect: existing
                .as_ref()
                .map(|t| t.reconnect.clone())
                .unwrap_or_default(),
            group: existing.as_ref().and_then(|t| t.group.clone()),
            notes: existing.as_ref().and_then(|t| t.notes.clone()),
        };

        if let Err(e) = cfg.validate() {
            err_label.set_text(&e.to_string());
            err_label.set_visible(true);
            return;
        }

        let _ = cmd_tx.send(UiCommand::UpsertTunnel(cfg));
        dlg_save.close();
    });

    dlg.present(Some(parent));
}

/// Show a native TOFU Host Key Verification modal (`AdwAlertDialog`).
/// Stores the active dialog handle so `AuthChallengeResolved` from another client auto-closes it.
pub fn open_tofu_dialog(
    parent: &adw::ApplicationWindow,
    challenge: HostKeyChallenge,
    cmd_tx: mpsc::UnboundedSender<UiCommand>,
    active_slot: Rc<RefCell<Option<(String, adw::AlertDialog)>>>,
) {
    let body = format!(
        "The authenticity of host '{}:{}' ({}) cannot be established.\n\nAlgorithm: {}\nSHA-256 Fingerprint:\n{}\n\nDo you trust this SSH server key?",
        challenge.hostname,
        challenge.port,
        challenge.host_id,
        challenge.algorithm,
        challenge.fingerprint_sha256,
    );

    let dialog = adw::AlertDialog::builder()
        .heading("Verify Unknown SSH Host Key")
        .body(&body)
        .default_response("accept_save")
        .close_response("reject")
        .build();

    dialog.add_responses(&[
        ("reject", "Reject"),
        ("accept_once", "Accept Once"),
        ("accept_save", "Accept & Save"),
    ]);
    dialog.set_response_appearance("reject", adw::ResponseAppearance::Destructive);
    dialog.set_response_appearance("accept_save", adw::ResponseAppearance::Suggested);

    let cid = challenge.challenge_id.clone();
    let slot_clone = active_slot.clone();
    dialog.connect_response(None, move |_, resp| {
        let decision = match resp {
            "accept_save" => HostKeyDecision::AcceptAndSave,
            "accept_once" => HostKeyDecision::AcceptOnce,
            _ => HostKeyDecision::Reject,
        };
        let mut slot = slot_clone.borrow_mut();
        if slot.as_ref().is_some_and(|(id, _)| id == &cid) {
            *slot = None;
        }
        let _ = cmd_tx.send(UiCommand::RespondHostKeyChallenge {
            challenge_id: cid.clone(),
            decision,
        });
    });

    *active_slot.borrow_mut() = Some((challenge.challenge_id, dialog.clone()));
    dialog.present(Some(parent));
}

/// Open the `~/.ssh/config` Import Wizard dialog from a preview payload.
pub fn open_import_dialog(
    parent: &adw::ApplicationWindow,
    ssh_config_path: Option<String>,
    preview: SshConfigImportPreview,
    cmd_tx: mpsc::UnboundedSender<UiCommand>,
) {
    let dlg = adw::Dialog::builder()
        .title("Import from ~/.ssh/config")
        .content_width(540)
        .build();

    let toolbar = adw::ToolbarView::new();
    let header = adw::HeaderBar::new();
    let cancel_btn = gtk::Button::with_label("Cancel");
    let import_btn = gtk::Button::with_label("Import Selected");
    import_btn.add_css_class("suggested-action");
    header.pack_start(&cancel_btn);
    header.pack_end(&import_btn);
    toolbar.add_top_bar(&header);

    let scroll = gtk::ScrolledWindow::builder()
        .vexpand(true)
        .min_content_height(400)
        .build();
    let content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(12)
        .margin_top(16)
        .margin_bottom(16)
        .margin_start(16)
        .margin_end(16)
        .build();

    if preview.hosts.is_empty() && preview.tunnels.is_empty() {
        content.append(
            &adw::StatusPage::builder()
                .title("Nothing Found")
                .description("No importable Host or Forward rules were found in ~/.ssh/config.")
                .icon_name("document-open-symbolic")
                .build(),
        );
        import_btn.set_sensitive(false);
    } else {
        let host_checks: Rc<RefCell<Vec<(String, gtk::CheckButton)>>> =
            Rc::new(RefCell::new(Vec::new()));
        let tunnel_checks: Rc<RefCell<Vec<(String, gtk::CheckButton)>>> =
            Rc::new(RefCell::new(Vec::new()));

        let hosts_group = adw::PreferencesGroup::builder()
            .title(format!("SSH Hosts ({})", preview.hosts.len()))
            .build();
        for h in &preview.hosts {
            let row = adw::ActionRow::builder()
                .title(&h.id)
                .subtitle(format!("{}@{}:{}", h.username, h.hostname, h.port))
                .build();
            let cb = gtk::CheckButton::builder()
                .active(true)
                .valign(gtk::Align::Center)
                .build();
            row.add_prefix(&cb);
            hosts_group.add(&row);
            host_checks.borrow_mut().push((h.id.clone(), cb));
        }
        content.append(&hosts_group);

        if !preview.tunnels.is_empty() {
            let tunnels_group = adw::PreferencesGroup::builder()
                .title(format!("Forwarding Rules ({})", preview.tunnels.len()))
                .build();
            for t in &preview.tunnels {
                let row = adw::ActionRow::builder()
                    .title(format!("[{}] {}", t.mode.short_label(), t.id))
                    .subtitle(format!("Host: {}", t.host_id))
                    .build();
                let cb = gtk::CheckButton::builder()
                    .active(true)
                    .valign(gtk::Align::Center)
                    .build();
                row.add_prefix(&cb);
                tunnels_group.add(&row);
                tunnel_checks.borrow_mut().push((t.id.clone(), cb));
            }
            content.append(&tunnels_group);
        }

        let policy_group = adw::PreferencesGroup::builder()
            .title("Conflict Resolution")
            .build();
        let conflict_combo = adw::ComboRow::builder()
            .title("If an ID already exists")
            .model(&gtk::StringList::new(&["Skip", "Overwrite", "Rename"]))
            .selected(0)
            .build();
        policy_group.add(&conflict_combo);
        content.append(&policy_group);

        let dlg_imp = dlg.clone();
        import_btn.connect_clicked(move |_| {
            let selected_hosts: Vec<String> = host_checks
                .borrow()
                .iter()
                .filter(|(_, cb)| cb.is_active())
                .map(|(id, _)| id.clone())
                .collect();
            let selected_tunnels: Vec<String> = tunnel_checks
                .borrow()
                .iter()
                .filter(|(_, cb)| cb.is_active())
                .map(|(id, _)| id.clone())
                .collect();
            let conflict_policy = match conflict_combo.selected() {
                1 => ConflictPolicy::Overwrite,
                2 => ConflictPolicy::Rename,
                _ => ConflictPolicy::Skip,
            };
            let _ = cmd_tx.send(UiCommand::ImportSshConfig {
                path: ssh_config_path.clone(),
                host_ids: selected_hosts,
                tunnel_ids: selected_tunnels,
                conflict_policy,
            });
            dlg_imp.close();
        });
    }

    scroll.set_child(Some(&content));
    toolbar.set_content(Some(&scroll));
    dlg.set_child(Some(&toolbar));

    let dlg_cancel = dlg.clone();
    cancel_btn.connect_clicked(move |_| {
        dlg_cancel.close();
    });

    dlg.present(Some(parent));
}

/// Open native `AdwPreferencesDialog` for theme switching (Light / Dark / System) and daemon info.
pub fn open_preferences_dialog(
    parent: &adw::ApplicationWindow,
    endpoint: &str,
    daemon_info: &str,
    cmd_tx: mpsc::UnboundedSender<UiCommand>,
) {
    let prefs = adw::PreferencesDialog::builder()
        .title("Preferences")
        .build();

    let page = adw::PreferencesPage::builder()
        .title("General")
        .icon_name("preferences-system-symbolic")
        .build();

    // Appearance group (Light / Dark / System via AdwStyleManager)
    let appearance = adw::PreferencesGroup::builder()
        .title("Appearance")
        .description("Switch between system theme, light mode, and dark mode.")
        .build();

    let style_mgr = adw::StyleManager::default();
    let cur_scheme = match style_mgr.color_scheme() {
        adw::ColorScheme::ForceLight => 1,
        adw::ColorScheme::ForceDark => 2,
        _ => 0,
    };
    let theme_combo = adw::ComboRow::builder()
        .title("Color Scheme")
        .model(&gtk::StringList::new(&["Follow System", "Light", "Dark"]))
        .selected(cur_scheme)
        .build();
    theme_combo.connect_selected_notify(move |c| {
        let sm = adw::StyleManager::default();
        match c.selected() {
            1 => sm.set_color_scheme(adw::ColorScheme::ForceLight),
            2 => sm.set_color_scheme(adw::ColorScheme::ForceDark),
            _ => sm.set_color_scheme(adw::ColorScheme::Default),
        }
    });
    appearance.add(&theme_combo);
    page.add(&appearance);

    // Daemon & IPC group
    let daemon_group = adw::PreferencesGroup::builder()
        .title("Background Daemon")
        .description("Closing the main window hides SSHTun to the system tray without interrupting tunnels.")
        .build();

    let ep_row = adw::ActionRow::builder()
        .title("Local IPC Endpoint")
        .subtitle(endpoint)
        .build();
    let info_row = adw::ActionRow::builder()
        .title("Daemon Status")
        .subtitle(daemon_info)
        .build();

    let stop_all_row = adw::ActionRow::builder()
        .title("Stop All Active Tunnels")
        .build();
    let stop_all_btn = gtk::Button::builder()
        .label("Stop All")
        .valign(gtk::Align::Center)
        .build();
    let cmd_stop = cmd_tx.clone();
    stop_all_btn.connect_clicked(move |_| {
        let _ = cmd_stop.send(UiCommand::StopAllTunnels);
    });
    stop_all_row.add_suffix(&stop_all_btn);

    let quit_row = adw::ActionRow::builder()
        .title("Quit Completely")
        .subtitle("Shut down the user daemon and close all running tunnels")
        .build();
    let quit_btn = gtk::Button::builder()
        .label("Quit & Stop Daemon")
        .valign(gtk::Align::Center)
        .css_classes(["destructive-action"])
        .build();
    quit_btn.connect_clicked(move |_| {
        let _ = cmd_tx.send(UiCommand::ShutdownDaemonAndQuit);
    });
    quit_row.add_suffix(&quit_btn);

    daemon_group.add(&ep_row);
    daemon_group.add(&info_row);
    daemon_group.add(&stop_all_row);
    daemon_group.add(&quit_row);
    page.add(&daemon_group);

    prefs.add(&page);
    prefs.present(Some(parent));
}
