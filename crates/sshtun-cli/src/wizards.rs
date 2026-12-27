use std::collections::HashSet;
use std::path::PathBuf;

use inquire::autocompletion::Replacement;
use inquire::validator::Validation;
use inquire::{Autocomplete, Confirm, MultiSelect, Password, PasswordDisplayMode, Select, Text};
use ipnet::IpNet;
use sshtun_core::{
    AuthMethod, HostConfig, HostKeyDecision, HostKeyPolicy, Socks5Auth, TunnelConfig, TunnelMode,
};
use sshtun_ipc::{ConflictPolicy, IpcClient, IpcEvent, SubscribeEventsParams};

use crate::output::format_mode_endpoints;

/// Autocompleter scanning `~/.ssh/` and `/etc/sshtun/keys/` for SSH private keys.
#[derive(Clone, Default)]
struct KeyPathCompleter {
    candidates: Vec<String>,
}

impl KeyPathCompleter {
    fn discover() -> Self {
        let mut candidates = Vec::new();
        let mut dirs_to_scan: Vec<PathBuf> = vec![PathBuf::from("/etc/sshtun/keys")];
        if let Some(home) = dirs::home_dir() {
            dirs_to_scan.insert(0, home.join(".ssh"));
        }

        for dir in dirs_to_scan {
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !path.is_file() {
                        continue;
                    }
                    let name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or_default();
                    if name.ends_with(".pub")
                        || name == "known_hosts"
                        || name == "known_hosts.old"
                        || name == "config"
                        || name == "authorized_keys"
                    {
                        continue;
                    }
                    candidates.push(path.to_string_lossy().into_owned());
                }
            }
        }
        candidates.sort();
        candidates.dedup();
        Self { candidates }
    }
}

impl Autocomplete for KeyPathCompleter {
    fn get_suggestions(&mut self, input: &str) -> Result<Vec<String>, inquire::CustomUserError> {
        let lower = input.to_ascii_lowercase();
        Ok(self
            .candidates
            .iter()
            .filter(|c| c.to_ascii_lowercase().contains(&lower))
            .cloned()
            .collect())
    }

    fn get_completion(
        &mut self,
        _input: &str,
        highlighted_suggestion: Option<String>,
    ) -> Result<Replacement, inquire::CustomUserError> {
        Ok(match highlighted_suggestion {
            Some(s) => Replacement::Some(s),
            None => Replacement::None,
        })
    }
}

/// Interactive wizard for adding or editing an SSH host.
pub async fn run_host_wizard(
    client: &IpcClient,
    existing: Option<HostConfig>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let existing_hosts = client.host_list().await?.hosts;
    let is_edit = existing.is_some();

    let id = if let Some(ref h) = existing {
        println!("Editing host '{}'", h.id);
        h.id.clone()
    } else {
        Text::new("Host ID (unique alias):")
            .with_validator(|s: &str| {
                if s.trim().is_empty() {
                    Ok(Validation::Invalid("Host ID cannot be empty".into()))
                } else {
                    Ok(Validation::Valid)
                }
            })
            .prompt()?
            .trim()
            .to_string()
    };

    let default_host = existing
        .as_ref()
        .map(|h| h.hostname.as_str())
        .unwrap_or("");
    let hostname = Text::new("Hostname or IP:")
        .with_default(default_host)
        .with_validator(|s: &str| {
            if s.trim().is_empty() {
                Ok(Validation::Invalid("Hostname cannot be empty".into()))
            } else {
                Ok(Validation::Valid)
            }
        })
        .prompt()?
        .trim()
        .to_string();

    let default_port = existing
        .as_ref()
        .map(|h| h.port.to_string())
        .unwrap_or_else(|| "22".to_string());
    let port: u16 = Text::new("SSH Port:")
        .with_default(&default_port)
        .with_validator(|s: &str| match s.trim().parse::<u16>() {
            Ok(p) if p > 0 => Ok(Validation::Valid),
            _ => Ok(Validation::Invalid("Enter a valid port (1-65535)".into())),
        })
        .prompt()?
        .trim()
        .parse()?;

    let sys_user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "root".to_string());
    let default_user = existing
        .as_ref()
        .map(|h| h.username.as_str())
        .unwrap_or(&sys_user);
    let username = Text::new("SSH Username:")
        .with_default(default_user)
        .prompt()?
        .trim()
        .to_string();

    let auth_choice = Select::new(
        "Authentication method:",
        vec!["Private Key", "SSH Agent", "Password"],
    )
    .prompt()?;

    let auth = match auth_choice {
        "Private Key" => {
            let default_key = match existing.as_ref().map(|h| &h.auth) {
                Some(AuthMethod::PrivateKey { key_path, .. }) => key_path.clone(),
                _ => "~/.ssh/id_ed25519".to_string(),
            };
            let key_path = Text::new("Private key path:")
                .with_default(&default_key)
                .with_autocomplete(KeyPathCompleter::discover())
                .prompt()?
                .trim()
                .to_string();
            let has_pass = Confirm::new("Does this private key require a passphrase?")
                .with_default(false)
                .prompt()?;
            let passphrase = if has_pass {
                let p = Password::new("Key passphrase:")
                    .with_display_mode(PasswordDisplayMode::Masked)
                    .without_confirmation()
                    .prompt()?;
                if p.is_empty() { None } else { Some(p) }
            } else {
                None
            };
            AuthMethod::PrivateKey {
                key_path,
                passphrase,
            }
        }
        "SSH Agent" => {
            let sock = Text::new("Custom SSH_AUTH_SOCK (leave empty for default):")
                .with_default("")
                .prompt()?
                .trim()
                .to_string();
            AuthMethod::Agent {
                socket_path: if sock.is_empty() { None } else { Some(sock) },
            }
        }
        _ => {
            let password = Password::new("SSH Password:")
                .with_display_mode(PasswordDisplayMode::Masked)
                .without_confirmation()
                .prompt()?;
            AuthMethod::Password { password }
        }
    };

    // Build ProxyJump options preventing direct/indirect cycles.
    let mut jump_options = vec!["(none)".to_string()];
    for h in &existing_hosts {
        if h.id != id && !would_create_cycle(&id, &h.id, &existing_hosts) {
            jump_options.push(h.id.clone());
        }
    }
    let jump_choice = Select::new("ProxyJump bastion host:", jump_options).prompt()?;
    let proxy_jump = if jump_choice == "(none)" {
        None
    } else {
        Some(jump_choice)
    };

    let policy_choice = Select::new(
        "Host key verification policy:",
        vec![
            "accept-new (TOFU, auto-save first key)",
            "interactive (prompt to confirm unknown fingerprint)",
            "strict (must exist in known_hosts)",
            "insecure-accept-all (testing only)",
        ],
    )
    .prompt()?;
    let host_key_policy = if policy_choice.starts_with("strict") {
        HostKeyPolicy::Strict
    } else if policy_choice.starts_with("interactive") {
        HostKeyPolicy::Interactive
    } else if policy_choice.starts_with("insecure") {
        HostKeyPolicy::InsecureAcceptAll
    } else {
        HostKeyPolicy::AcceptNew
    };

    let host = HostConfig {
        id: id.clone(),
        name: existing
            .as_ref()
            .map(|h| h.name.clone())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| id.clone()),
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
        tags: existing.map(|h| h.tags).unwrap_or_default(),
    };

    client.host_upsert(host).await?;
    println!(
        "Host '{}' {} successfully.",
        id,
        if is_edit { "updated" } else { "added" }
    );

    if Confirm::new("Test SSH connectivity now?")
        .with_default(true)
        .prompt()?
    {
        test_host_interactive(client, &id).await?;
    }

    Ok(())
}

/// Run `host.test` while interactively handling any daemon-pushed TOFU host key challenges.
pub async fn test_host_interactive(
    client: &IpcClient,
    host_id: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut events = client.subscribe_local_events();
    let _ = client
        .events_subscribe(SubscribeEventsParams {
            include_metrics: false,
            include_logs: false,
            tunnel_id: None,
        })
        .await;

    let test_fut = client.host_test(host_id);
    tokio::pin!(test_fut);

    loop {
        tokio::select! {
            res = &mut test_fut => {
                let r = res?;
                if r.reachable {
                    println!("PASS: {} ({}ms)", r.message, r.latency_ms);
                } else {
                    eprintln!("FAIL: {} ({}ms)", r.message, r.latency_ms);
                }
                return Ok(());
            }
            ev = events.recv() => {
                if let Ok(IpcEvent::AuthHostKeyVerify(ch)) = ev {
                    println!("\n=== Unknown SSH Host Key (TOFU) ===");
                    println!("Host        : {} ({}:{})", ch.host_id, ch.hostname, ch.port);
                    println!("Algorithm   : {}", ch.algorithm);
                    println!("Fingerprint : {}", ch.fingerprint_sha256);
                    let choice = Select::new(
                        "Trust this host key?",
                        vec!["Accept & Save", "Accept Once", "Reject"],
                    )
                    .prompt()?;
                    let decision = match choice {
                        "Accept & Save" => HostKeyDecision::AcceptAndSave,
                        "Accept Once" => HostKeyDecision::AcceptOnce,
                        _ => HostKeyDecision::Reject,
                    };
                    client.respond_challenge(ch.challenge_id, decision).await?;
                }
            }
        }
    }
}

/// Interactive branching wizard for adding or editing a tunnel in any of the 4 modes.
pub async fn run_tunnel_wizard(
    client: &IpcClient,
    existing: Option<TunnelConfig>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let hosts = client.host_list().await?.hosts;
    if hosts.is_empty() {
        return Err("No SSH hosts configured yet. Run `sshtun host add` first.".into());
    }

    let is_edit = existing.is_some();
    let id = if let Some(ref t) = existing {
        println!("Editing tunnel '{}'", t.id);
        t.id.clone()
    } else {
        Text::new("Tunnel ID:")
            .with_validator(|s: &str| {
                if s.trim().is_empty() {
                    Ok(Validation::Invalid("Tunnel ID cannot be empty".into()))
                } else {
                    Ok(Validation::Valid)
                }
            })
            .prompt()?
            .trim()
            .to_string()
    };

    let host_labels: Vec<String> = hosts
        .iter()
        .map(|h| format!("{} ({}@{}:{})", h.id, h.username, h.hostname, h.port))
        .collect();
    let selected_host_label = Select::new("SSH Host:", host_labels.clone()).prompt()?;
    let host_idx = host_labels
        .iter()
        .position(|l| l == &selected_host_label)
        .unwrap_or(0);
    let host_id = hosts[host_idx].id.clone();

    let mode_options = vec![
        "L-R     Local Port Forwarding (Local -> Remote target)",
        "R-L     Remote Port Forwarding (Remote -> Local target)",
        "-D      Local Dynamic SOCKS5 Proxy (Local SOCKS5 -> Remote network)",
        "-R      Remote Dynamic Reverse SOCKS5 (Remote SOCKS5 -> Local network w/ CIDR ACL)",
    ];
    let mode_choice = Select::new("Tunnel mode:", mode_options).prompt()?;

    let mode = if mode_choice.starts_with("L-R") {
        let local_bind = Text::new("Local bind address:")
            .with_default("127.0.0.1")
            .prompt()?
            .trim()
            .to_string();
        if is_wildcard_bind(&local_bind) {
            let ok = Confirm::new(
                "WARNING: Binding to all interfaces exposes this tunnel on your LAN. Continue?",
            )
            .with_default(false)
            .prompt()?;
            if !ok {
                return Err("Cancelled by user".into());
            }
        }
        let local_port = prompt_port_with_probe(client, "Local listen port:", &local_bind, "15432").await?;
        let remote_host = Text::new("Remote target host:")
            .with_default("127.0.0.1")
            .prompt()?
            .trim()
            .to_string();
        let remote_port = prompt_port("Remote target port:", "5432")?;
        TunnelMode::LocalForward {
            local_bind,
            local_port,
            remote_host,
            remote_port,
        }
    } else if mode_choice.starts_with("R-L") {
        let remote_bind = Text::new("Remote bind address:")
            .with_default("127.0.0.1")
            .prompt()?
            .trim()
            .to_string();
        if !is_loopback(&remote_bind) {
            println!(
                "NOTE: Non-loopback remote bind '{remote_bind}' requires `GatewayPorts yes` (or `clientspecified`) in remote sshd_config."
            );
        }
        let remote_port = prompt_port("Remote listen port:", "18080")?;
        let local_host = Text::new("Local target host:")
            .with_default("127.0.0.1")
            .prompt()?
            .trim()
            .to_string();
        let local_port = prompt_port("Local target port:", "8080")?;
        TunnelMode::RemoteForward {
            remote_bind,
            remote_port,
            local_host,
            local_port,
        }
    } else if mode_choice.starts_with("-D") {
        let local_bind = Text::new("Local SOCKS5 bind address:")
            .with_default("127.0.0.1")
            .prompt()?
            .trim()
            .to_string();
        let local_port = prompt_port_with_probe(client, "Local SOCKS5 port:", &local_bind, "1080").await?;
        let auth = prompt_optional_socks5_auth()?;
        if !is_loopback(&local_bind) && auth.is_none() {
            let ok = Confirm::new(
                "SECURITY WARNING: Non-loopback SOCKS5 proxy without authentication! Confirm?",
            )
            .with_default(false)
            .prompt()?;
            if !ok {
                return Err("Cancelled by user".into());
            }
        }
        TunnelMode::LocalDynamic {
            local_bind,
            local_port,
            auth,
        }
    } else {
        let remote_bind = Text::new("Remote SOCKS5 bind address (recommended: 127.0.0.1):")
            .with_default("127.0.0.1")
            .prompt()?
            .trim()
            .to_string();
        if !is_loopback(&remote_bind) {
            println!(
                "NOTE: Non-loopback remote bind '{remote_bind}' requires `GatewayPorts yes` in remote sshd_config."
            );
        }
        let remote_port = prompt_port("Remote SOCKS5 port:", "10808")?;
        let auth = prompt_optional_socks5_auth()?;
        let cidr_raw = Text::new("Local outbound CIDR allowlist (comma-separated, e.g. 192.168.50.0/24):")
            .with_default("192.168.50.0/24")
            .with_validator(|s: &str| {
                let parts: Vec<&str> = s.split(',').map(|p| p.trim()).filter(|p| !p.is_empty()).collect();
                if parts.is_empty() {
                    return Ok(Validation::Invalid(
                        "Specify at least one CIDR (e.g. 192.168.50.0/24) to protect local network".into(),
                    ));
                }
                for p in parts {
                    if p.parse::<IpNet>().is_err() {
                        return Ok(Validation::Invalid(format!("Invalid CIDR: '{p}'").into()));
                    }
                }
                Ok(Validation::Valid)
            })
            .prompt()?;
        let allow_cidrs: Vec<String> = cidr_raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        TunnelMode::RemoteDynamic {
            remote_bind,
            remote_port,
            auth,
            allow_cidrs,
            allow_all: false,
        }
    };

    let auto_start = Confirm::new("Auto-start tunnel when daemon launches?")
        .with_default(existing.as_ref().map(|t| t.auto_start).unwrap_or(false))
        .prompt()?;

    // Data Flow Preview Card
    println!("\n+--------------------------------------------------------------+");
    println!("| Tunnel Data Flow Preview                                     |");
    println!("+--------------------------------------------------------------+");
    println!("  ID         : {id}");
    println!("  Host       : {host_id}");
    println!("  Mode       : {}", mode.short_label());
    println!("  Flow       : {}", format_mode_endpoints(&mode));
    println!("  Auto-start : {auto_start}");
    println!("+--------------------------------------------------------------+\n");

    if !Confirm::new("Save this tunnel configuration?")
        .with_default(true)
        .prompt()?
    {
        println!("Cancelled.");
        return Ok(());
    }

    let cfg = TunnelConfig {
        id: id.clone(),
        name: existing
            .as_ref()
            .map(|t| t.name.clone())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| id.clone()),
        host_id,
        mode,
        auto_start,
        reconnect: existing
            .as_ref()
            .map(|t| t.reconnect.clone())
            .unwrap_or_default(),
        group: existing.as_ref().and_then(|t| t.group.clone()),
        notes: existing.and_then(|t| t.notes),
    };

    client.tunnel_upsert(cfg).await?;
    println!(
        "Tunnel '{}' {} successfully.",
        id,
        if is_edit { "updated" } else { "created" }
    );

    if Confirm::new("Start this tunnel now?")
        .with_default(true)
        .prompt()?
    {
        client.tunnel_start(Some(id.clone()), false).await?;
        println!("Tunnel '{}' start requested.", id);
    }

    Ok(())
}

/// Interactive wizard for importing hosts & tunnels from `~/.ssh/config`.
pub async fn run_import_wizard(
    client: &IpcClient,
    ssh_config_path: Option<String>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let preview = client.preview_ssh_config(ssh_config_path.clone()).await?;
    if preview.hosts.is_empty() && preview.tunnels.is_empty() {
        println!("No hosts or forwarding rules found in SSH config.");
        return Ok(());
    }
    for w in &preview.warnings {
        eprintln!("Warning: {w}");
    }

    let host_choices: Vec<String> = preview
        .hosts
        .iter()
        .map(|h| format!("{} ({}@{}:{})", h.id, h.username, h.hostname, h.port))
        .collect();
    let selected_hosts = MultiSelect::new("Select SSH hosts to import:", host_choices.clone())
        .with_all_selected_by_default()
        .prompt()?;
    let host_ids: Vec<String> = selected_hosts
        .iter()
        .filter_map(|s| s.split_whitespace().next().map(String::from))
        .collect();

    let tunnel_ids = if !preview.tunnels.is_empty() {
        let tunnel_choices: Vec<String> = preview
            .tunnels
            .iter()
            .map(|t| format!("{} [{}] ({})", t.id, t.mode.short_label(), t.host_id))
            .collect();
        let selected_tunnels = MultiSelect::new("Select tunnels to import:", tunnel_choices)
            .with_all_selected_by_default()
            .prompt()?;
        selected_tunnels
            .iter()
            .filter_map(|s| s.split_whitespace().next().map(String::from))
            .collect()
    } else {
        Vec::new()
    };

    let policy_str = Select::new(
        "If an ID already exists:",
        vec!["skip", "overwrite", "rename"],
    )
    .prompt()?;
    let policy = match policy_str {
        "overwrite" => ConflictPolicy::Overwrite,
        "rename" => ConflictPolicy::Rename,
        _ => ConflictPolicy::Skip,
    };

    let res = client
        .import_ssh_config(ssh_config_path, host_ids, tunnel_ids, policy)
        .await?;
    println!(
        "Imported {} host(s), {} tunnel(s), skipped {}.",
        res.imported_hosts.len(),
        res.imported_tunnels.len(),
        res.skipped.len()
    );
    Ok(())
}

fn prompt_port(prompt: &str, default: &str) -> Result<u16, inquire::InquireError> {
    let s = Text::new(prompt)
        .with_default(default)
        .with_validator(|v: &str| match v.trim().parse::<u16>() {
            Ok(p) if p > 0 => Ok(Validation::Valid),
            _ => Ok(Validation::Invalid("Enter a valid port (1-65535)".into())),
        })
        .prompt()?;
    Ok(s.trim().parse().unwrap_or(0))
}

async fn prompt_port_with_probe(
    client: &IpcClient,
    prompt: &str,
    bind_addr: &str,
    default: &str,
) -> Result<u16, Box<dyn std::error::Error + Send + Sync>> {
    loop {
        let port = prompt_port(prompt, default)?;
        if let Ok(probe) = client.probe_port(bind_addr, port).await
            && !probe.available
        {
            let proceed = Confirm::new(&format!(
                "Port {bind_addr}:{port} appears to be in use. Use it anyway?"
            ))
            .with_default(false)
            .prompt()?;
            if !proceed {
                continue;
            }
        }
        return Ok(port);
    }
}

fn prompt_optional_socks5_auth() -> Result<Option<Socks5Auth>, inquire::InquireError> {
    if !Confirm::new("Enable SOCKS5 username/password authentication?")
        .with_default(false)
        .prompt()?
    {
        return Ok(None);
    }
    let username = Text::new("SOCKS5 username:")
        .with_validator(|s: &str| {
            if s.trim().is_empty() {
                Ok(Validation::Invalid("Username cannot be empty".into()))
            } else {
                Ok(Validation::Valid)
            }
        })
        .prompt()?
        .trim()
        .to_string();
    let password = Password::new("SOCKS5 password:")
        .with_display_mode(PasswordDisplayMode::Masked)
        .without_confirmation()
        .prompt()?;
    Ok(Some(Socks5Auth { username, password }))
}

fn is_loopback(addr: &str) -> bool {
    matches!(addr, "127.0.0.1" | "localhost" | "::1")
}

fn is_wildcard_bind(addr: &str) -> bool {
    matches!(addr, "0.0.0.0" | "::" | "*" | "")
}

fn would_create_cycle(host_id: &str, candidate_jump: &str, hosts: &[HostConfig]) -> bool {
    let mut visited = HashSet::new();
    visited.insert(host_id);
    let mut cur = Some(candidate_jump);
    while let Some(id) = cur {
        if !visited.insert(id) {
            return true;
        }
        cur = hosts
            .iter()
            .find(|h| h.id == id)
            .and_then(|h| h.proxy_jump.as_deref());
    }
    false
}
