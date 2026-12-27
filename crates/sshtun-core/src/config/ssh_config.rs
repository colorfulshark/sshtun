use std::path::Path;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::CoreResult;
use crate::models::{
    AuthMethod, HostConfig, HostKeyPolicy, KeepaliveConfig, ReconnectConfig, TunnelConfig,
    TunnelMode,
};

/// Result of previewing/importing an OpenSSH `~/.ssh/config` file.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct SshConfigImportPreview {
    pub hosts: Vec<HostConfig>,
    pub tunnels: Vec<TunnelConfig>,
    pub warnings: Vec<String>,
}

/// Parse an OpenSSH `~/.ssh/config` file into `HostConfig` and `TunnelConfig` previews.
pub fn parse_ssh_config_file<P: AsRef<Path>>(path: P) -> CoreResult<SshConfigImportPreview> {
    let content = std::fs::read_to_string(path)?;
    Ok(parse_ssh_config_str(&content))
}

/// Parse OpenSSH config text into `HostConfig` and `TunnelConfig` previews.
pub fn parse_ssh_config_str(content: &str) -> SshConfigImportPreview {
    let mut preview = SshConfigImportPreview::default();

    #[derive(Default)]
    struct Block {
        aliases: Vec<String>,
        hostname: Option<String>,
        port: Option<u16>,
        user: Option<String>,
        identity_file: Option<String>,
        proxy_jump: Option<String>,
        local_forwards: Vec<String>,
        remote_forwards: Vec<String>,
        dynamic_forwards: Vec<String>,
    }

    let mut blocks: Vec<Block> = Vec::new();
    let mut current: Option<Block> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Split key and value on first whitespace or '='.
        let (key, val) = match line.find(|c: char| c.is_whitespace() || c == '=') {
            Some(idx) => {
                let k = line[..idx].trim();
                let v = line[idx..].trim_start_matches(|c: char| c.is_whitespace() || c == '=');
                (k, v.trim())
            }
            None => continue,
        };
        if val.is_empty() {
            continue;
        }

        match key.to_ascii_lowercase().as_str() {
            "host" => {
                if let Some(b) = current.take() {
                    blocks.push(b);
                }
                let aliases: Vec<String> = val
                    .split_whitespace()
                    .filter(|a| !a.contains('*') && !a.contains('?') && !a.starts_with('!'))
                    .map(String::from)
                    .collect();
                current = Some(Block {
                    aliases,
                    ..Default::default()
                });
            }
            "hostname" => {
                if let Some(b) = current.as_mut() {
                    b.hostname = Some(val.to_string());
                }
            }
            "port" => {
                if let Some(b) = current.as_mut() {
                    if let Ok(p) = val.parse::<u16>() {
                        b.port = Some(p);
                    } else {
                        preview
                            .warnings
                            .push(format!("Invalid Port value '{val}' ignored"));
                    }
                }
            }
            "user" => {
                if let Some(b) = current.as_mut() {
                    b.user = Some(val.to_string());
                }
            }
            "identityfile" => {
                if let Some(b) = current.as_mut()
                    && b.identity_file.is_none()
                {
                    b.identity_file = Some(val.trim_matches('"').to_string());
                }
            }
            "proxyjump" => {
                if let Some(b) = current.as_mut() {
                    // Use the first hop alias if comma-separated; keep full string if simple alias.
                    let first = val.split(',').next().unwrap_or(val).trim();
                    if !first.eq_ignore_ascii_case("none") && !first.is_empty() {
                        b.proxy_jump = Some(first.to_string());
                    }
                }
            }
            "localforward" => {
                if let Some(b) = current.as_mut() {
                    b.local_forwards.push(val.to_string());
                }
            }
            "remoteforward" => {
                if let Some(b) = current.as_mut() {
                    b.remote_forwards.push(val.to_string());
                }
            }
            "dynamicforward" => {
                if let Some(b) = current.as_mut() {
                    b.dynamic_forwards.push(val.to_string());
                }
            }
            _ => {}
        }
    }
    if let Some(b) = current.take() {
        blocks.push(b);
    }

    let default_user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "root".to_string());

    for block in blocks {
        for alias in &block.aliases {
            let hostname = block.hostname.clone().unwrap_or_else(|| alias.clone());
            let auth = match &block.identity_file {
                Some(path) => AuthMethod::PrivateKey {
                    key_path: path.clone(),
                    passphrase: None,
                },
                None => AuthMethod::Agent { socket_path: None },
            };

            preview.hosts.push(HostConfig {
                id: alias.clone(),
                name: alias.clone(),
                hostname,
                port: block.port.unwrap_or(22),
                username: block.user.clone().unwrap_or_else(|| default_user.clone()),
                auth,
                proxy_jump: block.proxy_jump.clone(),
                host_key_policy: HostKeyPolicy::AcceptNew,
                known_hosts_path: None,
                keepalive: KeepaliveConfig::default(),
                connect_timeout_secs: 15,
                tags: vec!["imported".to_string()],
            });

            for (idx, lf) in block.local_forwards.iter().enumerate() {
                if let Some(mode) = parse_local_forward(lf) {
                    preview.tunnels.push(TunnelConfig {
                        id: format!("{alias}-lr-{}", idx + 1),
                        name: format!("{alias} L-R #{}", idx + 1),
                        host_id: alias.clone(),
                        mode,
                        auto_start: false,
                        reconnect: ReconnectConfig::default(),
                        group: Some("imported".into()),
                        notes: None,
                    });
                } else {
                    preview.warnings.push(format!(
                        "Host '{alias}': could not parse LocalForward '{lf}'"
                    ));
                }
            }

            for (idx, rf) in block.remote_forwards.iter().enumerate() {
                if let Some(mode) = parse_remote_forward(rf) {
                    let suffix = match mode {
                        TunnelMode::RemoteDynamic { .. } => "rsocks",
                        _ => "rl",
                    };
                    preview.tunnels.push(TunnelConfig {
                        id: format!("{alias}-{suffix}-{}", idx + 1),
                        name: format!("{alias} {} #{}", mode.short_label(), idx + 1),
                        host_id: alias.clone(),
                        mode,
                        auto_start: false,
                        reconnect: ReconnectConfig::default(),
                        group: Some("imported".into()),
                        notes: None,
                    });
                } else {
                    preview.warnings.push(format!(
                        "Host '{alias}': could not parse RemoteForward '{rf}'"
                    ));
                }
            }

            for (idx, df) in block.dynamic_forwards.iter().enumerate() {
                if let Some((bind, port)) = parse_bind_and_port(df) {
                    preview.tunnels.push(TunnelConfig {
                        id: format!("{alias}-d-{}", idx + 1),
                        name: format!("{alias} -D #{}", idx + 1),
                        host_id: alias.clone(),
                        mode: TunnelMode::LocalDynamic {
                            local_bind: bind,
                            local_port: port,
                            auth: None,
                        },
                        auto_start: false,
                        reconnect: ReconnectConfig::default(),
                        group: Some("imported".into()),
                        notes: None,
                    });
                } else {
                    preview.warnings.push(format!(
                        "Host '{alias}': could not parse DynamicForward '{df}'"
                    ));
                }
            }
        }
    }

    preview
}

fn parse_bind_and_port(spec: &str) -> Option<(String, u16)> {
    let spec = spec.trim();
    if let Ok(port) = spec.parse::<u16>() {
        return Some(("127.0.0.1".to_string(), port));
    }
    if let Some(rest) = spec.strip_prefix('[') {
        let (addr, port_part) = rest.split_once("]:")?;
        let port = port_part.parse::<u16>().ok()?;
        return Some((addr.to_string(), port));
    }
    let (addr, port_part) = spec.rsplit_once(':')?;
    let port = port_part.parse::<u16>().ok()?;
    let bind = if addr.is_empty() || addr == "*" {
        "0.0.0.0".to_string()
    } else {
        addr.to_string()
    };
    Some((bind, port))
}

fn parse_local_forward(spec: &str) -> Option<TunnelMode> {
    let mut parts = spec.split_whitespace();
    let bind_part = parts.next()?;
    let target_part = parts.next()?;
    let (local_bind, local_port) = parse_bind_and_port(bind_part)?;
    let (remote_host, remote_port) = parse_bind_and_port(target_part)?;
    Some(TunnelMode::LocalForward {
        local_bind,
        local_port,
        remote_host,
        remote_port,
    })
}

fn parse_remote_forward(spec: &str) -> Option<TunnelMode> {
    let mut parts = spec.split_whitespace();
    let bind_part = parts.next()?;
    let (remote_bind, remote_port) = parse_bind_and_port(bind_part)?;
    if let Some(target_part) = parts.next() {
        let (local_host, local_port) = parse_bind_and_port(target_part)?;
        Some(TunnelMode::RemoteForward {
            remote_bind,
            remote_port,
            local_host,
            local_port,
        })
    } else {
        // OpenSSH 7.6+ RemoteForward with single bind_port => Reverse dynamic SOCKS5 (-R)
        Some(TunnelMode::RemoteDynamic {
            remote_bind,
            remote_port,
            auth: None,
            allow_cidrs: Vec::new(),
            allow_all: false,
        })
    }
}
