mod output;
mod wizards;

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use sshtun_core::{
    AuthMethod, HostConfig, HostKeyPolicy, KeepaliveConfig, ReconnectConfig, Socks5Auth,
    TunnelConfig, TunnelMode,
};
use sshtun_daemon::{
    DaemonConfig, default_audit_path, default_config_path, run_daemon_foreground,
};
use sshtun_ipc::{
    ConflictPolicy, IpcClient, IpcEvent, SubscribeEventsParams, default_client_endpoint,
    default_daemon_endpoint, generate_ipc_schema_json, write_ipc_schema_file,
};
use tracing_subscriber::EnvFilter;

use crate::output::print_status_table;

/// Exit code `2` signals invalid usage / missing arguments in non-interactive or non-TTY mode.
const EXIT_USAGE_ERROR: u8 = 2;

#[derive(Parser, Debug)]
#[command(
    name = "sshtun",
    version,
    about = "Cross-platform SSH Tunnel Manager (Daemon, CLI, Wizard & TUI)"
)]
struct Cli {
    /// Override local IPC socket / named pipe endpoint
    #[arg(long, global = true, env = "SSHTUN_SOCKET")]
    socket: Option<String>,

    /// Disable interactive prompts and TUI; exit with code 2 if required arguments are missing
    #[arg(long, global = true)]
    non_interactive: bool,

    /// Emit machine-readable JSON output where supported
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run the background SSHTun daemon (foreground process suitable for systemd)
    Daemon(DaemonArgs),

    /// Manage SSH host profiles
    Host {
        #[command(subcommand)]
        action: HostAction,
    },

    /// Manage SSH tunnel definitions
    Tunnel {
        #[command(subcommand)]
        action: TunnelAction,
    },

    /// Start one or all tunnels
    Up(TunnelTargetArgs),

    /// Stop one or all tunnels
    Down(TunnelTargetArgs),

    /// Restart a running tunnel
    Restart {
        /// Tunnel ID
        id: String,
    },

    /// Show live tunnel status, throughput, and reconnect counters
    Status,

    /// Tail or follow daemon/tunnel logs
    Logs(LogsArgs),

    /// Declarative TOML configuration import/export
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },

    /// Import existing hosts & forwarding rules from ~/.ssh/config
    Import(ImportArgs),

    /// Launch the full-screen interactive TUI dashboard
    Tui,

    /// Export the unified IPC JSON Schema (for Swift/C# cross-language codegen)
    Schema {
        /// Output file path (prints to stdout if omitted)
        #[arg(short, long)]
        out: Option<PathBuf>,
    },

    /// Check daemon health and version over local IPC
    Ping,
}

#[derive(Args, Debug)]
struct DaemonArgs {
    /// Primary pure-text TOML config file (also loads sibling hosts.toml/tunnels.toml and conf.d/*.toml)
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// JSON Lines (`.jsonl`) audit log path
    #[arg(long)]
    audit_log: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
enum HostAction {
    /// List configured SSH hosts
    List,
    /// Add an SSH host (interactive wizard if required flags omitted in TTY)
    Add(HostAddArgs),
    /// Edit an existing SSH host interactively
    Edit { id: String },
    /// Delete an SSH host
    Delete { id: String },
    /// Test SSH connectivity and host key verification
    Test {
        id: String,
        /// Optional temporary host key policy override (`strict` or `accept-new`)
        #[arg(long)]
        strict_host_key: Option<HostKeyPolicyArg>,
    },
}

#[derive(Args, Debug)]
struct HostAddArgs {
    /// Host ID (alias)
    id: Option<String>,
    /// Target address (`host` or `host:port`)
    #[arg(long)]
    addr: Option<String>,
    /// SSH username
    #[arg(short, long)]
    user: Option<String>,
    /// Path to SSH private key
    #[arg(short, long)]
    key: Option<String>,
    /// Private key passphrase
    #[arg(long)]
    passphrase: Option<String>,
    /// Password authentication (prefer key or agent in production)
    #[arg(long)]
    password: Option<String>,
    /// Use local SSH Agent (`SSH_AUTH_SOCK`)
    #[arg(long)]
    agent: bool,
    /// Upstream ProxyJump host ID
    #[arg(long)]
    proxy_jump: Option<String>,
    /// Host key policy
    #[arg(long, value_enum, default_value_t = HostKeyPolicyArg::AcceptNew)]
    host_key_policy: HostKeyPolicyArg,
    /// Force interactive wizard
    #[arg(short, long)]
    interactive: bool,
}

#[derive(ValueEnum, Clone, Copy, Debug)]
enum HostKeyPolicyArg {
    Strict,
    AcceptNew,
    Interactive,
    InsecureAcceptAll,
}

impl From<HostKeyPolicyArg> for HostKeyPolicy {
    fn from(v: HostKeyPolicyArg) -> Self {
        match v {
            HostKeyPolicyArg::Strict => HostKeyPolicy::Strict,
            HostKeyPolicyArg::AcceptNew => HostKeyPolicy::AcceptNew,
            HostKeyPolicyArg::Interactive => HostKeyPolicy::Interactive,
            HostKeyPolicyArg::InsecureAcceptAll => HostKeyPolicy::InsecureAcceptAll,
        }
    }
}

#[derive(Subcommand, Debug)]
enum TunnelAction {
    /// List configured tunnels and live states
    List,
    /// Add a tunnel (interactive wizard if required flags omitted in TTY)
    Add(TunnelAddArgs),
    /// Edit an existing tunnel interactively
    Edit { id: String },
    /// Delete a tunnel
    Delete { id: String },
}

#[derive(ValueEnum, Clone, Copy, Debug)]
enum TunnelModeArg {
    #[value(name = "l-r")]
    LR,
    #[value(name = "r-l")]
    RL,
    #[value(name = "d")]
    D,
    #[value(name = "r-socks")]
    RSocks,
}

#[derive(Args, Debug)]
struct TunnelAddArgs {
    /// Tunnel ID
    id: Option<String>,
    /// Target SSH host ID
    #[arg(long)]
    host: Option<String>,
    /// Tunnel mode (`l-r`, `r-l`, `d`, `r-socks`)
    #[arg(long, value_enum)]
    mode: Option<TunnelModeArg>,
    /// Local endpoint (`[bind:]port` or `host:port`)
    #[arg(long)]
    local: Option<String>,
    /// Remote endpoint (`[bind:]port` or `host:port`)
    #[arg(long)]
    remote: Option<String>,
    /// SOCKS5 username (`-D` / `-R`)
    #[arg(long)]
    socks_user: Option<String>,
    /// SOCKS5 password (`-D` / `-R`)
    #[arg(long)]
    socks_pass: Option<String>,
    /// Allowed local outbound CIDR(s) for `-R` reverse SOCKS5 (repeatable)
    #[arg(long = "allow-cidr")]
    allow_cidrs: Vec<String>,
    /// Allow all local outbound targets for `-R` when no `--allow-cidr` is specified
    #[arg(long)]
    allow_all: bool,
    /// Start automatically when daemon launches
    #[arg(long)]
    auto_start: bool,
    /// Force interactive wizard
    #[arg(short, long)]
    interactive: bool,
}

#[derive(Args, Debug)]
struct TunnelTargetArgs {
    /// Tunnel ID
    id: Option<String>,
    /// Apply to all configured tunnels
    #[arg(long)]
    all: bool,
}

#[derive(Args, Debug)]
struct LogsArgs {
    /// Filter logs to a specific tunnel ID
    tunnel_id: Option<String>,
    /// Follow live logs until interrupted
    #[arg(short, long)]
    follow: bool,
    /// Number of historical lines to fetch
    #[arg(short = 'n', long, default_value_t = 50)]
    lines: usize,
}

#[derive(Subcommand, Debug)]
enum ConfigAction {
    /// Pre-validate and hot-reload pure-text TOML files from disk on the running daemon
    Reload,
    /// Apply a declarative TOML file to the running daemon
    Apply {
        /// Path to TOML configuration file
        #[arg(short = 'f', long)]
        file: PathBuf,
        /// Remove hosts/tunnels absent from the TOML file
        #[arg(long)]
        prune: bool,
        /// Start tunnels marked `auto_start = true` after applying
        #[arg(long)]
        start_auto: bool,
    },
    /// Export current daemon configuration as declarative TOML
    Export {
        /// Write to file path instead of stdout
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
}

#[derive(ValueEnum, Clone, Copy, Debug)]
enum ConflictPolicyArg {
    Skip,
    Overwrite,
    Rename,
}

impl From<ConflictPolicyArg> for ConflictPolicy {
    fn from(v: ConflictPolicyArg) -> Self {
        match v {
            ConflictPolicyArg::Skip => ConflictPolicy::Skip,
            ConflictPolicyArg::Overwrite => ConflictPolicy::Overwrite,
            ConflictPolicyArg::Rename => ConflictPolicy::Rename,
        }
    }
}

#[derive(Args, Debug)]
struct ImportArgs {
    /// Path to OpenSSH config file (defaults to ~/.ssh/config)
    #[arg(long)]
    ssh_config: Option<String>,
    /// Conflict handling policy for non-interactive mode
    #[arg(long, value_enum, default_value_t = ConflictPolicyArg::Skip)]
    conflict: ConflictPolicyArg,
    /// Force interactive multi-select wizard
    #[arg(short, long)]
    interactive: bool,
}

fn is_interactive_tty(non_interactive: bool) -> bool {
    !non_interactive && std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

fn main() -> ExitCode {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to initialize tokio runtime");

    rt.block_on(async_main())
}

async fn async_main() -> ExitCode {
    let cli = Cli::parse();

    // Initialize tracing for daemon mode (and optional RUST_LOG for CLI debugging).
    let is_daemon = matches!(cli.command, Some(Commands::Daemon(_)));
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(if is_daemon { "info" } else { "warn" }));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();

    match dispatch(cli).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn dispatch(cli: Cli) -> Result<ExitCode, Box<dyn std::error::Error + Send + Sync>> {
    let interactive_tty = is_interactive_tty(cli.non_interactive);

    match cli.command {
        None => {
            if !interactive_tty {
                eprintln!(
                    "error: no subcommand specified in non-interactive/non-TTY environment. Pass a subcommand or run in an interactive terminal for TUI."
                );
                return Ok(ExitCode::from(EXIT_USAGE_ERROR));
            }
            launch_tui(cli.socket).await
        }
        Some(Commands::Tui) => {
            if !interactive_tty {
                eprintln!("error: `sshtun tui` requires an interactive TTY terminal.");
                return Ok(ExitCode::from(EXIT_USAGE_ERROR));
            }
            launch_tui(cli.socket).await
        }
        Some(Commands::Daemon(args)) => {
            let socket = cli.socket.unwrap_or_else(default_daemon_endpoint);
            let config_path = args.config.unwrap_or_else(|| default_config_path(&socket));
            let audit_path = args.audit_log.unwrap_or_else(|| default_audit_path(&socket));
            let cfg = DaemonConfig {
                socket,
                config_path,
                audit_path,
                ..DaemonConfig::default()
            };
            run_daemon_foreground(cfg).await?;
            Ok(ExitCode::SUCCESS)
        }
        Some(Commands::Schema { out }) => {
            if let Some(path) = out {
                write_ipc_schema_file(&path)?;
                println!("Wrote IPC JSON Schema to {}", path.display());
            } else {
                println!("{}", generate_ipc_schema_json()?);
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(cmd) => {
            let endpoint = cli.socket.unwrap_or_else(default_client_endpoint);
            let client = IpcClient::connect(&endpoint).await.map_err(|e| {
                format!(
                    "failed to connect to sshtun daemon at '{endpoint}': {e} (is `sshtun daemon` running?)"
                )
            })?;
            handle_client_command(cmd, &client, cli.json, interactive_tty).await
        }
    }
}

async fn launch_tui(
    socket: Option<String>,
) -> Result<ExitCode, Box<dyn std::error::Error + Send + Sync>> {
    #[cfg(feature = "tui")]
    {
        let endpoint = socket.unwrap_or_else(default_client_endpoint);
        sshtun_tui::run_tui(endpoint).await?;
        Ok(ExitCode::SUCCESS)
    }
    #[cfg(not(feature = "tui"))]
    {
        let _ = socket;
        eprintln!("error: this sshtun binary was compiled without the `tui` feature.");
        Ok(ExitCode::from(EXIT_USAGE_ERROR))
    }
}

async fn handle_client_command(
    cmd: Commands,
    client: &IpcClient,
    json_out: bool,
    interactive_tty: bool,
) -> Result<ExitCode, Box<dyn std::error::Error + Send + Sync>> {
    match cmd {
        Commands::Ping => {
            let ping = client.ping().await?;
            let ver = client.version().await?;
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ping": ping,
                        "version": ver
                    }))?
                );
            } else {
                println!(
                    "OK: sshtun daemon v{} (pid={}, uptime={}s, endpoint={})",
                    ver.version, ping.pid, ping.uptime_secs, ping.socket_endpoint
                );
            }
        }
        Commands::Host { action } => match action {
            HostAction::List => {
                let res = client.host_list().await?;
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&res.hosts)?);
                } else if res.hosts.is_empty() {
                    println!("No hosts configured.");
                } else {
                    println!(
                        "{:<18} {:<24} {:<14} {:<16} {:<12}",
                        "ID", "ADDRESS", "USER", "PROXY_JUMP", "POLICY"
                    );
                    println!("{}", "-".repeat(88));
                    for h in res.hosts {
                        println!(
                            "{:<18} {:<24} {:<14} {:<16} {:?}",
                            h.id,
                            format!("{}:{}", h.hostname, h.port),
                            h.username,
                            h.proxy_jump.as_deref().unwrap_or("-"),
                            h.host_key_policy
                        );
                    }
                }
            }
            HostAction::Add(args) => {
                let missing_required = args.id.is_none() || args.addr.is_none();
                if args.interactive || missing_required {
                    if !interactive_tty {
                        eprintln!(
                            "error: missing required arguments (`<id>` and `--addr`) in non-interactive mode."
                        );
                        return Ok(ExitCode::from(EXIT_USAGE_ERROR));
                    }
                    wizards::run_host_wizard(client, None).await?;
                } else {
                    let id = args.id.unwrap();
                    let (hostname, port) = parse_host_port(args.addr.as_deref().unwrap(), 22)?;
                    let username = args.user.unwrap_or_else(|| {
                        std::env::var("USER")
                            .or_else(|_| std::env::var("USERNAME"))
                            .unwrap_or_else(|_| "root".to_string())
                    });
                    let auth = if let Some(key_path) = args.key {
                        AuthMethod::PrivateKey {
                            key_path,
                            passphrase: args.passphrase,
                        }
                    } else if let Some(password) = args.password {
                        AuthMethod::Password { password }
                    } else {
                        let _ = args.agent;
                        AuthMethod::Agent { socket_path: None }
                    };

                    let host = HostConfig {
                        id: id.clone(),
                        name: id.clone(),
                        hostname,
                        port,
                        username,
                        auth,
                        proxy_jump: args.proxy_jump,
                        host_key_policy: args.host_key_policy.into(),
                        known_hosts_path: None,
                        keepalive: KeepaliveConfig::default(),
                        connect_timeout_secs: 15,
                        tags: vec![],
                    };
                    client.host_upsert(host).await?;
                    if json_out {
                        println!("{}", serde_json::json!({ "ok": true, "host_id": id }));
                    } else {
                        println!("Host '{id}' saved.");
                    }
                }
            }
            HostAction::Edit { id } => {
                if !interactive_tty {
                    eprintln!("error: `sshtun host edit` requires an interactive TTY.");
                    return Ok(ExitCode::from(EXIT_USAGE_ERROR));
                }
                let existing = client
                    .host_list()
                    .await?
                    .hosts
                    .into_iter()
                    .find(|h| h.id == id)
                    .ok_or_else(|| format!("host '{id}' not found"))?;
                wizards::run_host_wizard(client, Some(existing)).await?;
            }
            HostAction::Delete { id } => {
                let res = client.host_delete(&id).await?;
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else if res.deleted {
                    println!("Host '{id}' deleted.");
                } else {
                    eprintln!("Host '{id}' not found.");
                    return Ok(ExitCode::FAILURE);
                }
            }
            HostAction::Test {
                id,
                strict_host_key,
            } => {
                // If user passed `--strict-host-key`, update the host's policy before testing.
                if let Some(policy) = strict_host_key
                    && let Some(mut h) = client
                        .host_list()
                        .await?
                        .hosts
                        .into_iter()
                        .find(|h| h.id == id)
                {
                    h.host_key_policy = policy.into();
                    client.host_upsert(h).await?;
                }

                if interactive_tty && !json_out {
                    wizards::test_host_interactive(client, &id).await?;
                } else {
                    let res = client.host_test(&id).await?;
                    if json_out {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else if res.reachable {
                        println!("OK: {} ({}ms)", res.message, res.latency_ms);
                    } else {
                        eprintln!("FAIL: {} ({}ms)", res.message, res.latency_ms);
                        return Ok(ExitCode::FAILURE);
                    }
                }
            }
        },
        Commands::Tunnel { action } => match action {
            TunnelAction::List => {
                let res = client.tunnel_list().await?;
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&res.tunnels)?);
                } else {
                    print_status_table(&res.tunnels);
                }
            }
            TunnelAction::Add(args) => {
                let missing_required =
                    args.id.is_none() || args.host.is_none() || args.mode.is_none();
                if args.interactive || missing_required {
                    if !interactive_tty {
                        eprintln!(
                            "error: missing required arguments (`<id>`, `--host`, `--mode`) in non-interactive mode."
                        );
                        return Ok(ExitCode::from(EXIT_USAGE_ERROR));
                    }
                    wizards::run_tunnel_wizard(client, None).await?;
                } else {
                    let id = args.id.unwrap();
                    let host_id = args.host.unwrap();
                    let socks_auth = match (args.socks_user, args.socks_pass) {
                        (Some(username), Some(password)) => Some(Socks5Auth { username, password }),
                        (None, None) => None,
                        _ => {
                            eprintln!(
                                "error: both --socks-user and --socks-pass must be provided together."
                            );
                            return Ok(ExitCode::from(EXIT_USAGE_ERROR));
                        }
                    };

                    let mode = match args.mode.unwrap() {
                        TunnelModeArg::LR => {
                            let Some(local_spec) = args.local.as_deref() else {
                                eprintln!("error: --local is required for mode l-r");
                                return Ok(ExitCode::from(EXIT_USAGE_ERROR));
                            };
                            let Some(remote_spec) = args.remote.as_deref() else {
                                eprintln!("error: --remote is required for mode l-r");
                                return Ok(ExitCode::from(EXIT_USAGE_ERROR));
                            };
                            let (local_bind, local_port) = parse_bind_port(local_spec)?;
                            let (remote_host, remote_port) = parse_bind_port(remote_spec)?;
                            TunnelMode::LocalForward {
                                local_bind,
                                local_port,
                                remote_host,
                                remote_port,
                            }
                        }
                        TunnelModeArg::RL => {
                            let Some(remote_spec) = args.remote.as_deref() else {
                                eprintln!("error: --remote is required for mode r-l");
                                return Ok(ExitCode::from(EXIT_USAGE_ERROR));
                            };
                            let Some(local_spec) = args.local.as_deref() else {
                                eprintln!("error: --local is required for mode r-l");
                                return Ok(ExitCode::from(EXIT_USAGE_ERROR));
                            };
                            let (remote_bind, remote_port) = parse_bind_port(remote_spec)?;
                            let (local_host, local_port) = parse_bind_port(local_spec)?;
                            TunnelMode::RemoteForward {
                                remote_bind,
                                remote_port,
                                local_host,
                                local_port,
                            }
                        }
                        TunnelModeArg::D => {
                            let Some(local_spec) = args.local.as_deref() else {
                                eprintln!("error: --local is required for mode d");
                                return Ok(ExitCode::from(EXIT_USAGE_ERROR));
                            };
                            let (local_bind, local_port) = parse_bind_port(local_spec)?;
                            TunnelMode::LocalDynamic {
                                local_bind,
                                local_port,
                                auth: socks_auth,
                            }
                        }
                        TunnelModeArg::RSocks => {
                            let Some(remote_spec) = args.remote.as_deref() else {
                                eprintln!("error: --remote is required for mode r-socks");
                                return Ok(ExitCode::from(EXIT_USAGE_ERROR));
                            };
                            let (remote_bind, remote_port) = parse_bind_port(remote_spec)?;
                            TunnelMode::RemoteDynamic {
                                remote_bind,
                                remote_port,
                                auth: socks_auth,
                                allow_cidrs: args.allow_cidrs,
                                allow_all: args.allow_all,
                            }
                        }
                    };

                    let cfg = TunnelConfig {
                        id: id.clone(),
                        name: id.clone(),
                        host_id,
                        mode,
                        auto_start: args.auto_start,
                        reconnect: ReconnectConfig::default(),
                        group: None,
                        notes: None,
                    };
                    client.tunnel_upsert(cfg).await?;
                    if json_out {
                        println!("{}", serde_json::json!({ "ok": true, "tunnel_id": id }));
                    } else {
                        println!("Tunnel '{id}' saved.");
                    }
                }
            }
            TunnelAction::Edit { id } => {
                if !interactive_tty {
                    eprintln!("error: `sshtun tunnel edit` requires an interactive TTY.");
                    return Ok(ExitCode::from(EXIT_USAGE_ERROR));
                }
                let existing = client
                    .tunnel_list()
                    .await?
                    .tunnels
                    .into_iter()
                    .find(|t| t.config.id == id)
                    .map(|t| t.config)
                    .ok_or_else(|| format!("tunnel '{id}' not found"))?;
                wizards::run_tunnel_wizard(client, Some(existing)).await?;
            }
            TunnelAction::Delete { id } => {
                let res = client.tunnel_delete(&id).await?;
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else if res.deleted {
                    println!("Tunnel '{id}' deleted.");
                } else {
                    eprintln!("Tunnel '{id}' not found.");
                    return Ok(ExitCode::FAILURE);
                }
            }
        },
        Commands::Up(args) => {
            if !args.all && args.id.is_none() {
                eprintln!("error: specify a tunnel ID or `--all`.");
                return Ok(ExitCode::from(EXIT_USAGE_ERROR));
            }
            let res = client.tunnel_start(args.id, args.all).await?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!("Started: {:?}", res.affected);
                for err in &res.errors {
                    eprintln!("Error: {err}");
                }
            }
        }
        Commands::Down(args) => {
            if !args.all && args.id.is_none() {
                eprintln!("error: specify a tunnel ID or `--all`.");
                return Ok(ExitCode::from(EXIT_USAGE_ERROR));
            }
            let res = client.tunnel_stop(args.id, args.all).await?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!("Stopped: {:?}", res.affected);
                for err in &res.errors {
                    eprintln!("Error: {err}");
                }
            }
        }
        Commands::Restart { id } => {
            let res = client.tunnel_restart(&id).await?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!("Restarted: {:?}", res.affected);
            }
        }
        Commands::Status => {
            let res = client.tunnel_list().await?;
            if json_out {
                println!("{}", serde_json::to_string_pretty(&res.tunnels)?);
            } else {
                print_status_table(&res.tunnels);
            }
        }
        Commands::Logs(args) => {
            let tail = client.logs_tail(args.tunnel_id.clone(), args.lines).await?;
            for entry in tail.logs {
                print_log_entry(&entry, json_out);
            }
            if args.follow {
                let mut rx = client.subscribe_local_events();
                client
                    .events_subscribe(SubscribeEventsParams {
                        include_metrics: false,
                        include_logs: true,
                        tunnel_id: args.tunnel_id,
                    })
                    .await?;
                loop {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => break,
                        ev = rx.recv() => {
                            match ev {
                                Ok(IpcEvent::Log(entry)) => print_log_entry(&entry, json_out),
                                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
        Commands::Config { action } => match action {
            ConfigAction::Reload => {
                let res = client.reload_config().await?;
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    println!(
                        "Reloaded config: {} host(s), {} tunnel(s) (started={}, restarted={}, stopped={}).",
                        res.hosts_count,
                        res.tunnels_count,
                        res.tunnels_started.len(),
                        res.tunnels_restarted.len(),
                        res.tunnels_stopped.len(),
                    );
                }
            }
            ConfigAction::Apply {
                file,
                prune,
                start_auto,
            } => {
                let toml = std::fs::read_to_string(&file)?;
                let res = client.apply_toml(toml, prune, start_auto).await?;
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    println!(
                        "Applied config: {} host(s), {} tunnel(s).",
                        res.hosts_count, res.tunnels_count
                    );
                }
            }
            ConfigAction::Export { out } => {
                let res = client.export_toml().await?;
                if let Some(path) = out {
                    std::fs::write(&path, &res.toml)?;
                    println!("Exported configuration to {}", path.display());
                } else {
                    print!("{}", res.toml);
                }
            }
        },
        Commands::Import(args) => {
            if interactive_tty && !json_out && (args.interactive || args.ssh_config.is_none()) {
                wizards::run_import_wizard(client, args.ssh_config).await?;
            } else {
                let res = client
                    .import_ssh_config(args.ssh_config, Vec::new(), Vec::new(), args.conflict.into())
                    .await?;
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    println!(
                        "Imported {} host(s), {} tunnel(s), skipped {}.",
                        res.imported_hosts.len(),
                        res.imported_tunnels.len(),
                        res.skipped.len()
                    );
                }
            }
        }
        Commands::Daemon(_) | Commands::Tui | Commands::Schema { .. } => unreachable!(),
    }

    Ok(ExitCode::SUCCESS)
}

fn print_log_entry(entry: &sshtun_ipc::LogEntry, json_out: bool) {
    if json_out {
        if let Ok(line) = serde_json::to_string(entry) {
            println!("{line}");
        }
    } else {
        let scope = entry
            .tunnel_id
            .as_deref()
            .or(entry.host_id.as_deref())
            .unwrap_or("daemon");
        println!(
            "{} [{:?}] ({scope}) {}",
            entry.timestamp.format("%Y-%m-%d %H:%M:%S"),
            entry.level,
            entry.message
        );
    }
}

fn parse_host_port(spec: &str, default_port: u16) -> Result<(String, u16), String> {
    let spec = spec.trim();
    if let Some(rest) = spec.strip_prefix('[') {
        if let Some((addr, p)) = rest.split_once("]:") {
            let port = p
                .parse::<u16>()
                .map_err(|_| format!("invalid port in '{spec}'"))?;
            return Ok((addr.to_string(), port));
        }
        return Ok((rest.trim_end_matches(']').to_string(), default_port));
    }
    if let Some((addr, p)) = spec.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return Ok((addr.to_string(), port));
    }
    Ok((spec.to_string(), default_port))
}

fn parse_bind_port(spec: &str) -> Result<(String, u16), String> {
    let spec = spec.trim();
    if let Ok(port) = spec.parse::<u16>() {
        return Ok(("127.0.0.1".to_string(), port));
    }
    if let Some(rest) = spec.strip_prefix('[') {
        let (addr, p) = rest
            .split_once("]:")
            .ok_or_else(|| format!("invalid bracketed address '{spec}'"))?;
        let port = p
            .parse::<u16>()
            .map_err(|_| format!("invalid port in '{spec}'"))?;
        return Ok((addr.to_string(), port));
    }
    let (addr, p) = spec
        .rsplit_once(':')
        .ok_or_else(|| format!("expected '[host:]port', got '{spec}'"))?;
    let port = p
        .parse::<u16>()
        .map_err(|_| format!("invalid port in '{spec}'"))?;
    let bind = if addr.is_empty() || addr == "*" {
        "0.0.0.0".to_string()
    } else {
        addr.to_string()
    };
    Ok((bind, port))
}
