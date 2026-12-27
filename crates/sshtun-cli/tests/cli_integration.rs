use std::process::{Command, Stdio};

use sshtun_daemon::{DaemonConfig, start_daemon};

fn sshtun_bin() -> &'static str {
    env!("CARGO_BIN_EXE_sshtun")
}

#[test]
fn non_interactive_and_piped_invocations_exit_2_without_blocking() {
    let cases: &[&[&str]] = &[
        &[],
        &["--non-interactive"],
        &["tui"],
        &["--non-interactive", "tui"],
        &["host", "add"],
        &["--non-interactive", "host", "add", "myhost"],
        &["tunnel", "add"],
        &["--non-interactive", "tunnel", "add", "t1", "--host", "h1", "--mode", "l-r"],
        &["up"],
        &["down"],
    ];

    // Note: commands that require daemon connection (host add / tunnel add) will check args after connecting,
    // except no-subcommand and `tui` which exit 2 before connecting. Let's test the no-daemon cases here
    // and daemon-connected cases in `cli_non_interactive_crud_and_exit_codes`.
    for args in &cases[..4] {
        let out = Command::new(sshtun_bin())
            .args(*args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("failed to spawn sshtun");
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit code 2 for args {:?}, got {:?}; stderr={}",
            args,
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn cli_schema_command_outputs_valid_json_schema() {
    let out = Command::new(sshtun_bin())
        .arg("schema")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["title"], "IpcSchemaCatalog");
}

#[tokio::test]
async fn cli_non_interactive_crud_and_pipe_guard_against_live_daemon() {
    let tmp = tempfile::tempdir().unwrap();
    #[cfg(windows)]
    let sock = {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!(r"\\.\pipe\sshtun-cli-test-{}-{nanos}", std::process::id())
    };
    #[cfg(not(windows))]
    let sock = tmp.path().join("cli.sock").to_string_lossy().into_owned();
    let cfg_path = tmp.path().join("cli-config.toml");
    let audit_path = tmp.path().join("cli-audit.jsonl");

    let daemon = start_daemon(DaemonConfig {
        socket: sock.clone(),
        config_path: cfg_path.clone(),
        audit_path: audit_path.clone(),
        metrics_interval_secs: 1,
        log_buffer_capacity: 100,
        challenge_timeout_secs: 5,
        install_os_signals: false,
    })
    .await
    .unwrap();

    let sock_clone = sock.clone();
    tokio::task::spawn_blocking(move || {
        // 1. Piped missing-args commands MUST exit 2 immediately without blocking!
        for args in [
            vec!["--socket", &sock_clone, "--non-interactive", "host", "add"],
            vec!["--socket", &sock_clone, "host", "add"],
            vec!["--socket", &sock_clone, "--non-interactive", "tunnel", "add"],
            vec!["--socket", &sock_clone, "tunnel", "add"],
            vec!["--socket", &sock_clone, "up"],
            vec!["--socket", &sock_clone, "down"],
        ] {
            let out = Command::new(sshtun_bin())
                .args(&args)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert_eq!(
                out.status.code(),
                Some(2),
                "expected exit code 2 for {args:?}, got {:?}, stderr={}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            );
        }

        // 2. Non-interactive Ping & Host + all 4 tunnel modes creation
        let ping = Command::new(sshtun_bin())
            .args(["--socket", &sock_clone, "--json", "ping"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(ping.status.success());
        let ping_json: serde_json::Value = serde_json::from_slice(&ping.stdout).unwrap();
        assert_eq!(ping_json["ping"]["ok"], true);

        let add_host = Command::new(sshtun_bin())
            .args([
                "--socket",
                &sock_clone,
                "--non-interactive",
                "host",
                "add",
                "prod-jump",
                "--addr",
                "203.0.113.10:22",
                "--user",
                "ops",
                "--key",
                "/etc/sshtun/keys/id_ed25519",
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(add_host.status.success(), "{}", String::from_utf8_lossy(&add_host.stderr));

        for t_args in [
            vec![
                "tunnel", "add", "db-prod", "--host", "prod-jump", "--mode", "l-r",
                "--local", "127.0.0.1:15432", "--remote", "10.0.1.20:5432", "--auto-start",
            ],
            vec![
                "tunnel", "add", "webhook", "--host", "prod-jump", "--mode", "r-l",
                "--remote", "127.0.0.1:18080", "--local", "127.0.0.1:8080",
            ],
            vec![
                "tunnel", "add", "corp-socks", "--host", "prod-jump", "--mode", "d",
                "--local", "127.0.0.1:1080",
            ],
            vec![
                "tunnel", "add", "lab-rsocks", "--host", "prod-jump", "--mode", "r-socks",
                "--remote", "127.0.0.1:10808", "--allow-cidr", "192.168.50.0/24",
            ],
        ] {
            let out = Command::new(sshtun_bin())
                .args(["--socket", &sock_clone, "--non-interactive"])
                .args(&t_args)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(out.status.success(), "failed {t_args:?}: {}", String::from_utf8_lossy(&out.stderr));
        }

        // 3. `status --json` returns all 4 tunnels
        let st = Command::new(sshtun_bin())
            .args(["--socket", &sock_clone, "status", "--json"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(st.status.success());
        let tunnels: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
        assert_eq!(tunnels.as_array().unwrap().len(), 4);

        // 4. `config export` produces valid TOML with all 4 modes
        let exp = Command::new(sshtun_bin())
            .args(["--socket", &sock_clone, "config", "export"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(exp.status.success());
        let toml_str = String::from_utf8_lossy(&exp.stdout);
        assert!(toml_str.contains("db-prod"));
        assert!(toml_str.contains("lab-rsocks"));
        assert!(toml_str.contains("192.168.50.0/24"));

        // 5. `config reload` picks up manual TOML edits on disk
        let mut on_disk = std::fs::read_to_string(&cfg_path).unwrap();
        on_disk.push_str(
            "\n[[hosts]]\nid = \"reloaded-cli-host\"\nhostname = \"10.7.7.7\"\nport = 22\nusername = \"ops\"\n[hosts.auth]\ntype = \"agent\"\n",
        );
        std::fs::write(&cfg_path, &on_disk).unwrap();
        let rel = Command::new(sshtun_bin())
            .args(["--socket", &sock_clone, "--json", "config", "reload"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(rel.status.success(), "{}", String::from_utf8_lossy(&rel.stderr));
        let rel_json: serde_json::Value = serde_json::from_slice(&rel.stdout).unwrap();
        assert_eq!(rel_json["hosts_count"], 2);
        assert!(audit_path.exists());
    })
    .await
    .unwrap();

    daemon.stop().await;
}
