use std::net::TcpListener;
use std::time::Duration;

use sshtun_core::{
    AuthMethod, HostConfig, HostKeyChallenge, HostKeyChallengeHandler, HostKeyDecision,
    HostKeyPolicy, KeepaliveConfig, ReconnectConfig, TunnelConfig, TunnelMode,
};
use sshtun_daemon::challenge::ChallengeBroker;
use sshtun_daemon::{DaemonConfig, start_daemon};
use sshtun_ipc::{ConflictPolicy, IpcClient, IpcEvent, SubscribeEventsParams};
use tokio::sync::broadcast;

fn test_ipc_endpoint(tmp: &tempfile::TempDir, name: &str) -> String {
    #[cfg(windows)]
    {
        let _ = tmp;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!(r"\\.\pipe\sshtun-test-{name}-{}-{nanos}", std::process::id())
    }
    #[cfg(not(windows))]
    {
        tmp.path()
            .join(format!("{name}.sock"))
            .to_string_lossy()
            .into_owned()
    }
}

#[tokio::test]
async fn daemon_full_rpc_lifecycle_and_config_import() {
    let tmp = tempfile::tempdir().unwrap();
    let sock = test_ipc_endpoint(&tmp, "daemon");
    let cfg_path = tmp.path().join("config.toml");
    let audit_path = tmp.path().join("audit.jsonl");

    let daemon = start_daemon(DaemonConfig {
        socket: sock.clone(),
        config_path: cfg_path.clone(),
        audit_path: audit_path.clone(),
        metrics_interval_secs: 1,
        log_buffer_capacity: 200,
        challenge_timeout_secs: 10,
        install_os_signals: false,
    })
    .await
    .unwrap();

    let client = IpcClient::connect(&sock).await.unwrap();

    // 1. Ping & Version
    let ping = client.ping().await.unwrap();
    assert!(ping.ok);
    let ver = client.version().await.unwrap();
    assert_eq!(ver.protocol_version, "1.0");

    // 2. Port probe (free vs occupied)
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();
    assert!(!client.probe_port("127.0.0.1", occupied_port).await.unwrap().available);
    drop(occupied);
    assert!(client.probe_port("127.0.0.1", occupied_port).await.unwrap().available);

    // 3. Host & all 4 tunnel modes upsert + list + TOML export/apply
    let host = HostConfig {
        id: "srv1".into(),
        name: "Server 1".into(),
        hostname: "127.0.0.1".into(),
        port: 2222,
        username: "ops".into(),
        auth: AuthMethod::Agent { socket_path: None },
        proxy_jump: None,
        host_key_policy: HostKeyPolicy::AcceptNew,
        known_hosts_path: None,
        keepalive: KeepaliveConfig::default(),
        connect_timeout_secs: 5,
        tags: vec![],
    };
    client.host_upsert(host).await.unwrap();
    assert_eq!(client.host_list().await.unwrap().hosts.len(), 1);

    let four_modes = vec![
        (
            "t-lr",
            TunnelMode::LocalForward {
                local_bind: "127.0.0.1".into(),
                local_port: 15432,
                remote_host: "10.0.0.5".into(),
                remote_port: 5432,
            },
        ),
        (
            "t-rl",
            TunnelMode::RemoteForward {
                remote_bind: "127.0.0.1".into(),
                remote_port: 18080,
                local_host: "127.0.0.1".into(),
                local_port: 8080,
            },
        ),
        (
            "t-d",
            TunnelMode::LocalDynamic {
                local_bind: "127.0.0.1".into(),
                local_port: 1080,
                auth: None,
            },
        ),
        (
            "t-r",
            TunnelMode::RemoteDynamic {
                remote_bind: "127.0.0.1".into(),
                remote_port: 10808,
                auth: None,
                allow_cidrs: vec!["192.168.50.0/24".into()],
                allow_all: false,
            },
        ),
    ];

    for (id, mode) in four_modes {
        client
            .tunnel_upsert(TunnelConfig {
                id: id.into(),
                name: id.into(),
                host_id: "srv1".into(),
                mode,
                auto_start: false,
                reconnect: ReconnectConfig::default(),
                group: None,
                notes: None,
            })
            .await
            .unwrap();
    }
    assert_eq!(client.tunnel_list().await.unwrap().tunnels.len(), 4);

    // Export TOML and re-apply
    let exported = client.export_toml().await.unwrap();
    assert!(exported.toml.contains("r-socks"));
    let applied = client.apply_toml(exported.toml, true, false).await.unwrap();
    assert_eq!(applied.hosts_count, 1);
    assert_eq!(applied.tunnels_count, 4);

    // 4. SSH config preview & import with conflict policy
    let ssh_cfg_path = tmp.path().join("ssh_config");
    std::fs::write(
        &ssh_cfg_path,
        "Host imported-box\n  HostName 10.1.2.3\n  User admin\n  DynamicForward 127.0.0.1:1081\n",
    )
    .unwrap();
    let preview = client
        .preview_ssh_config(Some(ssh_cfg_path.to_string_lossy().into_owned()))
        .await
        .unwrap();
    assert_eq!(preview.hosts.len(), 1);
    assert_eq!(preview.tunnels.len(), 1);

    let imp = client
        .import_ssh_config(
            Some(ssh_cfg_path.to_string_lossy().into_owned()),
            vec![],
            vec![],
            ConflictPolicy::Skip,
        )
        .await
        .unwrap();
    assert_eq!(imp.imported_hosts, vec!["imported-box"]);
    assert_eq!(imp.imported_tunnels.len(), 1);

    // Second import with Skip skips duplicates; Rename creates `-2`
    let imp_skip = client
        .import_ssh_config(
            Some(ssh_cfg_path.to_string_lossy().into_owned()),
            vec![],
            vec![],
            ConflictPolicy::Skip,
        )
        .await
        .unwrap();
    assert!(imp_skip.imported_hosts.is_empty());
    assert!(!imp_skip.skipped.is_empty());

    let imp_rename = client
        .import_ssh_config(
            Some(ssh_cfg_path.to_string_lossy().into_owned()),
            vec![],
            vec![],
            ConflictPolicy::Rename,
        )
        .await
        .unwrap();
    assert_eq!(imp_rename.imported_hosts, vec!["imported-box-2"]);

    // 5. Manual TOML edit + `config.reload` RPC (and invalid TOML rejection)
    let mut manual_toml = std::fs::read_to_string(&cfg_path).unwrap();
    manual_toml.push_str(
        "\n[[hosts]]\nid = \"manual-vim-host\"\nhostname = \"10.8.8.8\"\nport = 22\nusername = \"ops\"\n[hosts.auth]\ntype = \"agent\"\n",
    );
    std::fs::write(&cfg_path, &manual_toml).unwrap();
    let reload_res = client.reload_config().await.unwrap();
    assert!(
        client
            .host_list()
            .await
            .unwrap()
            .hosts
            .iter()
            .any(|h| h.id == "manual-vim-host")
    );
    assert!(reload_res.hosts_count >= 2);
    assert!(audit_path.exists(), "audit.jsonl must be written");

    // 6. Trigger reconnect (OS wake-from-sleep / network change hook) & logs tail
    let wakeup = client
        .trigger_reconnect(Some("power_resume".into()))
        .await
        .unwrap();
    assert!(wakeup.triggered);
    assert_eq!(wakeup.reason, "power_resume");

    let logs = client.logs_tail(None, 20).await.unwrap();
    assert!(!logs.logs.is_empty());
    assert!(
        logs.logs
            .iter()
            .any(|l| l.message.contains("power_resume")),
        "expected wakeup reconnect audit log entry"
    );

    // 6. Shutdown via RPC removes socket cleanly
    client.shutdown().await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), daemon.join_handle)
        .await
        .unwrap();
    #[cfg(not(windows))]
    assert!(!std::path::Path::new(&sock).exists());
}

#[tokio::test]
async fn challenge_broker_broadcasts_and_dismisses_other_clients() {
    let (tx, mut rx_client_a) = broadcast::channel::<IpcEvent>(16);
    let mut rx_client_b = tx.subscribe();
    let broker = ChallengeBroker::new(tx, Duration::from_secs(5));

    let challenge = HostKeyChallenge {
        challenge_id: "chal-123".into(),
        host_id: "prod".into(),
        hostname: "203.0.113.10".into(),
        port: 22,
        algorithm: "ssh-ed25519".into(),
        fingerprint_sha256: "SHA256:abc123".into(),
        public_key_openssh: "ssh-ed25519 AAAA...".into(),
    };

    let verify_fut = broker.verify_unknown_host_key(challenge.clone());
    tokio::pin!(verify_fut);

    let (decision, _) = tokio::join!(
        verify_fut,
        async {
            // Both clients receive AuthHostKeyVerify
            assert!(matches!(
                rx_client_a.recv().await.unwrap(),
                IpcEvent::AuthHostKeyVerify(_)
            ));
            assert!(matches!(
                rx_client_b.recv().await.unwrap(),
                IpcEvent::AuthHostKeyVerify(_)
            ));
            // Client A resolves it
            assert!(broker.respond("chal-123", HostKeyDecision::AcceptAndSave));
            // Client B immediately receives AuthChallengeResolved to close its modal
            let resolved = rx_client_b.recv().await.unwrap();
            assert!(matches!(
                resolved,
                IpcEvent::AuthChallengeResolved {
                    ref challenge_id,
                    decision: HostKeyDecision::AcceptAndSave
                } if challenge_id == "chal-123"
            ));
        }
    );

    assert_eq!(decision, HostKeyDecision::AcceptAndSave);
}

#[tokio::test]
async fn event_subscription_pushes_realtime_metrics() {
    let tmp = tempfile::tempdir().unwrap();
    let sock = test_ipc_endpoint(&tmp, "ev");
    let cfg_path = tmp.path().join("ev-config.toml");
    let audit_path = tmp.path().join("ev-audit.jsonl");

    let daemon = start_daemon(DaemonConfig {
        socket: sock.clone(),
        config_path: cfg_path,
        audit_path,
        metrics_interval_secs: 1,
        log_buffer_capacity: 100,
        challenge_timeout_secs: 5,
        install_os_signals: false,
    })
    .await
    .unwrap();

    let client = IpcClient::connect(&sock).await.unwrap();
    let mut events = client.subscribe_local_events();
    client
        .events_subscribe(SubscribeEventsParams {
            include_metrics: true,
            include_logs: true,
            tunnel_id: None,
        })
        .await
        .unwrap();

    // Trigger a state change event by attempting to start a tunnel pointing to an unreachable host
    client
        .host_upsert(HostConfig {
            id: "dead".into(),
            name: "dead".into(),
            hostname: "127.0.0.1".into(),
            port: 1,
            username: "u".into(),
            auth: AuthMethod::Password {
                password: "p".into(),
            },
            proxy_jump: None,
            host_key_policy: HostKeyPolicy::InsecureAcceptAll,
            known_hosts_path: None,
            keepalive: KeepaliveConfig::default(),
            connect_timeout_secs: 1,
            tags: vec![],
        })
        .await
        .unwrap();
    client
        .tunnel_upsert(TunnelConfig {
            id: "dead-t".into(),
            name: "dead-t".into(),
            host_id: "dead".into(),
            mode: TunnelMode::LocalDynamic {
                local_bind: "127.0.0.1".into(),
                local_port: 0,
                auth: None,
            },
            auto_start: false,
            reconnect: ReconnectConfig {
                enabled: false,
                ..Default::default()
            },
            group: None,
            notes: None,
        })
        .await
        .unwrap();
    client
        .tunnel_start(Some("dead-t".into()), false)
        .await
        .unwrap();

    // Expect at least one pushed event (state change or log) within 3s.
    let ev = tokio::time::timeout(Duration::from_secs(3), events.recv())
        .await
        .expect("timed out waiting for pushed IPC event")
        .unwrap();
    assert!(matches!(
        ev,
        IpcEvent::TunnelStateChanged { .. } | IpcEvent::Log(_) | IpcEvent::MetricsSnapshot { .. }
    ));

    daemon.stop().await;
}
