use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use sshtun_core::{
    AuthMethod, CoreEvent, HostConfig, HostKeyPolicy, KeepaliveConfig, ReconnectConfig, Socks5Auth,
    TunnelConfig, TunnelManager, TunnelMode, TunnelState,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn key_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("SSHTUN_E2E_KEY_DIR") {
        PathBuf::from(dir)
    } else {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/docker/.generated")
    }
}

fn bastion_host(id: &str, auth: AuthMethod, policy: HostKeyPolicy, known_hosts: Option<String>) -> HostConfig {
    HostConfig {
        id: id.into(),
        name: id.into(),
        hostname: "127.0.0.1".into(),
        port: 2222,
        username: "testuser".into(),
        auth,
        proxy_jump: None,
        host_key_policy: policy,
        known_hosts_path: known_hosts,
        keepalive: KeepaliveConfig {
            interval_secs: 2,
            max_missed: 2,
        },
        connect_timeout_secs: 10,
        tags: vec!["e2e".into()],
    }
}

fn default_key_auth() -> AuthMethod {
    AuthMethod::PrivateKey {
        key_path: key_dir().join("id_ed25519").to_string_lossy().into_owned(),
        passphrase: None,
    }
}

async fn wait_until_active(manager: &TunnelManager, tunnel_id: &str, timeout: Duration) -> u16 {
    let deadline = Instant::now() + timeout;
    loop {
        let status = manager.tunnel_status(tunnel_id).await.unwrap();
        if let TunnelState::Active {
            bound_port: Some(port),
            ..
        } = status.state
        {
            return port;
        }
        if let TunnelState::Error { reason } = status.state {
            panic!("tunnel '{tunnel_id}' entered Error state: {reason}");
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for tunnel '{tunnel_id}' to become Active; last state: {:?}",
            status.state
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn make_payload(size: usize) -> Vec<u8> {
    (0..size)
        .map(|i| ((i.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8)
        .collect()
}

async fn verify_stream_echo(mut stream: TcpStream, size: usize) -> f64 {
    let payload = make_payload(size);
    let expected = payload.clone();
    let start = Instant::now();

    let (mut reader, mut writer) = stream.split();
    let write_fut = async move {
        writer.write_all(&payload).await.unwrap();
        writer.flush().await.unwrap();
    };
    let read_fut = async move {
        let mut received = vec![0u8; size];
        reader.read_exact(&mut received).await.unwrap();
        received
    };

    let (_, received) = tokio::join!(write_fut, read_fut);
    let elapsed = start.elapsed().as_secs_f64();
    assert_eq!(received.len(), expected.len());
    assert_eq!(received, expected, "echoed payload corrupted");
    (size as f64 / (1024.0 * 1024.0)) / elapsed.max(1e-6)
}

async fn socks5_connect_stream(
    proxy_port: u16,
    auth: Option<(&str, &str)>,
    dst_host: &str,
    dst_port: u16,
) -> Result<TcpStream, i32> {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("connect to local SOCKS5 proxy");
    let _ = stream.set_nodelay(true);

    if let Some((user, pass)) = auth {
        stream.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut sel = [0u8; 2];
        stream.read_exact(&mut sel).await.unwrap();
        if sel != [0x05, 0x02] {
            return Err(-1);
        }
        let mut sub = vec![0x01, user.len() as u8];
        sub.extend_from_slice(user.as_bytes());
        sub.push(pass.len() as u8);
        sub.extend_from_slice(pass.as_bytes());
        stream.write_all(&sub).await.unwrap();
        let mut aresp = [0u8; 2];
        stream.read_exact(&mut aresp).await.unwrap();
        if aresp != [0x01, 0x00] {
            return Err(-2);
        }
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut sel = [0u8; 2];
        stream.read_exact(&mut sel).await.unwrap();
        if sel != [0x05, 0x00] {
            return Err(-1);
        }
    }

    let mut req = vec![0x05, 0x01, 0x00];
    if let Ok(ip) = dst_host.parse::<std::net::Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&ip.octets());
    } else {
        req.push(0x03);
        req.push(dst_host.len() as u8);
        req.extend_from_slice(dst_host.as_bytes());
    }
    req.extend_from_slice(&dst_port.to_be_bytes());
    stream.write_all(&req).await.unwrap();

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await.unwrap();
    let rep_code = hdr[1];
    match hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await.unwrap();
        }
        0x03 => {
            let dlen = stream.read_u8().await.unwrap() as usize;
            let mut rest = vec![0u8; dlen + 2];
            stream.read_exact(&mut rest).await.unwrap();
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await.unwrap();
        }
        _ => {}
    }

    if rep_code != 0 {
        return Err(i32::from(rep_code));
    }
    Ok(stream)
}

fn run_bastion_probe(args: &[&str]) -> serde_json::Value {
    let output = Command::new("docker")
        .arg("exec")
        .arg("sshtun-bastion")
        .arg("python3")
        .arg("/usr/local/bin/probe_client.py")
        .args(args)
        .output()
        .expect("failed to execute docker exec probe_client.py");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "failed to parse probe JSON ({e}): exit={:?}, stdout={stdout:?}, stderr={stderr:?}",
            output.status.code()
        )
    })
}

#[tokio::test]
#[ignore = "requires Docker integration topology (run scripts/run_phase1_e2e.sh)"]
async fn e2e_l_r_local_forward_throughput_and_metrics() {
    let manager = TunnelManager::new(None, None).unwrap();
    manager
        .upsert_host(bastion_host(
            "bastion",
            default_key_auth(),
            HostKeyPolicy::InsecureAcceptAll,
            None,
        ))
        .await
        .unwrap();

    manager
        .upsert_tunnel(TunnelConfig {
            id: "lr-dmz".into(),
            name: "L-R to dmz-backend".into(),
            host_id: "bastion".into(),
            mode: TunnelMode::LocalForward {
                local_bind: "127.0.0.1".into(),
                local_port: 0,
                remote_host: "dmz-backend".into(),
                remote_port: 9000,
            },
            auto_start: false,
            reconnect: ReconnectConfig::default(),
            group: None,
            notes: None,
        })
        .await
        .unwrap();

    manager.start_tunnel("lr-dmz").await.unwrap();
    let local_port = wait_until_active(&manager, "lr-dmz", Duration::from_secs(15)).await;

    let size = 4 * 1024 * 1024; // 4 MiB
    let stream = TcpStream::connect(("127.0.0.1", local_port)).await.unwrap();
    let mib_s = verify_stream_echo(stream, size).await;
    println!("[L-R] 4 MiB echo throughput: {mib_s:.2} MiB/s");

    tokio::time::sleep(Duration::from_millis(100)).await;
    let status = manager.tunnel_status("lr-dmz").await.unwrap();
    assert!(status.metrics.bytes_tx >= size as u64);
    assert!(status.metrics.bytes_rx >= size as u64);
    assert_eq!(status.metrics.active_connections, 0);
    assert_eq!(status.metrics.total_connections, 1);

    manager.shutdown().await;
}

#[tokio::test]
#[ignore = "requires Docker integration topology (run scripts/run_phase1_e2e.sh)"]
async fn e2e_proxyjump_and_transport_multiplexing() {
    let manager = TunnelManager::new(None, None).unwrap();
    manager
        .upsert_host(bastion_host(
            "bastion",
            default_key_auth(),
            HostKeyPolicy::InsecureAcceptAll,
            None,
        ))
        .await
        .unwrap();

    let mut remote_ssh = bastion_host(
        "remote-ssh",
        default_key_auth(),
        HostKeyPolicy::InsecureAcceptAll,
        None,
    );
    remote_ssh.hostname = "172.30.10.20".into();
    remote_ssh.port = 22;
    remote_ssh.proxy_jump = Some("bastion".into());
    manager.upsert_host(remote_ssh).await.unwrap();

    // Two tunnels targeting the same ProxyJump host -> must multiplex onto 1 SSH transport!
    manager
        .upsert_tunnel(TunnelConfig {
            id: "pj-lr".into(),
            name: "ProxyJump L-R".into(),
            host_id: "remote-ssh".into(),
            mode: TunnelMode::LocalForward {
                local_bind: "127.0.0.1".into(),
                local_port: 0,
                remote_host: "172.30.20.30".into(), // remote-backend on internal remote_net
                remote_port: 9000,
            },
            auto_start: false,
            reconnect: ReconnectConfig::default(),
            group: None,
            notes: None,
        })
        .await
        .unwrap();

    manager
        .upsert_tunnel(TunnelConfig {
            id: "pj-socks".into(),
            name: "ProxyJump -D".into(),
            host_id: "remote-ssh".into(),
            mode: TunnelMode::LocalDynamic {
                local_bind: "127.0.0.1".into(),
                local_port: 0,
                auth: None,
            },
            auto_start: false,
            reconnect: ReconnectConfig::default(),
            group: None,
            notes: None,
        })
        .await
        .unwrap();

    // Start concurrently to verify single-flight multiplexing lock.
    let (r1, r2) = tokio::join!(
        manager.start_tunnel("pj-lr"),
        manager.start_tunnel("pj-socks")
    );
    r1.unwrap();
    r2.unwrap();

    let lr_port = wait_until_active(&manager, "pj-lr", Duration::from_secs(15)).await;
    let socks_port = wait_until_active(&manager, "pj-socks", Duration::from_secs(15)).await;

    // Verify transport multiplexing: exactly 2 transports (bastion + remote-ssh) for 2 tunnels.
    assert_eq!(manager.active_session_count(), 2);
    let sid1 = manager.active_session_id("remote-ssh").unwrap();

    let size = 2 * 1024 * 1024;
    let lr_stream = TcpStream::connect(("127.0.0.1", lr_port)).await.unwrap();
    let socks_stream = socks5_connect_stream(socks_port, None, "remote-backend", 9000)
        .await
        .expect("ProxyJump SOCKS5 connect by remote DNS hostname failed");

    let (m1, m2) = tokio::join!(
        verify_stream_echo(lr_stream, size),
        verify_stream_echo(socks_stream, size)
    );
    println!("[ProxyJump Multiplexed] L-R: {m1:.2} MiB/s, -D (remote DNS): {m2:.2} MiB/s");

    let sid2 = manager.active_session_id("remote-ssh").unwrap();
    assert_eq!(sid1, sid2, "tunnels did not stay multiplexed on the same SSH transport");

    manager.shutdown().await;
}

#[tokio::test]
#[ignore = "requires Docker integration topology (run scripts/run_phase1_e2e.sh)"]
async fn e2e_r_l_remote_forward_throughput_and_metrics() {
    let manager = TunnelManager::new(None, None).unwrap();
    manager
        .upsert_host(bastion_host(
            "bastion",
            default_key_auth(),
            HostKeyPolicy::InsecureAcceptAll,
            None,
        ))
        .await
        .unwrap();

    manager
        .upsert_tunnel(TunnelConfig {
            id: "rl-local".into(),
            name: "R-L to local-allowed".into(),
            host_id: "bastion".into(),
            mode: TunnelMode::RemoteForward {
                remote_bind: "127.0.0.1".into(),
                remote_port: 18080,
                local_host: "172.30.30.10".into(), // local-allowed container reachable from host
                local_port: 9000,
            },
            auto_start: false,
            reconnect: ReconnectConfig::default(),
            group: None,
            notes: None,
        })
        .await
        .unwrap();

    manager.start_tunnel("rl-local").await.unwrap();
    let remote_port = wait_until_active(&manager, "rl-local", Duration::from_secs(15)).await;
    assert_eq!(remote_port, 18080);

    let size = 2 * 1024 * 1024;
    let size_str = size.to_string();
    let res = tokio::task::spawn_blocking(move || {
        run_bastion_probe(&["tcp-echo", "127.0.0.1", "18080", &size_str])
    })
    .await
    .unwrap();
    assert_eq!(res["ok"], true, "R-L probe failed: {res}");
    println!(
        "[R-L] 2 MiB reverse forward echo completed in {}ms",
        res["elapsed_ms"]
    );

    tokio::time::sleep(Duration::from_millis(100)).await;
    let status = manager.tunnel_status("rl-local").await.unwrap();
    assert!(status.metrics.bytes_tx >= size as u64);
    assert!(status.metrics.bytes_rx >= size as u64);
    assert_eq!(status.metrics.active_connections, 0);

    manager.shutdown().await;
}

#[tokio::test]
#[ignore = "requires Docker integration topology (run scripts/run_phase1_e2e.sh)"]
async fn e2e_d_local_dynamic_socks5_auth_remote_dns_and_throughput() {
    let manager = TunnelManager::new(None, None).unwrap();
    manager
        .upsert_host(bastion_host(
            "bastion",
            default_key_auth(),
            HostKeyPolicy::InsecureAcceptAll,
            None,
        ))
        .await
        .unwrap();

    manager
        .upsert_tunnel(TunnelConfig {
            id: "d-auth".into(),
            name: "-D SOCKS5 with auth".into(),
            host_id: "bastion".into(),
            mode: TunnelMode::LocalDynamic {
                local_bind: "127.0.0.1".into(),
                local_port: 0,
                auth: Some(Socks5Auth {
                    username: "sshtun".into(),
                    password: "s3cr3t".into(),
                }),
            },
            auto_start: false,
            reconnect: ReconnectConfig::default(),
            group: None,
            notes: None,
        })
        .await
        .unwrap();

    manager.start_tunnel("d-auth").await.unwrap();
    let socks_port = wait_until_active(&manager, "d-auth", Duration::from_secs(15)).await;

    // 1. Wrong password must fail RFC 1929 auth (-2)
    let bad = socks5_connect_stream(socks_port, Some(("sshtun", "wrong")), "dmz-backend", 9000).await;
    assert_eq!(bad.unwrap_err(), -2, "expected SOCKS5 auth rejection");

    // 2. Valid auth + remote DNS hostname resolution (`dmz-backend`)
    let stream = socks5_connect_stream(socks_port, Some(("sshtun", "s3cr3t")), "dmz-backend", 9000)
        .await
        .expect("SOCKS5 -D connect with valid credentials failed");
    let mib_s = verify_stream_echo(stream, 2 * 1024 * 1024).await;
    println!("[-D] 2 MiB authenticated SOCKS5 (remote DNS) throughput: {mib_s:.2} MiB/s");

    manager.shutdown().await;
}

#[tokio::test]
#[ignore = "requires Docker integration topology (run scripts/run_phase1_e2e.sh)"]
async fn e2e_r_reverse_socks5_and_cidr_acl() {
    let manager = TunnelManager::new(None, None).unwrap();
    manager
        .upsert_host(bastion_host(
            "bastion",
            default_key_auth(),
            HostKeyPolicy::InsecureAcceptAll,
            None,
        ))
        .await
        .unwrap();

    manager
        .upsert_tunnel(TunnelConfig {
            id: "rsocks-acl".into(),
            name: "-R Reverse SOCKS5 with CIDR ACL".into(),
            host_id: "bastion".into(),
            mode: TunnelMode::RemoteDynamic {
                remote_bind: "127.0.0.1".into(),
                remote_port: 10808,
                auth: Some(Socks5Auth {
                    username: "revuser".into(),
                    password: "revpass".into(),
                }),
                allow_cidrs: vec!["172.30.30.0/24".into()],
                allow_all: false,
            },
            auto_start: false,
            reconnect: ReconnectConfig::default(),
            group: None,
            notes: None,
        })
        .await
        .unwrap();

    manager.start_tunnel("rsocks-acl").await.unwrap();
    let remote_port = wait_until_active(&manager, "rsocks-acl", Duration::from_secs(15)).await;
    assert_eq!(remote_port, 10808);

    // 1. Allowed subnet target (172.30.30.10:9000) succeeds with 2 MiB transfer!
    let ok_res = tokio::task::spawn_blocking(|| {
        run_bastion_probe(&[
            "socks5-connect",
            "127.0.0.1",
            "10808",
            "172.30.30.10",
            "9000",
            "2097152",
            "--user",
            "revuser",
            "--password",
            "revpass",
        ])
    })
    .await
    .unwrap();
    assert_eq!(ok_res["ok"], true, "-R allowed target failed: {ok_res}");
    assert_eq!(ok_res["reply_code"], 0);
    println!(
        "[-R] 2 MiB reverse SOCKS5 to allowed CIDR completed in {}ms",
        ok_res["elapsed_ms"]
    );

    // 2. Disallowed subnet target (172.30.31.10:9000) MUST be blocked with reply code 0x02!
    let blocked_res = tokio::task::spawn_blocking(|| {
        run_bastion_probe(&[
            "socks5-connect",
            "127.0.0.1",
            "10808",
            "172.30.31.10",
            "9000",
            "64",
            "--user",
            "revuser",
            "--password",
            "revpass",
        ])
    })
    .await
    .unwrap();
    assert_eq!(blocked_res["ok"], false);
    assert_eq!(
        blocked_res["reply_code"], 2,
        "expected RFC 1928 ConnectionNotAllowed (0x02) for blocked subnet, got: {blocked_res}"
    );

    // 3. Disallowed loopback target (127.0.0.1:2222) MUST also be blocked with reply code 0x02!
    let loopback_res = tokio::task::spawn_blocking(|| {
        run_bastion_probe(&[
            "socks5-connect",
            "127.0.0.1",
            "10808",
            "127.0.0.1",
            "2222",
            "64",
            "--user",
            "revuser",
            "--password",
            "revpass",
        ])
    })
    .await
    .unwrap();
    assert_eq!(loopback_res["ok"], false);
    assert_eq!(
        loopback_res["reply_code"], 2,
        "expected RFC 1928 ConnectionNotAllowed (0x02) for loopback, got: {loopback_res}"
    );

    // 4. Wrong SOCKS5 auth must fail (-2)
    let bad_auth = tokio::task::spawn_blocking(|| {
        run_bastion_probe(&[
            "socks5-connect",
            "127.0.0.1",
            "10808",
            "172.30.30.10",
            "9000",
            "64",
            "--user",
            "revuser",
            "--password",
            "badpass",
        ])
    })
    .await
    .unwrap();
    assert_eq!(bad_auth["ok"], false);
    assert_eq!(bad_auth["reply_code"], -2);

    manager.shutdown().await;
}

#[tokio::test]
#[ignore = "requires Docker integration topology (run scripts/run_phase1_e2e.sh)"]
async fn e2e_disconnect_and_exponential_backoff_reconnect() {
    let manager = TunnelManager::new(None, None).unwrap();
    let mut events = manager.subscribe_events();

    manager
        .upsert_host(bastion_host(
            "bastion",
            default_key_auth(),
            HostKeyPolicy::InsecureAcceptAll,
            None,
        ))
        .await
        .unwrap();

    let fast_reconnect = ReconnectConfig {
        enabled: true,
        initial_delay_ms: 300,
        max_delay_ms: 1500,
        backoff_factor: 1.8,
        jitter_ratio: 0.1,
        max_retries: None,
    };

    manager
        .upsert_tunnel(TunnelConfig {
            id: "rec-lr".into(),
            name: "Reconnect L-R".into(),
            host_id: "bastion".into(),
            mode: TunnelMode::LocalForward {
                local_bind: "127.0.0.1".into(),
                local_port: 19101,
                remote_host: "dmz-backend".into(),
                remote_port: 9000,
            },
            auto_start: false,
            reconnect: fast_reconnect.clone(),
            group: None,
            notes: None,
        })
        .await
        .unwrap();

    manager
        .upsert_tunnel(TunnelConfig {
            id: "rec-rl".into(),
            name: "Reconnect R-L".into(),
            host_id: "bastion".into(),
            mode: TunnelMode::RemoteForward {
                remote_bind: "127.0.0.1".into(),
                remote_port: 18081,
                local_host: "172.30.30.10".into(),
                local_port: 9000,
            },
            auto_start: false,
            reconnect: fast_reconnect,
            group: None,
            notes: None,
        })
        .await
        .unwrap();

    manager.start_tunnel("rec-lr").await.unwrap();
    manager.start_tunnel("rec-rl").await.unwrap();
    wait_until_active(&manager, "rec-lr", Duration::from_secs(15)).await;
    wait_until_active(&manager, "rec-rl", Duration::from_secs(15)).await;

    let session_before = manager.active_session_id("bastion").unwrap();

    // Verify traffic works before restart
    let s1 = TcpStream::connect(("127.0.0.1", 19101)).await.unwrap();
    verify_stream_echo(s1, 65536).await;

    // Simulate real server/network outage by restarting the bastion container!
    println!("[Reconnect] Restarting sshtun-bastion container to simulate outage...");
    let status = tokio::task::spawn_blocking(|| {
        Command::new("docker")
            .args(["restart", "sshtun-bastion"])
            .status()
            .expect("docker restart failed")
    })
    .await
    .unwrap();
    assert!(status.success(), "docker restart sshtun-bastion failed");

    // Observe Reconnecting state event and wait for both tunnels to return to Active on a new session.
    let mut saw_reconnecting = false;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        while let Ok(ev) = events.try_recv() {
            if let CoreEvent::TunnelStateChanged {
                state: TunnelState::Reconnecting { .. },
                ..
            } = ev
            {
                saw_reconnecting = true;
            }
        }

        let s_lr = manager.tunnel_status("rec-lr").await.unwrap();
        let s_rl = manager.tunnel_status("rec-rl").await.unwrap();
        let cur_session = manager.active_session_id("bastion");
        if matches!(s_lr.state, TunnelState::Active { .. })
            && matches!(s_rl.state, TunnelState::Active { .. })
            && s_lr.metrics.reconnect_count >= 1
            && s_rl.metrics.reconnect_count >= 1
            && cur_session.is_some_and(|sid| sid != session_before)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for auto-reconnect; lr={:?} (rec={}), rl={:?} (rec={})",
            s_lr.state,
            s_lr.metrics.reconnect_count,
            s_rl.state,
            s_rl.metrics.reconnect_count
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    assert!(saw_reconnecting, "expected to observe Reconnecting state event");
    println!("[Reconnect] Both L-R and R-L recovered onto new multiplexed SSH transport!");

    // Verify BOTH L-R and R-L carry traffic cleanly after automatic recovery!
    let s2 = TcpStream::connect(("127.0.0.1", 19101)).await.unwrap();
    verify_stream_echo(s2, 131072).await;

    let rl_after = tokio::task::spawn_blocking(|| {
        run_bastion_probe(&["tcp-echo", "127.0.0.1", "18081", "131072"])
    })
    .await
    .unwrap();
    assert_eq!(rl_after["ok"], true, "R-L failed after reconnect: {rl_after}");

    manager.shutdown().await;
}

#[tokio::test]
#[ignore = "requires Docker integration topology (run scripts/run_phase1_e2e.sh)"]
async fn e2e_auth_methods_and_tofu_known_hosts() {
    let tmp = tempfile::tempdir().unwrap();
    let kh_path = tmp.path().join("known_hosts").to_string_lossy().into_owned();

    let manager = TunnelManager::new(None, None).unwrap();

    // 1. Strict policy rejects unknown bastion host key
    manager
        .upsert_host(bastion_host(
            "strict-first",
            default_key_auth(),
            HostKeyPolicy::Strict,
            Some(kh_path.clone()),
        ))
        .await
        .unwrap();
    let r_strict = manager.test_host("strict-first").await;
    assert!(!r_strict.reachable, "Strict policy should reject unknown key");

    // 2. AcceptNew accepts and persists host key to temp known_hosts
    manager
        .upsert_host(bastion_host(
            "tofu-accept",
            default_key_auth(),
            HostKeyPolicy::AcceptNew,
            Some(kh_path.clone()),
        ))
        .await
        .unwrap();
    let r_tofu = manager.test_host("tofu-accept").await;
    assert!(r_tofu.reachable, "AcceptNew failed: {}", r_tofu.message);

    // 3. Strict policy NOW succeeds because known_hosts has bastion's key
    let r_strict2 = manager.test_host("strict-first").await;
    assert!(
        r_strict2.reachable,
        "Strict policy should succeed after TOFU learn: {}",
        r_strict2.message
    );

    // 4. Passphrase-protected Ed25519 key succeeds
    manager
        .upsert_host(bastion_host(
            "enc-key",
            AuthMethod::PrivateKey {
                key_path: key_dir()
                    .join("id_ed25519_enc")
                    .to_string_lossy()
                    .into_owned(),
                passphrase: Some("keypass123".into()),
            },
            HostKeyPolicy::Strict,
            Some(kh_path.clone()),
        ))
        .await
        .unwrap();
    let r_enc = manager.test_host("enc-key").await;
    assert!(r_enc.reachable, "Passphrase key auth failed: {}", r_enc.message);

    // 5. Password authentication succeeds
    manager
        .upsert_host(bastion_host(
            "pwd-auth",
            AuthMethod::Password {
                password: "testpass".into(),
            },
            HostKeyPolicy::Strict,
            Some(kh_path),
        ))
        .await
        .unwrap();
    let r_pwd = manager.test_host("pwd-auth").await;
    assert!(r_pwd.reachable, "Password auth failed: {}", r_pwd.message);

    manager.shutdown().await;
}
