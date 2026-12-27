use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;

use russh::keys::ssh_key::{Algorithm, PrivateKey};
use sshtun_core::acl::{CidrAcl, Socks5Target};
use sshtun_core::config::ssh_config::parse_ssh_config_str;
use sshtun_core::config::toml_io::DeclarativeConfig;
use sshtun_core::error::CoreError;
use sshtun_core::host_key::{HostKeyChallengeHandler, verify_server_host_key};
use sshtun_core::manager::compute_backoff_delay;
use sshtun_core::models::{
    AuthMethod, HostConfig, HostKeyChallenge, HostKeyDecision, HostKeyPolicy, KeepaliveConfig,
    ReconnectConfig, Socks5Auth, TunnelConfig, TunnelMode,
};
use sshtun_core::socks5::{Socks5ConnectFuture, Socks5Connector, serve_socks5_connection};
use sshtun_core::ssh::handler::ForwardRegistry;
use sshtun_core::storage::Store;
use sshtun_core::tunnel::TunnelMetrics;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

fn sample_host(id: &str, proxy_jump: Option<&str>) -> HostConfig {
    HostConfig {
        id: id.into(),
        name: id.into(),
        hostname: format!("{id}.example.internal"),
        port: 22,
        username: "ops".into(),
        auth: AuthMethod::PrivateKey {
            key_path: "~/.ssh/id_ed25519".into(),
            passphrase: None,
        },
        proxy_jump: proxy_jump.map(String::from),
        host_key_policy: HostKeyPolicy::AcceptNew,
        known_hosts_path: None,
        keepalive: KeepaliveConfig::default(),
        connect_timeout_secs: 10,
        tags: vec![],
    }
}

#[test]
fn cidr_acl_allows_and_denies_properly() {
    // Empty allowlist with allow_all=false must be fail-closed.
    let closed = CidrAcl::from_config(&[], false).unwrap();
    assert!(!closed.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
    assert!(!closed.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10))));

    // Explicit allowlist
    let acl = CidrAcl::from_config(&["192.168.50.0/24".into(), "fd00:1234::/32".into()], false)
        .unwrap();
    assert!(acl.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 42))));
    assert!(!acl.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 51, 1))));
    assert!(acl.is_ip_allowed(IpAddr::V6("fd00:1234::1".parse::<Ipv6Addr>().unwrap())));
    assert!(!acl.is_ip_allowed(IpAddr::V6("fd00:9999::1".parse::<Ipv6Addr>().unwrap())));

    // IPv4-mapped IPv6 address must be checked against IPv4 CIDR as well
    let mapped = Ipv4Addr::new(192, 168, 50, 7).to_ipv6_mapped();
    assert!(acl.is_ip_allowed(IpAddr::V6(mapped)));
    let mapped_denied = Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped();
    assert!(!acl.is_ip_allowed(IpAddr::V6(mapped_denied)));

    // Invalid CIDR must error
    assert!(matches!(
        CidrAcl::from_config(&["not-a-cidr".into()], false),
        Err(CoreError::InvalidCidr { .. })
    ));
}

#[test]
fn declarative_toml_roundtrip_and_cycle_detection() {
    let cfg = DeclarativeConfig {
        version: 1,
        hosts: vec![
            sample_host("jump", None),
            sample_host("target", Some("jump")),
        ],
        tunnels: vec![
            TunnelConfig {
                id: "db".into(),
                name: "DB".into(),
                host_id: "target".into(),
                mode: TunnelMode::LocalForward {
                    local_bind: "127.0.0.1".into(),
                    local_port: 15432,
                    remote_host: "10.0.1.20".into(),
                    remote_port: 5432,
                },
                auto_start: true,
                reconnect: ReconnectConfig::default(),
                group: Some("prod".into()),
                notes: None,
            },
            TunnelConfig {
                id: "rsocks".into(),
                name: "Reverse SOCKS".into(),
                host_id: "jump".into(),
                mode: TunnelMode::RemoteDynamic {
                    remote_bind: "127.0.0.1".into(),
                    remote_port: 10808,
                    auth: None,
                    allow_cidrs: vec!["192.168.50.0/24".into()],
                    allow_all: false,
                },
                auto_start: false,
                reconnect: ReconnectConfig::default(),
                group: None,
                notes: None,
            },
        ],
    };

    let toml_str = cfg.to_toml_string().unwrap();
    let parsed = DeclarativeConfig::from_toml_str(&toml_str).unwrap();
    assert_eq!(parsed.hosts.len(), 2);
    assert_eq!(parsed.tunnels.len(), 2);

    // Cycle detection: a -> b -> a
    let cyclic = DeclarativeConfig {
        version: 1,
        hosts: vec![sample_host("a", Some("b")), sample_host("b", Some("a"))],
        tunnels: vec![],
    };
    assert!(matches!(
        cyclic.validate(),
        Err(CoreError::ProxyJumpCycle(_))
    ));

    // Validate the checked-in Phase 1 sample TOML file
    let example_path =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/sshtun.phase1.toml");
    let loaded = DeclarativeConfig::from_toml_file(&example_path).unwrap();
    assert_eq!(loaded.hosts.len(), 2);
    assert_eq!(loaded.tunnels.len(), 4);
}

#[test]
fn pure_text_toml_atomic_store_conf_d_backups_and_jsonl_rotation() {
    use sshtun_core::StoreOptions;

    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("config.toml");
    let audit_path = tmp.path().join("audit.jsonl");

    // Configure small audit threshold (200 bytes) to exercise JSONL rotation directly.
    let store = Store::open_with_options(StoreOptions {
        config_path: cfg_path.clone(),
        audit_path: audit_path.clone(),
        max_backups: 3,
        max_audit_bytes: 200,
        audit_retention_days: 30,
    })
    .unwrap();

    let h1 = sample_host("bastion", None);
    store.upsert_host(&h1).unwrap();
    assert_eq!(store.get_host("bastion").unwrap().unwrap().id, "bastion");
    assert!(cfg_path.exists(), "config.toml must be written atomically");

    let t1 = TunnelConfig {
        id: "socks-d".into(),
        name: "SOCKS".into(),
        host_id: "bastion".into(),
        mode: TunnelMode::LocalDynamic {
            local_bind: "127.0.0.1".into(),
            local_port: 1080,
            auth: None,
        },
        auto_start: true,
        reconnect: ReconnectConfig::default(),
        group: None,
        notes: None,
    };
    store.upsert_tunnel(&t1).unwrap();
    assert_eq!(store.list_tunnels().unwrap().len(), 1);
    assert!(
        tmp.path().join("config.toml.bak").exists(),
        "rolling .bak backup must be created on update"
    );

    // Ensure no leftover temp files remain in directory
    for entry in std::fs::read_dir(tmp.path()).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.contains(".tmp."), "stray temp file left behind: {name}");
    }

    let exported = store.export_declarative().unwrap();
    assert_eq!(exported.hosts.len(), 1);
    assert_eq!(exported.tunnels.len(), 1);

    // Apply declarative with prune removes old entries
    let replacement = DeclarativeConfig {
        version: 1,
        hosts: vec![sample_host("new-host", None)],
        tunnels: vec![],
    };
    store.apply_declarative(&replacement, true).unwrap();
    assert_eq!(store.list_hosts().unwrap().len(), 1);
    assert_eq!(store.list_hosts().unwrap()[0].id, "new-host");
    assert_eq!(store.list_tunnels().unwrap().len(), 0);

    // Test conf.d/*.toml fragment merging + hot reload
    let conf_d = tmp.path().join("conf.d");
    std::fs::create_dir_all(&conf_d).unwrap();
    std::fs::write(
        conf_d.join("10-extra.toml"),
        r#"
[[hosts]]
id = "frag-host"
hostname = "10.9.9.9"
port = 22
username = "ops"
[hosts.auth]
type = "agent"
"#,
    )
    .unwrap();
    let reloaded = store.reload_from_disk().unwrap();
    assert_eq!(reloaded.hosts.len(), 2);
    assert!(store.get_host("frag-host").unwrap().is_some());

    // Invalid TOML syntax in conf.d must fail pre-validation without corrupting live state
    std::fs::write(conf_d.join("99-broken.toml"), "not valid [[[ toml").unwrap();
    assert!(store.reload_from_disk().is_err());
    assert_eq!(store.list_hosts().unwrap().len(), 2);
    std::fs::remove_file(conf_d.join("99-broken.toml")).unwrap();

    // Verify JSONL audit log exists and size rotation produced at least one rotated file
    assert!(audit_path.exists());
    assert!(!store.list_audit_events(10).unwrap().is_empty());
    let rotated_count = std::fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with("audit.") && n.ends_with(".jsonl") && n != "audit.jsonl"
        })
        .count();
    assert!(rotated_count >= 1, "expected rotated audit.*.jsonl file");
}

#[test]
fn ssh_config_parser_extracts_all_four_modes() {
    let raw = r#"
Host bastion
    HostName 203.0.113.10
    Port 2222
    User ops
    IdentityFile ~/.ssh/id_ed25519
    LocalForward 127.0.0.1:15432 10.0.1.20:5432
    RemoteForward 127.0.0.1:18080 127.0.0.1:8080
    DynamicForward 127.0.0.1:1080
    RemoteForward 127.0.0.1:10808

Host internal-app
    HostName 10.0.2.5
    User deploy
    ProxyJump bastion
"#;
    let preview = parse_ssh_config_str(raw);
    assert_eq!(preview.hosts.len(), 2);
    assert_eq!(preview.hosts[1].proxy_jump.as_deref(), Some("bastion"));
    assert_eq!(preview.tunnels.len(), 4);
    assert!(matches!(
        preview.tunnels[0].mode,
        TunnelMode::LocalForward { .. }
    ));
    assert!(matches!(
        preview.tunnels[1].mode,
        TunnelMode::RemoteForward { .. }
    ));
    assert!(matches!(
        preview.tunnels[2].mode,
        TunnelMode::RemoteDynamic { .. }
    ));
    assert!(matches!(
        preview.tunnels[3].mode,
        TunnelMode::LocalDynamic { .. }
    ));
}

#[test]
fn forward_registry_normalizes_addresses() {
    let reg = ForwardRegistry::new();
    let _rx = reg.register("127.0.0.1", 18080);
    assert!(reg.lookup("localhost", 18080).is_some());
    assert!(reg.lookup("::1", 18080).is_some());
    assert!(reg.lookup("0.0.0.0", 18080).is_some());
    assert!(reg.lookup("127.0.0.1", 19999).is_none());
}

#[test]
fn backoff_delay_respects_exponential_bounds() {
    let cfg = ReconnectConfig {
        enabled: true,
        initial_delay_ms: 100,
        max_delay_ms: 1000,
        backoff_factor: 2.0,
        jitter_ratio: 0.0,
        max_retries: None,
    };
    assert_eq!(compute_backoff_delay(&cfg, 1).as_millis(), 100);
    assert_eq!(compute_backoff_delay(&cfg, 2).as_millis(), 200);
    assert_eq!(compute_backoff_delay(&cfg, 3).as_millis(), 400);
    assert_eq!(compute_backoff_delay(&cfg, 10).as_millis(), 1000);
}

struct MockInteractive(HostKeyDecision);
impl HostKeyChallengeHandler for MockInteractive {
    fn verify_unknown_host_key(
        &self,
        _challenge: HostKeyChallenge,
    ) -> Pin<Box<dyn Future<Output = HostKeyDecision> + Send + '_>> {
        let d = self.0;
        Box::pin(async move { d })
    }
}

#[tokio::test]
async fn host_key_tofu_policies_work() {
    let tmp = tempfile::tempdir().unwrap();
    let kh_path = tmp.path().join("known_hosts");

    let key1 = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
        .unwrap()
        .public_key()
        .clone();
    let key2 = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
        .unwrap()
        .public_key()
        .clone();

    let mut host = sample_host("tofu-host", None);
    host.known_hosts_path = Some(kh_path.to_string_lossy().into_owned());

    // Strict rejects unknown key
    host.host_key_policy = HostKeyPolicy::Strict;
    assert!(matches!(
        verify_server_host_key(&host, &key1, None).await,
        Err(CoreError::HostKeyVerification { .. })
    ));

    // Interactive Reject rejects
    host.host_key_policy = HostKeyPolicy::Interactive;
    let rejecter: Arc<dyn HostKeyChallengeHandler> =
        Arc::new(MockInteractive(HostKeyDecision::Reject));
    assert!(verify_server_host_key(&host, &key1, Some(&rejecter)).await.is_err());

    // AcceptNew accepts and persists key1
    host.host_key_policy = HostKeyPolicy::AcceptNew;
    assert!(verify_server_host_key(&host, &key1, None).await.unwrap());

    // Strict now accepts key1 because it's persisted
    host.host_key_policy = HostKeyPolicy::Strict;
    assert!(verify_server_host_key(&host, &key1, None).await.unwrap());

    // Any policy (other than InsecureAcceptAll) rejects key2 as HostKeyChanged (MITM)
    host.host_key_policy = HostKeyPolicy::AcceptNew;
    assert!(matches!(
        verify_server_host_key(&host, &key2, None).await,
        Err(CoreError::HostKeyChanged { .. })
    ));
}

struct EchoConnector {
    deny_acl: bool,
}

impl Socks5Connector for EchoConnector {
    type Outbound = DuplexStream;

    fn connect(&self, target: Socks5Target) -> Socks5ConnectFuture<'_, Self::Outbound> {
        let deny_acl = self.deny_acl;
        Box::pin(async move {
            if deny_acl {
                return Err(CoreError::AclDenied {
                    target: target.to_string(),
                    reason: "blocked by mock acl".into(),
                });
            }
            let (outbound, mut peer) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = peer.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if peer.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
            Ok((
                outbound,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999),
            ))
        })
    }
}

#[tokio::test]
async fn socks5_engine_auth_echo_and_acl_reply_codes() {
    // 1. Authenticated echo over domain target
    let (mut client, server) = tokio::io::duplex(4096);
    let auth = Socks5Auth {
        username: "alice".into(),
        password: "secret".into(),
    };
    let metrics = Arc::new(TunnelMetrics::new());
    let metrics_srv = metrics.clone();
    let srv_task = tokio::spawn(async move {
        let conn = EchoConnector { deny_acl: false };
        serve_socks5_connection(server, Some(&auth), &conn, metrics_srv).await
    });

    // Greeting offering USERPASS (0x02)
    client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    let mut sel = [0u8; 2];
    client.read_exact(&mut sel).await.unwrap();
    assert_eq!(sel, [0x05, 0x02]);

    // RFC 1929 auth
    let mut auth_req = vec![0x01, 5];
    auth_req.extend_from_slice(b"alice");
    auth_req.push(6);
    auth_req.extend_from_slice(b"secret");
    client.write_all(&auth_req).await.unwrap();
    let mut auth_resp = [0u8; 2];
    client.read_exact(&mut auth_resp).await.unwrap();
    assert_eq!(auth_resp, [0x01, 0x00]);

    // CONNECT domain example.local:8080
    let domain = b"example.local";
    let mut req = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
    req.extend_from_slice(domain);
    req.extend_from_slice(&8080u16.to_be_bytes());
    client.write_all(&req).await.unwrap();

    let mut rep = [0u8; 10];
    client.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[0], 0x05);
    assert_eq!(rep[1], 0x00); // Succeeded

    // Send payload and verify echo
    client.write_all(b"hello-socks5").await.unwrap();
    let mut echo = [0u8; 12];
    client.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"hello-socks5");
    drop(client);
    let _ = srv_task.await;

    let snap = metrics.snapshot();
    assert!(snap.bytes_tx >= 12);
    assert!(snap.bytes_rx >= 12);
    assert_eq!(snap.active_connections, 0);

    // 2. ACL denial returns RFC 1928 code 0x02 (ConnectionNotAllowed)
    let (mut client2, server2) = tokio::io::duplex(4096);
    let metrics2 = Arc::new(TunnelMetrics::new());
    let srv_task2 = tokio::spawn(async move {
        let conn = EchoConnector { deny_acl: true };
        serve_socks5_connection(server2, None, &conn, metrics2).await
    });
    client2.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut sel2 = [0u8; 2];
    client2.read_exact(&mut sel2).await.unwrap();
    assert_eq!(sel2, [0x05, 0x00]);

    client2
        .write_all(&[0x05, 0x01, 0x00, 0x01, 10, 0, 0, 5, 0x00, 0x50])
        .await
        .unwrap();
    let mut rep2 = [0u8; 10];
    client2.read_exact(&mut rep2).await.unwrap();
    assert_eq!(rep2[1], 0x02); // ConnectionNotAllowed
    drop(client2);
    assert!(matches!(srv_task2.await.unwrap(), Err(CoreError::AclDenied { .. })));
}
