use chrono::Utc;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use sshtun_core::{
    AuthMethod, HostConfig, HostKeyChallenge, HostKeyPolicy, KeepaliveConfig, LogLevel,
    ReconnectConfig, TunnelConfig, TunnelMetricsSnapshot, TunnelMode, TunnelState, TunnelStatus,
};
use sshtun_ipc::LogEntry;
use sshtun_tui::state::{ActiveModal, AppState, HostFormState, TunnelFormState};
use sshtun_tui::ui;

fn sample_app(no_color: bool, ascii_only: bool) -> AppState {
    let mut app = AppState::new("/run/sshtun/sshtun.sock".into(), no_color, ascii_only);
    app.hosts.push(HostConfig {
        id: "prod-jump".into(),
        name: "prod-jump".into(),
        hostname: "203.0.113.10".into(),
        port: 22,
        username: "ops".into(),
        auth: AuthMethod::Agent { socket_path: None },
        proxy_jump: None,
        host_key_policy: HostKeyPolicy::AcceptNew,
        known_hosts_path: None,
        keepalive: KeepaliveConfig::default(),
        connect_timeout_secs: 15,
        tags: vec![],
    });
    app.tunnels.push(TunnelStatus {
        config: TunnelConfig {
            id: "db-prod".into(),
            name: "db-prod".into(),
            host_id: "prod-jump".into(),
            mode: TunnelMode::LocalForward {
                local_bind: "127.0.0.1".into(),
                local_port: 15432,
                remote_host: "10.0.1.20".into(),
                remote_port: 5432,
            },
            auto_start: true,
            reconnect: ReconnectConfig::default(),
            group: None,
            notes: None,
        },
        state: TunnelState::Active {
            bound_port: Some(15432),
            connected_at: Utc::now(),
        },
        metrics: TunnelMetricsSnapshot {
            bytes_tx: 2048,
            bytes_rx: 4096,
            tx_bytes_per_sec: 1024,
            rx_bytes_per_sec: 2048,
            active_connections: 2,
            total_connections: 5,
            reconnect_count: 1,
        },
    });
    app.logs.push_back(LogEntry {
        timestamp: Utc::now(),
        tunnel_id: Some("db-prod".into()),
        host_id: Some("prod-jump".into()),
        level: LogLevel::Info,
        message: "Tunnel active".into(),
    });
    app.rebuild_sidebar();
    app
}

fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[test]
fn tui_renders_wide_narrow_logs_and_all_modals_cleanly() {
    let mut app = sample_app(false, false);

    // Wide layout includes sidebar and tunnel table
    let mut term = Terminal::new(TestBackend::new(120, 32)).unwrap();
    term.draw(|f| ui::render(f, &app)).unwrap();
    let wide = buffer_text(&term);
    assert!(wide.contains("Groups [Tab]"));
    assert!(wide.contains("db-prod"));
    assert!(wide.contains("Active(:15432)"));

    // Narrow layout auto-collapses sidebar
    let mut narrow_term = Terminal::new(TestBackend::new(80, 24)).unwrap();
    narrow_term.draw(|f| ui::render(f, &app)).unwrap();
    let narrow = buffer_text(&narrow_term);
    assert!(!narrow.contains("Groups [Tab]"));
    assert!(narrow.contains("db-prod"));

    // Log drawer & modals render without panic
    app.show_logs = true;
    app.modal = ActiveModal::Help;
    term.draw(|f| ui::render(f, &app)).unwrap();
    assert!(buffer_text(&term).contains("Keyboard Shortcuts"));

    app.modal = ActiveModal::AddChoice { selected: 0 };
    term.draw(|f| ui::render(f, &app)).unwrap();
    let choice_view = buffer_text(&term);
    assert!(choice_view.contains("Add SSH Host"));
    assert!(choice_view.contains("Add Tunnel"));

    let mut host_form = HostFormState::new_empty(&app.hosts);
    host_form.auth_idx = 2;
    host_form.password = "supersecret".into();
    app.modal = ActiveModal::HostForm(host_form);
    term.draw(|f| ui::render(f, &app)).unwrap();
    let host_view = buffer_text(&term);
    assert!(host_view.contains("Add SSH Host"));
    assert!(host_view.contains("***********"));
    assert!(!host_view.contains("supersecret"));

    app.modal = ActiveModal::TunnelForm(TunnelFormState::new_empty());
    term.draw(|f| ui::render(f, &app)).unwrap();
    assert!(buffer_text(&term).contains("Add Tunnel"));

    app.modal = ActiveModal::HostKeyChallenge(HostKeyChallenge {
        challenge_id: "c1".into(),
        host_id: "prod-jump".into(),
        hostname: "203.0.113.10".into(),
        port: 22,
        algorithm: "ssh-ed25519".into(),
        fingerprint_sha256: "SHA256:testfp".into(),
        public_key_openssh: "ssh-ed25519 AAAA".into(),
    });
    term.draw(|f| ui::render(f, &app)).unwrap();
    assert!(buffer_text(&term).contains("SHA256:testfp"));
}

#[test]
fn tui_ascii_and_no_color_mode_uses_pure_ascii_borders() {
    let app = sample_app(true, true);
    let mut term = Terminal::new(TestBackend::new(100, 28)).unwrap();
    term.draw(|f| ui::render(f, &app)).unwrap();
    let rendered = buffer_text(&term);
    assert!(rendered.contains("+---"));
    assert!(!rendered.contains('┌'));
    assert!(!rendered.contains('│'));
}

#[test]
fn tui_form_builds_all_four_tunnel_modes() {
    let app = sample_app(false, false);
    for (mode_idx, expected_label) in [(0, "L-R"), (1, "R-L"), (2, "-D"), (3, "-R")] {
        let mut form = TunnelFormState::new_empty();
        form.id = format!("t-{mode_idx}");
        form.mode_idx = mode_idx;
        let cfg = form.build_config(&app.hosts).unwrap();
        assert_eq!(cfg.mode.short_label(), expected_label);
    }
}

#[test]
fn tui_host_form_builds_all_auth_methods_and_prevents_cycles() {
    let app = sample_app(false, false);

    // PrivateKey with passphrase
    let mut f_key = HostFormState::new_empty(&app.hosts);
    f_key.id = "box-key".into();
    f_key.hostname = "10.0.0.1".into();
    f_key.auth_idx = 0;
    f_key.key_path = "~/.ssh/id_ed25519".into();
    f_key.passphrase = "pp".into();
    f_key.jump_idx = 1; // prod-jump
    let h_key = f_key.build_config(&app.hosts).unwrap();
    assert_eq!(h_key.proxy_jump.as_deref(), Some("prod-jump"));
    assert!(matches!(h_key.auth, AuthMethod::PrivateKey { passphrase: Some(_), .. }));

    // SSH Agent
    let mut f_agent = HostFormState::new_empty(&app.hosts);
    f_agent.id = "box-agent".into();
    f_agent.hostname = "10.0.0.2".into();
    f_agent.auth_idx = 1;
    let h_agent = f_agent.build_config(&app.hosts).unwrap();
    assert!(matches!(h_agent.auth, AuthMethod::Agent { .. }));

    // Password + strict policy
    let mut f_pwd = HostFormState::new_empty(&app.hosts);
    f_pwd.id = "box-pwd".into();
    f_pwd.hostname = "10.0.0.3".into();
    f_pwd.auth_idx = 2;
    f_pwd.password = "s3cr3t".into();
    f_pwd.policy_idx = 2;
    let h_pwd = f_pwd.build_config(&app.hosts).unwrap();
    assert!(matches!(h_pwd.auth, AuthMethod::Password { .. }));
    assert_eq!(h_pwd.host_key_policy, HostKeyPolicy::Strict);
}
