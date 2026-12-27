#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use sshtun_ipc::framing::{read_json_frame, write_json_frame};
use sshtun_ipc::{
    IpcListener, PeerAuthPolicy, RpcRequest, RpcResponse, generate_ipc_schema_json,
};

#[tokio::test]
async fn length_prefixed_framing_roundtrip() {
    let (mut client, mut server) = tokio::io::duplex(8192);
    let req = RpcRequest::new(42, "system.ping", serde_json::json!({"hello": "world"}));
    write_json_frame(&mut client, &req).await.unwrap();
    let decoded: RpcRequest = read_json_frame(&mut server).await.unwrap().unwrap();
    assert_eq!(decoded.id, 42);
    assert_eq!(decoded.method, "system.ping");

    let resp = RpcResponse::ok(42, serde_json::json!({"ok": true}));
    write_json_frame(&mut server, &resp).await.unwrap();
    let decoded_resp: RpcResponse = read_json_frame(&mut client).await.unwrap().unwrap();
    assert_eq!(decoded_resp.id, 42);
    assert!(decoded_resp.error.is_none());

    // Clean EOF returns None
    drop(client);
    let eof: Option<RpcRequest> = read_json_frame(&mut server).await.unwrap();
    assert!(eof.is_none());
}

#[test]
fn ipc_json_schema_exports_complete_catalog() {
    let json = generate_ipc_schema_json().unwrap();
    let val: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(val["title"], "IpcSchemaCatalog");
    let defs = val["$defs"].as_object().expect("schema $defs missing");
    assert!(defs.contains_key("TunnelMode"));
    assert!(defs.contains_key("HostKeyChallenge"));
    assert!(defs.contains_key("IpcEvent"));
    assert!(defs.contains_key("RpcRequest"));
    assert!(defs.contains_key("RpcResponse"));
    assert!(defs.contains_key("TriggerReconnectResult"));
}

#[cfg(unix)]
#[tokio::test]
async fn unix_listener_enforces_0600_and_peercred() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("test.sock");
    let listener =
        IpcListener::bind(sock_path.to_str().unwrap(), PeerAuthPolicy::user_only()).unwrap();

    let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "user-only IPC socket must be 0600");

    let accept_task = tokio::spawn(async move { listener.accept().await });
    let _client = sshtun_ipc::transport::connect(sock_path.to_str().unwrap())
        .await
        .unwrap();
    let _server = accept_task.await.unwrap().unwrap();
}

#[cfg(windows)]
#[tokio::test]
async fn windows_listener_enforces_sddl_and_accepts_client() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let pipe = format!(
        r"\\.\pipe\sshtun-ipc-proto-test-{}-{nanos}",
        std::process::id()
    );
    let listener = IpcListener::bind(&pipe, PeerAuthPolicy::user_only()).unwrap();
    let sddl = listener.inspect_dacl_sddl().await.unwrap();
    let sid = sshtun_ipc::transport::current_windows_user_sid().unwrap();
    assert!(sddl.starts_with("D:P"));
    assert!(sddl.contains(";;;SY)"));
    let has_user_ace = sddl.contains(&format!(";;;{sid})"))
        || (sid.ends_with("-500") && sddl.contains(";;;LA)"))
        || (sid == "S-1-5-18" && sddl.contains(";;;SY)"));
    assert!(
        has_user_ace,
        "expected current user SID '{sid}' (or LA alias for RID-500) in SDDL: {sddl}"
    );

    let accept_task = tokio::spawn(async move { listener.accept().await });
    let _client = sshtun_ipc::transport::connect(&pipe).await.unwrap();
    let _server = accept_task.await.unwrap().unwrap();
}
