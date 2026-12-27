use std::path::{Path, PathBuf};

use crate::error::{IpcError, IpcResult};

/// Default Linux system-wide daemon socket path (systemd service).
pub const SYSTEM_LINUX_SOCKET: &str = "/run/sshtun/sshtun.sock";

/// Resolve the default IPC endpoint when the daemon starts without an explicit `--socket`.
pub fn default_daemon_endpoint() -> String {
    if let Ok(env_sock) = std::env::var("SSHTUN_SOCKET")
        && !env_sock.trim().is_empty()
    {
        return env_sock;
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = dirs::home_dir() {
            return home
                .join("Library")
                .join("Application Support")
                .join("sshtun")
                .join("sshtun.sock")
                .to_string_lossy()
                .into_owned();
        }
        return "/tmp/sshtun.sock".to_string();
    }

    #[cfg(target_os = "linux")]
    {
        let uid = nix::unistd::Uid::current().as_raw();
        if uid == 0 {
            return SYSTEM_LINUX_SOCKET.to_string();
        }
        if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
            && !xdg.trim().is_empty()
        {
            return PathBuf::from(xdg)
                .join("sshtun.sock")
                .to_string_lossy()
                .into_owned();
        }
        format!("/tmp/sshtun-{uid}.sock")
    }

    #[cfg(windows)]
    {
        let user = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_string());
        format!(r"\\.\pipe\sshtun-{user}")
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        "/tmp/sshtun.sock".to_string()
    }
}

/// Resolve the default IPC endpoint for clients (CLI / TUI / GUI).
/// On Linux, prefers `$XDG_RUNTIME_DIR/sshtun.sock` if present, then `/run/sshtun/sshtun.sock`
/// if present (system systemd service), falling back to `default_daemon_endpoint()`.
pub fn default_client_endpoint() -> String {
    if let Ok(env_sock) = std::env::var("SSHTUN_SOCKET")
        && !env_sock.trim().is_empty()
    {
        return env_sock;
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
            && !xdg.trim().is_empty()
        {
            let user_sock = PathBuf::from(&xdg).join("sshtun.sock");
            if user_sock.exists() {
                return user_sock.to_string_lossy().into_owned();
            }
        }
        if Path::new(SYSTEM_LINUX_SOCKET).exists() {
            return SYSTEM_LINUX_SOCKET.to_string();
        }
    }

    default_daemon_endpoint()
}

/// Policy controlling socket file permissions and OS peer credential verification.
#[derive(Debug, Clone)]
pub struct PeerAuthPolicy {
    /// Allowed Unix group name (e.g. `"sshtun"` for `/run/sshtun/sshtun.sock` with mode `0660`).
    /// When `None`, socket mode is `0600` and only the daemon's own UID (or root) is allowed.
    pub allowed_group: Option<String>,
}

impl PeerAuthPolicy {
    pub fn user_only() -> Self {
        Self {
            allowed_group: None,
        }
    }

    pub fn system_group(group: impl Into<String>) -> Self {
        Self {
            allowed_group: Some(group.into()),
        }
    }

    /// Infer an appropriate peer auth policy from the socket path.
    pub fn for_endpoint(endpoint: &str) -> Self {
        if endpoint.starts_with("/run/sshtun/") || endpoint.starts_with("/var/run/sshtun/") {
            Self::system_group("sshtun")
        } else {
            Self::user_only()
        }
    }
}

#[cfg(unix)]
pub use unix_impl::{IpcListener, IpcStream, connect};

#[cfg(windows)]
pub use windows_impl::{IpcListener, IpcStream, connect};

#[cfg(unix)]
mod unix_impl {
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use tokio::net::{UnixListener, UnixStream};
    use tracing::{debug, warn};

    use super::{IpcError, IpcResult, PeerAuthPolicy};

    pub type IpcStream = UnixStream;

    pub struct IpcListener {
        listener: UnixListener,
        socket_path: PathBuf,
        policy: PeerAuthPolicy,
        allowed_gid: Option<u32>,
        daemon_uid: u32,
    }

    impl IpcListener {
        /// Bind a Unix Domain Socket listener, applying `0660` (group) or `0600` (user) permissions.
        pub fn bind(endpoint: &str, policy: PeerAuthPolicy) -> IpcResult<Self> {
            let socket_path = PathBuf::from(endpoint);
            if let Some(parent) = socket_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            // Remove stale socket file if present.
            if socket_path.exists() {
                std::fs::remove_file(&socket_path)?;
            }

            let listener = UnixListener::bind(&socket_path)?;

            let daemon_uid = nix::unistd::Uid::current().as_raw();
            let mut allowed_gid = None;

            if let Some(group_name) = &policy.allowed_group {
                match nix::unistd::Group::from_name(group_name) {
                    Ok(Some(grp)) => {
                        allowed_gid = Some(grp.gid.as_raw());
                        // Best-effort chgrp to the allowed group (succeeds for root or group member).
                        let _ = nix::unistd::chown(&socket_path, None, Some(grp.gid));
                        std::fs::set_permissions(
                            &socket_path,
                            std::fs::Permissions::from_mode(0o660),
                        )?;
                    }
                    Ok(None) | Err(_) => {
                        // Group doesn't exist in this environment; fall back safely to 0600.
                        warn!(
                            group = %group_name,
                            path = %socket_path.display(),
                            "IPC group not found; tightening socket permissions to 0600"
                        );
                        std::fs::set_permissions(
                            &socket_path,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                    }
                }
            } else {
                std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;
            }

            Ok(Self {
                listener,
                socket_path,
                policy,
                allowed_gid,
                daemon_uid,
            })
        }

        pub fn endpoint(&self) -> String {
            self.socket_path.to_string_lossy().into_owned()
        }

        /// Accept a new connection and enforce OS-level peer credentials (`SO_PEERCRED` / `LOCAL_PEERCRED`).
        pub async fn accept(&self) -> IpcResult<IpcStream> {
            loop {
                let (stream, _) = self.listener.accept().await?;
                match self.verify_peer(&stream) {
                    Ok(()) => return Ok(stream),
                    Err(e) => {
                        warn!(error = %e, "Rejected unauthorized IPC peer connection");
                        drop(stream);
                    }
                }
            }
        }

        fn verify_peer(&self, stream: &UnixStream) -> IpcResult<()> {
            let cred = stream.peer_cred()?;
            let uid = cred.uid();
            let gid = cred.gid();

            // Always allow root and the daemon's own UID.
            if uid == 0 || uid == self.daemon_uid {
                debug!(uid, gid, "IPC peer authorized (root/self)");
                return Ok(());
            }

            // Allow members of the configured group (primary GID or supplementary group).
            if let Some(target_gid) = self.allowed_gid {
                if gid == target_gid {
                    debug!(uid, gid, "IPC peer authorized (primary gid)");
                    return Ok(());
                }
                if let Some(group_name) = &self.policy.allowed_group
                    && is_uid_in_group(uid, group_name)
                {
                    debug!(uid, gid, group = %group_name, "IPC peer authorized (supplementary group)");
                    return Ok(());
                }
            }

            Err(IpcError::PeerUnauthorized {
                uid,
                gid,
                reason: format!(
                    "caller uid={uid} gid={gid} does not match daemon uid={} or allowed group {:?}",
                    self.daemon_uid, self.policy.allowed_group
                ),
            })
        }
    }

    impl Drop for IpcListener {
        fn drop(&mut self) {
            if Path::new(&self.socket_path).exists() {
                let _ = std::fs::remove_file(&self.socket_path);
            }
        }
    }

    fn is_uid_in_group(uid: u32, group_name: &str) -> bool {
        let Ok(Some(user)) = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)) else {
            return false;
        };
        let Ok(Some(group)) = nix::unistd::Group::from_name(group_name) else {
            return false;
        };
        group.mem.iter().any(|m| m == &user.name)
    }

    pub async fn connect(endpoint: &str) -> IpcResult<IpcStream> {
        let stream = UnixStream::connect(endpoint).await?;
        Ok(stream)
    }
}

#[cfg(windows)]
mod windows_impl {
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions};

    use super::{IpcResult, PeerAuthPolicy};

    pub enum IpcStream {
        Server(NamedPipeServer),
        Client(NamedPipeClient),
    }

    impl tokio::io::AsyncRead for IpcStream {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match self.get_mut() {
                IpcStream::Server(s) => std::pin::Pin::new(s).poll_read(cx, buf),
                IpcStream::Client(c) => std::pin::Pin::new(c).poll_read(cx, buf),
            }
        }
    }

    impl tokio::io::AsyncWrite for IpcStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            match self.get_mut() {
                IpcStream::Server(s) => std::pin::Pin::new(s).poll_write(cx, buf),
                IpcStream::Client(c) => std::pin::Pin::new(c).poll_write(cx, buf),
            }
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match self.get_mut() {
                IpcStream::Server(s) => std::pin::Pin::new(s).poll_flush(cx),
                IpcStream::Client(c) => std::pin::Pin::new(c).poll_flush(cx),
            }
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match self.get_mut() {
                IpcStream::Server(s) => std::pin::Pin::new(s).poll_shutdown(cx),
                IpcStream::Client(c) => std::pin::Pin::new(c).poll_shutdown(cx),
            }
        }
    }

    pub struct IpcListener {
        pipe_name: String,
    }

    impl IpcListener {
        pub fn bind(endpoint: &str, _policy: PeerAuthPolicy) -> IpcResult<Self> {
            Ok(Self {
                pipe_name: endpoint.to_string(),
            })
        }

        pub fn endpoint(&self) -> String {
            self.pipe_name.clone()
        }

        pub async fn accept(&self) -> IpcResult<IpcStream> {
            let server = ServerOptions::new()
                .reject_remote_clients(true)
                .create(&self.pipe_name)?;
            server.connect().await?;
            Ok(IpcStream::Server(server))
        }
    }

    pub async fn connect(endpoint: &str) -> IpcResult<IpcStream> {
        let client = ClientOptions::new().open(endpoint)?;
        Ok(IpcStream::Client(client))
    }
}
