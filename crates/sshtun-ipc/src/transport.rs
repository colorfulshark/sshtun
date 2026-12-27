#[cfg(target_os = "linux")]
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
        "/tmp/sshtun.sock".to_string()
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
        if let Ok(sid) = current_windows_user_sid() {
            return format!(r"\\.\pipe\sshtun-{sid}");
        }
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
pub use windows_impl::{
    IpcListener, IpcStream, build_pipe_sddl, connect, current_windows_user_sid,
};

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

    #[cfg(test)]
    mod tests {
        use std::os::unix::fs::PermissionsExt;

        use super::*;
        use crate::transport::PeerAuthPolicy;

        #[cfg(target_os = "macos")]
        #[test]
        fn default_endpoint_uses_macos_application_support() {
            use crate::transport::default_daemon_endpoint;
            if std::env::var("SSHTUN_SOCKET").is_err() {
                let ep = default_daemon_endpoint();
                assert!(
                    ep.ends_with("Library/Application Support/sshtun/sshtun.sock"),
                    "expected macOS Application Support socket path, got '{ep}'"
                );
            }
        }

        #[tokio::test]
        async fn uds_enforces_0600_and_peer_uid_verification() {
            let dir = tempfile::tempdir().unwrap();
            let sock = dir.path().join("sshtun-test.sock");
            let ep = sock.to_string_lossy().into_owned();

            let listener = IpcListener::bind(&ep, PeerAuthPolicy::user_only()).unwrap();
            let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0600 permissions, got {:o}", mode);

            let accept_task = tokio::spawn(async move {
                let stream = listener.accept().await.unwrap();
                let cred = stream.peer_cred().unwrap();
                assert_eq!(cred.uid(), nix::unistd::Uid::current().as_raw());
            });
            let _client = connect(&ep).await.unwrap();
            accept_task.await.unwrap();
        }
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::ptr;
    use std::time::Duration;

    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };
    use tokio::sync::Mutex;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_PIPE_BUSY, GetLastError, HANDLE, HLOCAL,
        LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
        SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use super::{IpcError, IpcResult, PeerAuthPolicy};

    /// Query the current process user's Windows Security Identifier (e.g. `S-1-5-21-...`).
    pub fn current_windows_user_sid() -> IpcResult<String> {
        let mut token: HANDLE = ptr::null_mut();
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 {
            return Err(IpcError::Io(std::io::Error::last_os_error()));
        }

        let res = (|| -> IpcResult<String> {
            let mut needed: u32 = 0;
            let ok1 = unsafe {
                GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed)
            };
            if ok1 == 0 {
                let err = unsafe { GetLastError() };
                if err != ERROR_INSUFFICIENT_BUFFER {
                    return Err(IpcError::Io(std::io::Error::from_raw_os_error(err as i32)));
                }
            }

            let mut buf = vec![0u8; needed as usize];
            let ok2 = unsafe {
                GetTokenInformation(
                    token,
                    TokenUser,
                    buf.as_mut_ptr().cast(),
                    needed,
                    &mut needed,
                )
            };
            if ok2 == 0 {
                return Err(IpcError::Io(std::io::Error::last_os_error()));
            }

            let token_user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
            let mut sid_ptr: *mut u16 = ptr::null_mut();
            let ok3 = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_ptr) };
            if ok3 == 0 || sid_ptr.is_null() {
                return Err(IpcError::Io(std::io::Error::last_os_error()));
            }

            let sid = unsafe { wide_ptr_to_string(sid_ptr) };
            unsafe {
                LocalFree(sid_ptr as HLOCAL);
            }
            Ok(sid)
        })();

        unsafe {
            CloseHandle(token);
        }
        res
    }

    /// Build a protected DACL SDDL string granting access exclusively to `SYSTEM` and `user_sid`.
    pub fn build_pipe_sddl(user_sid: &str) -> String {
        format!("D:P(A;;GA;;;SY)(A;;GA;;;{user_sid})")
    }

    unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
        let mut len = 0usize;
        while unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        String::from_utf16_lossy(slice)
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn create_secure_pipe_server(
        pipe_name: &str,
        sddl: &str,
        first_instance: bool,
    ) -> IpcResult<NamedPipeServer> {
        let sddl_w = to_wide_null(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(IpcError::Io(std::io::Error::last_os_error()));
        }

        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };

        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first_instance)
            .reject_remote_clients(true);

        let create_res = unsafe {
            opts.create_with_security_attributes_raw(
                pipe_name,
                (&mut sa as *mut SECURITY_ATTRIBUTES).cast(),
            )
        };

        unsafe {
            LocalFree(sd as HLOCAL);
        }

        Ok(create_res?)
    }

    fn inspect_handle_dacl_sddl(handle: HANDLE) -> IpcResult<String> {
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sd,
            )
        };
        if status != 0 || sd.is_null() {
            return Err(IpcError::Io(std::io::Error::from_raw_os_error(status as i32)));
        }

        let mut sddl_ptr: *mut u16 = ptr::null_mut();
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut sddl_ptr,
                ptr::null_mut(),
            )
        };
        unsafe {
            LocalFree(sd as HLOCAL);
        }
        if ok == 0 || sddl_ptr.is_null() {
            return Err(IpcError::Io(std::io::Error::last_os_error()));
        }

        let sddl = unsafe { wide_ptr_to_string(sddl_ptr) };
        unsafe {
            LocalFree(sddl_ptr as HLOCAL);
        }
        Ok(sddl)
    }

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
        sddl: String,
        next_server: Mutex<NamedPipeServer>,
    }

    impl IpcListener {
        /// Bind a Windows Named Pipe with an explicit protected SDDL DACL allowing only
        /// the current user SID and `SYSTEM`, and rejecting all remote network clients.
        pub fn bind(endpoint: &str, _policy: PeerAuthPolicy) -> IpcResult<Self> {
            let sid = current_windows_user_sid()?;
            let sddl = build_pipe_sddl(&sid);
            let first = create_secure_pipe_server(endpoint, &sddl, true)?;
            Ok(Self {
                pipe_name: endpoint.to_string(),
                sddl,
                next_server: Mutex::new(first),
            })
        }

        pub fn endpoint(&self) -> String {
            self.pipe_name.clone()
        }

        /// Return the configured SDDL string applied to every pipe instance.
        pub fn configured_sddl(&self) -> &str {
            &self.sddl
        }

        /// Query the live Windows kernel DACL SDDL of the underlying named pipe handle.
        pub async fn inspect_dacl_sddl(&self) -> IpcResult<String> {
            let guard = self.next_server.lock().await;
            let raw = guard.as_raw_handle() as HANDLE;
            inspect_handle_dacl_sddl(raw)
        }

        pub async fn accept(&self) -> IpcResult<IpcStream> {
            let mut guard = self.next_server.lock().await;
            guard.connect().await?;
            let replacement = create_secure_pipe_server(&self.pipe_name, &self.sddl, false)?;
            let connected = std::mem::replace(&mut *guard, replacement);
            Ok(IpcStream::Server(connected))
        }
    }

    pub async fn connect(endpoint: &str) -> IpcResult<IpcStream> {
        let mut attempts = 0u32;
        loop {
            match ClientOptions::new().open(endpoint) {
                Ok(client) => return Ok(IpcStream::Client(client)),
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && attempts < 100 => {
                    attempts += 1;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => return Err(IpcError::Io(e)),
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::transport::{default_daemon_endpoint, PeerAuthPolicy};

        #[test]
        fn default_endpoint_uses_current_user_sid() {
            let sid = current_windows_user_sid().expect("failed to query current user SID");
            assert!(
                sid.starts_with("S-1-"),
                "expected valid Windows SID, got '{sid}'"
            );
            // Only assert default format when SSHTUN_SOCKET is not overridden.
            if std::env::var("SSHTUN_SOCKET").is_err() {
                let ep = default_daemon_endpoint();
                assert_eq!(ep, format!(r"\\.\pipe\sshtun-{sid}"));
            }
        }

        #[tokio::test]
        async fn named_pipe_enforces_explicit_sddl_user_and_system_only() {
            let sid = current_windows_user_sid().unwrap();
            let pipe = format!(
                r"\\.\pipe\sshtun-sddl-test-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );

            let listener = IpcListener::bind(&pipe, PeerAuthPolicy::user_only()).unwrap();
            let actual_sddl = listener.inspect_dacl_sddl().await.unwrap();

            // Verify protected DACL (D:P) with SYSTEM (SY) and current user SID only.
            assert!(
                actual_sddl.starts_with("D:P"),
                "expected protected DACL (D:P), got '{actual_sddl}'"
            );
            assert!(
                actual_sddl.contains(";;;SY)"),
                "expected SYSTEM ACE in SDDL, got '{actual_sddl}'"
            );
            let has_user_ace = actual_sddl.contains(&format!(";;;{sid})"))
                || (sid.ends_with("-500") && actual_sddl.contains(";;;LA)"))
                || (sid == "S-1-5-18" && actual_sddl.contains(";;;SY)"));
            assert!(
                has_user_ace,
                "expected current user SID '{sid}' (or LA alias for RID-500) ACE in SDDL, got '{actual_sddl}'"
            );
            // Must NOT grant access to Everyone (WD), Authenticated Users (AU), or Builtin Users (BU).
            for forbidden in [";;;WD)", ";;;AU)", ";;;BU)"] {
                assert!(
                    !actual_sddl.contains(forbidden),
                    "unexpected overly permissive ACE '{forbidden}' in SDDL: {actual_sddl}"
                );
            }

            // Verify concurrent client connections succeed over the SDDL-protected pipe.
            let accept_task = tokio::spawn(async move {
                let _s1 = listener.accept().await.unwrap();
                let _s2 = listener.accept().await.unwrap();
            });
            let _c1 = connect(&pipe).await.unwrap();
            let _c2 = connect(&pipe).await.unwrap();
            accept_task.await.unwrap();
        }
    }
}
