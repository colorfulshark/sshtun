//! `sshtun-ipc` — Cross-platform Length-Prefixed JSON-RPC 2.0 IPC layer for SSHTun.

pub mod client;
pub mod error;
pub mod framing;
pub mod protocol;
pub mod schema;
pub mod transport;

pub use client::IpcClient;
pub use error::{IpcError, IpcResult};
pub use protocol::*;
pub use schema::{generate_ipc_schema_json, write_ipc_schema_file};
pub use transport::{
    IpcListener, IpcStream, PeerAuthPolicy, SYSTEM_LINUX_SOCKET, default_client_endpoint,
    default_daemon_endpoint,
};
