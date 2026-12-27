use thiserror::Error;

/// Unified IPC error type.
#[derive(Debug, Error)]
pub enum IpcError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("IPC frame too large: {size} bytes (max {max})")]
    FrameTooLarge { size: usize, max: usize },

    #[error("IPC connection closed")]
    ConnectionClosed,

    #[error("Peer credential check rejected caller (uid={uid}, gid={gid}): {reason}")]
    PeerUnauthorized {
        uid: u32,
        gid: u32,
        reason: String,
    },

    #[error("RPC error ({code}): {message}")]
    Rpc {
        code: i32,
        message: String,
        data: Option<serde_json::Value>,
    },

    #[error("Invalid IPC endpoint: {0}")]
    InvalidEndpoint(String),
}

pub type IpcResult<T> = Result<T, IpcError>;
