use std::path::Path;

use schemars::schema_for;

use crate::error::IpcResult;
use crate::protocol::IpcSchemaCatalog;

/// Generate the unified JSON Schema document for all SSHTun IPC requests, responses, and events.
/// Used to keep Rust, Swift (macOS), and C# (Windows) DTOs synchronized from a single source of truth.
pub fn generate_ipc_schema_json() -> IpcResult<String> {
    let schema = schema_for!(IpcSchemaCatalog);
    Ok(serde_json::to_string_pretty(&schema)?)
}

/// Write the generated IPC JSON Schema to disk.
pub fn write_ipc_schema_file<P: AsRef<Path>>(path: P) -> IpcResult<()> {
    if let Some(parent) = path.as_ref().parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let json = generate_ipc_schema_json()?;
    std::fs::write(path, json)?;
    Ok(())
}
