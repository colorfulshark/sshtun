//! Platform secure credential storage integration.
//!
//! Desktop clients store sensitive secrets (SSH passwords, private key passphrases, SOCKS5
//! passwords) in the OS keychain (Windows Credential Manager on Windows) and persist only a
//! `keyring://<key>` reference inside pure-text TOML configs. At connection time, `sshtun-core`
//! transparently resolves `keyring://` references via this module.

use crate::error::{CoreError, CoreResult};

/// Prefix identifying a secret reference stored in the OS credential store.
pub const KEYRING_PREFIX: &str = "keyring://";

/// Windows Credential Manager TargetName prefix shared between the Rust daemon and WinUI 3 GUI.
pub const CREDENTIAL_TARGET_PREFIX: &str = "SSHTun:";

/// Build a canonical `keyring://` reference string for an SSH host secret (`password` or `passphrase`).
pub fn host_secret_reference(host_id: &str, kind: &str) -> String {
    format!("{KEYRING_PREFIX}host/{host_id}/{kind}")
}

/// Build a canonical `keyring://` reference string for a tunnel SOCKS5 password.
pub fn tunnel_secret_reference(tunnel_id: &str) -> String {
    format!("{KEYRING_PREFIX}tunnel/{tunnel_id}/socks5_password")
}

/// Returns `true` if `value` is a `keyring://` secret reference rather than inline plaintext.
pub fn is_keyring_reference(value: &str) -> bool {
    value.starts_with(KEYRING_PREFIX)
}

/// Convert a logical key (with or without `keyring://` prefix) into the OS Credential Manager target name.
pub fn target_name_for_key(key: &str) -> String {
    let trimmed = key.strip_prefix(KEYRING_PREFIX).unwrap_or(key);
    format!("{CREDENTIAL_TARGET_PREFIX}{trimmed}")
}

/// Resolve a potentially `keyring://`-prefixed secret string.
/// Inline plaintext values are returned unchanged for headless server / CLI compatibility.
pub fn resolve_secret(value: &str) -> CoreResult<String> {
    if let Some(key) = value.strip_prefix(KEYRING_PREFIX) {
        get_secret(key)?.ok_or_else(|| {
            CoreError::InvalidConfig(format!(
                "credential '{key}' was not found in the OS credential store"
            ))
        })
    } else {
        Ok(value.to_string())
    }
}

/// Resolve an optional secret value (e.g. private key passphrase).
pub fn resolve_optional_secret(value: Option<&str>) -> CoreResult<Option<String>> {
    match value {
        Some(v) if !v.is_empty() => Ok(Some(resolve_secret(v)?)),
        _ => Ok(None),
    }
}

/// Store or overwrite a secret in the OS credential manager.
pub fn set_secret(key: &str, secret: &str) -> CoreResult<()> {
    platform::set_secret(&target_name_for_key(key), secret)
}

/// Retrieve a secret from the OS credential manager, returning `Ok(None)` if not present.
pub fn get_secret(key: &str) -> CoreResult<Option<String>> {
    platform::get_secret(&target_name_for_key(key))
}

/// Delete a secret from the OS credential manager. Returns `Ok(true)` if an entry was removed.
pub fn delete_secret(key: &str) -> CoreResult<bool> {
    platform::delete_secret(&target_name_for_key(key))
}

#[cfg(windows)]
mod platform {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, GetLastError};
    use windows_sys::Win32::Security::Credentials::{
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree,
        CredReadW, CredWriteW,
    };

    use crate::error::{CoreError, CoreResult};

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    pub fn set_secret(target: &str, secret: &str) -> CoreResult<()> {
        let mut target_w = to_wide_null(target);
        let mut user_w = to_wide_null("sshtun");
        let mut secret_bytes = secret.as_bytes().to_vec();

        if secret_bytes.len() > 512 * 5 {
            return Err(CoreError::InvalidConfig(
                "secret exceeds Windows Credential Manager maximum blob size".into(),
            ));
        }

        let cred = CREDENTIALW {
            Flags: 0,
            Type: CRED_TYPE_GENERIC,
            TargetName: target_w.as_mut_ptr(),
            Comment: ptr::null_mut(),
            LastWritten: windows_sys::Win32::Foundation::FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            },
            CredentialBlobSize: secret_bytes.len() as u32,
            CredentialBlob: if secret_bytes.is_empty() {
                ptr::null_mut()
            } else {
                secret_bytes.as_mut_ptr()
            },
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            AttributeCount: 0,
            Attributes: ptr::null_mut(),
            TargetAlias: ptr::null_mut(),
            UserName: user_w.as_mut_ptr(),
        };

        let ok = unsafe { CredWriteW(&cred, 0) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            return Err(CoreError::Io(std::io::Error::new(
                err.kind(),
                format!("CredWriteW failed for '{target}': {err}"),
            )));
        }
        Ok(())
    }

    pub fn get_secret(target: &str) -> CoreResult<Option<String>> {
        let target_w = to_wide_null(target);
        let mut cred_ptr: *mut CREDENTIALW = ptr::null_mut();

        let ok = unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_NOT_FOUND {
                return Ok(None);
            }
            let err = std::io::Error::from_raw_os_error(code as i32);
            return Err(CoreError::Io(std::io::Error::new(
                err.kind(),
                format!("CredReadW failed for '{target}': {err}"),
            )));
        }

        let result = unsafe {
            let cred = &*cred_ptr;
            if cred.CredentialBlob.is_null() || cred.CredentialBlobSize == 0 {
                Ok(Some(String::new()))
            } else {
                let bytes = std::slice::from_raw_parts(
                    cred.CredentialBlob,
                    cred.CredentialBlobSize as usize,
                );
                String::from_utf8(bytes.to_vec())
                    .map(Some)
                    .map_err(|e| {
                        CoreError::InvalidConfig(format!(
                            "stored Windows credential '{target}' is not valid UTF-8: {e}"
                        ))
                    })
            }
        };

        unsafe {
            CredFree(cred_ptr.cast());
        }

        result
    }

    pub fn delete_secret(target: &str) -> CoreResult<bool> {
        let target_w = to_wide_null(target);
        let ok = unsafe { CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_NOT_FOUND {
                return Ok(false);
            }
            let err = std::io::Error::from_raw_os_error(code as i32);
            return Err(CoreError::Io(std::io::Error::new(
                err.kind(),
                format!("CredDeleteW failed for '{target}': {err}"),
            )));
        }
        Ok(true)
    }
}

#[cfg(not(windows))]
mod platform {
    use crate::error::{CoreError, CoreResult};

    pub fn set_secret(_target: &str, _secret: &str) -> CoreResult<()> {
        Err(CoreError::InvalidConfig(
            "OS credential manager backend is not enabled on this target".into(),
        ))
    }

    pub fn get_secret(_target: &str) -> CoreResult<Option<String>> {
        Ok(None)
    }

    pub fn delete_secret(_target: &str) -> CoreResult<bool> {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_inline_plaintext_unchanged() {
        assert_eq!(resolve_secret("plain-secret").unwrap(), "plain-secret");
        assert_eq!(resolve_optional_secret(None).unwrap(), None);
        assert_eq!(
            resolve_optional_secret(Some("pass")).unwrap().as_deref(),
            Some("pass")
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_credential_manager_roundtrip_and_cleanup() {
        let key = format!("test/sshtun-cred-{}", uuid::Uuid::new_v4());
        let secret = "S3cr3t!P@ssphrase#2026-中文";

        // Ensure clean state
        let _ = delete_secret(&key);
        assert_eq!(get_secret(&key).unwrap(), None);

        // Write, read, and resolve via keyring:// reference
        set_secret(&key, secret).unwrap();
        assert_eq!(get_secret(&key).unwrap().as_deref(), Some(secret));
        let reference = format!("{KEYRING_PREFIX}{key}");
        assert!(is_keyring_reference(&reference));
        assert_eq!(resolve_secret(&reference).unwrap(), secret);

        // Overwrite works cleanly
        set_secret(&key, "updated-secret").unwrap();
        assert_eq!(resolve_secret(&reference).unwrap(), "updated-secret");

        // Delete removes the entry
        assert!(delete_secret(&key).unwrap());
        assert!(!delete_secret(&key).unwrap());
        assert_eq!(get_secret(&key).unwrap(), None);
        assert!(resolve_secret(&reference).is_err());
    }
}
