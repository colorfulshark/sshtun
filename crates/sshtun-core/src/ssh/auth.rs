use std::sync::Arc;

use russh::client::Handle;
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::AgentClient;
use russh::keys::{PrivateKeyWithHashAlg, load_secret_key};
use tracing::debug;

use crate::credentials::{resolve_optional_secret, resolve_secret};
use crate::error::{CoreError, CoreResult};
use crate::models::{AuthMethod, HostConfig};
use crate::ssh::handler::SshClientHandler;

/// Authenticate an established SSH session handle according to `host.auth`.
pub async fn authenticate_session(
    handle: &mut Handle<SshClientHandler>,
    host: &HostConfig,
) -> CoreResult<()> {
    match &host.auth {
        AuthMethod::PrivateKey {
            key_path,
            passphrase,
        } => {
            let expanded = shellexpand::tilde(key_path);
            let resolved_passphrase = resolve_optional_secret(passphrase.as_deref())?;
            let secret_key = load_secret_key(expanded.as_ref(), resolved_passphrase.as_deref())?;
            let rsa_hash = if secret_key.algorithm().is_rsa() {
                handle
                    .best_supported_rsa_hash()
                    .await?
                    .flatten()
            } else {
                None
            };
            let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(secret_key), rsa_hash);
            let res = handle
                .authenticate_publickey(&host.username, key_with_alg)
                .await?;
            if res.success() {
                debug!(host = %host.id, user = %host.username, "Authenticated with private key");
                Ok(())
            } else {
                Err(CoreError::AuthFailed {
                    host: host.id.clone(),
                    user: host.username.clone(),
                    reason: format!("private key rejected by server: {res:?}"),
                })
            }
        }
        AuthMethod::Password { password } => {
            let resolved_password = resolve_secret(password)?;
            let res = handle
                .authenticate_password(&host.username, &resolved_password)
                .await?;
            if res.success() {
                debug!(host = %host.id, user = %host.username, "Authenticated with password");
                Ok(())
            } else {
                Err(CoreError::AuthFailed {
                    host: host.id.clone(),
                    user: host.username.clone(),
                    reason: format!("password rejected by server: {res:?}"),
                })
            }
        }
        AuthMethod::Agent { socket_path } => {
            authenticate_via_agent(handle, host, socket_path.as_deref()).await
        }
    }
}

async fn authenticate_via_agent(
    handle: &mut Handle<SshClientHandler>,
    host: &HostConfig,
    socket_path: Option<&str>,
) -> CoreResult<()> {
    #[cfg(unix)]
    let mut agent = match socket_path {
        Some(path) => {
            let expanded = shellexpand::tilde(path);
            AgentClient::connect_uds(expanded.as_ref()).await?
        }
        None => AgentClient::connect_env().await?,
    };

    #[cfg(windows)]
    let mut agent = {
        let pipe = socket_path.unwrap_or(r"\\.\pipe\openssh-ssh-agent");
        AgentClient::connect_named_pipe(pipe).await?
    };

    let identities = agent.request_identities().await?;
    if identities.is_empty() {
        return Err(CoreError::AuthFailed {
            host: host.id.clone(),
            user: host.username.clone(),
            reason: "SSH agent returned no identities".into(),
        });
    }

    let best_rsa_hash = handle.best_supported_rsa_hash().await?.flatten();

    for identity in identities {
        match identity {
            AgentIdentity::PublicKey { key, .. } => {
                let hash_alg = if key.algorithm().is_rsa() {
                    best_rsa_hash
                } else {
                    None
                };
                match handle
                    .authenticate_publickey_with(&host.username, key, hash_alg, &mut agent)
                    .await
                {
                    Ok(res) if res.success() => {
                        debug!(host = %host.id, user = %host.username, "Authenticated via SSH agent");
                        return Ok(());
                    }
                    Ok(_) => continue,
                    Err(e) => {
                        debug!(host = %host.id, error = ?e, "SSH agent identity attempt failed, trying next");
                        continue;
                    }
                }
            }
            AgentIdentity::Certificate { certificate, .. } => {
                let hash_alg = if certificate.public_key().algorithm().is_rsa() {
                    best_rsa_hash
                } else {
                    None
                };
                match handle
                    .authenticate_certificate_with(&host.username, certificate, hash_alg, &mut agent)
                    .await
                {
                    Ok(res) if res.success() => {
                        debug!(host = %host.id, user = %host.username, "Authenticated via SSH agent certificate");
                        return Ok(());
                    }
                    Ok(_) | Err(_) => continue,
                }
            }
        }
    }

    Err(CoreError::AuthFailed {
        host: host.id.clone(),
        user: host.username.clone(),
        reason: "no SSH agent identity was accepted by the server".into(),
    })
}
