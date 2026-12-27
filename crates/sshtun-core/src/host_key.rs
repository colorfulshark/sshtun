use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use russh::keys::known_hosts::{check_known_hosts_path, learn_known_hosts_path};
use russh::keys::ssh_key::{HashAlg, PublicKey};
use tracing::{info, warn};
use uuid::Uuid;

use crate::error::{CoreError, CoreResult};
use crate::models::{HostConfig, HostKeyChallenge, HostKeyDecision, HostKeyPolicy};

/// Async callback used when `HostKeyPolicy::Interactive` encounters an unknown server host key.
pub trait HostKeyChallengeHandler: Send + Sync {
    fn verify_unknown_host_key(
        &self,
        challenge: HostKeyChallenge,
    ) -> Pin<Box<dyn Future<Output = HostKeyDecision> + Send + '_>>;
}

/// Resolve the `known_hosts` file path for a host configuration.
pub fn resolve_known_hosts_path(host: &HostConfig) -> CoreResult<PathBuf> {
    if let Some(custom) = &host.known_hosts_path {
        let expanded = shellexpand::tilde(custom);
        return Ok(PathBuf::from(expanded.as_ref()));
    }
    let home = dirs::home_dir().ok_or_else(|| {
        CoreError::HostKeyVerification {
            host: host.hostname.clone(),
            port: host.port,
            reason: "unable to determine home directory for ~/.ssh/known_hosts".into(),
        }
    })?;
    Ok(home.join(".ssh").join("known_hosts"))
}

/// Verify a server's public key according to the host's configured `HostKeyPolicy` (TOFU).
pub async fn verify_server_host_key(
    host: &HostConfig,
    pubkey: &PublicKey,
    interactive_handler: Option<&Arc<dyn HostKeyChallengeHandler>>,
) -> CoreResult<bool> {
    if host.host_key_policy == HostKeyPolicy::InsecureAcceptAll {
        return Ok(true);
    }

    let known_hosts_path = resolve_known_hosts_path(host)?;
    let check_result = check_known_hosts_path(&host.hostname, host.port, pubkey, &known_hosts_path);

    match check_result {
        Ok(true) => Ok(true),
        Err(russh::keys::Error::KeyChanged { line }) => {
            warn!(
                host = %host.hostname,
                port = host.port,
                line,
                "SSH host key changed — rejecting connection"
            );
            Err(CoreError::HostKeyChanged {
                host: host.hostname.clone(),
                port: host.port,
                line,
            })
        }
        Err(e) => Err(CoreError::HostKeyVerification {
            host: host.hostname.clone(),
            port: host.port,
            reason: format!("failed to check known_hosts ({}): {e}", known_hosts_path.display()),
        }),
        Ok(false) => {
            // Host key is not yet recorded in known_hosts.
            match host.host_key_policy {
                HostKeyPolicy::Strict => Err(CoreError::HostKeyVerification {
                    host: host.hostname.clone(),
                    port: host.port,
                    reason: format!(
                        "unknown host key (fingerprint {}) rejected by strict policy",
                        pubkey.fingerprint(HashAlg::Sha256)
                    ),
                }),
                HostKeyPolicy::AcceptNew => {
                    learn_known_hosts_path(&host.hostname, host.port, pubkey, &known_hosts_path)
                        .map_err(|e| CoreError::HostKeyVerification {
                            host: host.hostname.clone(),
                            port: host.port,
                            reason: format!(
                                "failed to persist host key to {}: {e}",
                                known_hosts_path.display()
                            ),
                        })?;
                    info!(
                        host = %host.hostname,
                        port = host.port,
                        fingerprint = %pubkey.fingerprint(HashAlg::Sha256),
                        "TOFU accepted and saved new SSH host key"
                    );
                    Ok(true)
                }
                HostKeyPolicy::Interactive => {
                    let Some(handler) = interactive_handler else {
                        return Err(CoreError::HostKeyVerification {
                            host: host.hostname.clone(),
                            port: host.port,
                            reason: "interactive host key policy configured without a challenge handler".into(),
                        });
                    };

                    let challenge = HostKeyChallenge {
                        challenge_id: Uuid::new_v4().to_string(),
                        host_id: host.id.clone(),
                        hostname: host.hostname.clone(),
                        port: host.port,
                        algorithm: pubkey.algorithm().to_string(),
                        fingerprint_sha256: pubkey.fingerprint(HashAlg::Sha256).to_string(),
                        public_key_openssh: pubkey
                            .to_openssh()
                            .unwrap_or_else(|_| "<unserializable>".into()),
                    };

                    match handler.verify_unknown_host_key(challenge).await {
                        HostKeyDecision::AcceptOnce => Ok(true),
                        HostKeyDecision::AcceptAndSave => {
                            learn_known_hosts_path(
                                &host.hostname,
                                host.port,
                                pubkey,
                                &known_hosts_path,
                            )
                            .map_err(|e| CoreError::HostKeyVerification {
                                host: host.hostname.clone(),
                                port: host.port,
                                reason: format!("failed to save accepted host key: {e}"),
                            })?;
                            Ok(true)
                        }
                        HostKeyDecision::Reject => Err(CoreError::HostKeyVerification {
                            host: host.hostname.clone(),
                            port: host.port,
                            reason: "user rejected unknown host key".into(),
                        }),
                    }
                }
                HostKeyPolicy::InsecureAcceptAll => Ok(true),
            }
        }
    }
}
