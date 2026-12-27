use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::Duration;

use sshtun_core::{HostKeyChallenge, HostKeyChallengeHandler, HostKeyDecision};
use sshtun_ipc::IpcEvent;
use tokio::sync::{broadcast, oneshot};
use tracing::{info, warn};

/// Coordinates interactive TOFU host key verification across multiple connected IPC clients.
/// When any client responds, the challenge resolves and all other clients receive
/// `auth.challenge_resolved` so they automatically dismiss their dialogs.
pub struct ChallengeBroker {
    pending: Mutex<HashMap<String, oneshot::Sender<HostKeyDecision>>>,
    ipc_events_tx: broadcast::Sender<IpcEvent>,
    timeout: Duration,
}

impl ChallengeBroker {
    pub fn new(ipc_events_tx: broadcast::Sender<IpcEvent>, timeout: Duration) -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
            ipc_events_tx,
            timeout,
        }
    }

    /// Resolve a pending challenge by ID. Returns `true` if the challenge was pending and resolved.
    pub fn respond(&self, challenge_id: &str, decision: HostKeyDecision) -> bool {
        let sender = {
            let mut map = self.pending.lock().expect("challenge map lock poisoned");
            map.remove(challenge_id)
        };
        if let Some(tx) = sender {
            let _ = tx.send(decision);
            let _ = self.ipc_events_tx.send(IpcEvent::AuthChallengeResolved {
                challenge_id: challenge_id.to_string(),
                decision,
            });
            info!(%challenge_id, ?decision, "Interactive host key challenge resolved");
            true
        } else {
            false
        }
    }
}

impl HostKeyChallengeHandler for ChallengeBroker {
    fn verify_unknown_host_key(
        &self,
        challenge: HostKeyChallenge,
    ) -> Pin<Box<dyn Future<Output = HostKeyDecision> + Send + '_>> {
        Box::pin(async move {
            let challenge_id = challenge.challenge_id.clone();
            let (tx, rx) = oneshot::channel();
            {
                let mut map = self.pending.lock().expect("challenge map lock poisoned");
                map.insert(challenge_id.clone(), tx);
            }

            let _ = self
                .ipc_events_tx
                .send(IpcEvent::AuthHostKeyVerify(challenge));

            match tokio::time::timeout(self.timeout, rx).await {
                Ok(Ok(decision)) => decision,
                Ok(Err(_)) => HostKeyDecision::Reject,
                Err(_) => {
                    warn!(%challenge_id, "Host key challenge timed out; rejecting");
                    self.pending
                        .lock()
                        .expect("challenge map lock poisoned")
                        .remove(&challenge_id);
                    let _ = self.ipc_events_tx.send(IpcEvent::AuthChallengeResolved {
                        challenge_id,
                        decision: HostKeyDecision::Reject,
                    });
                    HostKeyDecision::Reject
                }
            }
        })
    }
}
