//! Keeps what is queued for the agent before the SDK's connect flushes it.
//!
//! `vta-sdk`'s `DIDCommSession::finish_connect` lists the connecting DID's whole mediator inbox and deletes it, on every
//! connect (`didcomm_session.rs`, "Flush stale messages from the inbox"). For the agent's long-lived owner session that
//! is its own mail: the owner's introduction, the VDC grant, settings, room offers and chats that were sent while
//! `serve` was not connected (at start, while the session was being rebuilt after a drop, or while it reopened on a new
//! pairing). The flush runs before the websocket is enabled, so the live stream never carries them.
//!
//! So, immediately before each connect, [`keep_queued`] reads the queue **without deleting anything** and hands each
//! message to the owner's [`InboundSink`]. It is REST only (a mediator sign-in, `POST /fetch` with `DoNotDelete`, no
//! websocket), so it does not take the mediator's one-socket-per-DID slot that the session needs next. The flush that
//! follows then deletes copies we already hold.
//!
//! - **Best effort.** A failed sign-in or fetch, a timeout, or an empty inbox never blocks or fails the connect: it is
//!   logged by its stage and error name only (never a message body, never the error's text) and the connect goes on
//!   exactly as it did before. The whole step is bounded by [`BUDGET`]; a message handed to the sink is never cut off
//!   half-handled.
//! - **Duplicates are harmless.** Anything seen here that the live stream delivers again, or that a later pass reads
//!   again, is refused by the inbox's seen-id store (the introduction check shares it), and a message id seen twice in
//!   one pass is handed on once.
//! - **Remaining race.** A message that lands between this fetch and the SDK's list call (the flush's own
//!   `list_messages`, a second or two later: the VTA connect is in between) is still deleted unread. The window is kept
//!   small by running this immediately before `connect`, but it is not closed. Only the introduction has a resend (the
//!   phone's, every five minutes); a chat or room offer in that window is lost. An sdk connect option that skips the
//!   flush would remove the race.
//! - **Bounded.** At most [`MAX_PAGES`] pages of [`PAGE`] messages; anything past that is left to the flush, as before.

use std::collections::HashSet;
use std::future::Future;
use std::time::Duration;

use tokio::time::Instant;

use super::mediator::InboundSink;

/// The whole step's budget: sign-in and every fetch. Past it the connect goes on.
pub const BUDGET: Duration = Duration::from_secs(10);
/// Messages per fetch (the mediator's largest page).
pub const PAGE: usize = 100;
/// Pages read at most.
pub const MAX_PAGES: usize = 5;

/// One queued message as the mediator listed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Queued {
    /// The mediator's cursor for the message (`receive_id`): the next page starts after it.
    pub cursor: Option<String>,
    /// The mediator's id of the stored message, for a repeat within one pass.
    pub msg_id: String,
    /// The unpacked plaintext message as JSON, the string the live stream's `receive_next` yields; `None` when the
    /// mediator held no body or it would not unpack (not for us, or not DIDComm).
    pub raw: Option<String>,
}

/// Where the queue is read from: the real one is the mediator over REST ([`AtmQueue`]); the tests give a fake.
pub trait QueuePort {
    /// The page of up to `limit` messages after `after` (exclusive), oldest first, deleting nothing. `Err` is the
    /// error's name only, safe to log.
    fn page(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<Queued>, String>>;
}

/// Reads the queue through `port` and hands each message to `sink`; returns how many were handed on. Never fails.
pub async fn keep_queued<Q: QueuePort>(
    port: &Q,
    sink: &mut impl InboundSink,
    budget: Duration,
) -> usize {
    let deadline = Instant::now() + budget;
    let mut after: Option<String> = None;
    let mut seen: HashSet<String> = HashSet::new();
    let mut kept = 0;
    for _ in 0..MAX_PAGES {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            tracing::warn!("inbox prefetch: out of time reading the queue; connecting");
            break;
        }
        let page = match tokio::time::timeout(left, port.page(after.as_deref(), PAGE)).await {
            Ok(Ok(page)) => page,
            Ok(Err(name)) => {
                tracing::warn!(error = %name, "inbox prefetch: could not read the queue; connecting");
                break;
            }
            Err(_) => {
                tracing::warn!("inbox prefetch: timed out reading the queue; connecting");
                break;
            }
        };
        let n = page.len();
        let before = after.clone();
        for q in page {
            if let Some(c) = q.cursor {
                after = Some(c);
            }
            let Some(raw) = q.raw else { continue };
            if !seen.insert(q.msg_id) {
                continue;
            }
            sink.accept(&raw).await;
            kept += 1;
        }
        // A short page is the end; a page that did not move the cursor would repeat forever.
        if n < PAGE || after == before {
            break;
        }
    }
    if kept > 0 {
        tracing::info!(
            kept,
            "inbox prefetch: kept messages queued before the session connected"
        );
    }
    kept
}

/// The real queue: an ATM of its own on the agent's DID, signed in over REST and never given a websocket.
pub struct AtmQueue {
    atm: affinidi_tdk::messaging::ATM,
    profile: std::sync::Arc<affinidi_tdk::messaging::profiles::ATMProfile>,
}

/// The name of an error: the head of its `Debug` form (its variant), never its text, which may quote content.
pub(crate) fn error_name(e: &(impl std::fmt::Debug + ?Sized)) -> String {
    format!("{e:?}")
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .take(48)
        .collect()
}

/// An ATM of its own on the agent's DID at `mediator_did`, signed in over REST and never given a websocket, so it does
/// not take the mediator's one-socket-per-DID slot. Errors are the name of the failure only.
pub(crate) async fn rest_atm(
    did: &str,
    private_key_multibase: &str,
    mediator_did: &str,
) -> Result<
    (
        affinidi_tdk::messaging::ATM,
        std::sync::Arc<affinidi_tdk::messaging::profiles::ATMProfile>,
    ),
    String,
> {
    use affinidi_tdk::common::TDKSharedState;
    use affinidi_tdk::messaging::ATM;
    use affinidi_tdk::messaging::config::ATMConfig;
    use affinidi_tdk::messaging::profiles::ATMProfile;
    use affinidi_tdk::secrets_resolver::SecretsResolver;

    let seed = vta_sdk::did_key::decode_private_key_multibase(private_key_multibase)
        .map_err(|e| error_name(&e))?;
    let secrets = vta_sdk::did_key::secrets_from_did_key(did, &seed).map_err(|e| error_name(&e))?;
    let resolver = vta_sdk::resolver::shared_did_resolver(None)
        .await
        .map_err(|e| error_name(&e))?;
    let tdk_config = affinidi_tdk::common::config::TDKConfig::builder()
        .with_did_resolver(resolver)
        .build()
        .map_err(|e| error_name(&e))?;
    let tdk = std::sync::Arc::new(
        TDKSharedState::new(tdk_config)
            .await
            .map_err(|e| error_name(&e))?,
    );
    tdk.secrets_resolver().insert(secrets.signing).await;
    tdk.secrets_resolver().insert(secrets.key_agreement).await;
    let atm = ATM::new(
        ATMConfig::builder().build().map_err(|e| error_name(&e))?,
        tdk,
    )
    .await
    .map_err(|e| error_name(&e))?;
    let profile = ATMProfile::new(&atm, None, did.to_string(), Some(mediator_did.to_string()))
        .await
        .map_err(|e| error_name(&e))?;
    // `false`: added to the ATM but not started as a live stream.
    let profile = atm
        .profile_add(&profile, false)
        .await
        .map_err(|e| error_name(&e))?;
    Ok((atm, profile))
}

impl AtmQueue {
    /// Sign in as the agent's DID on `mediator_did`, without enabling the websocket.
    pub async fn sign_in(
        did: &str,
        private_key_multibase: &str,
        mediator_did: &str,
    ) -> Result<Self, String> {
        let (atm, profile) = rest_atm(did, private_key_multibase, mediator_did).await?;
        Ok(Self { atm, profile })
    }

    /// Release the ATM. The session that connects next owns the socket.
    pub async fn shutdown(self) {
        self.atm.graceful_shutdown().await;
    }
}

impl QueuePort for AtmQueue {
    async fn page(&self, after: Option<&str>, limit: usize) -> Result<Vec<Queued>, String> {
        use affinidi_tdk::messaging::messages::fetch::FetchOptions;
        // `delete_policy` stays the default, `DoNotDelete`. `start_id` is exclusive (the mediator's stores skip the
        // cursor entry itself).
        let options = FetchOptions {
            limit,
            start_id: after.map(str::to_string),
            ..FetchOptions::default()
        };
        let got = self
            .atm
            .fetch_messages(&self.profile, &options)
            .await
            .map_err(|e| error_name(&e))?;
        let mut out = Vec::with_capacity(got.success.len());
        for el in got.success {
            let raw = match &el.msg {
                Some(packed) => match self.atm.unpack(packed).await {
                    Ok((msg, _)) => serde_json::to_string(&msg).ok(),
                    Err(e) => {
                        tracing::debug!(error = %error_name(&e), "inbox prefetch: a queued message did not unpack");
                        None
                    }
                },
                None => None,
            };
            out.push(Queued {
                cursor: el.receive_id,
                msg_id: el.msg_id,
                raw,
            });
        }
        Ok(out)
    }
}

/// The whole step for the agent's own DID: sign in, keep what is queued, shut the ATM down. Bounded by [`BUDGET`] and
/// never fails.
pub async fn keep_queued_for(
    did: &str,
    private_key_multibase: &str,
    mediator_did: &str,
    sink: &mut impl InboundSink,
) -> usize {
    let started = Instant::now();
    let signed_in = tokio::time::timeout(
        BUDGET,
        AtmQueue::sign_in(did, private_key_multibase, mediator_did),
    )
    .await;
    let queue = match signed_in {
        Ok(Ok(queue)) => queue,
        Ok(Err(name)) => {
            tracing::warn!(error = %name, "inbox prefetch: could not sign in; connecting");
            return 0;
        }
        Err(_) => {
            tracing::warn!("inbox prefetch: timed out signing in; connecting");
            return 0;
        }
    };
    let left = BUDGET.saturating_sub(started.elapsed());
    let kept = keep_queued(&queue, sink, left).await;
    // Bounded too: the session that connects next needs the DID's socket slot free of this one.
    let _ = tokio::time::timeout(Duration::from_secs(5), queue.shutdown()).await;
    kept
}
