//! Waking the owner's phone after the agent's chat reply (`messaging/wake/request/0.1`).
//!
//! A chat reply waits in Keyring's chat inbox at the owner's mediator until the phone connects, so a locked phone
//! shows nothing. The phone can leave a push handle with its mediator (`messaging/wake/set/0.1`); a sender that has
//! just queued mail then asks that mediator to ring it, with `messaging/wake/request/0.1`. The mediator decides: it
//! rings only for mail it holds from this sender, and paces it. This module is the sender's side. It is the plugin's
//! only wake path; it needs nothing from the VTA.
//!
//! **What a request is.** Type `https://trusttasks.org/spec/messaging/wake/request/0.1`, payload
//! `{ addressee: <chatDid>, msgIds: [<stored id>], urgency: "interactive" }`, issued by the agent's DID, addressed to
//! the owner's mediator, signed with `proofPurpose: authentication`. The SDK builds and signs it
//! (`ATM::trust_tasks().wake_request`). The request carries no content, no type of the mail and no reason.
//!
//! **The stored id.** The mediator names a queued message by the sha256 of the exact bytes a forward attached, and
//! only when they were attached as `data.base64` (as `data.json`, the mediator re-serialises them and the id differs).
//! The SDK's one-way send (`VtaClient::send_message`) packs and forwards inside the SDK and returns no id, so the
//! reply cannot learn it there. With wake on, the reply is therefore packed here and forwarded by the messaging SDK's
//! own forward (`routing().forward_message`, which attaches `data.base64`), on an ATM of the agent's DID that reads
//! nothing and holds no websocket ([`super::prefetch::rest_atm`]). The id is [`stored_id`] of the packed bytes.
//!
//! **Rules.**
//! - Fire-and-forget. The answer to a request is always `{}`, so a refusal, an older mediator and a failure all look
//!   the same and are ignored. Nothing here changes whether the reply was sent or what the caller is told.
//! - The reply is never held for a wake: the request is spawned after the reply's send has returned.
//! - If the wake-capable send fails before anything was sent (sign-in, packing, or an error from the send), [`send_chat`]
//!   says so and the caller sends the reply the old way, so waking never costs a reply.
//! - A send that started and did not answer within [`SEND_BUDGET`] is *unconfirmed*: the mediator may already hold the
//!   message, so [`send_chat`] reports it as handled and the caller does not send it a second time. No wake is
//!   requested for it, since the stored id is not known.
//! - Our own coalescing: at most one request per chat DID per [`MIN_INTERVAL`], on top of the mediator's own limits.
//! - Only for a reply to the owner's own message (the chat), so the urgency is always `interactive`. Room replies do
//!   not travel this way (they go to the room host, over HTTPS, with no mediator stored id) and are not covered.
//! - Off with `VTA_AGENT_MEMORY_WAKE=off` (also `0`, `false`, `no`); on by default.
//! - Logs name the stage and the outcome only, never an id, DID or text.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;
use sha2::{Digest, Sha256};

/// The environment switch. `off`, `0`, `false` or `no` (any case) turns waking off; anything else, or unset, leaves it on.
pub const WAKE_ENV: &str = "VTA_AGENT_MEMORY_WAKE";

/// The least time between two wake requests for one chat DID. The mediator allows one ring a minute for a sender and
/// addressee pair, so a request sooner than this would only be refused.
pub const MIN_INTERVAL: Duration = Duration::from_secs(60);

/// How long sign-in and packing may take together, before anything is sent. When it runs out nothing is on the wire,
/// so the caller sends the reply the old way.
pub const SIGN_IN_BUDGET: Duration = Duration::from_secs(20);

/// How long the send itself may take once it has started. When it runs out the message may already be queued, so the
/// outcome is [`UNCONFIRMED`] and the caller does not send the reply again.
pub const SEND_BUDGET: Duration = Duration::from_secs(20);

/// The name of the outcome of a send that started and was not confirmed within [`SEND_BUDGET`].
pub const UNCONFIRMED: &str = "unconfirmed";

/// How long a wake request may take to hand over. It runs in the background, so nothing waits on it.
pub const REQUEST_BUDGET: Duration = Duration::from_secs(15);

/// Above this many chat DIDs the coalescing record drops its stale entries.
const MAX_REMEMBERED: usize = 64;

/// Whether waking is on, from the value of [`WAKE_ENV`].
pub fn enabled_from(value: Option<&str>) -> bool {
    !matches!(
        value.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Some("off" | "0" | "false" | "no")
    )
}

/// Whether waking is on in this process.
pub fn enabled() -> bool {
    enabled_from(std::env::var(WAKE_ENV).ok().as_deref())
}

/// The type of the mediator's answer to a request.
pub const ANSWER_TYPE: &str = "https://trusttasks.org/spec/messaging/wake/request/0.1#response";

/// Whether `raw` (an unpacked inbound message) is the mediator's answer to a wake request, so it is dropped quietly: its
/// document, or the DIDComm message carrying it, has the answer's type.
pub fn is_answer(raw: &str) -> bool {
    let Ok(v) = serde_json::from_str::<Value>(raw) else {
        return false;
    };
    let is = |v: &Value| v.get("type").and_then(Value::as_str) == Some(ANSWER_TYPE);
    is(&v) || v.get("body").is_some_and(is)
}

/// The id a mediator stores a message under: the lower-case hex sha256 of the exact bytes the forward attached.
pub fn stored_id(packed: &str) -> String {
    let digest = Sha256::digest(packed.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// When each chat DID was last asked about.
#[derive(Debug, Default)]
pub struct Coalescer {
    last: HashMap<String, Instant>,
}

impl Coalescer {
    /// Claim a request for `chat_did` at `now`: `true` (and the time is kept) when none was claimed within
    /// [`MIN_INTERVAL`].
    pub fn claim(&mut self, chat_did: &str, now: Instant) -> bool {
        if self
            .last
            .get(chat_did)
            .is_some_and(|at| now.saturating_duration_since(*at) < MIN_INTERVAL)
        {
            return false;
        }
        if self.last.len() >= MAX_REMEMBERED {
            self.last
                .retain(|_, at| now.saturating_duration_since(*at) < MIN_INTERVAL);
        }
        self.last.insert(chat_did.to_string(), now);
        true
    }
}

/// The agent's identity for the mediator: its DID and key.
pub struct Agent<'a> {
    pub did: &'a str,
    pub private_key_multibase: &'a str,
}

/// What waking needs from a mediator. The real one is [`AtmWire`]; tests use a fake.
pub trait Wire: Send + Sync {
    /// Pack `body` as `msg_type` from the agent to `chat_did`, forward it through `mediator_did` with the packed
    /// bytes attached as `data.base64`, and send it. Returns the packed bytes exactly as attached.
    fn send_chat(
        &self,
        agent: &Agent<'_>,
        mediator_did: &str,
        chat_did: &str,
        msg_id: &str,
        msg_type: &str,
        body: Value,
    ) -> impl Future<Output = Result<String, String>> + Send;

    /// Send `messaging/wake/request/0.1` to `mediator_did` for `addressee` naming `msg_ids`, urgency `interactive`.
    /// `Ok` means it was handed over, nothing more.
    fn wake_request(
        &self,
        agent: &Agent<'_>,
        mediator_did: &str,
        addressee: &str,
        msg_ids: Vec<String>,
    ) -> impl Future<Output = Result<(), String>> + Send;
}

/// The wake step over a [`Wire`].
pub struct Waker<W> {
    wire: Arc<W>,
    coalescer: Mutex<Coalescer>,
}

impl<W: Wire + 'static> Waker<W> {
    pub fn new(wire: W) -> Self {
        Self {
            wire: Arc::new(wire),
            coalescer: Mutex::new(Coalescer::default()),
        }
    }

    /// Send the chat reply with its bytes known, then (unless coalesced) ask the mediator to ring the phone in the
    /// background. `Err` is the name of why the reply did not go by this route; the caller then sends it the old way.
    /// A send the wire reports as [`UNCONFIRMED`] is `Ok(None)`: it may have gone, so it is not repeated, and no wake
    /// is requested.
    /// The handle is the background request, for a caller that wants to wait on it (tests); dropping it is fine.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_chat(
        &self,
        agent: &Agent<'_>,
        mediator_did: &str,
        chat_did: &str,
        msg_id: &str,
        msg_type: &str,
        body: Value,
        now: Instant,
    ) -> Result<Option<tokio::task::JoinHandle<()>>, String> {
        let packed = match self
            .wire
            .send_chat(agent, mediator_did, chat_did, msg_id, msg_type, body)
            .await
        {
            Ok(packed) => packed,
            Err(name) if name == UNCONFIRMED => {
                tracing::debug!(
                    stage = "wake-send",
                    outcome = UNCONFIRMED,
                    "the reply may have gone by the wake route; it is not sent again"
                );
                return Ok(None);
            }
            Err(name) => {
                tracing::debug!(stage = "wake-send", outcome = %name, "the reply did not go by the wake route");
                return Err(name);
            }
        };
        let claimed = self
            .coalescer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .claim(chat_did, now);
        if !claimed {
            tracing::debug!(stage = "wake-request", outcome = "coalesced");
            return Ok(None);
        }
        let wire = self.wire.clone();
        let did = agent.did.to_string();
        let key = agent.private_key_multibase.to_string();
        let (mediator, chat, id) = (
            mediator_did.to_string(),
            chat_did.to_string(),
            stored_id(&packed),
        );
        // Spawned: the reply is already on its way and nothing below can change what the caller is told.
        Ok(Some(tokio::spawn(async move {
            let agent = Agent {
                did: &did,
                private_key_multibase: &key,
            };
            let outcome = match tokio::time::timeout(
                REQUEST_BUDGET,
                wire.wake_request(&agent, &mediator, &chat, vec![id]),
            )
            .await
            {
                Ok(Ok(())) => "handed-over".to_string(),
                Ok(Err(name)) => name,
                Err(_) => "timeout".to_string(),
            };
            tracing::debug!(stage = "wake-request", outcome = %outcome);
        })))
    }
}

/// The real [`Wire`]: one cached ATM per (agent DID, mediator), signed in over REST, no websocket.
#[derive(Default)]
pub struct AtmWire {
    session: tokio::sync::Mutex<Option<Session>>,
}

struct Session {
    did: String,
    mediator: String,
    atm: affinidi_tdk::messaging::ATM,
    profile: Arc<affinidi_tdk::messaging::profiles::ATMProfile>,
}

impl AtmWire {
    async fn session(
        &self,
        agent: &Agent<'_>,
        mediator_did: &str,
    ) -> Result<
        (
            affinidi_tdk::messaging::ATM,
            Arc<affinidi_tdk::messaging::profiles::ATMProfile>,
        ),
        String,
    > {
        let mut slot = self.session.lock().await;
        if let Some(s) = slot.as_ref()
            && s.did == agent.did
            && s.mediator == mediator_did
        {
            return Ok((s.atm.clone(), s.profile.clone()));
        }
        let (atm, profile) =
            super::prefetch::rest_atm(agent.did, agent.private_key_multibase, mediator_did).await?;
        *slot = Some(Session {
            did: agent.did.to_string(),
            mediator: mediator_did.to_string(),
            atm: atm.clone(),
            profile: profile.clone(),
        });
        Ok((atm, profile))
    }

    /// Forget the session after a failure, so the next send signs in afresh. The session's ATM is shut down, since
    /// dropping it does not stop its background task. It is taken out under the lock and shut down after the lock is
    /// released, so a concurrent send is not held up behind the shutdown.
    async fn forget(&self) {
        let old = self.session.lock().await.take();
        if let Some(s) = old {
            s.atm.graceful_shutdown().await;
        }
    }
}

impl Wire for AtmWire {
    async fn send_chat(
        &self,
        agent: &Agent<'_>,
        mediator_did: &str,
        chat_did: &str,
        msg_id: &str,
        msg_type: &str,
        body: Value,
    ) -> Result<String, String> {
        use affinidi_tdk::didcomm::message::Message;
        // Nothing is on the wire until the forward starts, so a timeout here still allows the old route. Sign-in and
        // packing share one deadline, so together they take no longer than SIGN_IN_BUDGET.
        let before_send = tokio::time::Instant::now() + SIGN_IN_BUDGET;
        let (atm, profile) =
            tokio::time::timeout_at(before_send, self.session(agent, mediator_did))
                .await
                .map_err(|_| "timeout".to_string())??;
        let msg = Message::build(msg_id.to_string(), msg_type.to_string(), body)
            .from(agent.did.to_string())
            .to(chat_did.to_string())
            .finalize();
        let packed = async {
            let (packed, _) = tokio::time::timeout_at(
                before_send,
                atm.pack_encrypted(&msg, chat_did, Some(agent.did), Some(agent.did)),
            )
            .await
            .map_err(|_| "timeout".to_string())?
            .map_err(|e| super::prefetch::error_name(&e))?;
            // `forward_and_send_message` wraps `packed` in a routing forward whose attachment is `data.base64`.
            // From here the message may be on the wire: a timeout is unconfirmed, not a failure.
            tokio::time::timeout(
                SEND_BUDGET,
                atm.forward_and_send_message(
                    &profile,
                    false,
                    &packed,
                    Some(msg_id),
                    mediator_did,
                    chat_did,
                    None,
                    None,
                    false,
                ),
            )
            .await
            .map_err(|_| UNCONFIRMED.to_string())?
            .map_err(|e| super::prefetch::error_name(&e))?;
            Ok::<String, String>(packed)
        }
        .await;
        if packed.is_err() {
            self.forget().await;
        }
        packed
    }

    async fn wake_request(
        &self,
        agent: &Agent<'_>,
        mediator_did: &str,
        addressee: &str,
        msg_ids: Vec<String>,
    ) -> Result<(), String> {
        use affinidi_tdk::messaging::tasks::messaging::wake::request::v0_1::PayloadUrgency;
        let (atm, profile) = self.session(agent, mediator_did).await?;
        atm.trust_tasks()
            .wake_request(
                &profile,
                mediator_did,
                addressee,
                &msg_ids,
                Some(PayloadUrgency::Interactive),
            )
            .await
            .map_err(|e| super::prefetch::error_name(&e))
    }
}

/// The process's waker.
static WAKER: LazyLock<Waker<AtmWire>> = LazyLock::new(|| Waker::new(AtmWire::default()));

/// Send a chat reply by the wake-capable route, and ask for a wake. `false` when waking is off or the reply did not go
/// by this route (the caller then sends it the old way). Never reports why: a failure here costs nothing.
pub async fn send_chat(
    agent: &Agent<'_>,
    mediator_did: &str,
    chat_did: &str,
    msg_id: &str,
    msg_type: &str,
    body: Value,
) -> bool {
    if !enabled() {
        return false;
    }
    WAKER
        .send_chat(
            agent,
            mediator_did,
            chat_did,
            msg_id,
            msg_type,
            body,
            Instant::now(),
        )
        .await
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        fail_send: bool,
        unconfirmed: bool,
        fail_wake: bool,
        sent: Mutex<Vec<(String, String, String)>>,
        wakes: Mutex<Vec<(String, String, Vec<String>)>>,
    }

    impl Wire for Fake {
        async fn send_chat(
            &self,
            _: &Agent<'_>,
            mediator_did: &str,
            chat_did: &str,
            msg_id: &str,
            _: &str,
            _: Value,
        ) -> Result<String, String> {
            if self.fail_send {
                return Err("TransportError".into());
            }
            if self.unconfirmed {
                // The send started and did not answer in time: it is recorded, since it may have gone.
                self.sent.lock().unwrap().push((
                    mediator_did.into(),
                    chat_did.into(),
                    msg_id.into(),
                ));
                return Err(UNCONFIRMED.into());
            }
            self.sent
                .lock()
                .unwrap()
                .push((mediator_did.into(), chat_did.into(), msg_id.into()));
            Ok(format!("packed-bytes-of-{msg_id}"))
        }
        async fn wake_request(
            &self,
            _: &Agent<'_>,
            mediator_did: &str,
            addressee: &str,
            msg_ids: Vec<String>,
        ) -> Result<(), String> {
            self.wakes
                .lock()
                .unwrap()
                .push((mediator_did.into(), addressee.into(), msg_ids));
            if self.fail_wake {
                Err("MsgSendError".into())
            } else {
                Ok(())
            }
        }
    }

    const AGENT: Agent<'static> = Agent {
        did: "did:key:z6MkAgent",
        private_key_multibase: "zKey",
    };

    async fn reply(w: &Waker<Fake>, chat: &str, id: &str, now: Instant) -> Result<(), String> {
        let handle = w
            .send_chat(&AGENT, "did:web:m", chat, id, "t", Value::Null, now)
            .await?;
        if let Some(h) = handle {
            h.await.unwrap();
        }
        Ok(())
    }

    #[test]
    fn the_stored_id_is_the_hex_sha256_of_the_bytes() {
        // sha256("abc"), computed outside this crate.
        assert_eq!(
            stored_id("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[tokio::test]
    async fn a_reply_is_followed_by_one_request_naming_its_stored_id() {
        let w = Waker::new(Fake::default());
        reply(&w, "did:peer:chat", "m1", Instant::now())
            .await
            .unwrap();
        let wakes = w.wire.wakes.lock().unwrap();
        assert_eq!(wakes.len(), 1);
        assert_eq!(wakes[0].0, "did:web:m");
        assert_eq!(wakes[0].1, "did:peer:chat");
        assert_eq!(wakes[0].2, vec![stored_id("packed-bytes-of-m1")]);
    }

    #[tokio::test]
    async fn requests_for_one_chat_are_coalesced_and_other_chats_are_not() {
        let w = Waker::new(Fake::default());
        let t0 = Instant::now();
        reply(&w, "did:peer:a", "m1", t0).await.unwrap();
        reply(&w, "did:peer:a", "m2", t0 + Duration::from_secs(5))
            .await
            .unwrap();
        reply(&w, "did:peer:b", "m3", t0 + Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(w.wire.sent.lock().unwrap().len(), 3, "every reply is sent");
        assert_eq!(w.wire.wakes.lock().unwrap().len(), 2);
        reply(&w, "did:peer:a", "m4", t0 + MIN_INTERVAL)
            .await
            .unwrap();
        assert_eq!(
            w.wire.wakes.lock().unwrap().len(),
            3,
            "allowed again after the interval"
        );
    }

    #[tokio::test]
    async fn a_failed_request_is_ignored() {
        let w = Waker::new(Fake {
            fail_wake: true,
            ..Fake::default()
        });
        assert!(
            reply(&w, "did:peer:chat", "m1", Instant::now())
                .await
                .is_ok()
        );
        assert_eq!(w.wire.wakes.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_reply_that_did_not_go_asks_for_no_wake_and_is_reported_to_the_caller() {
        let w = Waker::new(Fake {
            fail_send: true,
            ..Fake::default()
        });
        assert!(
            reply(&w, "did:peer:chat", "m1", Instant::now())
                .await
                .is_err()
        );
        assert!(w.wire.wakes.lock().unwrap().is_empty());
    }

    #[test]
    fn the_mediators_answer_is_recognised_by_its_type() {
        let doc = serde_json::json!({ "type": ANSWER_TYPE, "payload": {} });
        assert!(is_answer(&doc.to_string()));
        let carried =
            serde_json::json!({ "type": "https://didcomm.org/trust-task/1.0", "body": doc });
        assert!(is_answer(&carried.to_string()));
        assert!(!is_answer(r#"{"type":"keyring/agent/chat/1.0"}"#));
        assert!(!is_answer("not json"));
    }

    #[test]
    fn the_switch_reads_off_in_its_spellings_and_defaults_on() {
        for off in ["off", "OFF", "0", "false", "no", " No "] {
            assert!(!enabled_from(Some(off)), "{off}");
        }
        for on in [None, Some(""), Some("on"), Some("1"), Some("yes")] {
            assert!(enabled_from(on), "{on:?}");
        }
    }

    /// The forward the real route sends attaches the packed bytes as `data.base64`, and the stored id is the sha256
    /// of exactly those bytes.
    #[tokio::test]
    async fn the_forward_attaches_the_packed_bytes_as_base64() {
        use affinidi_tdk::common::TDKSharedState;
        use affinidi_tdk::didcomm::message::Message;
        use affinidi_tdk::messaging::ATM;
        use affinidi_tdk::messaging::config::ATMConfig;
        use affinidi_tdk::messaging::profiles::ATMProfile;
        use affinidi_tdk::secrets_resolver::SecretsResolver;
        use base64::Engine as _;

        let (agent, agent_key, _) = vta_sdk::did_key::generate_did_key().unwrap();
        let (chat, chat_key, _) = vta_sdk::did_key::generate_did_key().unwrap();
        let (mediator, mediator_key, _) = vta_sdk::did_key::generate_did_key().unwrap();
        let resolver = vta_sdk::resolver::shared_did_resolver(None).await.unwrap();
        let cfg = affinidi_tdk::common::config::TDKConfig::builder()
            .with_did_resolver(resolver)
            .build()
            .unwrap();
        let tdk = Arc::new(TDKSharedState::new(cfg).await.unwrap());
        for (did, key) in [
            (&agent, &agent_key),
            (&chat, &chat_key),
            (&mediator, &mediator_key),
        ] {
            let seed = vta_sdk::did_key::decode_private_key_multibase(key).unwrap();
            let s = vta_sdk::did_key::secrets_from_did_key(did, &seed).unwrap();
            tdk.secrets_resolver().insert(s.signing).await;
            tdk.secrets_resolver().insert(s.key_agreement).await;
        }
        let atm = ATM::new(
            ATMConfig::builder()
                .with_unpack_forwards(false)
                .build()
                .unwrap(),
            tdk,
        )
        .await
        .unwrap();
        let profile = ATMProfile::new(&atm, None, agent.clone(), None)
            .await
            .unwrap();
        let profile = Arc::new(profile);

        let msg = Message::build("m1", "t", serde_json::json!({ "a": 1 }))
            .from(agent.clone())
            .to(chat.clone())
            .finalize();
        let (packed, _) = atm
            .pack_encrypted(&msg, &chat, Some(&agent), Some(&agent))
            .await
            .unwrap();
        let (_, forward) = atm
            .routing()
            .forward_message(&profile, false, &packed, &mediator, &chat, None, None)
            .await
            .unwrap();
        let (unpacked, _) = atm.unpack(&forward).await.unwrap();
        let data = &unpacked.attachments.as_ref().unwrap()[0].data;
        let b64 = data.base64.as_deref().expect("attached as data.base64");
        assert!(data.json.is_none());
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(b64)
            .unwrap();
        assert_eq!(bytes, packed.as_bytes());
        assert_eq!(
            stored_id(&packed),
            stored_id(std::str::from_utf8(&bytes).unwrap())
        );
    }
    /// A send that started and was not confirmed is not repeated: the caller is told the reply is handled (so it does
    /// not send it a second time), and no wake is requested for it.
    #[tokio::test]
    async fn an_unconfirmed_send_is_not_repeated_and_asks_for_no_wake() {
        let w = Waker::new(Fake {
            unconfirmed: true,
            ..Fake::default()
        });
        reply(&w, "did:peer:chat", "m1", Instant::now())
            .await
            .expect("an unconfirmed send is not an error, so the caller does not send again");
        assert_eq!(w.wire.sent.lock().unwrap().len(), 1);
        assert!(w.wire.wakes.lock().unwrap().is_empty());
    }

    /// A failure before anything was sent (sign-in timeout included) is an error, so the caller falls back.
    #[tokio::test]
    async fn a_failure_before_the_send_still_falls_back() {
        for name in ["timeout", "TransportError"] {
            struct Failing(&'static str);
            impl Wire for Failing {
                async fn send_chat(
                    &self,
                    _: &Agent<'_>,
                    _: &str,
                    _: &str,
                    _: &str,
                    _: &str,
                    _: Value,
                ) -> Result<String, String> {
                    Err(self.0.into())
                }
                async fn wake_request(
                    &self,
                    _: &Agent<'_>,
                    _: &str,
                    _: &str,
                    _: Vec<String>,
                ) -> Result<(), String> {
                    Ok(())
                }
            }
            let w = Waker::new(Failing(name));
            let got = w
                .send_chat(
                    &AGENT,
                    "did:web:m",
                    "did:peer:chat",
                    "m1",
                    "t",
                    Value::Null,
                    Instant::now(),
                )
                .await;
            assert_eq!(got.err().as_deref(), Some(name));
        }
    }

    /// `forget` empties the session slot and shuts the dropped session's ATM down (its deletion handler stops),
    /// within a bounded time.
    #[tokio::test]
    async fn forget_empties_the_slot_and_shuts_the_atm_down() {
        use affinidi_tdk::common::TDKSharedState;
        use affinidi_tdk::messaging::ATM;
        use affinidi_tdk::messaging::config::ATMConfig;
        use affinidi_tdk::messaging::profiles::ATMProfile;

        let (agent, _, _) = vta_sdk::did_key::generate_did_key().unwrap();
        let resolver = vta_sdk::resolver::shared_did_resolver(None).await.unwrap();
        let cfg = affinidi_tdk::common::config::TDKConfig::builder()
            .with_did_resolver(resolver)
            .build()
            .unwrap();
        let tdk = Arc::new(TDKSharedState::new(cfg).await.unwrap());
        let atm = ATM::new(ATMConfig::builder().build().unwrap(), tdk)
            .await
            .unwrap();
        let profile = Arc::new(
            ATMProfile::new(&atm, None, agent.clone(), None)
                .await
                .unwrap(),
        );
        // A handle that completes when the ATM's deletion handler is told to stop.
        let (_to_handler, from_sdk) = tokio::sync::mpsc::channel(1);
        let (to_sdk, _from_handler) = tokio::sync::mpsc::channel(1);
        let stopped = atm.start_deletion_handler(from_sdk, to_sdk).await.unwrap();
        assert!(!stopped.is_finished());

        let wire = AtmWire::default();
        *wire.session.lock().await = Some(Session {
            did: agent,
            mediator: "did:web:m".into(),
            atm,
            profile,
        });
        tokio::time::timeout(Duration::from_secs(10), wire.forget())
            .await
            .expect("forget returns promptly");
        assert!(wire.session.lock().await.is_none());
        tokio::time::timeout(Duration::from_secs(5), stopped)
            .await
            .expect("the ATM was shut down")
            .unwrap();
        // Forgetting again, with nothing cached, is harmless.
        wire.forget().await;
    }
}
