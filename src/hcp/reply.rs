//! The checks on a reply before anything in it is used, ported from the TS client's `checkReply`:
//!
//! 1. from the provider, to this agent, on the request's thread;
//! 2. fresh: `issuedAt` not ahead of our clock, and not before the request's, each by more than the allowed skew
//!    (60 s by default);
//! 3. not a reply already accepted (by `id`), so a replayed reply is refused;
//! 4. signed, unless it is a `trust-task-error` whose code the receiving pipeline raises before any handler runs
//!    ([`PIPELINE_CODES`]); a proof must be an `authentication` proof that verifies as the issuer's;
//! 5. a payload of the shape its type defines (the closed serde types of [`super::wire`]).
//!
//! A reply that passes is remembered by `id`. Ids are forgotten once their reply is older than twice the skew (no
//! later request could accept it then), and at most [`MAX_SEEN_REPLIES`] are kept.

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::Value;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;

use super::correlate::Received;
use super::document::{DocumentError, verify_value};
use super::uris;
use super::wire::{EntriesQueryResponse, GrantResponse, NextStep, TrustTaskDoc, TrustTaskError};

/// The purpose every proof on an HCP reply is made for.
pub const PROOF_PURPOSE: &str = "authentication";

/// The default allowance on a reply's `issuedAt`, against the request's and our clock.
pub const DEFAULT_CLOCK_SKEW: Duration = Duration::from_secs(60);

/// At most this many accepted reply ids are remembered.
pub const MAX_SEEN_REPLIES: usize = 10_000;

/// The `trust-task-error` codes the receiving end's pipeline (SPEC §7.2) raises before any handler runs. It sends
/// them unsigned, so a reply with one of them may carry no proof.
pub const PIPELINE_CODES: &[&str] = &[
    "malformedRequest",
    "unsupportedType",
    "unsupportedVersion",
    "unsupportedExtension",
    "expired",
    "proofRequired",
    "proofInvalid",
    "wrongRecipient",
    "identityMismatch",
    "idConflict",
];

/// Why a reply was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplyError {
    /// Not from the provider.
    NotFromTheProvider { issuer: Option<String> },
    /// Not addressed to this agent.
    NotForThisAgent { recipient: Option<String> },
    /// On another thread.
    WrongThread { thread_id: Option<String> },
    /// No `issuedAt`, or one that is not RFC 3339.
    NoIssuedAt,
    /// Issued ahead of our clock by more than the skew.
    FromTheFuture,
    /// Issued before the request by more than the skew: a stale reply.
    Stale,
    /// A reply already accepted.
    Replayed { id: String },
    /// No proof, and not an unsigned pipeline error.
    Unsigned,
    /// A proof made for another purpose than `authentication`.
    WrongProofPurpose { purpose: Option<String> },
    /// The proof does not verify as the issuer's.
    Proof(DocumentError),
    /// The payload is not of its type's shape.
    Payload { type_uri: String, why: String },
}

impl fmt::Display for ReplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let or_none = |s: &Option<String>| s.clone().unwrap_or_else(|| "(none)".to_string());
        match self {
            ReplyError::NotFromTheProvider { issuer } => {
                write!(
                    f,
                    "the reply's issuer {} is not the provider",
                    or_none(issuer)
                )
            }
            ReplyError::NotForThisAgent { recipient } => write!(
                f,
                "the reply's recipient {} is not this agent",
                or_none(recipient)
            ),
            ReplyError::WrongThread { thread_id } => {
                write!(f, "the reply is on another thread ({})", or_none(thread_id))
            }
            ReplyError::NoIssuedAt => write!(f, "the reply has no valid issuedAt"),
            ReplyError::FromTheFuture => write!(f, "the reply's issuedAt is in the future"),
            ReplyError::Stale => {
                write!(f, "the reply was issued before the request: a stale reply")
            }
            ReplyError::Replayed { id } => write!(f, "the reply {id} was already seen: a replay"),
            ReplyError::Unsigned => write!(f, "the reply carries no proof"),
            ReplyError::WrongProofPurpose { purpose } => write!(
                f,
                "the reply's proof purpose {} is not {PROOF_PURPOSE}",
                or_none(purpose)
            ),
            ReplyError::Proof(e) => write!(f, "the reply's proof does not verify: {e}"),
            ReplyError::Payload { type_uri, why } => {
                write!(f, "the reply's {type_uri} payload is malformed: {why}")
            }
        }
    }
}

impl std::error::Error for ReplyError {}

#[derive(Debug, Default)]
struct Seen {
    ids: HashSet<String>,
    /// Oldest accepted first, with its `issuedAt`.
    order: VecDeque<(String, DateTime<Utc>)>,
}

/// Checks replies from one provider to one agent, and remembers those it accepted.
#[derive(Debug)]
pub struct ReplyChecker {
    provider: String,
    vid: String,
    skew: chrono::Duration,
    resolver: TrustTaskVmResolver,
    seen: Mutex<Seen>,
}

impl ReplyChecker {
    /// A checker for replies from `provider` to `vid`, verifying proofs through `resolver`.
    pub fn new(
        provider: impl Into<String>,
        vid: impl Into<String>,
        resolver: TrustTaskVmResolver,
        skew: Duration,
    ) -> Self {
        Self {
            provider: provider.into(),
            vid: vid.into(),
            skew: chrono::Duration::from_std(skew).unwrap_or(chrono::Duration::MAX),
            resolver,
            seen: Mutex::default(),
        }
    }

    /// The provider's DID.
    pub fn provider(&self) -> &str {
        &self.provider
    }

    /// The resolver the provider's proofs are verified through.
    pub(crate) fn resolver(&self) -> &TrustTaskVmResolver {
        &self.resolver
    }

    /// Checks `reply` to a request on `thread` issued at `request_issued_at`, at `now`. On success the reply's id
    /// is remembered, so the same reply is refused if it comes again.
    pub async fn check(
        &self,
        reply: &Received,
        thread: &str,
        request_issued_at: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Result<(), ReplyError> {
        let doc = &reply.doc;
        if doc.issuer.as_deref() != Some(self.provider.as_str()) {
            return Err(ReplyError::NotFromTheProvider {
                issuer: doc.issuer.clone(),
            });
        }
        if doc.recipient.as_deref() != Some(self.vid.as_str()) {
            return Err(ReplyError::NotForThisAgent {
                recipient: doc.recipient.clone(),
            });
        }
        if doc.thread_id.as_deref() != Some(thread) {
            return Err(ReplyError::WrongThread {
                thread_id: doc.thread_id.clone(),
            });
        }
        let issued_at = doc
            .issued_at
            .as_deref()
            .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
            .map(|t| t.with_timezone(&Utc))
            .ok_or(ReplyError::NoIssuedAt)?;
        if issued_at > now + self.skew {
            return Err(ReplyError::FromTheFuture);
        }
        if request_issued_at.is_some_and(|r| issued_at < r - self.skew) {
            return Err(ReplyError::Stale);
        }
        if self.lock().ids.contains(&doc.id) {
            return Err(ReplyError::Replayed { id: doc.id.clone() });
        }
        match &doc.proof {
            None if is_pipeline_error(doc) => {}
            None => return Err(ReplyError::Unsigned),
            Some(proof) => {
                let purpose = proof_purpose(proof);
                if purpose != Some(PROOF_PURPOSE) {
                    return Err(ReplyError::WrongProofPurpose {
                        purpose: purpose.map(str::to_string),
                    });
                }
                let value: Value = serde_json::from_str(&reply.text)
                    .map_err(|e| ReplyError::Proof(DocumentError::Malformed(e.to_string())))?;
                verify_value(&value, &self.resolver)
                    .await
                    .map_err(ReplyError::Proof)?;
            }
        }
        check_payload(doc)?;
        self.remember(&doc.id, issued_at, now);
        Ok(())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn remember(&self, id: &str, issued_at: DateTime<Utc>, now: DateTime<Utc>) {
        let mut seen = self.lock();
        let Seen { ids, order } = &mut *seen;
        let horizon = now - self.skew - self.skew;
        order.retain(|(seen_id, at)| {
            let keep = *at >= horizon;
            if !keep {
                ids.remove(seen_id);
            }
            keep
        });
        if ids.insert(id.to_string()) {
            order.push_back((id.to_string(), issued_at));
        }
        while order.len() > MAX_SEEN_REPLIES {
            if let Some((old, _)) = order.pop_front() {
                ids.remove(&old);
            }
        }
    }

    /// How many accepted reply ids are remembered.
    pub fn remembered(&self) -> usize {
        self.lock().ids.len()
    }
}

fn is_pipeline_error(doc: &TrustTaskDoc) -> bool {
    doc.type_uri == uris::TRUST_TASK_ERROR
        && doc
            .payload
            .get("code")
            .and_then(Value::as_str)
            .is_some_and(|c| PIPELINE_CODES.contains(&c))
}

fn proof_purpose(proof: &Value) -> Option<&str> {
    let one = match proof {
        Value::Array(all) => all.first()?,
        p => p,
    };
    one.get("proofPurpose").and_then(Value::as_str)
}

/// The payload's shape, for the reply types the agent reads. Other types pass here; whoever reads them parses them.
fn check_payload(doc: &TrustTaskDoc) -> Result<(), ReplyError> {
    let shape = match doc.type_uri.as_str() {
        uris::TRUST_TASK_NEXT_STEP => doc.payload_as::<NextStep>(&doc.type_uri).map(drop),
        uris::GRANTS_REQUEST_RESPONSE => doc.payload_as::<GrantResponse>(&doc.type_uri).map(drop),
        uris::TRUST_TASK_ERROR => doc.payload_as::<TrustTaskError>(&doc.type_uri).map(drop),
        uris::ENTRIES_QUERY_RESPONSE => doc
            .payload_as::<EntriesQueryResponse>(&doc.type_uri)
            .map(drop),
        _ => Ok(()),
    };
    shape.map_err(|e| ReplyError::Payload {
        type_uri: doc.type_uri.clone(),
        why: e.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hcp::document::{sign, unsigned};
    use serde_json::json;
    use vta_sdk::did_key::generate_did_key;
    use vta_sdk::trust_task_sign::HolderKey;

    const AGENT: &str = "did:key:z6MkAgent";
    const THREAD: &str = "urn:uuid:00000000-0000-4000-8000-000000000002";

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-11-30T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn vta() -> (String, HolderKey) {
        let (did, private_key, _) = generate_did_key().unwrap();
        let key = HolderKey::from_did_key(&did, private_key).unwrap();
        (did, key)
    }

    fn checker(provider: &str) -> ReplyChecker {
        ReplyChecker::new(
            provider,
            AGENT,
            TrustTaskVmResolver::did_key_only(),
            DEFAULT_CLOCK_SKEW,
        )
    }

    fn next_step() -> Value {
        json!({
            "continuation": "resubmit",
            "expects": [{ "typeUri": uris::GRANTS_REQUEST_REQUEST, "hint": { "retryAfter": 5 } }]
        })
    }

    async fn reply(
        key: &HolderKey,
        did: &str,
        type_uri: &str,
        payload: Value,
        at: DateTime<Utc>,
    ) -> Received {
        let doc = unsigned(type_uri, payload, did, AGENT, Some(THREAD), at).unwrap();
        let s = sign(doc, key).await.unwrap();
        Received {
            doc: s.doc,
            text: s.text,
        }
    }

    fn with(received: &Received, edit: impl FnOnce(&mut Value)) -> Received {
        let mut v: Value = serde_json::from_str(&received.text).unwrap();
        edit(&mut v);
        let text = serde_json::to_string(&v).unwrap();
        Received {
            doc: TrustTaskDoc::from_json(&text).unwrap(),
            text,
        }
    }

    #[tokio::test]
    async fn a_good_reply_passes_once_and_its_replay_is_refused() {
        let (did, key) = vta();
        let c = checker(&did);
        let r = reply(&key, &did, uris::TRUST_TASK_NEXT_STEP, next_step(), now()).await;
        c.check(&r, THREAD, Some(now()), now()).await.unwrap();
        assert_eq!(
            c.check(&r, THREAD, Some(now()), now()).await,
            Err(ReplyError::Replayed {
                id: r.doc.id.clone()
            })
        );
    }

    #[tokio::test]
    async fn the_sender_the_recipient_and_the_thread_must_be_the_expected_ones() {
        let (did, key) = vta();
        let r = reply(&key, &did, uris::TRUST_TASK_NEXT_STEP, next_step(), now()).await;
        let (other, _) = vta();
        assert!(matches!(
            checker(&other).check(&r, THREAD, None, now()).await,
            Err(ReplyError::NotFromTheProvider { .. })
        ));
        let c = checker(&did);
        assert!(matches!(
            c.check(&r, "urn:uuid:other", None, now()).await,
            Err(ReplyError::WrongThread { .. })
        ));
        let elsewhere = with(&r, |v| v["recipient"] = json!("did:key:z6MkSomeoneElse"));
        assert!(matches!(
            c.check(&elsewhere, THREAD, None, now()).await,
            Err(ReplyError::NotForThisAgent { .. })
        ));
    }

    #[tokio::test]
    async fn a_reply_must_be_fresh_within_the_skew() {
        let (did, key) = vta();
        let c = checker(&did);
        let ahead = now() + chrono::Duration::seconds(61);
        let r = reply(&key, &did, uris::TRUST_TASK_NEXT_STEP, next_step(), ahead).await;
        assert_eq!(
            c.check(&r, THREAD, None, now()).await,
            Err(ReplyError::FromTheFuture)
        );
        let behind = now() - chrono::Duration::seconds(61);
        let r = reply(&key, &did, uris::TRUST_TASK_NEXT_STEP, next_step(), behind).await;
        assert_eq!(
            c.check(&r, THREAD, Some(now()), now()).await,
            Err(ReplyError::Stale)
        );
        // Within the skew, either way, passes.
        let near = now() + chrono::Duration::seconds(59);
        let r = reply(&key, &did, uris::TRUST_TASK_NEXT_STEP, next_step(), near).await;
        c.check(&r, THREAD, Some(now()), now()).await.unwrap();
        let no_time = with(&r, |v| v["issuedAt"] = json!("yesterday"));
        assert_eq!(
            c.check(&no_time, THREAD, None, now()).await,
            Err(ReplyError::NoIssuedAt)
        );
    }

    #[tokio::test]
    async fn a_reply_must_be_signed_for_authentication_unless_it_is_a_pipeline_error() {
        let (did, key) = vta();
        let c = checker(&did);
        let r = reply(&key, &did, uris::TRUST_TASK_NEXT_STEP, next_step(), now()).await;
        let unsigned_reply = with(&r, |v| {
            v.as_object_mut().unwrap().remove("proof");
        });
        assert_eq!(
            c.check(&unsigned_reply, THREAD, None, now()).await,
            Err(ReplyError::Unsigned)
        );
        let assertion = with(&r, |v| {
            v["proof"]["proofPurpose"] = json!("assertionMethod")
        });
        assert!(matches!(
            c.check(&assertion, THREAD, None, now()).await,
            Err(ReplyError::WrongProofPurpose { .. })
        ));
        let tampered = with(&r, |v| {
            v["payload"]["expects"][0]["hint"]["retryAfter"] = json!(6)
        });
        assert!(matches!(
            c.check(&tampered, THREAD, None, now()).await,
            Err(ReplyError::Proof(_))
        ));

        let error = |code: &str| json!({ "code": code, "retryable": false, "message": "no" });
        let pipeline = reply(
            &key,
            &did,
            uris::TRUST_TASK_ERROR,
            error("proofInvalid"),
            now(),
        )
        .await;
        let pipeline = with(&pipeline, |v| {
            v.as_object_mut().unwrap().remove("proof");
        });
        c.check(&pipeline, THREAD, None, now()).await.unwrap();
        let handler = reply(
            &key,
            &did,
            uris::TRUST_TASK_ERROR,
            error("permissionDenied"),
            now(),
        )
        .await;
        let handler = with(&handler, |v| {
            v.as_object_mut().unwrap().remove("proof");
        });
        assert_eq!(
            c.check(&handler, THREAD, None, now()).await,
            Err(ReplyError::Unsigned)
        );
    }

    #[tokio::test]
    async fn a_payload_not_of_its_types_shape_is_refused() {
        let (did, key) = vta();
        let c = checker(&did);
        let r = reply(
            &key,
            &did,
            uris::TRUST_TASK_NEXT_STEP,
            json!({ "expects": "soon" }),
            now(),
        )
        .await;
        assert!(matches!(
            c.check(&r, THREAD, None, now()).await,
            Err(ReplyError::Payload { .. })
        ));
    }

    #[tokio::test]
    async fn accepted_ids_are_forgotten_once_no_request_could_accept_them_again() {
        let (did, key) = vta();
        let c = checker(&did);
        let r = reply(&key, &did, uris::TRUST_TASK_NEXT_STEP, next_step(), now()).await;
        c.check(&r, THREAD, None, now()).await.unwrap();
        assert_eq!(c.remembered(), 1);
        let later = now() + chrono::Duration::seconds(121);
        let r2 = reply(&key, &did, uris::TRUST_TASK_NEXT_STEP, next_step(), later).await;
        c.check(&r2, THREAD, None, later).await.unwrap();
        assert_eq!(c.remembered(), 1, "the first id is past 2 x skew");
        // And the first, replayed now, is refused anyway: it is stale against any request.
        assert_eq!(
            c.check(&r, THREAD, Some(later), later).await,
            Err(ReplyError::Stale)
        );
    }
}
