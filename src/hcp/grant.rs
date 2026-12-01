//! Asking for a grant (hcp/grants/request 0.1) and waiting through the hold.
//!
//! The VTA holds a new request while the person decides, answering each submission with a `trust-task-next-step`
//! (continue by resubmitting, after `retryAfter` seconds). The agent resubmits — a new document with a fresh `id`, on
//! the same thread, carrying the **same payload**, kept as the value first sent so its bytes do not change — until
//! the answer is the grant or a refusal, or until [`AgentConfig::max_hold`](super::agent::AgentConfig) has passed.
//!
//! As VTI's A9 transcript shows its demo agent doing (§1, §4), every request is the plain `hcp/grants/request/0.1`
//! type, and the thread is a fresh id of its own, not the first request's `id`.
//!
//! The agent never asks for a persistent grant (agent-connect plan D42): [`Agent::open_grant`] refuses one.

use std::time::Duration;

use super::agent::{Agent, AgentError};
use super::correlate::ExchangeError;
use super::document;
use super::match_number::match_number;
use super::transport::HcpTransport;
use super::uris;
use super::wire::{
    Grant, GrantRequest, GrantResponse, GrantType, NextStep, NextStepHint, TrustTaskDoc,
    TrustTaskError,
};

/// The agent's own refusal code for a grant answer that arrives after a revocation notice for the same grant: the
/// token is dropped, never used (HCP 6.2.2).
pub const GRANT_REVOKED: &str = "grantRevoked";

/// The wait, in seconds, when a next step's hint is missing or invalid.
pub const DEFAULT_RETRY_AFTER: u32 = 5;

/// A grant request opened, not yet sent: what to show the person before it goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantThread {
    /// The thread every submission of this request carries.
    pub thread_id: String,
    /// The four digits Keyring shows with the request ([`match_number`]).
    pub match_number: String,
}

/// The grant, as the provider answered. The token it carried is in the agent's wallet, not here.
#[derive(Debug, Clone, PartialEq)]
pub struct Granted {
    pub thread_id: String,
    pub grant_id: String,
    pub grant: Grant,
    pub token_expires_at: String,
    /// How many tokens the agent now holds under the grant: 1 for a first answer, one more per resubmission.
    pub token_count: usize,
}

/// One hold: the provider asked the agent to resubmit after `retry_after` seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub thread_id: String,
    /// 1 for the first hold on this wait.
    pub attempt: u32,
    pub retry_after: u32,
}

/// Where a grant request stands.
#[derive(Debug, Clone, PartialEq)]
pub enum GrantOutcome {
    Granted(Box<Granted>),
    /// Still held: the hold limit passed (or, from [`Agent::resubmit`], one more hold).
    Held {
        thread_id: String,
        retry_after: u32,
    },
    /// The provider's refusal, or [`GRANT_REVOKED`] when a notice had already revoked the grant answered.
    Refused {
        thread_id: String,
        code: String,
        message: String,
    },
}

impl<T: HcpTransport> Agent<T> {
    /// Opens a grant request asking for `ask`, on a new thread. Nothing is sent yet: show the person
    /// [`GrantThread::match_number`] (and the link) first, then [`Agent::hold_through`].
    pub fn open_grant(&self, ask: &GrantRequest) -> Result<GrantThread, AgentError> {
        if ask.grant_type == Some(GrantType::Persistent) {
            return Err(AgentError::PersistentGrant);
        }
        let payload = serde_json::to_value(ask)
            .map_err(|e| AgentError::Protocol(format!("the grant request: {e}")))?;
        let thread_id = document::new_id()?;
        let now = self.clock.now();
        self.prune_grant_threads(now);
        Self::lock(&self.grant_threads).insert(thread_id.clone(), (payload, now));
        Ok(GrantThread {
            match_number: match_number(&thread_id, self.vid()),
            thread_id,
        })
    }

    /// Sends the request on `thread_id` and waits through the hold: after each next step, no sooner than its
    /// `retryAfter` (counted from its arrival), and never past [`max_hold`](super::agent::AgentConfig::max_hold)
    /// from the start, it resubmits. `on_held` is told of each hold before the wait.
    ///
    /// A submission that gets no reply in time ([`ExchangeError::Timeout`]), or finds another request of the host's
    /// already waiting on the thread ([`ExchangeError::Busy`], a concurrent [`Agent::resubmit`]), does not end the
    /// hold: it is tried again after the last hold's `retryAfter` (or [`DEFAULT_RETRY_AFTER`]) while the hold limit
    /// has not passed. At the limit, the last hold is returned, or the error if there was none.
    ///
    /// Ends with the grant, a refusal, or [`GrantOutcome::Held`] once the hold limit has passed.
    pub async fn hold_through(
        &self,
        thread_id: &str,
        on_held: &mut (dyn FnMut(&Held) + Send),
    ) -> Result<GrantOutcome, AgentError> {
        let started = self.clock.now();
        let limit =
            chrono::Duration::from_std(self.config.max_hold).unwrap_or(chrono::Duration::MAX);
        let mut last_held: Option<GrantOutcome> = None;
        let mut outcome = self
            .submit_within(thread_id, started, limit, &mut last_held)
            .await?;
        let mut attempt = 1;
        while let GrantOutcome::Held { retry_after, .. } = outcome {
            let held_at = self.clock.now();
            if held_at - started >= limit {
                return Ok(outcome);
            }
            on_held(&Held {
                thread_id: thread_id.to_string(),
                attempt,
                retry_after,
            });
            let until =
                (held_at + chrono::Duration::seconds(retry_after.into())).min(started + limit);
            if let Ok(wait) = (until - self.clock.now()).to_std()
                && wait > Duration::ZERO
            {
                self.clock.sleep(wait).await;
            }
            if self.clock.now() - started >= limit {
                return Ok(outcome);
            }
            last_held = Some(outcome);
            outcome = self
                .submit_within(thread_id, started, limit, &mut last_held)
                .await?;
            attempt += 1;
        }
        Ok(outcome)
    }

    /// One submission of a hold, tried again after a timeout or a busy thread while the hold limit has not passed
    /// (see [`Agent::hold_through`]).
    async fn submit_within(
        &self,
        thread_id: &str,
        started: chrono::DateTime<chrono::Utc>,
        limit: chrono::Duration,
        last_held: &mut Option<GrantOutcome>,
    ) -> Result<GrantOutcome, AgentError> {
        loop {
            let err = match self.resubmit(thread_id).await {
                Err(AgentError::Exchange(
                    e @ (ExchangeError::Timeout | ExchangeError::Busy { .. }),
                )) => e,
                other => return other,
            };
            let retry_after = match last_held {
                Some(GrantOutcome::Held { retry_after, .. }) => *retry_after,
                _ => DEFAULT_RETRY_AFTER,
            };
            let now = self.clock.now();
            let until = (now + chrono::Duration::seconds(retry_after.into())).min(started + limit);
            if now - started >= limit || until <= now {
                return last_held.take().ok_or(AgentError::Exchange(err));
            }
            tracing::info!(error = %err, thread_id, "HCP: a grant submission got no answer; trying again");
            if let Ok(wait) = (until - now).to_std() {
                self.clock.sleep(wait).await;
            }
            if self.clock.now() - started >= limit {
                return last_held.take().ok_or(AgentError::Exchange(err));
            }
        }
    }

    /// Sends the request on `thread_id` once more: a new document, on the thread, with the payload first sent.
    /// After approval this returns the same grant with a newly issued token; earlier tokens stay valid until the
    /// grant ends. Use it, never a re-sent copy of an earlier document, to recover a lost answer.
    pub async fn resubmit(&self, thread_id: &str) -> Result<GrantOutcome, AgentError> {
        let payload = Self::lock(&self.grant_threads)
            .get(thread_id)
            .map(|(payload, _)| payload.clone())
            .ok_or_else(|| AgentError::UnknownThread(thread_id.to_string()))?;
        let reply = self
            .exchange(uris::GRANTS_REQUEST, payload, Some(thread_id))
            .await?;
        self.grant_outcome(thread_id, &reply.doc)
    }

    /// Records that a revocation notice named `grant_id`, and forgets the grant, in one step under the wallet's
    /// lock: an answer granting it, arriving later, is refused here with [`GRANT_REVOKED`] and its token never
    /// stored. The notice handler calls this. Returns whether the grant was held.
    pub fn grant_was_revoked(&self, grant_id: &str) -> bool {
        Self::lock(&self.wallet).revoke(grant_id, self.clock.now())
    }

    /// What a checked reply to a grant request means.
    fn grant_outcome(
        &self,
        thread_id: &str,
        reply: &TrustTaskDoc,
    ) -> Result<GrantOutcome, AgentError> {
        let thread_id = thread_id.to_string();
        let malformed = |e: super::wire::WireError| AgentError::Protocol(e.to_string());
        match reply.type_uri.as_str() {
            uris::TRUST_TASK_NEXT_STEP => {
                let step: NextStep = reply
                    .payload_as(uris::TRUST_TASK_NEXT_STEP)
                    .map_err(malformed)?;
                let expected = step
                    .expects
                    .iter()
                    .find(|e| e.type_uri == uris::GRANTS_REQUEST_REQUEST);
                match expected {
                    Some(e) if step.continuation.as_deref() == Some("resubmit") => {
                        let retry_after = e
                            .hint
                            .as_ref()
                            .and_then(NextStepHint::from_hint)
                            .map_or(DEFAULT_RETRY_AFTER, |h| h.retry_after);
                        Ok(GrantOutcome::Held {
                            thread_id,
                            retry_after,
                        })
                    }
                    _ => Err(AgentError::Protocol(
                        "a next step other than resubmitting the grant request".to_string(),
                    )),
                }
            }
            uris::GRANTS_REQUEST_RESPONSE => {
                let response: GrantResponse = reply
                    .payload_as(uris::GRANTS_REQUEST_RESPONSE)
                    .map_err(malformed)?;
                let client = response.grant.client.get("id").and_then(|v| v.as_str());
                if client != Some(self.vid()) {
                    return Err(AgentError::Protocol(
                        "the grant names another client".to_string(),
                    ));
                }
                let GrantResponse {
                    access_token,
                    token_expires_at,
                    grant,
                } = response;
                // Refused or stored in one step: a notice handled meanwhile cannot slip between the two.
                let stored = Self::lock(&self.wallet).add_token(
                    &thread_id,
                    grant.clone(),
                    access_token,
                    token_expires_at.clone(),
                );
                let Ok(token_count) = stored else {
                    return Ok(GrantOutcome::Refused {
                        thread_id,
                        code: GRANT_REVOKED.to_string(),
                        message: "The grant was revoked before its answer arrived.".to_string(),
                    });
                };
                Ok(GrantOutcome::Granted(Box::new(Granted {
                    thread_id,
                    grant_id: grant.grant_id.clone(),
                    grant,
                    token_expires_at,
                    token_count,
                })))
            }
            uris::TRUST_TASK_ERROR => {
                let error: TrustTaskError = reply
                    .payload_as(uris::TRUST_TASK_ERROR)
                    .map_err(malformed)?;
                Ok(GrantOutcome::Refused {
                    thread_id,
                    code: error.code,
                    message: error.message.unwrap_or_default(),
                })
            }
            other => Err(AgentError::Protocol(format!(
                "{other} does not answer a grant request"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use serde_json::{Value, json};
    use vta_sdk::did_key::generate_did_key;
    use vta_sdk::trust_task_proof::TrustTaskVmResolver;
    use vta_sdk::trust_task_sign::HolderKey;

    use crate::hcp::agent::AgentConfig;
    use crate::hcp::clock::SystemClock;
    use crate::hcp::transport::MemTransport;

    fn agent() -> Agent<MemTransport> {
        let (did, private_key, _) = generate_did_key().unwrap();
        let key = HolderKey::from_did_key(&did, private_key).unwrap();
        let (end, _peer) = MemTransport::pair();
        Agent::new(
            key,
            "did:key:z6MkVta",
            Arc::new(end),
            TrustTaskVmResolver::did_key_only(),
            Arc::new(SystemClock),
            AgentConfig::default(),
        )
    }

    fn ask() -> GrantRequest {
        serde_json::from_value(json!({ "access": [{
            "type": "https://hcp.example/spec/authorization/context-access",
            "actions": ["read"], "categories": ["preferences"]
        }]}))
        .unwrap()
    }

    fn doc(type_uri: &str, payload: Value) -> TrustTaskDoc {
        TrustTaskDoc::from_json(
            &json!({ "id": "urn:uuid:r", "type": type_uri, "payload": payload }).to_string(),
        )
        .unwrap()
    }

    fn grant_answer(client: &str, grant_id: &str) -> TrustTaskDoc {
        doc(
            uris::GRANTS_REQUEST_RESPONSE,
            json!({
                "accessToken": "hcp_at_secret",
                "tokenExpiresAt": "2026-11-30T16:00:00Z",
                "grant": {
                    "grantId": grant_id,
                    "subject": { "id": "urn:vti:hcp:subject:1" },
                    "authorizingPrincipal": { "id": "urn:vti:hcp:subject:1" },
                    "client": { "id": client },
                    "access": [],
                    "grantType": "temporary",
                    "issuedAt": "2026-11-30T12:00:00Z",
                    "expiresAt": "2026-11-30T16:00:00Z",
                    "status": "active"
                }
            }),
        )
    }

    #[test]
    fn a_persistent_grant_is_never_asked_for() {
        let a = agent();
        let mut persistent = ask();
        persistent.grant_type = Some(GrantType::Persistent);
        assert_eq!(a.open_grant(&persistent), Err(AgentError::PersistentGrant));
        let t = a.open_grant(&ask()).unwrap();
        assert_eq!(t.match_number, match_number(&t.thread_id, a.vid()));
    }

    #[test]
    fn a_grant_answer_after_its_revocation_notice_is_refused_here() {
        let a = agent();
        let answer = grant_answer(a.vid(), "urn:uuid:g1");
        assert!(matches!(
            a.grant_outcome("t", &answer),
            Ok(GrantOutcome::Granted(_))
        ));
        assert!(a.grant_was_revoked("urn:uuid:g1"));
        assert!(a.grant("urn:uuid:g1").is_none());
        assert!(matches!(
            a.grant_outcome("t", &answer),
            Ok(GrantOutcome::Refused { code, .. }) if code == GRANT_REVOKED
        ));
        assert!(a.grant("urn:uuid:g1").is_none(), "its token was not stored");
    }

    #[test]
    fn a_grant_naming_another_client_is_not_taken() {
        let a = agent();
        assert!(matches!(
            a.grant_outcome("t", &grant_answer("did:key:z6MkOther", "urn:uuid:g1")),
            Err(AgentError::Protocol(_))
        ));
    }

    #[test]
    fn a_next_step_gives_its_retry_after_or_the_default_and_must_ask_for_the_resubmission() {
        let a = agent();
        let step = |hint: Value, continuation: &str, expects: &str| {
            doc(
                uris::TRUST_TASK_NEXT_STEP,
                json!({ "continuation": continuation, "expects": [{ "typeUri": expects, "hint": hint }] }),
            )
        };
        let held = |d: &TrustTaskDoc| match a.grant_outcome("t", d) {
            Ok(GrantOutcome::Held { retry_after, .. }) => Some(retry_after),
            _ => None,
        };
        let req = uris::GRANTS_REQUEST_REQUEST;
        assert_eq!(
            held(&step(json!({ "retryAfter": 7 }), "resubmit", req)),
            Some(7)
        );
        for bad in [
            json!({ "retryAfter": "7s" }),
            json!({ "retryAfter": 0 }),
            json!({ "retryAfter": 3601 }),
        ] {
            assert_eq!(held(&step(bad, "resubmit", req)), Some(DEFAULT_RETRY_AFTER));
        }
        assert_eq!(
            held(&step(json!({ "retryAfter": 7 }), "abandon", req)),
            None
        );
        assert_eq!(
            held(&step(
                json!({ "retryAfter": 7 }),
                "resubmit",
                uris::ENTRIES_QUERY
            )),
            None
        );
    }

    #[test]
    fn a_refusal_is_its_code_and_message() {
        let a = agent();
        let err = doc(
            uris::TRUST_TASK_ERROR,
            json!({ "code": "permissionDenied", "retryable": false, "message": "permission denied" }),
        );
        assert_eq!(
            a.grant_outcome("t", &err).unwrap(),
            GrantOutcome::Refused {
                thread_id: "t".to_string(),
                code: "permissionDenied".to_string(),
                message: "permission denied".to_string()
            }
        );
    }
}
