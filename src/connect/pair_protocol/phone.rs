//! A reference phone half of one pairing request, to the phone's rules: bam-5 R1 (nothing sent until `waiting`), R2
//! (a resend is the identical message), R3 (the waits, the countdown on the agent's lengths), R6 (an unknown verdict),
//! R8 (the typed number), R9 (what is acted on) and R12 (what counts toward Keyring's lockout).
//!
//! Keyring's phone is TypeScript; this is the other party to the same rules, so the loopback tests run an agent half
//! against a phone half and a defect on either side shows. It does no I/O: messages are values, time is passed in.

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::Value;
use vta_sdk::trust_task_sign::HolderKey;

use super::wire::{
    self, Claim, Dropped, Number, ReadVerdict, RefusalCode, VerdictResult, build_claim,
    build_number, new_id, parse_verdict,
};
use super::{ANSWER_WAIT, MIN_APPROVE_LEFT, RESEND_AFTER, number, registry};

/// What a scanned link gives the phone (the parts the protocol needs; the link parser is another module's).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedLink {
    /// `_from`: the agent's `K_t`.
    pub from: String,
    /// `_id`.
    pub id: String,
    /// `_m`: a registry id or a host.
    pub mediator: String,
}

/// Why the phone does not claim at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkRefusal {
    /// "This code uses a mediator your Keyring doesn't know. Update Keyring."
    UnknownMediator,
    /// "This code can't be read."
    Unreadable,
}

/// Why a typed number was not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnterError {
    /// No `waiting` yet: no number is sent before the agent has taken the claim (R1).
    NotWaiting,
    /// Not six digits after spaces and hyphens are removed (R8): never sent.
    NotANumber,
    /// The VTA or granter DID the phone asserts is not a DID this protocol takes (R5), so the agent would drop the
    /// message: nothing is sent.
    NotADid,
    /// The number was already sent. A person who types another after a wrong one starts a new `pair` (R2).
    AlreadySent,
}

/// What the phone is doing, for the screens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stage {
    /// Nothing sent.
    Scanned,
    /// "Waiting for your terminal."
    ClaimSent,
    /// The number-entry screen.
    NumberEntry,
    /// The number is sent; waiting for the verdict.
    NumberSent,
    /// `proceed`: the countdown ends at `ends_at` on the phone's own clock (R3).
    Proceeded { ends_at: DateTime<Utc> },
    /// The agent refused.
    Refused(RefusalCode),
    /// "Could not pair. Try again." (an unknown verdict, R6).
    CouldNotPair,
    /// "Could not reach your terminal. Run `pair` again." (R3).
    Unreached,
}

/// What a received message made of the phone.
#[derive(Debug, Clone, PartialEq)]
pub enum Received {
    /// Not acted on (R9): no state change, no message, the wait goes on.
    Ignored(Dropped),
    /// Not acted on: well formed, but not for this moment (an old or repeated verdict, or one out of order).
    Unexpected,
    /// `waiting`: show the number-entry screen.
    Waiting,
    /// The first `proceed`: the countdown ends at `ends_at` on this phone's clock.
    Proceed { ends_at: DateTime<Utc> },
    /// `refused`. Only a `numberMismatch` counts as one wrong number toward Keyring's lockout (R12).
    Refused {
        code: RefusalCode,
        counts_as_wrong_number: bool,
    },
    /// An unknown `result` or `code`, or a `refused` without one (R6).
    CouldNotPair(String),
}

/// What the phone should do about time (R3).
#[derive(Debug, Clone, PartialEq)]
pub enum Poll {
    Idle,
    /// Send this identical message again (same `id`).
    Resend(Value),
    /// Give up: "Could not reach your terminal. Run `pair` again."
    GiveUp,
}

struct Sent {
    message: Value,
    at: DateTime<Utc>,
    resent: bool,
}

/// One pairing request, from the phone's side.
pub struct PhoneHalf {
    key: HolderKey,
    agent_did: String,
    request_id: String,
    mediator_host: String,
    stage: Stage,
    claim: Option<Sent>,
    number: Option<Sent>,
}

impl std::fmt::Debug for PhoneHalf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PhoneHalf")
            .field("did", &self.key.holder_did())
            .field("request_id", &self.request_id)
            .field("stage", &self.stage)
            .finish_non_exhaustive()
    }
}

impl PhoneHalf {
    /// The phone's half for a scanned `link`, with `key` as this pairing's own `K_p`.
    pub fn new(key: HolderKey, link: &ScannedLink) -> Result<Self, LinkRefusal> {
        let mediator_host = registry::resolve(&link.mediator).map_err(|e| match e {
            registry::MediatorError::UnknownId(_) => LinkRefusal::UnknownMediator,
            registry::MediatorError::Malformed(_) => LinkRefusal::Unreadable,
        })?;
        if wire::check_did("_from", &link.from).is_err()
            || wire::check_request_id(&link.id).is_err()
        {
            return Err(LinkRefusal::Unreadable);
        }
        Ok(Self {
            key,
            agent_did: link.from.clone(),
            request_id: link.id.clone(),
            mediator_host,
            stage: Stage::Scanned,
            claim: None,
            number: None,
        })
    }

    pub fn stage(&self) -> &Stage {
        &self.stage
    }

    pub fn did(&self) -> &str {
        self.key.holder_did()
    }

    /// The claim to send (R1): built once; asking again gives the identical message. The caller must already have
    /// signed in on the link's mediator with both forwarded flags on (R4, R11); this module does not.
    pub async fn claim(&mut self, now: DateTime<Utc>) -> anyhow::Result<Value> {
        if let Some(sent) = &self.claim {
            return Ok(sent.message.clone());
        }
        let claim = Claim {
            request_id: self.request_id.clone(),
            claimant: self.did().to_string(),
            reply_mediator: self.mediator_host.clone(),
        };
        let message = build_claim(&self.key, &self.agent_did, &new_id()?, now, &claim).await?;
        self.claim = Some(Sent {
            message: message.clone(),
            at: now,
            resent: false,
        });
        self.stage = Stage::ClaimSent;
        Ok(message)
    }

    /// The one number message (R2, R8): `typed` as the person entered it, with the VTA and granter the phone
    /// asserts. Sent only after `waiting`, and only once.
    pub async fn enter_number(
        &mut self,
        typed: &str,
        vta_did: &str,
        granter_did: &str,
        now: DateTime<Utc>,
    ) -> Result<Value, EnterError> {
        if self.number.is_some() {
            return Err(EnterError::AlreadySent);
        }
        if self.stage != Stage::NumberEntry {
            return Err(EnterError::NotWaiting);
        }
        let number = number::from_typed(typed).ok_or(EnterError::NotANumber)?;
        for (member, did) in [("vtaDid", vta_did), ("granterDid", granter_did)] {
            wire::check_did(member, did).map_err(|_| EnterError::NotADid)?;
        }
        let n = Number {
            request_id: self.request_id.clone(),
            agent_did: self.agent_did.clone(),
            claimant: self.did().to_string(),
            number,
            vta_did: vta_did.to_string(),
            granter_did: granter_did.to_string(),
        };
        let built = async {
            let id = new_id()?;
            build_number(&self.key, &self.agent_did, &id, now, &n).await
        }
        .await
        .map_err(|_| EnterError::NotADid)?;
        self.number = Some(Sent {
            message: built.clone(),
            at: now,
            resent: false,
        });
        self.stage = Stage::NumberSent;
        Ok(built)
    }

    /// R3: with a message out and no answer, the identical message is sent once more after [`RESEND_AFTER`], and
    /// after [`ANSWER_WAIT`] the request ends here.
    pub fn poll(&mut self, now: DateTime<Utc>) -> Poll {
        let pending = match self.stage {
            Stage::ClaimSent => self.claim.as_mut(),
            Stage::NumberSent => self.number.as_mut(),
            _ => return Poll::Idle,
        };
        let Some(sent) = pending else {
            return Poll::Idle;
        };
        let waited = now - sent.at;
        if waited >= delta(ANSWER_WAIT) {
            self.stage = Stage::Unreached;
            Poll::GiveUp
        } else if waited >= delta(RESEND_AFTER) && !sent.resent {
            sent.resent = true;
            Poll::Resend(sent.message.clone())
        } else {
            Poll::Idle
        }
    }

    /// Takes a message that arrived at `now` (this phone's clock). It is acted on only if it is a verdict whose proof
    /// verifies, from the link's `K_t`, to this `K_p`, for this request, and of a version this phone reads (R9).
    pub async fn receive(&mut self, doc: &Value, now: DateTime<Utc>) -> Received {
        let (opened, read) = match parse_verdict(doc, &self.agent_did, self.did()).await {
            Ok(ok) => ok,
            Err(dropped) => return Received::Ignored(dropped),
        };
        let sent = |s: &Option<Sent>| s.is_some();
        let open = matches!(
            self.stage,
            Stage::ClaimSent | Stage::NumberEntry | Stage::NumberSent
        );
        let verdict = match read {
            ReadVerdict::Known(v) if v.request_id != self.request_id => {
                return Received::Unexpected;
            }
            ReadVerdict::Known(v) => v,
            ReadVerdict::Unknown(why) => {
                // A request id is not read from an unknown verdict, so it cannot be matched: the envelope's own
                // checks (proof, `K_t`, this `K_p`) are what it has, and it ends only an open request.
                if !sent(&self.claim)
                    || !open
                    || opened.payload.get("requestId").and_then(Value::as_str)
                        != Some(self.request_id.as_str())
                {
                    return Received::Unexpected;
                }
                self.stage = Stage::CouldNotPair;
                return Received::CouldNotPair(why);
            }
        };
        if !sent(&self.claim) || !open {
            return Received::Unexpected;
        }
        match verdict.result {
            VerdictResult::Waiting if self.stage == Stage::ClaimSent => {
                self.stage = Stage::NumberEntry;
                Received::Waiting
            }
            VerdictResult::Proceed if self.stage == Stage::NumberSent => {
                let Some(grace) = verdict.grace_ends_at else {
                    return Received::Unexpected;
                };
                // Both ends are the agent's: the phone's own clock is never compared with `graceEndsAt`.
                let remaining = (grace - opened.issued_at).max(TimeDelta::zero());
                let ends_at = now + remaining;
                self.stage = Stage::Proceeded { ends_at };
                Received::Proceed { ends_at }
            }
            VerdictResult::Refused => {
                let Some(code) = verdict.code else {
                    return Received::Unexpected;
                };
                self.stage = Stage::Refused(code);
                Received::Refused {
                    code,
                    counts_as_wrong_number: code == RefusalCode::NumberMismatch,
                }
            }
            _ => Received::Unexpected,
        }
    }

    /// Whether Approve may start at `now`: `proceed` came and at least [`MIN_APPROVE_LEFT`] of the countdown is left.
    /// Otherwise "Too late. Run `pair` again." and nothing is sent.
    pub fn can_start_approve(&self, now: DateTime<Utc>) -> bool {
        matches!(&self.stage, Stage::Proceeded { ends_at } if *ends_at - now >= delta(MIN_APPROVE_LEFT))
    }
}

fn delta(d: std::time::Duration) -> TimeDelta {
    TimeDelta::seconds(i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}
