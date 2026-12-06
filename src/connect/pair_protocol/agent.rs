//! The agent's half of one pairing request: the claim state machine (bam-4 finding 2 steps 3 to 7 and finding 5, with
//! bam-5 R1, R2, R7, R11 and R12's `pinMismatch`).
//!
//! One [`AgentHalf`] is one code (one `K_t`, one request id). It accepts messages with [`AgentHalf::handle`] and
//! answers each with at most one signed message and one [`Event`] for the terminal:
//!
//! - **First claim** (valid proof and schema, the right request id, a `replyMediator` equal to the link's): `waiting`,
//!   and the number is drawn now, never before. A repeat from the same key gets the same `waiting` again, byte for
//!   byte; a claim from another key gets `refused` `claimed` ([`Event::SecondClaimIgnored`]).
//! - **First `pair-number`** from the recorded claimant: checked once. A wrong number is `refused` `numberMismatch`
//!   and the request is over. A right one is then held against the pin ([`Pin`]): `refused` `pinMismatch` after the
//!   number, never before, or `proceed` with `graceEndsAt` = the code's deadline + [`GRACE`]. Either way the signed
//!   verdict is stored.
//! - **Any later `pair-number`** (or a claim from the first key) that passes the proof and schema checks, whatever its
//!   `id` or `number`, is not checked again: the stored verdict is sent again, unchanged, at most [`MAX_RESENDS`]
//!   times. The number is compared once (one attempt, never a second comparison).
//! - **Expiry** is decided on this clock at receipt: an unsettled request that gets a claim or a number after the
//!   deadline answers `refused` `expired` and compares nothing (R7). A settled one still resends its verdict until
//!   the deadline + [`GRACE`]; after that the request is unknown and gets no answer.
//! - A message that fails its checks gets no answer and spends nothing: the phone times out (R3).

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::Value;
use vta_sdk::trust_task_sign::HolderKey;

use super::wire::{
    self, Dropped, Number, RefusalCode, Verdict, build_verdict, new_id, parse_claim, parse_number,
};
use super::{CODE_LIFETIME, GRACE, MAX_RESENDS, number, registry};
use crate::connect::envelope::base_type;

/// A value that is not shown by `Debug`: the number, until the terminal prints it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: String) -> Self {
        Self(value)
    }
    pub fn reveal(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secret(..)")
    }
}

/// What the agent already holds that a pairing must agree with (bam-4 finding 7): the VTA from the configuration or
/// `--vta-did`, and the recorded granter. `None` is no pin on that member.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pin {
    pub vta_did: Option<String>,
    pub granter_did: Option<String>,
}

impl Pin {
    fn allows(&self, vta_did: &str, granter_did: &str) -> bool {
        self.vta_did.as_deref().is_none_or(|p| p == vta_did)
            && self.granter_did.as_deref().is_none_or(|p| p == granter_did)
    }
}

/// A signed message and who it is for.
#[derive(Debug, Clone, PartialEq)]
pub struct Reply {
    /// The recipient's DID (`K_p`).
    pub to: String,
    pub message: Value,
}

/// Why a well-formed message was not acted on, and nothing was answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ignore {
    /// The request id is not this code's.
    WrongRequest,
    /// The claim's `replyMediator` is not the link's mediator (R11).
    ReplyMediator,
    /// The request is past its storage time (R2) and unknown.
    Unknown,
    /// A number before any claim.
    NoClaim,
    /// The bindings of a number message do not hold: `agentDid` is not this `K_t`, or `claimant` is not the first
    /// claim's key.
    Binding,
    /// The stored verdict was already sent [`MAX_RESENDS`] times.
    ResendLimit,
}

/// What happened, for the terminal (PR B writes the lines).
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// The message failed its checks: dropped, no answer, nothing spent.
    Dropped(Dropped),
    Ignored(Ignore),
    /// The first claim: a phone scanned the code. The number is drawn; the terminal shows it now.
    Scanned {
        number: Secret,
    },
    /// The first key claimed again: `waiting` sent again.
    ClaimRepeated,
    /// A claim from another key: "A second scan was ignored."
    SecondClaimIgnored,
    /// A claim or number after the deadline (R7).
    Expired,
    /// "That wasn't the number. Nothing was connected. Run `pair` again."
    NumberMismatch,
    /// The number matched but the VTA or granter the phone named is not the pinned one (R12). The terminal names
    /// the two sides.
    PinMismatch {
        vta_did: String,
        granter_did: String,
    },
    /// The number matched and the pin agreed: the terminal names the VTA and granter as told, and waits for the
    /// grant until `grace_ends_at`.
    Proceed {
        vta_did: String,
        granter_did: String,
        grace_ends_at: DateTime<Utc>,
    },
    /// The stored verdict was sent again.
    VerdictResent,
}

/// One message's outcome.
#[derive(Debug, Clone, PartialEq)]
pub struct Handled {
    pub reply: Option<Reply>,
    pub event: Event,
}

impl Handled {
    fn silent(event: Event) -> Self {
        Self { reply: None, event }
    }
}

pub(super) enum State {
    /// No claim yet.
    Open,
    /// The first claim was taken; its `waiting` answer is stored for repeats.
    Claimed {
        claimant: String,
        number: Secret,
        waiting: Value,
        resends: u8,
    },
    /// The number was checked once; its verdict is stored for resends. The number is forgotten.
    Settled {
        claimant: String,
        verdict: Value,
        resends: u8,
    },
}

/// One pairing request, from the agent's side.
pub struct AgentHalf {
    key: HolderKey,
    did: String,
    request_id: String,
    /// The link's mediator as a host (R10).
    mediator_host: String,
    expires_at: DateTime<Utc>,
    pin: Pin,
    pub(super) state: State,
}

impl std::fmt::Debug for AgentHalf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentHalf")
            .field("did", &self.did)
            .field("request_id", &self.request_id)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

fn secs(d: std::time::Duration) -> TimeDelta {
    TimeDelta::seconds(i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

impl AgentHalf {
    /// A request for the code `request_id` the agent minted as `key` (`K_t`), valid until `expires_at` (at most
    /// [`CODE_LIFETIME`] after its QR), whose link names `mediator` (`_m`, a host or a registry id).
    pub fn new(
        key: HolderKey,
        request_id: &str,
        mediator: &str,
        expires_at: DateTime<Utc>,
        pin: Pin,
    ) -> anyhow::Result<Self> {
        wire::check_request_id(request_id)?;
        let mediator_host = registry::resolve(mediator)?;
        Ok(Self {
            did: key.holder_did().to_string(),
            key,
            request_id: request_id.to_string(),
            mediator_host,
            expires_at,
            pin,
            state: State::Open,
        })
    }

    /// The request's deadline for a claim or a number, for a code made at `from`.
    pub fn deadline(from: DateTime<Utc>) -> DateTime<Utc> {
        from + secs(CODE_LIFETIME)
    }

    pub fn did(&self) -> &str {
        &self.did
    }

    /// The code's own deadline: after it a claim or a number is `expired` (R7).
    pub fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }

    /// The moment the agent stops waiting for the grant (R3).
    pub fn grace_ends_at(&self) -> DateTime<Utc> {
        self.expires_at + secs(GRACE)
    }

    fn stored_until(&self) -> DateTime<Utc> {
        self.grace_ends_at()
    }

    /// Whether the number was checked: the verdict is settled and stored.
    pub fn settled(&self) -> bool {
        matches!(self.state, State::Settled { .. })
    }

    /// Handles one message that arrived at `now` (this agent's clock). `Err` only when signing or the random source
    /// fails.
    pub async fn handle(&mut self, doc: &Value, now: DateTime<Utc>) -> anyhow::Result<Handled> {
        if now > self.stored_until() {
            return Ok(Handled::silent(Event::Ignored(Ignore::Unknown)));
        }
        let kind = doc.get("type").and_then(Value::as_str).unwrap_or_default();
        match base_type(kind) {
            "keyring/agent/pair-claim" => self.claim(doc, now).await,
            "keyring/agent/pair-number" => self.number(doc, now).await,
            _ => Ok(Handled::silent(Event::Dropped(Dropped::WrongType(
                kind.to_string(),
            )))),
        }
    }

    async fn sign(&self, to: &str, verdict: &Verdict, now: DateTime<Utc>) -> anyhow::Result<Value> {
        build_verdict(&self.key, to, &new_id()?, now, verdict).await
    }

    async fn refuse(
        &self,
        to: &str,
        code: RefusalCode,
        now: DateTime<Utc>,
        event: Event,
    ) -> anyhow::Result<Handled> {
        let message = self
            .sign(to, &Verdict::refused(&self.request_id, code), now)
            .await?;
        Ok(Handled {
            reply: Some(Reply {
                to: to.to_string(),
                message,
            }),
            event,
        })
    }

    async fn claim(&mut self, doc: &Value, now: DateTime<Utc>) -> anyhow::Result<Handled> {
        let (opened, claim) = match parse_claim(doc, &self.did).await {
            Ok(ok) => ok,
            Err(dropped) => return Ok(Handled::silent(Event::Dropped(dropped))),
        };
        if claim.request_id != self.request_id {
            return Ok(Handled::silent(Event::Ignored(Ignore::WrongRequest)));
        }
        if !registry::reply_mediator_is(&claim.reply_mediator, &self.mediator_host) {
            return Ok(Handled::silent(Event::Ignored(Ignore::ReplyMediator)));
        }
        let from = opened.issuer;
        let expired = now > self.expires_at;
        match &mut self.state {
            State::Open if expired => {
                self.refuse(&from, RefusalCode::Expired, now, Event::Expired)
                    .await
            }
            State::Open => {
                let drawn = Secret(number::draw()?);
                let waiting = self
                    .sign(&from, &Verdict::waiting(&self.request_id), now)
                    .await?;
                self.state = State::Claimed {
                    claimant: from.clone(),
                    number: drawn.clone(),
                    waiting: waiting.clone(),
                    resends: 0,
                };
                Ok(Handled {
                    reply: Some(Reply {
                        to: from,
                        message: waiting,
                    }),
                    event: Event::Scanned { number: drawn },
                })
            }
            State::Claimed {
                claimant,
                waiting,
                resends,
                ..
            } if *claimant == from => Ok(resend(&from, waiting, resends, Event::ClaimRepeated)),
            State::Settled {
                claimant,
                verdict,
                resends,
            } if *claimant == from => Ok(resend(&from, verdict, resends, Event::VerdictResent)),
            State::Claimed { .. } | State::Settled { .. } => {
                self.refuse(&from, RefusalCode::Claimed, now, Event::SecondClaimIgnored)
                    .await
            }
        }
    }

    async fn number(&mut self, doc: &Value, now: DateTime<Utc>) -> anyhow::Result<Handled> {
        let claimant = match &self.state {
            State::Open => return Ok(Handled::silent(Event::Ignored(Ignore::NoClaim))),
            State::Claimed { claimant, .. } | State::Settled { claimant, .. } => claimant.clone(),
        };
        let (_, n): (_, Number) = match parse_number(doc, &claimant, &self.did).await {
            Ok(ok) => ok,
            Err(dropped) => return Ok(Handled::silent(Event::Dropped(dropped))),
        };
        if n.request_id != self.request_id {
            return Ok(Handled::silent(Event::Ignored(Ignore::WrongRequest)));
        }
        if n.agent_did != self.did || n.claimant != claimant {
            return Ok(Handled::silent(Event::Ignored(Ignore::Binding)));
        }
        let expected = match &mut self.state {
            State::Settled {
                verdict, resends, ..
            } => return Ok(resend(&claimant, verdict, resends, Event::VerdictResent)),
            State::Claimed { number, .. } => number.clone(),
            State::Open => return Ok(Handled::silent(Event::Ignored(Ignore::NoClaim))),
        };
        if now > self.expires_at {
            return self
                .refuse(&claimant, RefusalCode::Expired, now, Event::Expired)
                .await;
        }
        // The one attempt: whatever follows, the number is spent.
        let (verdict, event) = if !number::ct_eq(expected.reveal().as_bytes(), n.number.as_bytes())
        {
            (
                Verdict::refused(&self.request_id, RefusalCode::NumberMismatch),
                Event::NumberMismatch,
            )
        } else if !self.pin.allows(&n.vta_did, &n.granter_did) {
            (
                Verdict::refused(&self.request_id, RefusalCode::PinMismatch),
                Event::PinMismatch {
                    vta_did: n.vta_did,
                    granter_did: n.granter_did,
                },
            )
        } else {
            let grace_ends_at = self.grace_ends_at();
            (
                Verdict::proceed(&self.request_id, grace_ends_at),
                Event::Proceed {
                    vta_did: n.vta_did,
                    granter_did: n.granter_did,
                    grace_ends_at,
                },
            )
        };
        let message = self.sign(&claimant, &verdict, now).await?;
        self.state = State::Settled {
            claimant: claimant.clone(),
            verdict: message.clone(),
            resends: 0,
        };
        Ok(Handled {
            reply: Some(Reply {
                to: claimant,
                message,
            }),
            event,
        })
    }
}

/// Sends `stored` again, unchanged, while the resend count allows.
fn resend(to: &str, stored: &Value, resends: &mut u8, event: Event) -> Handled {
    if *resends >= MAX_RESENDS {
        return Handled::silent(Event::Ignored(Ignore::ResendLimit));
    }
    *resends += 1;
    Handled {
        reply: Some(Reply {
            to: to.to_string(),
            message: stored.clone(),
        }),
        event,
    }
}
