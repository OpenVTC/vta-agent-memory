//! Keyring's introduction to a paired agent (plan §11 Q7, option 3, decided on 2026-11-28).
//!
//! The agent's gate allows chat only from `chatDid` and room records only from `ownerPersonaDid`, and the pairing
//! itself tells the agent neither. So Keyring's first document to the agent is signed by the administrator key that
//! granted the agent's ACL entry (the entry's **granter**: its `delegatedBy`, else its `createdBy`) and introduces
//! them, with Keyring's mediator and the VTA. The agent accepts it only from that granter and only for the VTA it is
//! pinned to; chat and the VDC grant are then checked against what it introduced.
//!
//! **Where the granter comes from** ([`granter_of`]): on `deviceEnrol`, `redeem`'s `aclEntry` (an `acl-entry` 0.3)
//! carries both members. On the fallback path no VTA answer gives an application agent its own entry today:
//! `auth/whoami/0.1` returns no `createdBy`, and `acl/show/0.3` is for managers only (vta-service 0.84.0,
//! `trust_tasks/auth.rs:720-756`, `operations/acl_v0_3.rs:677`). Until VTI answers it, the fallback has no real
//! source, and the caller must say so rather than guess. Tests drive [`check`] with a fake whoami that carries the
//! members.
//!
//! The vectors are keyring-wallet's `connected-agents/vectors/introduction.json`, copied unchanged into
//! `tests/fixtures/agent-connect/`. The envelope rules (recipient, freshness, seen ids) are the same as every
//! control message's. They are checked here only until the shared envelope module lands, which then takes them over.

use chrono::{DateTime, Duration, Utc};
use serde_json::Value;
use vta_sdk::trust_task_proof::{TrustTaskVmResolver, verify_trust_task_proof_value};

/// The document's type.
pub const INTRODUCTION: &str = "keyring/agent/introduction/1.0";

/// How far ahead of the receiver's clock an `issuedAt` may be.
pub const AHEAD: Duration = Duration::seconds(300);
/// How far behind it: the mediator's queue keeps a message for 7 days.
pub const BEHIND: Duration = Duration::seconds(604_800);

/// The entry's granter, from an ACL entry or a whoami answer that carries its members: `delegatedBy`, else
/// `createdBy`. `delegatedBy` comes first because an entry written on a granter's behalf (as an `auth/oob` grant is)
/// has the writer, not the granter, as `createdBy`.
pub fn granter_of(answer: &Value) -> Option<String> {
    ["delegatedBy", "createdBy"]
        .into_iter()
        .find_map(|m| answer.get(m).and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// What the agent knows when an introduction arrives.
pub struct Receiver<'a> {
    /// The agent's own DID, `K_a`: the document's `recipient`.
    pub did: &'a str,
    /// The entry's granter ([`granter_of`]): the only issuer accepted.
    pub granter: &'a str,
    /// The VTA the agent is pinned to.
    pub vta_did: &'a str,
    pub now: DateTime<Utc>,
    /// Whether an id was already accepted.
    pub seen: &'a (dyn Fn(&str) -> bool + Sync),
    /// The `issuedAt` of the last introduction applied, if any.
    pub last_introduction: Option<DateTime<Utc>>,
}

/// An introduction accepted: what the agent's gate allows from now on.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Introduction {
    pub id: String,
    pub issued_at: DateTime<Utc>,
    pub chat_did: String,
    pub owner_persona_did: String,
    pub mediator_did: String,
    pub vta_did: String,
}

/// Why an introduction was refused: one variant per rule, so the caller logs the case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Not an introduction, or a member is missing or malformed.
    Malformed(String),
    /// The proof does not verify, or verifies as someone other than the issuer.
    Proof(String),
    /// Signed by someone other than the entry's granter.
    WrongIssuer,
    /// For another VTA than the one the agent is pinned to.
    WrongVta,
    /// Addressed to someone else.
    Recipient,
    /// Issued more than [`BEHIND`] before the receiver's clock.
    Stale,
    /// Issued more than [`AHEAD`] after it.
    Future,
    /// An id already accepted.
    Repeated,
    /// Not newer than the last introduction applied.
    OlderState,
}

impl Refusal {
    /// The vector file's name for the case (kebab-case for the multi-word ones, as `control-messages.json` writes).
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "malformed",
            Self::Proof(_) => "proof",
            Self::WrongIssuer => "wrong-issuer",
            Self::WrongVta => "wrong-vta",
            Self::Recipient => "recipient",
            Self::Stale => "stale",
            Self::Future => "future",
            Self::Repeated => "repeated",
            Self::OlderState => "older-state",
        }
    }
}

fn text<'a>(doc: &'a Value, pointer: &str) -> Result<&'a str, Refusal> {
    doc.pointer(pointer)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Refusal::Malformed(format!("`{pointer}` is missing")))
}

/// Check an introduction against what the agent knows. The proof is checked first, so no member is trusted before
/// the signature over it is; the caller records the id as seen before acting on what is returned.
pub async fn check(doc: &Value, r: &Receiver<'_>) -> Result<Introduction, Refusal> {
    if text(doc, "/type")? != INTRODUCTION {
        return Err(Refusal::Malformed(format!("not an {INTRODUCTION}")));
    }
    let signer = verify_trust_task_proof_value(doc, &TrustTaskVmResolver::did_key_only())
        .await
        .map_err(|e| Refusal::Proof(e.to_string()))?;
    let issuer = text(doc, "/issuer")?;
    if signer != issuer {
        return Err(Refusal::Proof(format!(
            "the proof verifies as {signer}, not as its issuer"
        )));
    }
    if issuer != r.granter {
        return Err(Refusal::WrongIssuer);
    }
    if text(doc, "/recipient")? != r.did {
        return Err(Refusal::Recipient);
    }
    let issued_at = DateTime::parse_from_rfc3339(text(doc, "/issuedAt")?)
        .map_err(|e| Refusal::Malformed(format!("`issuedAt`: {e}")))?
        .with_timezone(&Utc);
    if issued_at > r.now + AHEAD {
        return Err(Refusal::Future);
    }
    if issued_at < r.now - BEHIND {
        return Err(Refusal::Stale);
    }
    let id = text(doc, "/id")?;
    if (r.seen)(id) {
        return Err(Refusal::Repeated);
    }
    let vta_did = text(doc, "/payload/vtaDid")?;
    if vta_did != r.vta_did {
        return Err(Refusal::WrongVta);
    }
    if r.last_introduction.is_some_and(|last| issued_at <= last) {
        return Err(Refusal::OlderState);
    }
    Ok(Introduction {
        id: id.to_string(),
        issued_at,
        chat_did: text(doc, "/payload/chatDid")?.to_string(),
        owner_persona_did: text(doc, "/payload/ownerPersonaDid")?.to_string(),
        mediator_did: text(doc, "/payload/mediatorDid")?.to_string(),
        vta_did: vta_did.to_string(),
    })
}
