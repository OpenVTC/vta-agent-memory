//! The three signed pairing messages: types, payload members, strict parsing and builders (bam-4 finding 6 with
//! bam-5 R1, R5, R6, R7, R8).
//!
//! They travel in the signed envelope every control message uses ([`crate::connect::envelope`]): `type`, `id` (a
//! `urn:uuid`), `issuer`, `recipient`, `issuedAt`, `payload` with a `version`, and a proof by the issuer. The rules
//! that differ from a chat or control message:
//!
//! - there is no seen-id store for pairing (the request's own record refuses a replay), and no freshness rule on
//!   `issuedAt`: the receiver decides expiry by its own clock at receipt, never by the sender's (R3);
//! - the issuer is a fresh `did:key` of the pairing (`K_t` or `K_p`), so the proof is checked with a `did:key`-only
//!   resolver;
//! - at version `1.0` a payload has exactly the members of its type: an unknown, missing or mistyped member fails the
//!   schema ([`Dropped::Schema`]). A payload of a higher minor of major 1 is read by taking the members this receiver
//!   knows and ignoring the rest; another major is [`Dropped::Version`] (R6).

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Value, json};
use vta_sdk::trust_task_proof::{TrustTaskVmResolver, verify_trust_task_proof_value};
use vta_sdk::trust_task_sign::HolderKey;

use crate::connect::envelope::{self, base_type, is_urn_uuid};

/// The message types, at this version.
pub mod types {
    pub const CLAIM: &str = "keyring/agent/pair-claim/1.0";
    pub const NUMBER: &str = "keyring/agent/pair-number/1.0";
    pub const VERDICT: &str = "keyring/agent/pair-verdict/1.0";
}

const CLAIM_BASE: &str = "keyring/agent/pair-claim";
const NUMBER_BASE: &str = "keyring/agent/pair-number";
const VERDICT_BASE: &str = "keyring/agent/pair-verdict";

/// The major version read and written, and the highest minor this receiver knows (R6).
pub const OWN_MAJOR: u64 = 1;
pub const OWN_MINOR: u64 = 0;

/// The longest DID the schema takes. A `did:peer` in its full long form runs to about a thousand characters (bam-4
/// finding 8); this leaves room for several services. An assumption: the specification sets no bound.
pub const MAX_DID_LEN: usize = 4096;
/// The longest request id the schema takes. The link's `_id` is 22 characters (bam-4 finding 3); an assumption.
pub const MAX_REQUEST_ID_LEN: usize = 64;

/// Why a message was dropped: no state changes, nothing is spent, and the sender is told nothing by this module (the
/// caller writes the terminal line; the phone then times out, R3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dropped {
    /// The envelope's members are not there, or are of the wrong form.
    Malformed(String),
    /// A type this receiver does not read at this place.
    WrongType(String),
    /// The proof does not verify, or its signer is not the issuer, or the issuer is not the expected one.
    Proof(String),
    /// Addressed to someone else.
    Recipient,
    /// Another major, or a version that is not `<major>.<minor>`.
    Version(String),
    /// The payload fails its schema (R6).
    Schema(String),
}

impl std::fmt::Display for Dropped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "malformed: {why}"),
            Self::WrongType(t) => write!(f, "unexpected type {t}"),
            Self::Proof(why) => write!(f, "proof: {why}"),
            Self::Recipient => write!(f, "addressed to another key"),
            Self::Version(why) => write!(f, "version: {why}"),
            Self::Schema(why) => write!(f, "schema: {why}"),
        }
    }
}

impl std::error::Error for Dropped {}

/// An envelope whose shape, type, proof, recipient and version passed. Its payload is not yet read as a type.
#[derive(Debug, Clone, PartialEq)]
pub struct Opened {
    pub id: String,
    pub issuer: String,
    pub issued_at: DateTime<Utc>,
    /// The payload's minor version: above [`OWN_MINOR`], unknown members are ignored.
    pub minor: u64,
    /// The type or the payload is of another major than this receiver reads. Only a verdict is opened so (R6: the
    /// phone ends the request); every other message of another major is [`Dropped::Version`].
    pub other_major: bool,
    pub payload: Map<String, Value>,
}

fn text<'a>(doc: &'a Value, member: &str) -> Option<&'a str> {
    doc.get(member)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn parse_version(v: &str) -> Option<(u64, u64)> {
    let (major, minor) = v.split_once('.')?;
    let ok = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !ok(major) || !ok(minor) {
        return None;
    }
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// Opens `doc` as a message of `base` type (without its version) from `issuer` to `recipient`, in the order of the
/// envelope's rules: shape, type, proof, recipient, version. `issuer` is `None` only for a claim, whose issuer is
/// not known before it is read: its payload then has to name the issuer as `claimant` (checked by [`Claim::read`]).
pub async fn open(
    doc: &Value,
    base: &str,
    issuer: Option<&str>,
    recipient: &str,
) -> Result<Opened, Dropped> {
    let o = open_any_major(doc, base, issuer, recipient).await?;
    if o.other_major {
        return Err(Dropped::Version(format!(
            "{base} at another major: this receiver reads major {OWN_MAJOR}"
        )));
    }
    Ok(o)
}

/// [`open`], except that another major is reported in [`Opened::other_major`] instead of refused.
async fn open_any_major(
    doc: &Value,
    base: &str,
    issuer: Option<&str>,
    recipient: &str,
) -> Result<Opened, Dropped> {
    let malformed = |why: &str| Dropped::Malformed(why.to_string());
    if !doc.is_object() {
        return Err(malformed("not an object"));
    }
    let kind = text(doc, "type").ok_or_else(|| malformed("no type"))?;
    let id = text(doc, "id").ok_or_else(|| malformed("no id"))?;
    if !is_urn_uuid(id) {
        return Err(malformed("the id is not a urn:uuid"));
    }
    let doc_issuer = text(doc, "issuer").ok_or_else(|| malformed("no issuer"))?;
    let doc_recipient = text(doc, "recipient").ok_or_else(|| malformed("no recipient"))?;
    let issued_at = text(doc, "issuedAt")
        .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
        .ok_or_else(|| malformed("issuedAt is not a date"))?
        .with_timezone(&Utc);
    let payload = doc
        .get("payload")
        .and_then(Value::as_object)
        .ok_or_else(|| malformed("no payload"))?;
    let version = payload
        .get("version")
        .and_then(Value::as_str)
        .ok_or_else(|| malformed("the payload has no version"))?;
    if base_type(kind) != base {
        return Err(Dropped::WrongType(kind.to_string()));
    }
    if let Some(expected) = issuer
        && doc_issuer != expected
    {
        return Err(Dropped::Proof(format!(
            "issued by {doc_issuer:?}, not {expected}"
        )));
    }
    // The vector's rule: a DataIntegrityProof, eddsa-jcs-2022, proofPurpose assertionMethod, and no other.
    let proof = doc.get("proof").and_then(Value::as_object);
    let proof_text = |k: &str| proof.and_then(|p| p.get(k)).and_then(Value::as_str);
    if proof_text("type") != Some("DataIntegrityProof")
        || proof_text("cryptosuite") != Some("eddsa-jcs-2022")
        || proof_text("proofPurpose") != Some("assertionMethod")
    {
        return Err(Dropped::Proof(
            "the proof is not an eddsa-jcs-2022 assertionMethod DataIntegrityProof".to_string(),
        ));
    }
    match verify_trust_task_proof_value(doc, &TrustTaskVmResolver::did_key_only()).await {
        Ok(signer) if signer == doc_issuer => {}
        Ok(signer) => {
            return Err(Dropped::Proof(format!(
                "the proof verifies as {signer}, not {doc_issuer}"
            )));
        }
        Err(e) => return Err(Dropped::Proof(e.to_string())),
    }
    if doc_recipient != recipient {
        return Err(Dropped::Recipient);
    }
    let type_version = kind.rsplit_once('/').and_then(|(_, v)| parse_version(v));
    let (Some(tv), Some(pv)) = (type_version, parse_version(version)) else {
        return Err(Dropped::Version(format!(
            "{kind} at version {version:?} is not <major>.<minor>"
        )));
    };
    let other_major = tv.0 != OWN_MAJOR || pv.0 != OWN_MAJOR;
    if tv != pv {
        return Err(Dropped::Version(format!(
            "{kind}: payload.version {version} is not the type's version"
        )));
    }
    Ok(Opened {
        id: id.to_string(),
        issuer: doc_issuer.to_string(),
        issued_at,
        minor: pv.1,
        other_major,
        payload: payload.clone(),
    })
}

/// Reads a payload against its members: `required` must be present, `optional` may be, and at minor
/// [`OWN_MINOR`] nothing else may be (`additionalProperties: false`).
fn check_members(o: &Opened, required: &[&str], optional: &[&str]) -> Result<(), Dropped> {
    for m in required {
        if !o.payload.contains_key(*m) {
            return Err(Dropped::Schema(format!("lacks {m}")));
        }
    }
    if o.minor == OWN_MINOR {
        for m in o.payload.keys() {
            if m != "version" && !required.contains(&m.as_str()) && !optional.contains(&m.as_str())
            {
                return Err(Dropped::Schema(format!("unknown member {m}")));
            }
        }
    }
    Ok(())
}

fn string(o: &Opened, member: &str) -> Result<String, Dropped> {
    o.payload
        .get(member)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| Dropped::Schema(format!("{member} is not a string")))
}

/// R5: a full DID of a method the plan names, with no fragment, query, path or whitespace.
pub fn check_did(member: &str, did: &str) -> Result<(), Dropped> {
    let bad = |why: &str| Err(Dropped::Schema(format!("{member}: {why}")));
    if did.len() > MAX_DID_LEN {
        return bad("too long");
    }
    if did
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '#' | '?' | '/'))
    {
        return bad("a DID has no fragment, query, path or whitespace");
    }
    let mut parts = did.splitn(3, ':');
    let (Some("did"), Some(method), Some(rest)) = (parts.next(), parts.next(), parts.next()) else {
        return bad("not a DID");
    };
    if !["key", "web", "webvh", "peer"].contains(&method) {
        return bad("a DID method this protocol does not take");
    }
    if rest.is_empty() || rest.split(':').any(str::is_empty) {
        return bad("an empty DID part");
    }
    Ok(())
}

/// A request id: the link's `_id`, 1 to [`MAX_REQUEST_ID_LEN`] characters of `A-Za-z0-9_-`.
pub fn check_request_id(id: &str) -> Result<(), Dropped> {
    if id.is_empty()
        || id.len() > MAX_REQUEST_ID_LEN
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(Dropped::Schema("requestId is not a request id".into()));
    }
    Ok(())
}

/// R8: the number as it goes on the wire, six digits, leading zeros kept.
pub fn check_number(n: &str) -> Result<(), Dropped> {
    if n.len() == 6 && n.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        Err(Dropped::Schema(
            "number is not a six-digit string".to_string(),
        ))
    }
}

/// `pair-claim/1.0`: the phone's first message, `K_p` to `K_t`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub request_id: String,
    /// `K_p`, equal to the issuer.
    pub claimant: String,
    /// The link's `_m` as a host or `did:web:<host>` (R11); the caller compares it with the link's own.
    pub reply_mediator: String,
}

impl Claim {
    const REQUIRED: [&'static str; 3] = ["requestId", "claimant", "replyMediator"];

    /// Reads an opened claim. The claimant must be the issuer.
    pub fn read(o: &Opened) -> Result<Self, Dropped> {
        check_members(o, &Self::REQUIRED, &[])?;
        let claim = Self {
            request_id: string(o, "requestId")?,
            claimant: string(o, "claimant")?,
            reply_mediator: string(o, "replyMediator")?,
        };
        check_request_id(&claim.request_id)?;
        check_did("claimant", &claim.claimant)?;
        if claim.claimant != o.issuer {
            return Err(Dropped::Schema("claimant is not the issuer".into()));
        }
        if claim.reply_mediator.is_empty() || claim.reply_mediator.chars().any(char::is_whitespace)
        {
            return Err(Dropped::Schema(
                "replyMediator is not a mediator host".into(),
            ));
        }
        Ok(claim)
    }

    fn members(&self) -> Map<String, Value> {
        into_map(json!({
            "requestId": self.request_id,
            "claimant": self.claimant,
            "replyMediator": self.reply_mediator,
        }))
    }
}

/// `pair-number/1.0`: the phone's one number, `K_p` to `K_t`. Every member is under the claimant's proof.
#[derive(Clone, PartialEq, Eq)]
pub struct Number {
    pub request_id: String,
    /// `K_t`.
    pub agent_did: String,
    /// `K_p`, the first claim's key.
    pub claimant: String,
    pub number: String,
    pub vta_did: String,
    pub granter_did: String,
}

impl std::fmt::Debug for Number {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The number is a secret until it is spent.
        f.debug_struct("Number")
            .field("request_id", &self.request_id)
            .field("agent_did", &self.agent_did)
            .field("claimant", &self.claimant)
            .field("number", &"<six digits>")
            .field("vta_did", &self.vta_did)
            .field("granter_did", &self.granter_did)
            .finish()
    }
}

impl Number {
    const REQUIRED: [&'static str; 6] = [
        "requestId",
        "agentDid",
        "claimant",
        "number",
        "vtaDid",
        "granterDid",
    ];

    /// Reads an opened number message. The claimant must be the issuer.
    pub fn read(o: &Opened) -> Result<Self, Dropped> {
        check_members(o, &Self::REQUIRED, &[])?;
        let n = Self {
            request_id: string(o, "requestId")?,
            agent_did: string(o, "agentDid")?,
            claimant: string(o, "claimant")?,
            number: string(o, "number")?,
            vta_did: string(o, "vtaDid")?,
            granter_did: string(o, "granterDid")?,
        };
        check_request_id(&n.request_id)?;
        check_did("agentDid", &n.agent_did)?;
        check_did("claimant", &n.claimant)?;
        check_did("vtaDid", &n.vta_did)?;
        check_did("granterDid", &n.granter_did)?;
        check_number(&n.number)?;
        if n.claimant != o.issuer {
            return Err(Dropped::Schema("claimant is not the issuer".into()));
        }
        Ok(n)
    }

    fn members(&self) -> Map<String, Value> {
        into_map(json!({
            "requestId": self.request_id,
            "agentDid": self.agent_did,
            "claimant": self.claimant,
            "number": self.number,
            "vtaDid": self.vta_did,
            "granterDid": self.granter_did,
        }))
    }
}

/// A verdict's `result`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerdictResult {
    /// The first claim was taken; the phone may ask for the number.
    Waiting,
    /// The number matched (and the pin, if any, agreed): go on and approve.
    Proceed,
    Refused,
}

impl VerdictResult {
    fn name(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Proceed => "proceed",
            Self::Refused => "refused",
        }
    }
}

/// A refusal's `code` (R7: no `noTerminal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalCode {
    NumberMismatch,
    Expired,
    Claimed,
    PinMismatch,
}

impl RefusalCode {
    pub fn name(self) -> &'static str {
        match self {
            Self::NumberMismatch => "numberMismatch",
            Self::Expired => "expired",
            Self::Claimed => "claimed",
            Self::PinMismatch => "pinMismatch",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "numberMismatch" => Self::NumberMismatch,
            "expired" => Self::Expired,
            "claimed" => Self::Claimed,
            "pinMismatch" => Self::PinMismatch,
            _ => return None,
        })
    }
}

/// `pair-verdict/1.0`: the agent's answer, `K_t` to `K_p`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub request_id: String,
    pub result: VerdictResult,
    /// With `refused` only.
    pub code: Option<RefusalCode>,
    /// With `proceed` only: the moment the agent stops waiting for the grant, on the agent's clock (R3).
    pub grace_ends_at: Option<DateTime<Utc>>,
}

/// What the phone makes of a verdict whose envelope passed (R6, R9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadVerdict {
    /// A verdict this phone understands.
    Known(Verdict),
    /// An unknown `result` or `code`, or a `refused` with no code: "Could not pair. Try again." and the request ends.
    Unknown(String),
}

impl Verdict {
    const REQUIRED: [&'static str; 2] = ["requestId", "result"];
    const OPTIONAL: [&'static str; 2] = ["code", "graceEndsAt"];

    pub fn waiting(request_id: &str) -> Self {
        Self {
            request_id: request_id.to_string(),
            result: VerdictResult::Waiting,
            code: None,
            grace_ends_at: None,
        }
    }

    pub fn proceed(request_id: &str, grace_ends_at: DateTime<Utc>) -> Self {
        Self {
            request_id: request_id.to_string(),
            result: VerdictResult::Proceed,
            code: None,
            grace_ends_at: Some(grace_ends_at),
        }
    }

    pub fn refused(request_id: &str, code: RefusalCode) -> Self {
        Self {
            request_id: request_id.to_string(),
            result: VerdictResult::Refused,
            code: Some(code),
            grace_ends_at: None,
        }
    }

    /// Reads an opened verdict. A structure that fails the schema is [`Dropped::Schema`] (the phone ignores it, R9);
    /// a well-formed one with a `result` or `code` this reader does not know is [`ReadVerdict::Unknown`] (R6).
    pub fn read(o: &Opened) -> Result<ReadVerdict, Dropped> {
        check_members(o, &Self::REQUIRED, &Self::OPTIONAL)?;
        let request_id = string(o, "requestId")?;
        check_request_id(&request_id)?;
        let result = string(o, "result")?;
        let code = o.payload.get("code");
        let grace = o.payload.get("graceEndsAt");
        if code.is_some_and(|c| !c.is_string()) || grace.is_some_and(|g| !g.is_string()) {
            return Err(Dropped::Schema("code and graceEndsAt are strings".into()));
        }
        let grace_ends_at = match grace.and_then(Value::as_str) {
            Some(g) => Some(
                DateTime::parse_from_rfc3339(g)
                    .map_err(|_| Dropped::Schema("graceEndsAt is not a date".into()))?
                    .with_timezone(&Utc),
            ),
            None => None,
        };
        let code = code.and_then(Value::as_str);
        let known = |v: Verdict| Ok(ReadVerdict::Known(v));
        match result.as_str() {
            "waiting" | "proceed" if code.is_some() => {
                Err(Dropped::Schema("code goes with refused only".into()))
            }
            "waiting" | "refused" if grace_ends_at.is_some() => {
                Err(Dropped::Schema("graceEndsAt goes with proceed only".into()))
            }
            "waiting" => known(Verdict {
                request_id,
                result: VerdictResult::Waiting,
                code: None,
                grace_ends_at: None,
            }),
            "proceed" => match grace_ends_at {
                Some(g) => known(Verdict::proceed(&request_id, g)),
                None => Err(Dropped::Schema("proceed lacks graceEndsAt".into())),
            },
            "refused" => match code.map(RefusalCode::parse) {
                Some(Some(c)) => known(Verdict::refused(&request_id, c)),
                Some(None) => Ok(ReadVerdict::Unknown(format!(
                    "refused with a code this reader does not know: {}",
                    code.unwrap_or_default()
                ))),
                None => Ok(ReadVerdict::Unknown("refused with no code".into())),
            },
            other => Ok(ReadVerdict::Unknown(format!("the result {other:?}"))),
        }
    }

    fn members(&self) -> Map<String, Value> {
        let mut m = into_map(json!({
            "requestId": self.request_id,
            "result": self.result.name(),
        }));
        if let Some(code) = self.code {
            m.insert("code".into(), json!(code.name()));
        }
        if let Some(g) = self.grace_ends_at {
            m.insert(
                "graceEndsAt".into(),
                json!(g.to_rfc3339_opts(SecondsFormat::Secs, true)),
            );
        }
        m
    }
}

fn into_map(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

/// A new message id: `urn:uuid:` and a random v4 UUID.
pub fn new_id() -> anyhow::Result<String> {
    envelope::new_envelope_id()
}

/// Signs a claim as `key` (`K_p`), addressed to `recipient` (`K_t`). A resend is this same document, never a rebuilt
/// one (R2): the caller keeps what this returns.
pub async fn build_claim(
    key: &HolderKey,
    recipient: &str,
    id: &str,
    issued_at: DateTime<Utc>,
    claim: &Claim,
) -> anyhow::Result<Value> {
    envelope::sign(key, types::CLAIM, id, recipient, issued_at, claim.members()).await
}

/// Signs a number message as `key` (`K_p`), addressed to `recipient` (`K_t`).
pub async fn build_number(
    key: &HolderKey,
    recipient: &str,
    id: &str,
    issued_at: DateTime<Utc>,
    number: &Number,
) -> anyhow::Result<Value> {
    envelope::sign(
        key,
        types::NUMBER,
        id,
        recipient,
        issued_at,
        number.members(),
    )
    .await
}

/// Signs a verdict as `key` (`K_t`), addressed to `recipient` (`K_p`).
pub async fn build_verdict(
    key: &HolderKey,
    recipient: &str,
    id: &str,
    issued_at: DateTime<Utc>,
    verdict: &Verdict,
) -> anyhow::Result<Value> {
    envelope::sign(
        key,
        types::VERDICT,
        id,
        recipient,
        issued_at,
        verdict.members(),
    )
    .await
}

/// Opens and reads a claim addressed to `recipient` (`K_t`).
pub async fn parse_claim(doc: &Value, recipient: &str) -> Result<(Opened, Claim), Dropped> {
    let o = open(doc, CLAIM_BASE, None, recipient).await?;
    let c = Claim::read(&o)?;
    Ok((o, c))
}

/// Opens and reads a number message from `issuer` (the recorded claimant) to `recipient` (`K_t`).
pub async fn parse_number(
    doc: &Value,
    issuer: &str,
    recipient: &str,
) -> Result<(Opened, Number), Dropped> {
    let o = open(doc, NUMBER_BASE, Some(issuer), recipient).await?;
    let n = Number::read(&o)?;
    Ok((o, n))
}

/// Opens and reads a verdict from `issuer` (`K_t`, the link's `_from`) to `recipient` (`K_p`).
pub async fn parse_verdict(
    doc: &Value,
    issuer: &str,
    recipient: &str,
) -> Result<(Opened, ReadVerdict), Dropped> {
    let o = open_any_major(doc, VERDICT_BASE, Some(issuer), recipient).await?;
    if o.other_major {
        // R6: another major is an unknown verdict, not a dropped message.
        return Ok((
            o,
            ReadVerdict::Unknown("a verdict of another major".to_string()),
        ));
    }
    let v = Verdict::read(&o)?;
    Ok((o, v))
}
