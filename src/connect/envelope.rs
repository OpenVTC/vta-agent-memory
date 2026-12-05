//! The signed envelope every chat event and control message travels in, both ways (al-5 finding 4; the vectors are
//! keyring-wallet's `connected-agents/vectors/control-messages.json`, version 1, copied unchanged into
//! `tests/fixtures/agent-connect/`). Keyring's side is `connected-agents/chat/envelope.ts` (#1116); the rules and their
//! order are the same, so the two receivers refuse the same documents for the same reasons.
//!
//! An envelope is `{ type, id (urn:uuid), issuer, recipient, issuedAt, payload { version, … }, proof }`, with a
//! `DataIntegrityProof` (`eddsa-jcs-2022`, `assertionMethod`) by the issuer's key. The receiver's rules, in order:
//!
//! - **shape:** the envelope members are there (else `malformed`);
//! - **proof:** the `issuer` is the one expected and the proof verifies as it. Until then nothing in the document is
//!   believed and no id is recorded, so a forged document can neither burn a genuine id nor change any state;
//! - **recipient:** the receiver's own chat identity, `K_a`, no other;
//! - **version:** major 1, any minor; a higher minor may add members, never lack one this receiver needs; another
//!   major is `version-mismatch`, never acted on; a type of major 1 this receiver does not know is `unknown-type`;
//! - **freshness:** `issuedAt` at most 300 s ahead of, and at most 7 days behind, the receiver's clock;
//! - **state:** a `settings` or `room-offer` not newer than the last of its type applied is `older-state`;
//! - **seen ids:** an id already accepted is `repeated`, and so is one issued before this receiver's seen-id store
//!   was started (it fails closed when the store was lost, [`crate::connect::seen`]).
//!
//! [`receive`] records the id when it accepts, then runs the act; if the act returns an error the id is released and
//! the error returned, so the next copy is acted on.

use std::future::Future;

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Value, json};
use vta_sdk::trust_task_proof::{TrustTaskVmResolver, verify_trust_task_proof_value};
use vta_sdk::trust_task_sign::{HolderKey, sign_object_for_assertion};

use super::seen::{MAX_AGE, MAX_AHEAD, NotClaimed, SeenIds};

/// The envelope version this receiver reads and writes: major 1, minor 0.
pub const ENVELOPE_VERSION: &str = "1.0";
const OWN_MAJOR: u64 = 1;

/// The types, at this version.
pub mod types {
    pub const CHAT: &str = "keyring/chat/1.0";
    pub const SETTINGS: &str = "keyring/agent/settings/1.0";
    pub const ROOM_OFFER: &str = "keyring/agent/room-offer/1.0";
    pub const ROOM_WITHDRAW: &str = "keyring/agent/room-withdraw/1.0";
    pub const REVOKED: &str = "keyring/agent/revoked/1.0";
    pub const VDC_GRANT: &str = "keyring/agent/vdc-grant/1.0";
    pub const VDC_ACCEPTANCE: &str = "keyring/agent/vdc-acceptance/1.0";
    pub const HEARTBEAT: &str = "keyring/agent/heartbeat/1.0";
    /// The agent's suggestion of a note for the person's profile. Sent only; Keyring reads it.
    pub const SUGGEST_NOTE: &str = "keyring/agent/suggest-note/1.0";
}

/// The payload members a receiver needs of each type, by the type's name without its version: the same table as
/// Keyring's (`envelope.ts` `NEEDED_MEMBERS`). A higher minor may add members; it may not drop one of these.
fn needed(base: &str) -> Option<&'static [&'static str]> {
    Some(match base {
        "keyring/chat" => &["profile", "eventId", "type"],
        "keyring/agent/settings" => &["answersOthers"],
        "keyring/agent/room-offer" => &["roomId", "hostDid", "tier"],
        "keyring/agent/room-withdraw" => &["roomId"],
        "keyring/agent/revoked" => &["revokedAt"],
        "keyring/agent/vdc-grant" => &["vdc"],
        "keyring/agent/vdc-acceptance" => &["vdc"],
        "keyring/agent/heartbeat" => &["at"],
        _ => return None,
    })
}

/// The types whose newest applied state wins.
const STATE_TYPES: [&str; 2] = ["keyring/agent/settings", "keyring/agent/room-offer"];

/// Why an envelope was refused. The first seven are the vectors' names; `version-mismatch`, `malformed` and
/// `unknown-type` are Keyring's three more, so no case shares a code with another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    Stale,
    Future,
    Repeated,
    Recipient,
    Proof(String),
    OlderState,
    VersionMismatch(String),
    Malformed(String),
    UnknownType(String),
}

impl Refusal {
    /// The vectors' spelling of the case.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Stale => "stale",
            Self::Future => "future",
            Self::Repeated => "repeated",
            Self::Recipient => "recipient",
            Self::Proof(_) => "proof",
            Self::OlderState => "older-state",
            Self::VersionMismatch(_) => "version-mismatch",
            Self::Malformed(_) => "malformed",
            Self::UnknownType(_) => "unknown-type",
        }
    }
}

/// What the receiver expects.
pub struct Expect<'a> {
    /// The receiver's own chat identity: the agent's `K_a`.
    pub receiver: &'a str,
    /// Who must have issued and signed it: the peer's chat identity (Keyring's `chatDid`).
    pub issuer: &'a str,
    pub now: DateTime<Utc>,
}

/// An envelope that passed every rule. Its id is already recorded as seen.
#[derive(Debug, Clone, PartialEq)]
pub struct Accepted {
    pub id: String,
    /// The type, with its version.
    pub kind: String,
    pub issuer: String,
    pub issued_at: DateTime<Utc>,
    pub payload: Map<String, Value>,
}

/// The type without its trailing `/<major>.<minor>`.
pub fn base_type(kind: &str) -> &str {
    match kind.rsplit_once('/') {
        Some((base, version)) if parse_version(version).is_some() => base,
        _ => kind,
    }
}

fn parse_version(v: &str) -> Option<(u64, u64)> {
    let (major, minor) = v.split_once('.')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// Whether `id` is a `urn:uuid:` with a UUID in its 8-4-4-4-12 form: the envelope id rule, shared with the
/// introduction's check in `connect::owner`.
pub fn is_urn_uuid(id: &str) -> bool {
    id.strip_prefix("urn:uuid:").is_some_and(|u| {
        u.len() == 36
            && u.char_indices().all(|(i, c)| {
                if [8, 13, 18, 23].contains(&i) {
                    c == '-'
                } else {
                    c.is_ascii_hexdigit()
                }
            })
    })
}

fn text<'a>(doc: &'a Value, member: &str) -> Option<&'a str> {
    doc.get(member)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn shape_problem(doc: &Value) -> Option<&'static str> {
    if !doc.is_object() {
        return Some("not an object");
    }
    if text(doc, "type").is_none() {
        return Some("no type");
    }
    if !text(doc, "id").is_some_and(is_urn_uuid) {
        return Some("the id is not a urn:uuid");
    }
    if text(doc, "recipient").is_none() {
        return Some("no recipient");
    }
    if text(doc, "issuedAt")
        .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
        .is_none()
    {
        return Some("issuedAt is not a date");
    }
    match doc.get("payload") {
        Some(Value::Object(p)) if p.get("version").and_then(Value::as_str).is_some() => None,
        Some(Value::Object(_)) => Some("the payload has no version"),
        _ => Some("no payload"),
    }
}

fn check_version(kind: &str, payload: &Map<String, Value>) -> Result<(), Refusal> {
    let type_version = kind.rsplit_once('/').and_then(|(_, v)| parse_version(v));
    let payload_version = payload
        .get("version")
        .and_then(Value::as_str)
        .and_then(parse_version);
    let (Some(tv), Some(pv)) = (type_version, payload_version) else {
        return Err(Refusal::Malformed(format!(
            "{kind} names no version of the form <major>.<minor>"
        )));
    };
    if tv.0 != OWN_MAJOR || pv.0 != OWN_MAJOR {
        return Err(Refusal::VersionMismatch(format!(
            "{kind} at payload version {}.{}; this plugin reads major {OWN_MAJOR}",
            pv.0, pv.1
        )));
    }
    let base = base_type(kind);
    let Some(members) = needed(base) else {
        return Err(Refusal::UnknownType(format!(
            "{kind} is not a type this plugin knows"
        )));
    };
    let missing: Vec<&str> = members
        .iter()
        .copied()
        .filter(|m| !payload.contains_key(*m))
        .collect();
    if !missing.is_empty() {
        // At this receiver's own minor the document is incomplete; at a higher one the newer peer no longer sends
        // what this receiver needs, which an update fixes.
        let detail = format!("{kind} lacks {}", missing.join(", "));
        return Err(if tv.1.max(pv.1) > 0 {
            Refusal::VersionMismatch(detail)
        } else {
            Refusal::Malformed(detail)
        });
    }
    Ok(())
}

/// The rules the shared vectors' refusals each break alone. A test-only build can turn one off
/// (`rule_controls` below), so each refusal is shown to be refused by its own rule and no other: with only its rule
/// off it is accepted. In every other build each rule is always on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rule {
    Proof,
    Recipient,
    Freshness,
    State,
    Seen,
}

#[cfg(test)]
thread_local! {
    static RULE_OFF: std::cell::Cell<Option<Rule>> = const { std::cell::Cell::new(None) };
}

#[inline]
fn on(rule: Rule) -> bool {
    #[cfg(test)]
    {
        RULE_OFF.with(|off| off.get() != Some(rule))
    }
    #[cfg(not(test))]
    {
        let _ = rule;
        true
    }
}

/// Check `doc` against every rule and, when it passes, record its id in `seen`: an `Ok` means the id is now seen.
/// A refusal records nothing.
pub async fn verify(
    doc: &Value,
    expect: &Expect<'_>,
    seen: &mut SeenIds,
) -> anyhow::Result<Result<Accepted, Refusal>> {
    if let Some(problem) = shape_problem(doc) {
        return Ok(Err(Refusal::Malformed(problem.into())));
    }
    // Proof first: until it verifies, nothing in the document is believed.
    let issuer = text(doc, "issuer").unwrap_or_default();
    if on(Rule::Proof) {
        if issuer != expect.issuer {
            return Ok(Err(Refusal::Proof(format!(
                "issued by {issuer:?}, not {}",
                expect.issuer
            ))));
        }
        match verify_trust_task_proof_value(doc, &TrustTaskVmResolver::did_key_only()).await {
            Ok(signer) if signer == expect.issuer => {}
            Ok(signer) => {
                return Ok(Err(Refusal::Proof(format!(
                    "the proof verifies as {signer}, not {issuer}"
                ))));
            }
            Err(e) => return Ok(Err(Refusal::Proof(e.to_string()))),
        }
    }
    if on(Rule::Recipient) && text(doc, "recipient") != Some(expect.receiver) {
        return Ok(Err(Refusal::Recipient));
    }
    let kind = text(doc, "type").unwrap_or_default();
    let payload = doc["payload"].as_object().cloned().unwrap_or_default();
    if let Err(refusal) = check_version(kind, &payload) {
        return Ok(Err(refusal));
    }
    let issued_at = DateTime::parse_from_rfc3339(text(doc, "issuedAt").unwrap_or_default())?
        .with_timezone(&Utc);
    if on(Rule::Freshness) && issued_at > expect.now + MAX_AHEAD {
        return Ok(Err(Refusal::Future));
    }
    if on(Rule::Freshness) && issued_at < expect.now - MAX_AGE {
        return Ok(Err(Refusal::Stale));
    }
    let base = base_type(kind);
    if on(Rule::State)
        && STATE_TYPES.contains(&base)
        && seen
            .last_applied(base)
            .is_some_and(|last| issued_at <= last)
    {
        return Ok(Err(Refusal::OlderState));
    }
    let id = text(doc, "id").unwrap_or_default();
    if on(Rule::Seen)
        && let Err(NotClaimed::Seen | NotClaimed::BeforeTheStore) =
            seen.claim(id, issued_at, expect.now)?
    {
        return Ok(Err(Refusal::Repeated));
    }
    Ok(Ok(Accepted {
        id: id.to_string(),
        kind: kind.to_string(),
        issuer: issuer.to_string(),
        issued_at,
        payload,
    }))
}

/// [`verify`], then `act` on the accepted envelope, after its id is recorded and never before. For a state type the
/// envelope's `issuedAt` is recorded as the last applied once `act` returns `Ok`. If `act` returns an error the id is
/// released and the error returned, so the next copy is acted on; a release that fails too keeps the claim.
pub async fn receive<T, F, Fut>(
    doc: &Value,
    expect: &Expect<'_>,
    seen: &mut SeenIds,
    act: F,
) -> anyhow::Result<Result<T, Refusal>>
where
    F: FnOnce(Accepted) -> Fut,
    Fut: Future<Output = anyhow::Result<T>>,
{
    let accepted = match verify(doc, expect, seen).await? {
        Ok(a) => a,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let (id, base, issued_at) = (
        accepted.id.clone(),
        base_type(&accepted.kind).to_string(),
        accepted.issued_at,
    );
    match act(accepted).await {
        Ok(done) => {
            if STATE_TYPES.contains(&base.as_str()) {
                seen.mark_applied(&base, issued_at)?;
            }
            Ok(Ok(done))
        }
        Err(e) => {
            let _ = seen.release(&id);
            Err(e)
        }
    }
}

/// An `issuedAt` in the form Keyring and the SDK write: RFC 3339 UTC, whole seconds, no fraction.
pub fn wire_timestamp(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Sign an envelope as `key`'s holder (the agent's `K_a`), for `assertionMethod`, addressed to `recipient`. `id` is the
/// caller's: a new message gets a new one, and a resend is the same document with the same `id`.
pub async fn sign(
    key: &HolderKey,
    kind: &str,
    id: &str,
    recipient: &str,
    issued_at: DateTime<Utc>,
    payload: Map<String, Value>,
) -> anyhow::Result<Value> {
    anyhow::ensure!(
        is_urn_uuid(id),
        "an envelope's id is a urn:uuid, not {id:?}"
    );
    let mut body = payload;
    body.insert("version".into(), json!(ENVELOPE_VERSION));
    let mut doc = json!({
        "type": kind,
        "id": id,
        "issuer": key.holder_did(),
        "recipient": recipient,
        "issuedAt": wire_timestamp(issued_at),
        "payload": body,
    });
    sign_object_for_assertion(&mut doc, key)
        .await
        .map_err(|e| anyhow::anyhow!("signing the envelope: {e}"))?;
    Ok(doc)
}

/// A new envelope id: `urn:uuid:` and a random v4 UUID. A failing OS random source is an error rather than an id of
/// zeros, which Keyring would refuse as `repeated` from the second message on.
pub fn new_envelope_id() -> anyhow::Result<String> {
    Ok(format!("urn:uuid:{}", new_uuid_v4()?))
}

/// The agent's reply to its owner: a `keyring.chat/1` message with `text`, signed by the agent's `key` to Keyring's
/// chat identity `chat_did`, issued at `now`. Returns the envelope id and the document, ready for the mediator. Every
/// front-end's `reply` goes through this, so what Keyring receives does not depend on the host.
pub async fn chat_reply(
    key: &HolderKey,
    chat_did: &str,
    text: &str,
    now: DateTime<Utc>,
) -> anyhow::Result<(String, Value)> {
    let mut payload = Map::new();
    payload.insert("profile".into(), json!("keyring.chat/1"));
    payload.insert(
        "eventId".into(),
        json!(new_ulid(now.timestamp_millis().max(0) as u64)?),
    );
    payload.insert("type".into(), json!("message"));
    payload.insert(
        "content".into(),
        json!({ "format": "text/plain", "text": text }),
    );
    let id = new_envelope_id()?;
    let doc = sign(key, types::CHAT, &id, chat_did, now, payload).await?;
    Ok((id, doc))
}

/// The longest suggestion, in characters (after trimming).
pub const MAX_SUGGESTION_CHARS: usize = 2000;
/// The longest memory key a suggestion may name, in characters.
pub const MAX_SUGGESTION_KEY_CHARS: usize = 200;

/// A suggestion's text and memory key as they will be sent: both trimmed, the key left out when blank. A refusal is
/// in words the model can pass on.
pub fn check_suggestion(
    text: &str,
    memory_key: Option<&str>,
) -> Result<(String, Option<String>), String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("The suggestion is empty. Give the note as text.".to_string());
    }
    let chars = text.chars().count();
    if chars > MAX_SUGGESTION_CHARS {
        return Err(format!(
            "The suggestion is {chars} characters; the most is {MAX_SUGGESTION_CHARS}. Shorten it and try again."
        ));
    }
    let key = memory_key.map(str::trim).filter(|k| !k.is_empty());
    if let Some(k) = key
        && k.chars().count() > MAX_SUGGESTION_KEY_CHARS
    {
        return Err(format!(
            "The memory key is longer than {MAX_SUGGESTION_KEY_CHARS} characters."
        ));
    }
    Ok((text.to_string(), key.map(str::to_string)))
}

/// The agent's suggestion to its owner: a `keyring/agent/suggest-note/1.0` envelope with payload
/// `{ version, text, memoryKey? }`, signed by the agent's `key` to Keyring's chat identity `chat_did`, as the
/// heartbeat is (DIDComm message type = the envelope type). Nothing is saved by sending it. `text` and `memory_key`
/// are used as given: run them through [`check_suggestion`] first.
pub async fn suggest_note(
    key: &HolderKey,
    chat_did: &str,
    text: &str,
    memory_key: Option<&str>,
    now: DateTime<Utc>,
) -> anyhow::Result<(String, Value)> {
    let mut payload = Map::new();
    payload.insert("text".into(), json!(text));
    if let Some(k) = memory_key {
        payload.insert("memoryKey".into(), json!(k));
    }
    let id = new_envelope_id()?;
    let doc = sign(key, types::SUGGEST_NOTE, &id, chat_did, now, payload).await?;
    Ok((id, doc))
}

/// A ULID for `keyring.chat/1`'s `eventId`: 26 upper-case Crockford base32 characters, a 48-bit millisecond timestamp
/// then 80 random bits. Keyring orders a sender's events by this id, so ids from one process are strictly increasing:
/// within the same (or an earlier) millisecond the previous random part is incremented instead of redrawn.
pub fn new_ulid(ms: u64) -> anyhow::Result<String> {
    use std::sync::Mutex;
    static LAST: Mutex<(u64, u128)> = Mutex::new((0, 0));
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    let (ms, rand) = if ms > last.0 {
        let mut b = [0u8; 10];
        getrandom::fill(&mut b).map_err(|e| {
            anyhow::anyhow!("the system's random source failed, so no event id: {e}")
        })?;
        // Clear the top bit so the increment below cannot overflow the 80 bits.
        b[0] &= 0x7f;
        let r = b.iter().fold(0u128, |a, x| (a << 8) | u128::from(*x));
        (ms & 0xffff_ffff_ffff, r)
    } else {
        (last.0, last.1 + 1)
    };
    *last = (ms, rand);
    Ok(encode_ulid(ms, rand))
}

fn encode_ulid(ms: u64, rand: u128) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let v = (u128::from(ms) << 80) | (rand & ((1u128 << 80) - 1));
    (0..26)
        .rev()
        .map(|i| ALPHABET[((v >> (i * 5)) & 31) as usize] as char)
        .collect()
}

/// A random v4 UUID, lower-case. A failing OS random source fails the call: a reply id made of zeros would be refused
/// as repeated from the second reply on.
fn new_uuid_v4() -> anyhow::Result<String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b)
        .map_err(|e| anyhow::anyhow!("the system's random source failed, so no reply id: {e}"))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

/// Backlog 2, §P1's controls: each refusal in the shared vectors is accepted when its one rule is off, and is still
/// refused for its own reason when a different rule is off. So every case breaks its rule alone, and the switch is
/// the only thing that lets it through.
#[cfg(test)]
mod rule_controls {
    use super::*;

    fn at(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    async fn run(case: &Value, off: Option<Rule>) -> Result<(), String> {
        RULE_OFF.with(|o| o.set(off));
        let r = &case["receiver"];
        let now = at(r["now"].as_str().unwrap());
        let mut seen = SeenIds::in_memory(DateTime::UNIX_EPOCH);
        for id in case["seenIds"].as_array().into_iter().flatten() {
            seen.claim(
                id.as_str().unwrap(),
                now - chrono::Duration::minutes(1),
                now,
            )
            .unwrap()
            .unwrap();
        }
        for (kind, issued) in case["lastApplied"].as_object().into_iter().flatten() {
            seen.mark_applied(base_type(kind), at(issued.as_str().unwrap()))
                .unwrap();
        }
        let expect = Expect {
            receiver: r["did"].as_str().unwrap(),
            issuer: r["expectedIssuer"].as_str().unwrap(),
            now,
        };
        let verdict = verify(&case["document"], &expect, &mut seen).await.unwrap();
        RULE_OFF.with(|o| o.set(None));
        verdict.map(|_| ()).map_err(|r| r.code().to_string())
    }

    fn rule_of(reason: &str) -> Rule {
        match reason {
            "stale" | "future" => Rule::Freshness,
            "repeated" => Rule::Seen,
            "recipient" => Rule::Recipient,
            "proof" => Rule::Proof,
            "older-state" => Rule::State,
            other => panic!("no rule for the reason {other:?}"),
        }
    }

    #[tokio::test]
    async fn each_refusal_is_accepted_with_only_its_own_rule_off() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/agent-connect/control-messages.json");
        let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let refuse = v["refuse"].as_array().unwrap();
        assert_eq!(refuse.len(), 6);
        let all = [
            Rule::Proof,
            Rule::Recipient,
            Rule::Freshness,
            Rule::State,
            Rule::Seen,
        ];
        for case in refuse {
            let reason = case["reason"].as_str().unwrap();
            let own = rule_of(reason);
            assert_eq!(
                run(case, Some(own)).await,
                Ok(()),
                "{} with {own:?} off",
                case["name"]
            );
            // Control: any other rule off, and it is still refused for its own reason.
            for other in all.into_iter().filter(|r| *r != own) {
                assert_eq!(
                    run(case, Some(other)).await,
                    Err(reason.to_string()),
                    "{} with {other:?} off",
                    case["name"]
                );
            }
        }
    }
}

#[cfg(test)]
mod ulid_tests {
    use super::*;

    fn is_ulid(s: &str) -> bool {
        s.len() == 26
            && s.bytes()
                .all(|c| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&c))
    }

    #[test]
    fn known_vector_encodes_timestamp_and_zero_randomness() {
        // The ULID spec's example timestamp, 1469918176385 ms, is 01ARYZ6S41 in the first ten characters.
        assert_eq!(
            encode_ulid(1_469_918_176_385, 0),
            "01ARYZ6S410000000000000000"
        );
        assert_eq!(encode_ulid(0, 0), "00000000000000000000000000");
        assert_eq!(
            encode_ulid((1 << 48) - 1, (1 << 80) - 1),
            "7ZZZZZZZZZZZZZZZZZZZZZZZZZ"
        );
    }

    #[test]
    fn ids_have_keyrings_shape_are_unique_and_sort_in_order() {
        let base = 1_800_000_000_000u64;
        let mut ids = Vec::new();
        // Many in one millisecond, then later milliseconds, then a clock that steps back.
        for _ in 0..500 {
            ids.push(new_ulid(base).unwrap());
        }
        ids.push(new_ulid(base + 1).unwrap());
        ids.push(new_ulid(base - 5).unwrap());
        for id in &ids {
            assert!(is_ulid(id), "{id}");
        }
        let mut sorted = ids.clone();
        sorted.sort();
        assert_eq!(
            ids, sorted,
            "ids from one process must sort in creation order"
        );
        sorted.dedup();
        assert_eq!(sorted.len(), ids.len(), "ids must be unique");
    }
}
