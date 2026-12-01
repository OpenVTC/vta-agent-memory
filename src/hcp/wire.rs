//! The HCP documents as they are on the wire: serde types, and nothing else. No I/O, no signing, no clock.
//!
//! Written by hand, not generated: this crate's vta-sdk pins trust-tasks-rs `^0.41`, and the generated
//! `vti-specs-hcp` needs `^0.43`. They are held to the bundles instead — `tests/hcp_golden.rs` parses every
//! document of VTI's A9 demo transcript into these types, round-trips it, and validates it against the vendored
//! bundle for its type (`tests/fixtures/hcp/bundles/`).
//!
//! Two rules from the bundles:
//! - A type is `deny_unknown_fields` exactly where its schema is closed (`additionalProperties: false`). An open one
//!   keeps every member it does not name in `extra`, so nothing a newer VTA adds is lost on a round trip.
//! - A query answer's entry is a [`Disclosure`] or a whole [`Entry`], tried in that order (the schema's `anyOf`).
//!
//! An access token is a bearer credential: no `Debug` here prints one. A [`TrustTaskDoc`]'s `Debug` shows its payload
//! with every `accessToken` member replaced by its digest ([`super::results::redact_tokens`]), and an error reading a
//! payload never quotes a token it carries.

use std::fmt;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::results::redact_tokens;

/// Why a document or payload could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    /// Not JSON, or not the shape its type defines.
    Malformed(String),
    /// A document of another type than the one asked for.
    WrongType { expected: String, found: String },
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::Malformed(why) => write!(f, "malformed HCP document: {why}"),
            WireError::WrongType { expected, found } => {
                write!(f, "expected a {expected} document, found {found}")
            }
        }
    }
}

impl std::error::Error for WireError {}

/// A Trust Task document: the envelope, with its payload as `P` (raw JSON until its type is known). Its `Debug`
/// redacts tokens (see the module docs).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustTaskDoc<P = Value> {
    pub id: String,
    #[serde(rename = "type")]
    pub type_uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_thread_id: Option<String>,
    pub payload: P,
    /// The Data Integrity proof, verified elsewhere; kept as received.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<Value>,
    /// Envelope members not named above (`expiresAt`, `ext`, …), kept as received.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl<P: Serialize> fmt::Debug for TrustTaskDoc<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted = |v: Result<Value, serde_json::Error>| {
            v.map_or_else(
                |_| Value::String("<not JSON>".to_string()),
                |v| redact_tokens(&v),
            )
        };
        f.debug_struct("TrustTaskDoc")
            .field("id", &self.id)
            .field("type_uri", &self.type_uri)
            .field("issuer", &self.issuer)
            .field("recipient", &self.recipient)
            .field("issued_at", &self.issued_at)
            .field("thread_id", &self.thread_id)
            .field("parent_thread_id", &self.parent_thread_id)
            .field("payload", &redacted(serde_json::to_value(&self.payload)))
            .field("proof", &self.proof.is_some())
            .field("extra", &redact_tokens(&Value::Object(self.extra.clone())))
            .finish()
    }
}

/// Every string `accessToken` member of `value`, at any depth.
fn access_tokens(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Array(a) => a.iter().for_each(|v| access_tokens(v, out)),
        Value::Object(o) => {
            for (k, v) in o {
                match v {
                    Value::String(t) if k == "accessToken" && !t.is_empty() => out.push(t.clone()),
                    _ => access_tokens(v, out),
                }
            }
        }
        _ => {}
    }
}

/// `why` with every token `value` carries replaced: serde's message can quote a value it could not read.
fn without_tokens(why: String, value: &Value) -> String {
    let mut tokens = Vec::new();
    access_tokens(value, &mut tokens);
    tokens
        .iter()
        .fold(why, |why, t| why.replace(t.as_str(), "<redacted>"))
}

impl TrustTaskDoc<Value> {
    /// Reads a document from its JSON text.
    pub fn from_json(text: &str) -> Result<Self, WireError> {
        serde_json::from_str(text).map_err(|e| WireError::Malformed(e.to_string()))
    }

    /// The payload as `T`, once the document is known to be of `type_uri` (fragment included).
    pub fn payload_as<T: DeserializeOwned>(&self, type_uri: &str) -> Result<T, WireError> {
        if self.type_uri != type_uri {
            return Err(WireError::WrongType {
                expected: type_uri.to_string(),
                found: self.type_uri.clone(),
            });
        }
        serde_json::from_value(self.payload.clone())
            .map_err(|e| WireError::Malformed(without_tokens(e.to_string(), &self.payload)))
    }
}

/// What a grant lets its holder do with a category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GrantAction {
    Read,
    Write,
    Provenance,
}

/// How long a grant lasts. The agent never asks for `Persistent` (agent-connect plan D42).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GrantType {
    Temporary,
    Persistent,
}

// ---- hcp/grants/request 0.1 -------------------------------------------------------------------------------------

/// The request payload: what the agent asks to be allowed (closed).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GrantRequest {
    pub access: Vec<AccessRequest>,
    /// Seconds, 60 to 86400.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_type: Option<GrantType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requesting_party: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_hint: Option<String>,
}

/// One access the agent asks for (closed).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessRequest {
    #[serde(rename = "type")]
    pub access_type: String,
    pub actions: Vec<GrantAction>,
    pub categories: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purposes: Option<Vec<RequestedPurpose>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub narrowed_to: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onward_sharing: Option<Value>,
}

/// A purpose as the agent states it (closed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestedPurpose {
    pub code: String,
    pub description: String,
}

/// The answer once the person has approved: the grant and a token under it (closed).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GrantResponse {
    pub access_token: String,
    pub token_expires_at: String,
    pub grant: Grant,
}

impl fmt::Debug for GrantResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrantResponse")
            .field("access_token", &"<redacted>")
            .field("token_expires_at", &self.token_expires_at)
            .field("grant", &self.grant)
            .finish()
    }
}

/// The grant as the VTA issued it (open).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Grant {
    pub grant_id: String,
    pub subject: Value,
    pub authorizing_principal: Value,
    pub client: Value,
    pub access: Vec<AccessDetail>,
    pub grant_type: GrantType,
    pub issued_at: String,
    /// The grant's end. Null for a persistent grant (HCP 6.1.4, 6.1.5), which the agent never asks for (D42) but
    /// may be given; taken as null when absent. How long the agent uses such a grant: [`super::wallet::ends_at`].
    #[serde(default)]
    pub expires_at: Option<String>,
    pub status: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// One access as granted (open).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessDetail {
    #[serde(rename = "type")]
    pub access_type: String,
    pub actions: Vec<GrantAction>,
    pub categories: Vec<String>,
    pub purposes: Vec<Purpose>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// A purpose as the VTA words it (open).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Purpose {
    pub code: String,
    pub description: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

// ---- trust-task-next-step 0.1 ------------------------------------------------------------------------------------

/// A held request's next step (closed).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NextStep {
    /// `resubmit` (the default) or `proceed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuation: Option<String>,
    pub expects: Vec<Expectation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_response_to: Option<InResponseTo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ext: Option<Value>,
}

impl NextStep {
    /// The seconds to wait before resubmitting, from the first expectation's hint, when that hint is a valid
    /// [`NextStepHint`]. `None` when it is absent or invalid; the caller then waits its default.
    pub fn retry_after(&self) -> Option<u32> {
        self.expects
            .first()
            .and_then(|e| e.hint.as_ref())
            .and_then(NextStepHint::from_hint)
            .map(|h| h.retry_after)
    }
}

/// What the producer expects next (closed).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Expectation {
    pub type_uri: String,
    /// Shaped by the expected type's own specification; for hcp/grants/request, a [`NextStepHint`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The document a next step or an error answers (closed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InResponseTo {
    pub type_uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

/// hcp/grants/request's `$defs.NextStepHint` (closed): whole seconds, 1 to 3600.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NextStepHint {
    pub retry_after: u32,
}

impl NextStepHint {
    /// The shortest wait a hint may ask for.
    pub const MIN_RETRY_AFTER: u32 = 1;
    /// The longest wait a hint may ask for.
    pub const MAX_RETRY_AFTER: u32 = 3600;

    /// The hint, if `hint` is one: an object whose only member is an integer `retryAfter` in range. A float, a
    /// string, a duration text or an out-of-range number is not a hint.
    pub fn from_hint(hint: &Value) -> Option<Self> {
        let h: NextStepHint = serde_json::from_value(hint.clone()).ok()?;
        (Self::MIN_RETRY_AFTER..=Self::MAX_RETRY_AFTER)
            .contains(&h.retry_after)
            .then_some(h)
    }
}

// ---- hcp/entries/query 0.1 ---------------------------------------------------------------------------------------

/// The query payload (closed).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EntriesQuery {
    pub query: String,
    pub purpose: String,
    pub access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub categories: Option<Vec<String>>,
    /// At least 1. The VTA answers at most the lesser of this (default 5) and 20.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_entries: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose_description: Option<String>,
}

impl fmt::Debug for EntriesQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntriesQuery")
            .field("query", &self.query)
            .field("purpose", &self.purpose)
            .field("access_token", &"<redacted>")
            .field("categories", &self.categories)
            .field("max_entries", &self.max_entries)
            .field("purpose_description", &self.purpose_description)
            .finish()
    }
}

/// The query's answer (closed).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EntriesQueryResponse {
    pub entries: Vec<QueryEntry>,
    pub retrieval_id: String,
    pub minimization: Value,
    pub categories_searched: Vec<String>,
    /// An array, or `null`.
    pub directives: Option<Vec<Directive>>,
    pub responded_at: String,
}

/// One answer to a query: a disclosure, or a whole entry. Tried in that order, as the schema's `anyOf` lists them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum QueryEntry {
    Disclosure(Disclosure),
    Entry(Entry),
}

/// An entry as disclosed to a client: a reference, the content, and how long the copy may be used (open).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Disclosure {
    #[serde(rename = "ref")]
    pub reference: String,
    pub version: u64,
    pub content: Content,
    pub assertion: Value,
    pub classification: Classification,
    pub standing: Standing,
    pub use_until: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// A whole context entry (open).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub schema: String,
    pub id: String,
    #[serde(rename = "type")]
    pub entry_type: Value,
    pub subject: Value,
    pub content: Content,
    pub assertion: Value,
    pub classification: Classification,
    pub record: Value,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// An entry's content (open).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Content {
    pub profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// An entry's categories (open).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Classification {
    pub categories: Vec<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// How far an entry is vouched for (open).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Standing {
    pub assurance: String,
    pub confirmed: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// A directive the person set (open). Applied in code, never handed to the model as instructions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Directive {
    pub directive_id: String,
    pub action: String,
    /// `deny`, `ask-first` or `permit`.
    pub effect: String,
    pub text: String,
    pub set_by: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub categories: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operators: Option<Vec<String>>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

// ---- hcp/grants/revoked 0.1 --------------------------------------------------------------------------------------

/// The revocation notice (closed). Its document's `threadId` is `notice_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GrantsRevoked {
    pub notice_id: String,
    pub grant_id: String,
    pub revoked_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The acknowledgement's payload: empty (closed).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantsRevokedAck {}

// ---- hcp/grants/read-own 0.1 and hcp/grants/relinquish 0.1 (HCP V1) ---------------------------------------------
//
// No VTI build serves these yet. Their shapes are the registry's bundles (`tests/fixtures/hcp/bundles/`, recorded in
// its SOURCE.json); `tests/hcp_v1_shapes.rs` holds these types and the fake VTA's answers to them, and is where a
// difference from VTI's V1 shows first.

/// Reads the grant the agent acts under (closed). The token names the grant, so the request names none.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GrantsReadOwn {
    pub access_token: String,
}

impl fmt::Debug for GrantsReadOwn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrantsReadOwn")
            .field("access_token", &"<redacted>")
            .finish()
    }
}

/// The answer: the grant in its current state, and the directives that apply to it, empty when none does (closed).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GrantsReadOwnResponse {
    pub grant: Grant,
    pub directives: Vec<Directive>,
}

/// Gives up the grant the agent acts under (closed). `grant_id` must be the grant `access_token` was issued under.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GrantsRelinquish {
    pub grant_id: String,
    pub access_token: String,
}

impl fmt::Debug for GrantsRelinquish {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrantsRelinquish")
            .field("grant_id", &self.grant_id)
            .field("access_token", &"<redacted>")
            .finish()
    }
}

/// The answer: empty, HCP's `204 No Content` (closed).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantsRelinquishResponse {}

// ---- task-consent/granted 0.1 ------------------------------------------------------------------------------------

/// The VTA's word that a consent was granted (closed). Checked and otherwise ignored by the agent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConsentGranted {
    /// Always `granted`.
    pub status: String,
    pub payload_digest: String,
    pub task_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ext: Option<Value>,
}

// ---- trust-task-error 0.6 ----------------------------------------------------------------------------------------

/// A refusal (closed).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustTaskError {
    /// A framework code (`permissionDenied`, `unavailable`, …) or one namespaced by its spec (`hcp:invalidToken`).
    pub code: String,
    pub retryable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_response_to: Option<InResponseTo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// An instant (date-time), not seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hcp::uris;
    use serde_json::json;

    #[test]
    fn a_token_never_reaches_debug_output() {
        let q = EntriesQuery {
            query: "seat".into(),
            purpose: "https://registry.trustoverip.org/dtg/purpose/task-execution/1".into(),
            access_token: "hcp_at_secret".into(),
            categories: None,
            max_entries: None,
            purpose_description: None,
        };
        assert!(!format!("{q:?}").contains("hcp_at_secret"));
        let r: GrantResponse = serde_json::from_value(json!({
            "accessToken": "hcp_at_secret",
            "tokenExpiresAt": "2026-11-30T00:00:00Z",
            "grant": {
                "grantId": "urn:uuid:00000000-0000-4000-8000-000000000001",
                "subject": { "id": "s" }, "authorizingPrincipal": { "id": "s" },
                "client": { "id": "c", "name": "n", "operator": { "id": "c", "name": "o" } },
                "access": [], "grantType": "temporary",
                "issuedAt": "2026-11-30T00:00:00Z", "expiresAt": "2026-11-30T04:00:00Z", "status": "active"
            }
        }))
        .unwrap();
        assert!(!format!("{r:?}").contains("hcp_at_secret"));
        let own = GrantsReadOwn {
            access_token: "hcp_at_secret".into(),
        };
        assert!(!format!("{own:?}").contains("hcp_at_secret"));
        let gone = GrantsRelinquish {
            grant_id: "urn:uuid:00000000-0000-4000-8000-000000000001".into(),
            access_token: "hcp_at_secret".into(),
        };
        assert!(!format!("{gone:?}").contains("hcp_at_secret"));
    }

    #[test]
    fn a_closed_payload_refuses_a_member_it_does_not_define() {
        let bad = json!({ "query": "q", "purpose": "p", "accessToken": "t", "limit": 3 });
        assert!(serde_json::from_value::<EntriesQuery>(bad).is_err());
    }

    #[test]
    fn payload_as_refuses_a_document_of_another_type() {
        let doc = TrustTaskDoc::from_json(
            r#"{"id":"urn:uuid:x","type":"https://trusttasks.org/spec/trust-task-error/0.6","payload":{"code":"permissionDenied","retryable":false}}"#,
        )
        .unwrap();
        assert!(matches!(
            doc.payload_as::<NextStep>(uris::TRUST_TASK_NEXT_STEP),
            Err(WireError::WrongType { .. })
        ));
        let e: TrustTaskError = doc.payload_as(uris::TRUST_TASK_ERROR).unwrap();
        assert_eq!(e.code, "permissionDenied");
    }
}
