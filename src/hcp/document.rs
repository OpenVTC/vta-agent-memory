//! Building, signing and verifying an HCP document.
//!
//! - **Signing** is vta-sdk's [`sign_in_place_with`] with a [`HolderKey`] for the agent's verification method
//!   (`<vid>#key-0` for a `did:webvh`, the key itself for a `did:key`). The proof's purpose follows the document's
//!   type, so every `hcp/*` request is signed for `authentication`, as VTI's demo agent signs. The bytes sent are
//!   exactly the bytes signed: [`Signed::text`].
//! - **Verifying** is vta-sdk's [`verify_trust_task_proof_value`] over the JSON *as received* (re-serialising a
//!   received document would change its timestamps' spelling and break an honest proof), through a
//!   [`TrustTaskVmResolver`] the caller builds: over the network for the VTA's `did:webvh`, `did:key`-only in tests.
//!   The proven signer must be the document's `issuer`. Whether that issuer is the party expected is the caller's
//!   check, as are freshness, replay and the payload's schema.

use std::fmt;

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::Value;
use vta_sdk::trust_task_proof::{TrustTaskVmResolver, verify_trust_task_proof_value};
use vta_sdk::trust_task_sign::{HolderKey, sign_in_place_with};

use super::wire::TrustTaskDoc;

/// Why a document could not be built, signed or verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocumentError {
    /// Not JSON, or not a Trust Task document.
    Malformed(String),
    /// The OS random source failed, so no id could be minted.
    Randomness(String),
    /// The key belongs to another DID than the document's `issuer`.
    KeyIsNotTheIssuer { issuer: String, key: String },
    /// Signing failed.
    Sign(String),
    /// The proof is missing, does not verify, or was made for the wrong purpose. The text is vta-sdk's, which says
    /// nothing about why; [`DocumentError::cause`] has the detail, for a log.
    Proof {
        reason: String,
        cause: Option<String>,
    },
    /// The proof verifies, but as another DID than the document's `issuer` (or the document names none).
    SignerIsNotTheIssuer {
        issuer: Option<String>,
        signer: String,
    },
}

impl DocumentError {
    /// The verifier's own detail of a proof failure: for a log, never for the wire.
    pub fn cause(&self) -> Option<&str> {
        match self {
            DocumentError::Proof { cause, .. } => cause.as_deref(),
            _ => None,
        }
    }
}

impl fmt::Display for DocumentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DocumentError::Malformed(why) => write!(f, "malformed HCP document: {why}"),
            DocumentError::Randomness(why) => write!(f, "no id could be minted: {why}"),
            DocumentError::KeyIsNotTheIssuer { issuer, key } => {
                write!(f, "the key {key} cannot sign for the issuer {issuer}")
            }
            DocumentError::Sign(why) => write!(f, "signing the HCP document failed: {why}"),
            DocumentError::Proof { reason, .. } => write!(f, "the HCP document's {reason}"),
            DocumentError::SignerIsNotTheIssuer { issuer, signer } => write!(
                f,
                "the proof verifies as {signer}, not as the issuer {}",
                issuer.as_deref().unwrap_or("(none named)")
            ),
        }
    }
}

impl std::error::Error for DocumentError {}

/// A fresh `urn:uuid:` id: a random (version 4) UUID, lower-case, from the OS random source. The bundles'
/// `Urn` pattern needs a real UUID here.
pub fn new_id() -> Result<String, DocumentError> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| DocumentError::Randomness(e.to_string()))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

/// An instant as a document writes it: RFC 3339, UTC, whole seconds, `Z`.
pub fn timestamp(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// An unsigned document from `issuer` to `recipient`, with a fresh id and `issuedAt` = `issued_at`.
///
/// `thread_id` is the thread the document belongs to: `None` for the first document of a new thread whose id is
/// its thread (the reply then threads on the id), or the thread a resubmission or an acknowledgement continues.
pub fn unsigned(
    type_uri: &str,
    payload: Value,
    issuer: &str,
    recipient: &str,
    thread_id: Option<&str>,
    issued_at: DateTime<Utc>,
) -> Result<TrustTaskDoc, DocumentError> {
    Ok(TrustTaskDoc {
        id: new_id()?,
        type_uri: type_uri.to_string(),
        issuer: Some(issuer.to_string()),
        recipient: Some(recipient.to_string()),
        issued_at: Some(timestamp(issued_at)),
        thread_id: thread_id.map(str::to_string),
        parent_thread_id: None,
        payload,
        proof: None,
        extra: Default::default(),
    })
}

/// A signed document: as sent ([`Signed::text`], the bytes the proof covers) and as read back. Its `Debug` shows the
/// envelope with any access token redacted, and only the text's length.
#[derive(Clone, PartialEq)]
pub struct Signed {
    pub doc: TrustTaskDoc,
    pub text: String,
}

impl std::fmt::Debug for Signed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signed")
            .field("doc", &self.doc)
            .field("text_len", &self.text.len())
            .finish()
    }
}

impl Signed {
    /// The key a reply to this document threads on: its `threadId`, else its `id`.
    pub fn thread(&self) -> &str {
        thread_of(&self.doc)
    }
}

/// The thread a document belongs to: its `threadId`, else its own `id` (a thread's first document).
pub fn thread_of(doc: &TrustTaskDoc) -> &str {
    doc.thread_id.as_deref().unwrap_or(&doc.id)
}

/// Signs `doc` with `key`, which must be a key of the document's `issuer`. Any proof `doc` carries is replaced.
pub async fn sign(mut doc: TrustTaskDoc, key: &HolderKey) -> Result<Signed, DocumentError> {
    if doc.issuer.as_deref() != Some(key.holder_did()) {
        return Err(DocumentError::KeyIsNotTheIssuer {
            issuer: doc.issuer.unwrap_or_default(),
            key: key.verification_method().to_string(),
        });
    }
    doc.proof = None;
    let value = serde_json::to_value(&doc).map_err(|e| DocumentError::Malformed(e.to_string()))?;
    // vta-sdk's document type, taken from the signer's own signature rather than named: this crate does not
    // depend on trust-tasks-rs directly.
    let mut task =
        serde_json::from_value(value).map_err(|e| DocumentError::Malformed(e.to_string()))?;
    sign_in_place_with(&mut task, key)
        .await
        .map_err(|e| DocumentError::Sign(e.to_string()))?;
    let text = serde_json::to_string(&task).map_err(|e| DocumentError::Sign(e.to_string()))?;
    let doc =
        TrustTaskDoc::from_json(&text).map_err(|e| DocumentError::Malformed(e.to_string()))?;
    Ok(Signed { doc, text })
}

/// A received document whose proof verified as its issuer's.
#[derive(Debug, Clone, PartialEq)]
pub struct Verified {
    pub doc: TrustTaskDoc,
    /// The proven signer: the DID of the proof's verification method, equal to `doc.issuer`.
    pub signer: String,
}

/// Verifies a received document's proof, over the JSON as received, and that it was made by the document's
/// `issuer`.
pub async fn verify(
    received: &str,
    resolver: &TrustTaskVmResolver,
) -> Result<Verified, DocumentError> {
    let value: Value =
        serde_json::from_str(received).map_err(|e| DocumentError::Malformed(e.to_string()))?;
    verify_value(&value, resolver).await
}

/// [`verify`], for a document already parsed from the bytes received.
pub async fn verify_value(
    received: &Value,
    resolver: &TrustTaskVmResolver,
) -> Result<Verified, DocumentError> {
    let doc: TrustTaskDoc = serde_json::from_value(received.clone())
        .map_err(|e| DocumentError::Malformed(e.to_string()))?;
    let signer = verify_trust_task_proof_value(received, resolver)
        .await
        .map_err(|e| DocumentError::Proof {
            reason: e.to_string(),
            cause: e.cause().map(str::to_string),
        })?;
    if doc.issuer.as_deref() != Some(signer.as_str()) {
        return Err(DocumentError::SignerIsNotTheIssuer {
            issuer: doc.issuer,
            signer,
        });
    }
    Ok(Verified { doc, signer })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hcp::uris;
    use serde_json::json;
    use vta_sdk::did_key::generate_did_key;

    fn holder() -> (String, HolderKey) {
        let (did, private_key, _) = generate_did_key().unwrap();
        let key = HolderKey::from_did_key(&did, private_key).unwrap();
        (did, key)
    }

    fn grant_request(issuer: &str) -> TrustTaskDoc {
        unsigned(
            uris::GRANTS_REQUEST,
            json!({ "access": [{
                "type": "https://hcp.example/spec/authorization/context-access",
                "actions": ["read"], "categories": ["preferences"]
            }]}),
            issuer,
            "did:key:z6MkVta",
            Some("urn:uuid:00000000-0000-4000-8000-000000000002"),
            Utc::now(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn a_signed_document_verifies_as_its_issuer_with_an_authentication_proof() {
        let (did, key) = holder();
        let signed = sign(grant_request(&did), &key).await.unwrap();
        let proof = signed.doc.proof.as_ref().unwrap();
        assert_eq!(proof["proofPurpose"], "authentication");
        assert_eq!(proof["verificationMethod"], key.verification_method());
        let v = verify(&signed.text, &TrustTaskVmResolver::did_key_only())
            .await
            .unwrap();
        assert_eq!(v.signer, did);
        assert_eq!(v.doc, signed.doc);
        assert_eq!(
            signed.thread(),
            "urn:uuid:00000000-0000-4000-8000-000000000002"
        );
    }

    #[tokio::test]
    async fn a_tampered_document_does_not_verify() {
        let (did, key) = holder();
        let signed = sign(grant_request(&did), &key).await.unwrap();
        let tampered = signed.text.replace("preferences", "health");
        assert_ne!(tampered, signed.text);
        let err = verify(&tampered, &TrustTaskVmResolver::did_key_only())
            .await
            .unwrap_err();
        assert!(matches!(err, DocumentError::Proof { .. }), "{err:?}");
        // The wire text says nothing of why; the cause is for the log.
        assert!(err.cause().is_some());
    }

    #[tokio::test]
    async fn an_unsigned_document_does_not_verify() {
        let (did, _) = holder();
        let text = serde_json::to_string(&grant_request(&did)).unwrap();
        let err = verify(&text, &TrustTaskVmResolver::did_key_only())
            .await
            .unwrap_err();
        assert!(matches!(err, DocumentError::Proof { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn a_key_signs_only_for_its_own_did() {
        let (_, key) = holder();
        let (other, _) = holder();
        let err = sign(grant_request(&other), &key).await.unwrap_err();
        assert!(
            matches!(err, DocumentError::KeyIsNotTheIssuer { .. }),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn a_proof_by_someone_else_than_the_issuer_is_refused() {
        // One holder signs a document that names another as its issuer, past `sign`'s own guard: the proof is
        // sound, and still refused, because it is not the issuer's.
        let (did, key) = holder();
        let (other, _) = holder();
        let value = serde_json::to_value(grant_request(&other)).unwrap();
        let mut task = serde_json::from_value(value).unwrap();
        sign_in_place_with(&mut task, &key).await.unwrap();
        let text = serde_json::to_string(&task).unwrap();
        let err = verify(&text, &TrustTaskVmResolver::did_key_only())
            .await
            .unwrap_err();
        assert_eq!(
            err,
            DocumentError::SignerIsNotTheIssuer {
                issuer: Some(other),
                signer: did
            }
        );
    }

    #[test]
    fn ids_are_fresh_version_4_urn_uuids() {
        let a = new_id().unwrap();
        let b = new_id().unwrap();
        assert_ne!(a, b);
        let uuid = a.strip_prefix("urn:uuid:").unwrap();
        let parts: Vec<&str> = uuid.split('-').collect();
        assert_eq!(
            parts.iter().map(|p| p.len()).collect::<Vec<_>>(),
            [8, 4, 4, 4, 12]
        );
        assert!(
            uuid.chars()
                .all(|c| c == '-' || c.is_ascii_digit() || ('a'..='f').contains(&c))
        );
        assert!(parts[2].starts_with('4'));
        assert!(matches!(
            parts[3].chars().next(),
            Some('8'..='9' | 'a'..='b')
        ));
    }

    #[test]
    fn a_thread_is_its_thread_id_else_the_documents_own_id() {
        let mut d = grant_request("did:key:z6MkAgent");
        assert_eq!(
            thread_of(&d),
            "urn:uuid:00000000-0000-4000-8000-000000000002"
        );
        d.thread_id = None;
        assert_eq!(thread_of(&d), d.id);
    }
}
