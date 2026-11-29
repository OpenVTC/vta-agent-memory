//! The owner's VDC grant to this agent, and the agent's acceptance of it (plan §3.4; track 4, P3).
//!
//! The grant is a DTG Verifiable Delegation Credential the owner's persona issues to the agent's lasting key `K_a`:
//! a record of whose agent this is, carrying no authority (the ACL entry is the authority, §3.3). The agent checks it
//! and answers with an acceptance of its own, whose `accepts` is the grant's digest. The rules, their names and their
//! order are keyring-wallet's `connected-agents/vdc.ts` (`vdcShapeProblem`, `verifyVdcPair`), so both sides refuse
//! the same credentials for the same reasons, and the shared vectors (`vdc.json`, copied unchanged into
//! `tests/fixtures/agent-connect/`) hold both.
//!
//! A grant reaches this check only through the inbox, so only from `chatDid`. The persona that issued it must be the
//! one the introduction named (`ownerPersonaDid`); its DID is usually a `did:webvh`, so the caller passes a resolver
//! that can resolve it. **How the grant reaches the agent** (plan §11 Q7(b)) is the chat's; this builds the handler,
//! not the route.
//!
//! **Its caller, once the route exists:** `connect::owner::Owner::handle`, when the inbox takes a
//! `keyring/agent/vdc-grant` from `chatDid`, calls [`accept_grant`] and sends the acceptance back to `chatDid`.
//! Until then the inbox keeps `vdc-grant` lines and nothing checks them. Wiring it has one decision with it: the
//! persona's `did:webvh` resolves from the persona's own host, a network call to something other than the pinned VTA
//! and its mediator, so where that resolution happens (through the VTA, for example) is written down with the route.

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use vta_sdk::trust_task_proof::{TrustTaskVmResolver, verify_trust_task_proof_value};
use vta_sdk::trust_task_sign::{HolderKey, sign_object_for_assertion};

pub const W3C_VC_V2_CONTEXT: &str = "https://www.w3.org/ns/credentials/v2";
/// Compared as an exact string.
pub const DTG_CONTEXT_V1: &str = "https://registry.trustoverip.org/dtg/context/v1";
pub const VDC_TYPE: [&str; 3] = [
    "VerifiableCredential",
    "DTGCredential",
    "DelegationCredential",
];
/// A VDC lives at most this long.
pub const MAX_VALIDITY: Duration = Duration::days(7);

/// Why a credential is not the grant or acceptance §3.4 builds: `vdc.ts`'s `VdcProblem`, one for one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VdcProblem {
    NotAnObject,
    Context,
    Type,
    IssuerScope,
    ValidFrom,
    ValidUntil,
    Subject,
    Scope,
    GrantCarriesAccepts,
    AcceptanceCarriesScope,
    Accepts,
    WrongIssuer,
    WrongSubject,
    ValidUntilDiffers,
    TooLong,
    AcceptsOtherGrant,
    GrantProof,
    AcceptanceProof,
}

impl VdcProblem {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotAnObject => "not-an-object",
            Self::Context => "context",
            Self::Type => "type",
            Self::IssuerScope => "issuer-scope",
            Self::ValidFrom => "valid-from",
            Self::ValidUntil => "valid-until",
            Self::Subject => "subject",
            Self::Scope => "scope",
            Self::GrantCarriesAccepts => "grant-carries-accepts",
            Self::AcceptanceCarriesScope => "acceptance-carries-scope",
            Self::Accepts => "accepts",
            Self::WrongIssuer => "wrong-issuer",
            Self::WrongSubject => "wrong-subject",
            Self::ValidUntilDiffers => "valid-until-differs",
            Self::TooLong => "too-long",
            Self::AcceptsOtherGrant => "accepts-other-grant",
            Self::GrantProof => "grant-proof",
            Self::AcceptanceProof => "acceptance-proof",
        }
    }
}

/// Which credential of the pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Grant,
    Acceptance,
}

fn date(v: &Value) -> Option<DateTime<Utc>> {
    v.as_str()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
}

/// The shape rules, without proofs: `vdcShapeProblem`.
pub fn shape_problem(vc: &Value, role: Role) -> Option<VdcProblem> {
    let Some(obj) = vc.as_object() else {
        return Some(VdcProblem::NotAnObject);
    };
    let context_ok = obj
        .get("@context")
        .and_then(Value::as_array)
        .is_some_and(|c| c.len() == 2 && c[0] == W3C_VC_V2_CONTEXT && c[1] == DTG_CONTEXT_V1);
    if !context_ok {
        return Some(VdcProblem::Context);
    }
    let type_ok = obj.get("type").and_then(Value::as_array).is_some_and(|t| {
        t.len() == VDC_TYPE.len() && VDC_TYPE.iter().all(|want| t.iter().any(|v| v == want))
    });
    if !type_ok {
        return Some(VdcProblem::Type);
    }
    if obj.get("issuerScope").and_then(Value::as_str) != Some("directed") {
        return Some(VdcProblem::IssuerScope);
    }
    let Some(from) = obj.get("validFrom").and_then(date) else {
        return Some(VdcProblem::ValidFrom);
    };
    match obj.get("validUntil").and_then(date) {
        Some(until) if until > from => {}
        _ => return Some(VdcProblem::ValidUntil),
    }
    let subject = obj.get("credentialSubject");
    if subject
        .and_then(|s| s.get("id"))
        .and_then(Value::as_str)
        .is_none()
        || obj.get("issuer").and_then(Value::as_str).is_none()
    {
        return Some(VdcProblem::Subject);
    }
    let Some(delegation) = subject
        .and_then(|s| s.get("delegation"))
        .and_then(Value::as_object)
    else {
        return Some(match role {
            Role::Grant => VdcProblem::Scope,
            Role::Acceptance => VdcProblem::Accepts,
        });
    };
    match role {
        Role::Grant => {
            if delegation.contains_key("accepts") {
                return Some(VdcProblem::GrantCarriesAccepts);
            }
            let scope_ok = delegation
                .get("scope")
                .and_then(Value::as_array)
                .is_some_and(|s| {
                    !s.is_empty() && s.iter().all(|e| e.as_str().is_some_and(|e| !e.is_empty()))
                });
            (!scope_ok).then_some(VdcProblem::Scope)
        }
        Role::Acceptance => {
            if delegation.contains_key("scope") {
                return Some(VdcProblem::AcceptanceCarriesScope);
            }
            let accepts_ok = delegation
                .get("accepts")
                .and_then(Value::as_str)
                .is_some_and(|a| !a.is_empty());
            (!accepts_ok).then_some(VdcProblem::Accepts)
        }
    }
}

/// A credential's digest: the JCS form of it without its `proof`, SHA-256, as a sha2-256 multihash (`0x12 0x20`),
/// base58btc multibase. The four steps of keyring-wallet's `taskDigestMultibase`.
pub fn digest_multibase(credential: &Value) -> anyhow::Result<String> {
    let mut claims = credential.clone();
    if let Some(obj) = claims.as_object_mut() {
        obj.remove("proof");
    }
    let canonical = serde_json_canonicalizer::to_vec(&claims)?;
    let mut multihash = vec![0x12, 0x20];
    multihash.extend_from_slice(&Sha256::digest(&canonical));
    Ok(multibase::encode(multibase::Base::Base58Btc, multihash))
}

/// Whether two digests name the same bytes, in whichever multibase base each is written: compared decoded, as the
/// specification requires.
pub fn same_digest(a: &str, b: &str) -> bool {
    matches!((multibase::decode(a), multibase::decode(b)), (Ok((_, x)), Ok((_, y))) if x == y)
}

/// Check the owner's grant to this agent: its shape, that the owner's persona issued it to `agent_did`, that it lives
/// at most 7 days, and that its proof verifies as its issuer. Expiry is not judged here: a lapsed grant still checks,
/// and is re-issued by Keyring.
///
/// **The order is deliberate:** shape, issuer, subject, validity, then the proof, as keyring-wallet's `verifyVdcPair`
/// does, so both sides give the same reason for the same credential (`vdc.json`'s two-defect case pins it). It is safe
/// because every check before the proof only refuses: `Ok` is reached only after the proof verifies as the issuer. A
/// change that returns `Ok` early, or keeps a value read before the proof, breaks that.
/// Whether every proof on `doc` names a `verificationMethod` of `signer` itself: the DID before its `#` is `signer`,
/// exactly. Checked before a proof is verified, so verifying never resolves a DID other than the one the credential
/// must be signed by; a document with no proof answers no.
pub fn signed_by(doc: &Value, signer: &str) -> bool {
    let names_signer = |proof: &Value| {
        proof
            .get("verificationMethod")
            .and_then(Value::as_str)
            .is_some_and(|vm| vm.split_once('#').map_or(vm, |(did, _)| did) == signer)
    };
    match doc.get("proof") {
        Some(Value::Array(proofs)) => !proofs.is_empty() && proofs.iter().all(names_signer),
        Some(proof @ Value::Object(_)) => names_signer(proof),
        _ => false,
    }
}

pub async fn check_grant(
    grant: &Value,
    owner_persona_did: &str,
    agent_did: &str,
    resolver: &TrustTaskVmResolver,
) -> Result<(), VdcProblem> {
    if let Some(problem) = shape_problem(grant, Role::Grant) {
        return Err(problem);
    }
    if grant["issuer"] != owner_persona_did {
        return Err(VdcProblem::WrongIssuer);
    }
    if grant["credentialSubject"]["id"] != agent_did {
        return Err(VdcProblem::WrongSubject);
    }
    let (from, until) = (
        date(&grant["validFrom"]).ok_or(VdcProblem::ValidFrom)?,
        date(&grant["validUntil"]).ok_or(VdcProblem::ValidUntil)?,
    );
    if until - from > MAX_VALIDITY {
        return Err(VdcProblem::TooLong);
    }
    // The grant's signer must be the persona before it is checked: the proof is verified only against the persona's
    // own DID, and a proof naming any other method is refused unread.
    if !signed_by(grant, owner_persona_did) {
        return Err(VdcProblem::GrantProof);
    }
    match verify_trust_task_proof_value(grant, resolver).await {
        Ok(signer) if signer == owner_persona_did => Ok(()),
        _ => Err(VdcProblem::GrantProof),
    }
}

/// The acceptance of `grant`, unsigned: issued by the agent to the persona, `directed`, from `now` to the grant's
/// `validUntil`, with `accepts` = the grant's digest and no `scope` (`buildVdcAcceptance`).
pub fn build_acceptance(grant: &Value, now: DateTime<Utc>) -> anyhow::Result<Value> {
    Ok(json!({
        "@context": [W3C_VC_V2_CONTEXT, DTG_CONTEXT_V1],
        "type": VDC_TYPE,
        "issuer": grant["credentialSubject"]["id"],
        "issuerScope": "directed",
        "validFrom": now.to_rfc3339_opts(SecondsFormat::Secs, true),
        "validUntil": grant["validUntil"],
        "credentialSubject": {
            "id": grant["issuer"],
            "delegation": { "accepts": digest_multibase(grant)? },
        },
    }))
}

/// Check the grant and, when it passes, return the acceptance signed as `key`'s holder (`K_a`, for
/// `assertionMethod`), for the caller to send to `chatDid` only, as a `keyring/agent/vdc-acceptance/1.0`.
pub async fn accept_grant(
    grant: &Value,
    owner_persona_did: &str,
    key: &HolderKey,
    resolver: &TrustTaskVmResolver,
    now: DateTime<Utc>,
) -> anyhow::Result<Result<Value, VdcProblem>> {
    if let Err(problem) = check_grant(grant, owner_persona_did, key.holder_did(), resolver).await {
        return Ok(Err(problem));
    }
    let mut acceptance = build_acceptance(grant, now)?;
    sign_object_for_assertion(&mut acceptance, key)
        .await
        .map_err(|e| anyhow::anyhow!("signing the acceptance: {e}"))?;
    Ok(Ok(acceptance))
}

/// Check an acceptance against its grant, as Keyring does (`verifyVdcPair`'s acceptance half): its shape, that the
/// agent issued it to the persona, that it runs to the grant's `validUntil`, that `accepts` is the grant's digest,
/// and that its proof verifies as the agent. For this crate's own tests and a receiver of someone else's acceptance.
pub async fn check_acceptance(
    acceptance: &Value,
    grant: &Value,
    owner_persona_did: &str,
    agent_did: &str,
    resolver: &TrustTaskVmResolver,
) -> anyhow::Result<Result<(), VdcProblem>> {
    if let Some(problem) = shape_problem(acceptance, Role::Acceptance) {
        return Ok(Err(problem));
    }
    if acceptance["issuer"] != agent_did {
        return Ok(Err(VdcProblem::WrongIssuer));
    }
    if acceptance["credentialSubject"]["id"] != owner_persona_did {
        return Ok(Err(VdcProblem::WrongSubject));
    }
    if date(&acceptance["validUntil"]) != date(&grant["validUntil"]) {
        return Ok(Err(VdcProblem::ValidUntilDiffers));
    }
    let accepts = acceptance["credentialSubject"]["delegation"]["accepts"]
        .as_str()
        .unwrap_or_default();
    if !same_digest(accepts, &digest_multibase(grant)?) {
        return Ok(Err(VdcProblem::AcceptsOtherGrant));
    }
    if !signed_by(acceptance, agent_did) {
        return Ok(Err(VdcProblem::AcceptanceProof));
    }
    Ok(
        match verify_trust_task_proof_value(acceptance, resolver).await {
            Ok(signer) if signer == agent_did => Ok(()),
            _ => Err(VdcProblem::AcceptanceProof),
        },
    )
}
