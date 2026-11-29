//! The owner's VDC grant and the agent's acceptance, held to the shared vectors (`tests/fixtures/agent-connect/
//! vdc.json`, copied unchanged from keyring-wallet, generated independently of both sides): the grant checks, its
//! digest is the generator's, the generator's acceptance checks, every refusal is refused for `vdc.ts`'s own reason,
//! and the acceptance this crate signs is the one Keyring's rules accept.

mod common;

use std::path::Path;

use chrono::{DateTime, Utc};
use serde_json::Value;
use vta_agent_memory::connect::vdc::{
    VdcProblem, accept_grant, check_acceptance, check_grant, digest_multibase, same_digest,
};
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vta_sdk::trust_task_sign::HolderKey;

/// The generator's pinned seed for `agentDid` (SHA-256 of "keyring agent-connect vectors 1: agentDid").
const AGENT_SEED_HEX: &str = "2e300a2408279dc78cb144e112d487702331be147d7967296288bb49ecd02491";

fn v() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/agent-connect/vdc.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn resolver() -> TrustTaskVmResolver {
    TrustTaskVmResolver::did_key_only()
}

fn agent_key(v: &Value) -> HolderKey {
    let seed: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&AGENT_SEED_HEX[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let private = multibase::encode(multibase::Base::Base58Btc, &seed);
    let key = HolderKey::from_did_key(v["agentDid"].as_str().unwrap(), &private).unwrap();
    assert_eq!(key.holder_did(), v["agentDid"].as_str().unwrap());
    key
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap()
}

#[tokio::test]
async fn the_grant_checks_and_its_digest_is_the_generators() {
    let v = v();
    check_grant(
        &v["grant"],
        s(&v, "ownerPersonaDid"),
        s(&v, "agentDid"),
        &resolver(),
    )
    .await
    .unwrap();
    // Two implementations, one digest: this crate's JCS and hash agree with the independent generator's.
    assert_eq!(digest_multibase(&v["grant"]).unwrap(), s(&v, "grantDigest"));
}

#[tokio::test]
async fn the_generators_acceptance_checks_against_the_grant() {
    let v = v();
    let got = check_acceptance(
        &v["acceptance"],
        &v["grant"],
        s(&v, "ownerPersonaDid"),
        s(&v, "agentDid"),
        &resolver(),
    )
    .await
    .unwrap();
    assert_eq!(got, Ok(()));
}

#[tokio::test]
async fn every_refusal_is_refused_for_vdc_ts_reason() {
    let v = v();
    let refuse = v["refuse"].as_array().unwrap();
    assert_eq!(refuse.len(), 7);
    for case in refuse {
        let got = match s(case, "role") {
            "grant" => check_grant(
                &case["credential"],
                s(&v, "ownerPersonaDid"),
                s(&v, "agentDid"),
                &resolver(),
            )
            .await
            .err(),
            _ => check_acceptance(
                &case["credential"],
                &v["grant"],
                s(&v, "ownerPersonaDid"),
                s(&v, "agentDid"),
                &resolver(),
            )
            .await
            .unwrap()
            .err(),
        };
        assert_eq!(
            got.map(|p| p.code()),
            Some(s(case, "reason")),
            "{}",
            case["name"]
        );
    }
}

#[tokio::test]
async fn the_acceptance_this_crate_signs_is_accepted_by_keyrings_rules() {
    let v = v();
    let now = DateTime::parse_from_rfc3339("2026-11-20T11:01:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let acceptance = accept_grant(
        &v["grant"],
        s(&v, "ownerPersonaDid"),
        &agent_key(&v),
        &resolver(),
        now,
    )
    .await
    .unwrap()
    .unwrap();
    assert!(same_digest(
        acceptance["credentialSubject"]["delegation"]["accepts"]
            .as_str()
            .unwrap(),
        s(&v, "grantDigest")
    ));
    assert_eq!(acceptance["validUntil"], v["grant"]["validUntil"]);
    assert!(
        acceptance["credentialSubject"]["delegation"]
            .get("scope")
            .is_none()
    );
    let checked = check_acceptance(
        &acceptance,
        &v["grant"],
        s(&v, "ownerPersonaDid"),
        s(&v, "agentDid"),
        &resolver(),
    )
    .await
    .unwrap();
    assert_eq!(checked, Ok(()));
    // The claims are the generator's own acceptance's, all but the proof (whose `created` is the signer's clock).
    let strip = |mut a: Value| {
        a.as_object_mut().unwrap().remove("proof");
        a
    };
    assert_eq!(strip(acceptance), strip(v["acceptance"].clone()));
}

#[tokio::test]
async fn control_a_key_the_grant_was_not_issued_to_accepts_nothing() {
    let v = v();
    let (did, private) = common::did_key();
    let stranger = HolderKey::from_did_key(&did, &private).unwrap();
    let got = accept_grant(
        &v["grant"],
        s(&v, "ownerPersonaDid"),
        &stranger,
        &resolver(),
        Utc::now(),
    )
    .await
    .unwrap();
    assert_eq!(got, Err(VdcProblem::WrongSubject));
    // And another persona than the introduced one is refused as the issuer.
    let got = check_grant(
        &v["grant"],
        "did:key:z6MkSomeoneElse",
        s(&v, "agentDid"),
        &resolver(),
    )
    .await;
    assert_eq!(got, Err(VdcProblem::WrongIssuer));
}

#[test]
fn digests_are_compared_as_bytes_not_strings() {
    let v = v();
    let z = s(&v, "grantDigest");
    // The same 34 bytes in base64url (multibase prefix `u`) name the same digest.
    let (_, bytes) = multibase::decode(z).unwrap();
    let u = multibase::encode(multibase::Base::Base64Url, &bytes);
    assert!(same_digest(z, &u));
    assert!(!same_digest(
        z,
        &digest_multibase(&v["acceptance"]).unwrap()
    ));
}
