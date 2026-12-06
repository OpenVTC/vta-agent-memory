//! The signed chat and control documents in `tests/fixtures/agent-connect/control-messages.json` (see the README beside
//! it) verify under `vta-sdk`'s own Trust Task proof verifier: every valid one is signed by its `issuer`, and the
//! altered one alone fails its proof. The vectors were made by a generator independent of Keyring and of this crate,
//! following Keyring's proof construction; this is the second party that checks that construction against an
//! implementation that is not ours.

use std::path::Path;

use vta_sdk::trust_task_proof::{TrustTaskVmResolver, verify_trust_task_proof_value};

fn vectors() -> serde_json::Value {
    let raw = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/agent-connect/control-messages.json"),
    )
    .expect("fixture");
    serde_json::from_str(&raw).expect("json")
}

#[tokio::test]
async fn every_valid_document_verifies_as_signed_by_its_issuer() {
    let v = vectors();
    let resolver = TrustTaskVmResolver::did_key_only();
    let valid = v["valid"].as_array().expect("valid");
    assert_eq!(valid.len(), 10);
    for case in valid {
        let doc = &case["document"];
        let signer = verify_trust_task_proof_value(doc, &resolver)
            .await
            .unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
        let issuer = doc["issuer"].as_str().unwrap();
        assert!(
            signer.starts_with(issuer),
            "{}: signed by {signer}, issuer {issuer}",
            case["name"]
        );
    }
}

#[tokio::test]
async fn among_the_refusals_only_the_altered_body_fails_its_proof() {
    let v = vectors();
    let resolver = TrustTaskVmResolver::did_key_only();
    let mut failed = Vec::new();
    for case in v["refuse"].as_array().expect("refuse") {
        if verify_trust_task_proof_value(&case["document"], &resolver)
            .await
            .is_err()
        {
            failed.push(case["reason"].as_str().unwrap().to_string());
        }
    }
    // The other five are validly signed: they are refused by freshness, id, recipient or order, never by the proof.
    assert_eq!(failed, vec!["proof"]);
}
