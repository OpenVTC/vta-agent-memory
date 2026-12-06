//! Keyring's introduction to a paired agent: accepted only from the agent's entry's granter and only for its pinned
//! VTA, with the envelope rules every control message has. Every case of the shared vector file
//! (`tests/fixtures/agent-connect/introduction.json`, copied unchanged from keyring-wallet) is held to its `expect`.

use std::path::Path;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use vta_agent_memory::connect::introduction::{Receiver, check, granter_of};

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/agent-connect/introduction.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn time(v: &Value) -> Option<DateTime<Utc>> {
    v.as_str()
        .map(|s| DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc))
}

/// The case's receiver, with `granter` overridden when a control asks for it.
async fn run(case: &Value, granter: Option<&str>) -> Result<(), String> {
    let r = &case["receiver"];
    let seen: Vec<String> = r["seenIds"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let is_seen = |id: &str| seen.iter().any(|s| s == id);
    let receiver = Receiver {
        did: r["did"].as_str().unwrap(),
        granter: granter.unwrap_or_else(|| r["granter"].as_str().unwrap()),
        vta_did: r["vtaDid"].as_str().unwrap(),
        now: time(&r["now"]).unwrap(),
        seen: &is_seen,
        last_introduction: time(&r["lastIntroduction"]),
    };
    check(&case["document"], &receiver)
        .await
        .map(|_| ())
        .map_err(|e| e.code().to_string())
}

#[tokio::test]
async fn every_valid_introduction_is_accepted_and_names_what_it_introduces() {
    let v = vectors();
    let valid = v["valid"].as_array().unwrap();
    assert_eq!(valid.len(), 4);
    for case in valid {
        assert_eq!(run(case, None).await, Ok(()), "{}", case["name"]);
    }
}

#[tokio::test]
async fn every_refusal_is_refused_for_its_stated_reason() {
    let v = vectors();
    let refuse = v["refuse"].as_array().unwrap();
    assert_eq!(refuse.len(), 11);
    for case in refuse {
        let want = case["reason"].as_str().unwrap();
        assert_eq!(
            run(case, None).await,
            Err(want.to_string()),
            "{}",
            case["name"]
        );
    }
}

#[tokio::test]
async fn control_the_circular_case_is_refused_by_the_granter_rule_alone() {
    // Signed by the chat identity it introduces: with that identity taken as the granter, the same document passes,
    // so what refused it is the issuer rule and nothing else.
    let v = vectors();
    let case = v["refuse"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"].as_str().unwrap().contains("circular"))
        .unwrap()
        .clone();
    let chat = v["dids"]["chatDid"].as_str().unwrap();
    assert_eq!(run(&case, Some(chat)).await, Ok(()));
}

#[test]
fn the_granter_is_delegated_by_else_created_by_from_a_fake_whoami() {
    let both = json!({ "did": "did:key:zAgent", "createdBy": "did:key:zVta", "delegatedBy": "did:key:zOwnerAdmin" });
    assert_eq!(granter_of(&both).as_deref(), Some("did:key:zOwnerAdmin"));
    let created = json!({ "did": "did:key:zAgent", "createdBy": "did:key:zOwnerAdmin" });
    assert_eq!(granter_of(&created).as_deref(), Some("did:key:zOwnerAdmin"));
    // Control: what auth/whoami/0.1 answers today carries neither, so there is no granter to accept anything from.
    let today = json!({ "session": { "subject": "did:key:zAgent" }, "roles": ["application"], "scopes": ["ctx:a"] });
    assert_eq!(granter_of(&today), None);
    assert_eq!(granter_of(&json!({ "delegatedBy": "" })), None);
}
