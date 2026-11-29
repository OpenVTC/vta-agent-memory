//! The agent's half of `auth/oob` `deviceEnrol`, against a fake service held to draft #1386's own schemas
//! (`tests/fixtures/auth-oob-draft-1386/`, copied unchanged at `ceda53bca`): every document goes only to the pinned
//! VTA and carries what the request schema requires and nothing it forbids; the fake's answers carry what the
//! response schemas require; the match number is shown once; a foreign VTA enrols no one; the granter is the entry's
//! `delegatedBy`; a missed swap is said in its own words. **Proven against a fake only.**

mod common;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use vta_agent_memory::connect::oob::{
    Ceiling, OTHER_VTA_LINE, OobError, OobStarter, PENDING, REDEEM, REQUEST, Redeemer,
    check_enrolment, open, sign_in_link, swap_in_time,
};
use vta_sdk::trust_task_sign::HolderKey;

const VTA: &str = "did:webvh:QmVta:vta.example.org";
const GRANTER: &str = "did:key:z6MkOwnersAdministratorKey";

fn schema(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/auth-oob-draft-1386")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The schema's top-level rules this test can hold an object to: every `required` member present, and with
/// `additionalProperties: false`, no member the schema does not name.
fn conforms(value: &Value, schema: &Value) -> Result<(), String> {
    let obj = value.as_object().ok_or("not an object")?;
    for req in schema["required"].as_array().into_iter().flatten() {
        let req = req.as_str().unwrap();
        if !obj.contains_key(req) {
            return Err(format!("missing `{req}`"));
        }
    }
    if schema["additionalProperties"] == false {
        let allowed = schema["properties"].as_object().unwrap();
        if let Some(extra) = obj.keys().find(|k| !allowed.contains_key(*k)) {
            return Err(format!("`{extra}` is not allowed"));
        }
    }
    Ok(())
}

/// A fake `auth/oob` service at `VTA` that records every document and answers from a script.
struct FakeOob {
    posted: RefCell<Vec<Value>>,
    redeems: RefCell<VecDeque<Value>>,
    vta_did: String,
}

impl FakeOob {
    fn new(redeems: Vec<Value>) -> Self {
        Self {
            posted: RefCell::new(Vec::new()),
            redeems: RefCell::new(redeems.into()),
            vta_did: VTA.into(),
        }
    }
}

fn pending(state: &str, number: Option<&str>) -> Value {
    let mut details = json!({ "state": state });
    if let Some(n) = number {
        details["matchNumber"] = json!(n);
    }
    json!({ "type": "https://trusttasks.org/spec/trust-task-error/0.5",
            "payload": { "code": PENDING, "message": "not approved yet", "details": details } })
}

fn enrolled(vta: &str, subject: &str) -> Value {
    json!({ "type": format!("{REDEEM}#response"), "payload": {
        "vtaDid": vta,
        "aclEntry": { "subject": subject, "role": "application", "act": { "scope": "listed", "contexts": ["notes"] },
                      "keys": { "scope": "none" }, "capabilities": [], "purposes": { "scope": "listed", "purposes": ["taskExecution"] },
                      "createdBy": vta, "delegatedBy": GRANTER },
        "swapClosesAt": "2026-11-28T12:05:00Z" } })
}

impl OobStarter for FakeOob {
    async fn post(&self, document: String) -> Result<Value, OobError> {
        let doc: Value =
            serde_json::from_str(&document).map_err(|e| OobError::Transport(e.to_string()))?;
        self.posted.borrow_mut().push(doc.clone());
        let kind = doc["type"].as_str().unwrap_or_default();
        if kind == REQUEST {
            Ok(json!({ "type": format!("{REQUEST}#response"),
                       "payload": { "requestId": "rq_7Hq2Kd9Xa1", "claimClosesAt": "2026-11-28T12:02:00Z" } }))
        } else if kind == REDEEM {
            Ok(self
                .redeems
                .borrow_mut()
                .pop_front()
                .unwrap_or_else(|| pending("pending", None)))
        } else {
            Err(OobError::Transport(format!(
                "unexpected {kind} at {}",
                self.vta_did
            )))
        }
    }
}

fn starter_key() -> HolderKey {
    let (did, private) = common::did_key();
    HolderKey::from_did_key(&did, &private).unwrap()
}

fn ceiling() -> Ceiling {
    Ceiling {
        capabilities: vec!["memory.read".into(), "memory.write".into()],
        purposes: vec!["taskExecution".into()],
        max_lifetime_days: Some(90),
    }
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

#[test]
fn the_request_goes_to_the_pinned_vta_only_and_is_what_the_draft_requires() {
    let fake = FakeOob::new(vec![]);
    let key = starter_key();
    let opened = block_on(open(
        &fake,
        &key,
        VTA,
        "Research agent on laptop",
        &ceiling(),
    ))
    .unwrap();
    assert_eq!(opened.request_id, "rq_7Hq2Kd9Xa1");
    let posted = fake.posted.borrow();
    let doc = &posted[0];
    assert_eq!(
        (doc["type"].as_str(), doc["recipient"].as_str()),
        (Some(REQUEST), Some(VTA))
    );
    assert_eq!(doc["issuer"], key.holder_did());
    assert_eq!(
        doc["proof"]["proofPurpose"], "authentication",
        "as the draft's example signs it"
    );
    let request_schema = schema("request-0.3.payload.schema.json");
    conforms(&doc["payload"], &request_schema).unwrap();
    // The deviceEnrol branch requires `client` and `requestedScope`.
    for m in ["client", "requestedScope"] {
        assert!(doc["payload"].get(m).is_some(), "{m}");
    }
    assert_eq!(
        doc["payload"]["client"]["consumerKind"],
        json!({ "kind": "service", "serviceKind": "aiAgent" })
    );
    assert_eq!(
        doc["payload"]["requestedScope"]["keys"],
        json!({ "scope": "none" }),
        "never `all`"
    );
    // The fake's answer is the response the schema defines.
    conforms(
        &json!({ "requestId": "rq_7Hq2Kd9Xa1", "claimClosesAt": "2026-11-28T12:02:00Z" }),
        &request_schema["$defs"]["Response"],
    )
    .unwrap();
    // Control: the helper does refuse a payload the draft forbids.
    assert!(
        conforms(
            &json!({ "purpose": "deviceEnrol", "mode": "scan", "extra": 1 }),
            &request_schema
        )
        .is_err()
    );
}

#[test]
fn the_link_is_the_drafts_sign_in_trigger_link() {
    let opened = vta_agent_memory::connect::oob::Opened {
        request_id: "rq_7Hq2Kd9Xa1".into(),
        claim_closes_at: DateTime::parse_from_rfc3339("2026-11-28T12:02:00Z")
            .unwrap()
            .with_timezone(&Utc),
    };
    assert_eq!(
        sign_in_link(VTA, &opened),
        format!(
            "https://link.trustoverip.org/t#_from={VTA}&_id=rq_7Hq2Kd9Xa1&_exp={}&_type=/vti/flow/sign-in/0.1",
            opened.claim_closes_at.timestamp()
        )
    );
}

#[test]
fn the_number_is_shown_once_and_the_enrolment_names_its_granter() {
    let key = starter_key();
    let fake = FakeOob::new(vec![
        pending("pending", None),
        pending("claimed", Some("47")),
        pending("claimed", Some("47")),
        enrolled(VTA, key.holder_did()),
    ]);
    let shown = RefCell::new(Vec::new());
    let now = Utc::now();
    let redeemer = Redeemer {
        starter: &fake,
        key: &key,
        pinned_vta: VTA,
        request_id: "rq_7Hq2Kd9Xa1",
    };
    let e = block_on(redeemer.wait_enrolled(
        || now,
        now + Duration::minutes(5),
        |n| shown.borrow_mut().push(n.to_string()),
        || async {},
    ))
    .unwrap();
    assert_eq!(
        *shown.borrow(),
        vec!["47".to_string()],
        "shown once, though given twice"
    );
    assert_eq!(
        e.granter.as_deref(),
        Some(GRANTER),
        "delegatedBy, not createdBy (the VTA wrote the entry)"
    );
    // Every redeem was signed by K_t, for the pinned VTA, and carries only what the redeem schema allows.
    let redeem_schema = schema("redeem-0.3.payload.schema.json");
    for doc in fake.posted.borrow().iter().filter(|d| d["type"] == REDEEM) {
        assert_eq!(
            (doc["recipient"].as_str(), doc["issuer"].as_str()),
            (Some(VTA), Some(key.holder_did()))
        );
        conforms(&doc["payload"], &redeem_schema).unwrap();
    }
    // The fake's enrolment is the response the schema defines.
    conforms(
        &enrolled(VTA, key.holder_did())["payload"],
        &redeem_schema["$defs"]["Response"],
    )
    .unwrap();
}

#[test]
fn an_enrolment_at_another_vta_or_for_another_key_enrols_no_one() {
    let key = starter_key();
    let foreign = enrolled("did:webvh:QmOther:other.example.org", key.holder_did());
    assert_eq!(
        check_enrolment(&foreign["payload"], VTA, key.holder_did()).unwrap_err(),
        OTHER_VTA_LINE
    );
    let not_mine = enrolled(VTA, "did:key:z6MkSomeOtherKey");
    assert!(
        check_enrolment(&not_mine["payload"], VTA, key.holder_did())
            .unwrap_err()
            .contains("not for this agent's key")
    );
    // Control: the pinned VTA's entry for K_t is taken.
    assert!(
        check_enrolment(
            &enrolled(VTA, key.holder_did())["payload"],
            VTA,
            key.holder_did()
        )
        .is_ok()
    );
}

#[test]
fn a_refusal_ends_the_wait_in_the_vtas_words_and_time_runs_out_in_its_own() {
    let key = starter_key();
    let refused = json!({ "type": "https://trusttasks.org/spec/trust-task-error/0.5",
                          "payload": { "code": "auth/oob/redeem:declined", "message": "the owner declined" } });
    let fake = FakeOob::new(vec![refused]);
    let now = Utc::now();
    let redeemer = Redeemer {
        starter: &fake,
        key: &key,
        pinned_vta: VTA,
        request_id: "rq_1",
    };
    let err =
        block_on(redeemer.wait_enrolled(|| now, now + Duration::minutes(5), |_| {}, || async {}))
            .unwrap_err();
    assert!(err.contains("auth/oob/redeem:declined"), "{err}");
    let late = FakeOob::new(vec![]);
    let redeemer = Redeemer {
        starter: &late,
        key: &key,
        pinned_vta: VTA,
        request_id: "rq_1",
    };
    let err =
        block_on(redeemer.wait_enrolled(|| now, now - Duration::seconds(1), |_| {}, || async {}))
            .unwrap_err();
    assert!(err.contains("not approved in time"), "{err}");
}

#[test]
fn a_swap_after_the_vtas_deadline_is_said_in_its_own_words() {
    let key = starter_key();
    let e = check_enrolment(
        &enrolled(VTA, key.holder_did())["payload"],
        VTA,
        key.holder_did(),
    )
    .unwrap();
    assert!(
        swap_in_time(&e, e.swap_closes_at).is_ok(),
        "at the deadline is in time"
    );
    let err = swap_in_time(&e, e.swap_closes_at + Duration::seconds(1)).unwrap_err();
    assert!(err.contains("removed the entry"), "{err}");
}
