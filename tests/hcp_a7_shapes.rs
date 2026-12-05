//! The drift test for A7, hcp/directives/set 0.1 (VTI #2956, merged at 5175314c), and the directives it puts in every
//! hcp/entries/query answer.
//!
//! The agent never sends directives/set: Keyring does, as the governance client. What the agent meets is its result,
//! in the `directives` of each query answer. So this holds three things to VTI's vendored bundles
//! (`tests/fixtures/hcp/bundles/`, SOURCE.json names the commit and sha256):
//! - the Directive def is the same in directives/set, entries/query and the registry's grants/read-own;
//! - the fake VTA (`tests/support/vta_a9.rs`) sets a directive as VTI does (`setBy` `"context-subject"`, a minted
//!   `urn:uuid:`, `createdAt` in seconds), and Keyring's "Answers on" body is a valid request;
//! - each query answer carries only the directives that apply to the client (VTI vta-hcp `directives::for_client`):
//!   by operator (a DNS domain matching the operator's host and subdomains, anything else exactly) and by the
//!   categories disclosed in that answer, oldest first by (`createdAt`, `directiveId`), and it validates and
//!   round-trips through `hcp::wire`.

#![cfg(feature = "hcp")]

#[path = "support/vta_a9.rs"]
mod vta_a9;

#[path = "support/hcp_v1.rs"]
mod hcp_v1;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Value, json};
use vta_agent_memory::connect::hcp::answers::ANSWERS_OTHERS_ACTION;
use vta_agent_memory::hcp::query::{QueryInput, QueryOutcome};
use vta_agent_memory::hcp::uris;
use vta_agent_memory::hcp::wire::{Directive, EntriesQueryResponse, TrustTaskDoc};

use hcp_v1::{Setup, granted, setup};
use vta_a9::{PURPOSE, operator_matches};

/// The VTI commit the directives/set bundle was vendored from (#2956's merge). Moving it means re-vendoring the
/// bundle and its SOURCE.json entry.
const A7_BUNDLE_COMMIT: &str = "5175314c031bea9e2a9e5de2ac16e3ec6d9851b7";

fn bundles() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hcp/bundles")
}

fn bundle(path: &str) -> Value {
    serde_json::from_str(&fs::read_to_string(bundles().join(path)).expect("the bundle"))
        .expect("bundle JSON")
}

fn set_bundle() -> Value {
    bundle("hcp/directives/set/0.1.bundle.json")
}

fn errors(schema: &Value, instance: &Value) -> Vec<String> {
    let validator = jsonschema::options()
        .should_validate_formats(true)
        .build(schema)
        .expect("a schema that compiles");
    validator
        .iter_errors(instance)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect()
}

fn valid(schema: &Value, instance: &Value) {
    let errs = errors(schema, instance);
    assert!(errs.is_empty(), "{errs:#?}\n{instance:#}");
}

/// Keyring's "Answers on" body (`hcpAnswersPayload({ operatorId, on })`): no categories.
fn keyring_answers(operator_id: &str, on: bool) -> Value {
    json!({
        "action": ANSWERS_OTHERS_ACTION,
        "effect": if on { "permit" } else { "deny" },
        "text": "You may answer other people in rooms you've been added to.",
        "operators": [operator_id],
    })
}

fn share(text: &str, categories: Option<&[&str]>, operators: Option<&[&str]>) -> Value {
    let mut d = json!({ "action": "share", "effect": "deny", "text": text });
    if let Some(c) = categories {
        d["categories"] = json!(c);
    }
    if let Some(o) = operators {
        d["operators"] = json!(o);
    }
    d
}

fn input(categories: Option<&[&str]>) -> QueryInput {
    QueryInput {
        query: "seat".into(),
        purpose: PURPOSE.into(),
        categories: categories.map(|c| c.iter().map(|s| s.to_string()).collect()),
        ..QueryInput::default()
    }
}

/// Queries under `grant_id` and checks the answer the fake sent (§3.6c): it validates against entries/query's
/// responseSchema with `directives` an array, each directive round-trips through `wire::Directive` with `setBy`
/// `"context-subject"`, and the list is oldest first. Returns the texts of the directives the agent received.
async fn query_texts(s: &Setup, grant_id: &str, categories: Option<&[&str]>) -> Vec<String> {
    let before = s.vta.received().len();
    let outcome = s.agent.query(grant_id, &input(categories)).await.unwrap();
    let QueryOutcome::Entries(found) = outcome else {
        panic!("expected entries, got {outcome:?}");
    };
    let answers: Vec<TrustTaskDoc> = s.vta.received()[before..]
        .iter()
        .filter(|x| x.reply_type == uris::ENTRIES_QUERY_RESPONSE)
        .map(|x| serde_json::from_str(&x.reply_text).unwrap())
        .collect();
    assert_eq!(answers.len(), 1);
    let payload = &answers[0].payload;
    valid(
        &bundle("hcp/entries/query/0.1.bundle.json")["responseSchema"],
        payload,
    );
    let list = payload["directives"]
        .as_array()
        .expect("an array for a Context Client");
    let mut keys = Vec::new();
    for d in list {
        let typed: Directive = serde_json::from_value(d.clone()).unwrap();
        assert_eq!(&serde_json::to_value(&typed).unwrap(), d, "round-trips");
        assert_eq!(typed.set_by, "context-subject");
        keys.push((typed.created_at.clone(), typed.directive_id.clone()));
    }
    assert!(keys.is_sorted(), "oldest first: {keys:?}");
    let typed: EntriesQueryResponse = serde_json::from_value(payload.clone()).unwrap();
    assert_eq!(typed.directives.unwrap_or_default(), found.directives);
    found.directives.into_iter().map(|d| d.text).collect()
}

#[test]
fn the_a7_bundle_is_pinned_at_the_merge_of_2956() {
    let source: Value =
        serde_json::from_str(&fs::read_to_string(bundles().join("SOURCE.json")).unwrap()).unwrap();
    let a7 = source["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| {
            s["files"]
                .get("hcp/directives/set/0.1.bundle.json")
                .is_some()
        })
        .expect("the directives/set source");
    assert_eq!(a7["commit"], A7_BUNDLE_COMMIT);
    assert_eq!(
        a7["repository"],
        "https://github.com/OpenVTC/verifiable-trust-infrastructure"
    );
    // The sha256 is checked against SOURCE.json by tests/hcp_golden.rs.
    assert_eq!(set_bundle()["typeUri"], uris::DIRECTIVES_SET);
}

/// The Directive def, and the defs it refers to, are one and the same in every bundle that carries it: a change
/// upstream in one of them is drift between V1, A7 and V0's query.
#[test]
fn the_directive_def_is_the_same_in_every_bundle() {
    let set = set_bundle();
    let query = bundle("hcp/entries/query/0.1.bundle.json");
    let read_own = bundle("hcp/grants/read-own/0.1.bundle.json");
    for def in ["Directive", "Category", "Instant", "Urn"] {
        let reference = &set["responseSchema"]["$defs"][def];
        assert!(reference.is_object(), "directives/set has no {def}");
        for (name, other) in [
            ("directives/set schema", &set["schema"]["$defs"][def]),
            ("entries/query schema", &query["schema"]["$defs"][def]),
            (
                "entries/query responseSchema",
                &query["responseSchema"]["$defs"][def],
            ),
            (
                "grants/read-own responseSchema",
                &read_own["responseSchema"]["$defs"][def],
            ),
        ] {
            assert_eq!(other, reference, "{def} differs in {name}");
        }
    }
}

/// §3.6e: Keyring's "Answers on" body is a valid directives/set request, the fake's answer to it is a valid
/// response holding the directive as VTI holds it, and the controls are refused.
#[tokio::test]
async fn keyring_s_answers_on_body_and_the_fakes_answer_validate() {
    let clock = vta_agent_memory::hcp::clock::ManualClock::at(hcp_v1::start());
    let (vta, _end) = vta_a9::FakeVta::start(clock);
    let set = set_bundle();
    let body = keyring_answers(
        "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        true,
    );
    valid(&set["schema"], &body);
    let answer = vta.set_directive(body.clone()).unwrap();
    valid(&set["responseSchema"], &answer);
    let d = &answer["directive"];
    let typed: Directive = serde_json::from_value(d.clone()).unwrap();
    assert_eq!(typed.set_by, "context-subject");
    assert_eq!(
        typed.created_at, "2026-11-30T12:00:00Z",
        "seconds precision"
    );
    assert!(typed.categories.is_none(), "absent stays absent");
    for key in ["action", "effect", "text", "operators"] {
        assert_eq!(d[key], body[key], "{key} echoed as sent");
    }
    // The controls: an empty operators list is not a valid request, and the fake refuses it as the VTA would;
    // an access token (a Context Client on a governance task) is refused; neither is held.
    let mut empty = body.clone();
    empty["operators"] = json!([]);
    assert!(!errors(&set["schema"], &empty).is_empty());
    assert!(vta.set_directive(empty).is_err());
    let mut with_token = body;
    with_token["accessToken"] = json!("hcp-token-from-the-agent");
    assert!(
        errors(&set["schema"], &with_token).is_empty(),
        "the schema allows it"
    );
    assert_eq!(
        vta.set_directive(with_token).unwrap_err(),
        "permissionDenied"
    );
    assert_eq!(
        vta.directives_for(None, None).len(),
        0,
        "no operators: only the first is held, and it names one"
    );
    let agent = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    assert_eq!(vta.directives_for(Some(agent), None).len(), 1);
}

/// VTI's `operator_matches`, as the fake ports it (vta-hcp `directives.rs` tests).
#[test]
fn operator_values_match_as_vti_matches_them() {
    assert!(operator_matches("example.com", "did:web:example.com"));
    assert!(operator_matches(
        "example.com",
        "did:web:agents.example.com:alice"
    ));
    assert!(operator_matches(
        "Example.COM",
        "did:web:example.com%3A8443"
    ));
    assert!(operator_matches(
        "example.com",
        "did:webvh:QmScid:agents.example.com"
    ));
    assert!(operator_matches(
        "example.com",
        "https://user@agents.example.com:8443/path"
    ));
    assert!(!operator_matches("example.com", "did:web:notexample.com"));
    assert!(!operator_matches("example.com", "did:key:z6Mkexample.com"));
    assert!(operator_matches("did:key:z6Mkabc", "did:key:z6Mkabc"));
    assert!(!operator_matches("did:key:z6Mkabc", "did:key:z6Mkabd"));
    assert!(!operator_matches(
        "did:web:example.com",
        "did:web:agents.example.com"
    ));
}

/// §3.6d, after VTI's `directives_tests.rs`: what arrives with an answer that disclosed `preferences` entries.
#[tokio::test]
async fn an_answer_carries_only_the_directives_that_apply_oldest_first() {
    let s = setup();
    let g = granted(&s).await;
    let agent = s.agent.vid().to_string();
    let tick = || s.clock.advance(Duration::from_secs(1));
    let set = |d: Value| {
        s.vta.set_directive(d).unwrap();
    };
    set(share("every category, every operator", None, None));
    tick();
    set(share("preferences only", Some(&["preferences"]), None));
    tick();
    set(share("health only", Some(&["health_context"]), None));
    tick();
    set(share("our operator by id", None, Some(&[agent.as_str()])));
    tick();
    set(share(
        "another operator",
        None,
        Some(&["did:key:z6MkotherOperator"]),
    ));
    // Two in the same second: both arrive, in either order.
    set(share("same second a", None, None));
    set(share("same second b", None, None));

    let got = query_texts(&s, &g.grant_id, None).await;
    assert_eq!(
        got[..3],
        [
            "every category, every operator",
            "preferences only",
            "our operator by id",
        ],
        "{got:?}"
    );
    let mut tail = got[3..].to_vec();
    tail.sort();
    assert_eq!(tail, ["same second a", "same second b"], "{got:?}");

    // An answer that disclosed nothing carries only the directives naming no categories.
    s.vta.set_entries(&[]);
    let got = query_texts(&s, &g.grant_id, None).await;
    assert!(!got.iter().any(|t| t == "preferences only"), "{got:?}");
    assert!(got.iter().any(|t| t == "every category, every operator"));
    assert!(got.iter().any(|t| t == "our operator by id"));
}

/// A DNS-domain operator value reaches an agent whose Client Operator is a `did:web` under it, on a VTA with
/// `[hcp] client_operator` configured; and then every agent of that VTA shares the operator (D-A7-1).
#[tokio::test]
async fn a_domain_operator_reaches_a_configured_client_operator_under_it() {
    let s = setup();
    s.vta
        .set_client_operator(Some("did:web:agents.example.com"));
    let g = granted(&s).await;
    s.vta
        .set_directive(share("by domain", None, Some(&["example.com"])))
        .unwrap();
    s.vta
        .set_directive(share(
            "by the agent's own VID",
            None,
            Some(&[s.agent.vid()]),
        ))
        .unwrap();
    s.vta
        .set_directive(share("another domain", None, Some(&["example.org"])))
        .unwrap();
    let got = query_texts(&s, &g.grant_id, None).await;
    assert_eq!(got, ["by domain"], "the operator, not the VID, is matched");
}

/// A client with no registration (no recorded operator) is reached only by directives naming no operators. Every
/// client that holds a token was registered at approval, so this is the fake's rule on its own.
#[tokio::test]
async fn an_unregistered_client_gets_only_directives_naming_no_operators() {
    let clock = vta_agent_memory::hcp::clock::ManualClock::at(hcp_v1::start());
    let (vta, _end) = vta_a9::FakeVta::start(clock.clone());
    // Distinct createdAt values: the answer is oldest first, and equal times would fall back to the random id.
    let tick = || clock.advance(Duration::from_secs(1));
    vta.set_directive(share("for everyone", None, None))
        .unwrap();
    tick();
    vta.set_directive(share("for one operator", None, Some(&["did:key:z6Mkone"])))
        .unwrap();
    tick();
    vta.set_directive(share("for a domain", None, Some(&["example.com"])))
        .unwrap();
    let texts = |ds: Vec<Value>| -> Vec<String> {
        ds.iter()
            .map(|d| d["text"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(texts(vta.directives_for(None, None)), ["for everyone"]);
    assert_eq!(
        texts(vta.directives_for(Some("did:key:z6Mkone"), None)),
        ["for everyone", "for one operator"]
    );
}

/// read-own (V1, unconfirmed until VTI serves it) applies the operator rule with every category counted.
#[tokio::test]
async fn read_own_carries_the_directives_for_the_operator_whatever_their_categories() {
    let s = setup();
    let g = granted(&s).await;
    s.vta
        .set_directive(share("health only", Some(&["health_context"]), None))
        .unwrap();
    s.vta
        .set_directive(share(
            "another operator",
            None,
            Some(&["did:key:z6MkotherOperator"]),
        ))
        .unwrap();
    s.agent.read_own_grant(&g.grant_id).await.unwrap();
    let answer: TrustTaskDoc = serde_json::from_str(
        &s.vta
            .received()
            .iter()
            .rfind(|x| x.reply_type == uris::GRANTS_READ_OWN_RESPONSE)
            .expect("a read-own answer")
            .reply_text,
    )
    .unwrap();
    let texts: Vec<&str> = answer.payload["directives"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["text"].as_str().unwrap())
        .collect();
    assert_eq!(texts, ["health only"]);
}
