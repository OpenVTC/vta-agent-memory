//! The drift test for HCP V1's agent-side tasks, hcp/grants/read-own 0.1 and hcp/grants/relinquish 0.1.
//!
//! **No VTI build serves V1 yet**, so there is no transcript to hold these to, as `tests/hcp_golden.rs` holds V0's.
//! Until there is, both sides are held to the Trust Tasks registry's own bundles, vendored unmodified under
//! `tests/fixtures/hcp/bundles/hcp/grants/{read-own,relinquish}/` (SOURCE.json names the commit and sha256): what the
//! agent sends, and what the fake VTA answers, must validate against them and round-trip through `hcp::wire`.
//!
//! **When VTI ships V1**, vendor its V1 transcript (as `vta-a9/` is vendored), add its documents here, and fix
//! whatever differs, in this order: `hcp::wire`, then the fake (`tests/support/vta_a9.rs`), then the pins below.
//! The assumptions taken until then, each one a place VTI may differ:
//!
//! 1. The type URIs are `https://trusttasks.org/spec/hcp/grants/{read-own,relinquish}/0.1`, answered with
//!    `#response`, as every V0 task is.
//! 2. read-own's request is `{ accessToken }` only (the token names the grant); relinquish's is
//!    `{ grantId, accessToken }`, `grantId` the token's own grant.
//! 3. read-own's answer is `{ grant, directives }`, the grant in the shape `hcp/grants/request` answers it (V0's
//!    transcript §4) with its current `status`, and `directives` always present, empty when none applies.
//! 4. relinquish's answer is the empty object (HCP's `204 No Content`), and no `hcp/grants/revoked` notice follows.
//! 5. Each starts its own thread (no `threadId`), signed for `authentication`, with `recipient` the VTA, as V0's
//!    query is.
//! 6. Refusals are V0's: an unknown token, or the owner's revoked or expired one, is `hcp:invalidToken`; another
//!    VID's token is `permissionDenied`, checked before the token's state; a relinquishment naming a grant other
//!    than the token's is `permissionDenied`. A relinquishment sent again as a new document, after the grant ended,
//!    is `hcp:invalidToken`.
//! 7. The provider refuses a read of an ended grant (`hcp:invalidToken`) rather than answering it with a status
//!    other than `active`; the agent forgets the grant either way.

#![cfg(feature = "hcp")]

#[path = "support/vta_a9.rs"]
mod vta_a9;

#[path = "support/hcp_v1.rs"]
mod hcp_v1;

use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use vta_agent_memory::hcp::uris;
use vta_agent_memory::hcp::wire::{
    GrantsReadOwn, GrantsReadOwnResponse, GrantsRelinquish, GrantsRelinquishResponse, TrustTaskDoc,
    TrustTaskError,
};

use hcp_v1::{granted, setup, token_of};

/// The registry commit the V1 bundles were built from. Moving it means re-vendoring both bundles and SOURCE.json.
const V1_BUNDLES_COMMIT: &str = "757b8b7aaadc400b4a3879d45831d493d736eb83";

fn bundles() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hcp/bundles")
}

fn bundle(slug: &str) -> Value {
    let path = bundles().join(format!("hcp/grants/{slug}/0.1.bundle.json"));
    serde_json::from_str(&fs::read_to_string(path).expect("the bundle")).expect("bundle JSON")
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

fn valid(slug: &str, response: bool, payload: &Value) {
    let b = bundle(slug);
    let schema = if response {
        &b["responseSchema"]
    } else {
        &b["schema"]
    };
    let errs = errors(schema, payload);
    assert!(
        errs.is_empty(),
        "{slug} ({}): {errs:#?}\n{payload:#}",
        if response { "response" } else { "request" }
    );
}

fn round_trip<T: Serialize + DeserializeOwned>(payload: &Value) -> T {
    let typed: T =
        serde_json::from_value(payload.clone()).unwrap_or_else(|e| panic!("{e}\n{payload:#}"));
    assert_eq!(
        &serde_json::to_value(&typed).unwrap(),
        payload,
        "does not round-trip"
    );
    typed
}

#[test]
fn the_v1_bundles_are_pinned_and_name_the_uris_the_agent_sends() {
    let source: Value =
        serde_json::from_str(&fs::read_to_string(bundles().join("SOURCE.json")).unwrap()).unwrap();
    let v1 = source["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| {
            s["files"]
                .get("hcp/grants/read-own/0.1.bundle.json")
                .is_some()
        })
        .expect("the V1 bundles' source");
    assert_eq!(v1["commit"], V1_BUNDLES_COMMIT);
    assert!(
        v1["files"]
            .get("hcp/grants/relinquish/0.1.bundle.json")
            .is_some()
    );
    // The sha256 of each file is checked against SOURCE.json by tests/hcp_golden.rs.

    for (slug, uri) in [
        ("read-own", uris::GRANTS_READ_OWN),
        ("relinquish", uris::GRANTS_RELINQUISH),
    ] {
        let b = bundle(slug);
        assert_eq!(b["typeUri"], uri);
        assert_eq!(
            b["status"], "draft",
            "{slug}: a newer status means VTI may have moved; re-check the shapes"
        );
        // Assumption 5: signed and addressed requests.
        assert_eq!(b["policy"]["proofRequired"]["request"], true);
        assert_eq!(b["policy"]["recipientRequired"]["request"], true);
        let codes: Vec<&str> = b["errorCodes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c["code"].as_str())
            .collect();
        assert_eq!(codes, ["hcp:invalidToken"], "{slug}");
    }
}

#[test]
fn what_the_agent_types_write_is_what_the_bundles_accept() {
    let read = serde_json::to_value(GrantsReadOwn {
        access_token: "hcp_at_fake_1".into(),
    })
    .unwrap();
    valid("read-own", false, &read);
    let gone = serde_json::to_value(GrantsRelinquish {
        grant_id: "urn:uuid:00000000-0000-4000-8000-000000000001".into(),
        access_token: "hcp_at_fake_1".into(),
    })
    .unwrap();
    valid("relinquish", false, &gone);
    valid(
        "relinquish",
        true,
        &serde_json::to_value(GrantsRelinquishResponse {}).unwrap(),
    );

    // The control: what a bundle refuses, the types refuse too (both closed).
    let extra =
        json!({ "accessToken": "t", "grantId": "urn:uuid:00000000-0000-4000-8000-000000000001" });
    assert!(!errors(&bundle("read-own")["schema"], &extra).is_empty());
    assert!(serde_json::from_value::<GrantsReadOwn>(extra).is_err());
    let missing = json!({ "accessToken": "t" });
    assert!(!errors(&bundle("relinquish")["schema"], &missing).is_empty());
    assert!(serde_json::from_value::<GrantsRelinquish>(missing).is_err());
    let not_empty = json!({ "ok": true });
    assert!(!errors(&bundle("relinquish")["responseSchema"], &not_empty).is_empty());
    assert!(serde_json::from_value::<GrantsRelinquishResponse>(not_empty).is_err());
    let no_directives = json!({ "grant": {} });
    assert!(!errors(&bundle("read-own")["responseSchema"], &no_directives).is_empty());
    assert!(serde_json::from_value::<GrantsReadOwnResponse>(no_directives).is_err());
}

#[tokio::test]
async fn every_v1_document_exchanged_with_the_fake_validates_and_round_trips() {
    let s = setup();
    s.vta.set_directives(vec![json!({
        "directiveId": "urn:uuid:5d1f6c1e-2b9b-4c39-9a51-3f3f0a1d2c11", "action": "share", "effect": "deny",
        "text": "Never share my seat preference", "setBy": "context-subject", "createdAt": "2026-11-30T11:00:00Z"
    })]);
    let g = granted(&s).await;
    let token = token_of(&s, &g.grant_id);
    s.agent.read_own_grant(&g.grant_id).await.unwrap();
    s.agent.relinquish(&g.grant_id).await.unwrap();
    // A second, new relinquishment of the ended grant: its refusal.
    hcp_v1::raw(
        &s,
        &s.agent,
        &s.key,
        uris::GRANTS_RELINQUISH,
        json!({ "grantId": g.grant_id, "accessToken": token }),
    )
    .await;

    let error_schema: Value = serde_json::from_str(
        &fs::read_to_string(bundles().join("trust-task-error/0.6.payload.schema.json")).unwrap(),
    )
    .unwrap();
    let mut seen = Vec::new();
    for x in s.vta.received() {
        let slug = match uris::base(&x.request.type_uri) {
            uris::GRANTS_READ_OWN => "read-own",
            uris::GRANTS_RELINQUISH => "relinquish",
            _ => continue,
        };
        // Assumption 5: a fresh thread, addressed to the VTA, signed for authentication.
        assert_eq!(x.request.thread_id, None);
        assert_eq!(x.request.recipient.as_deref(), Some(s.vta.vid.as_str()));
        assert_eq!(
            x.request
                .proof
                .as_ref()
                .and_then(|p| p["proofPurpose"].as_str()),
            Some("authentication")
        );
        valid(slug, false, &x.request.payload);
        match slug {
            "read-own" => drop(round_trip::<GrantsReadOwn>(&x.request.payload)),
            _ => drop(round_trip::<GrantsRelinquish>(&x.request.payload)),
        }
        seen.push((slug, x.reply_type.clone()));
    }
    assert_eq!(
        seen,
        [
            ("read-own", uris::GRANTS_READ_OWN_RESPONSE.to_string()),
            ("relinquish", uris::GRANTS_RELINQUISH_RESPONSE.to_string()),
            ("relinquish", uris::TRUST_TASK_ERROR.to_string()),
        ]
    );

    // The fake's answers, as sent.
    let answers: Vec<TrustTaskDoc> = s
        .vta
        .received()
        .into_iter()
        .filter(|x| {
            matches!(
                uris::base(&x.request.type_uri),
                uris::GRANTS_READ_OWN | uris::GRANTS_RELINQUISH
            )
        })
        .map(|x| TrustTaskDoc::from_json(&x.reply_text).expect("the answer"))
        .collect();
    let read = answers
        .iter()
        .find(|d| d.type_uri == uris::GRANTS_READ_OWN_RESPONSE)
        .expect("read-own's answer");
    valid("read-own", true, &read.payload);
    let typed: GrantsReadOwnResponse = round_trip(&read.payload);
    assert_eq!(typed.grant.grant_id, g.grant_id);
    assert_eq!(typed.directives.len(), 1);
    let gone = answers
        .iter()
        .find(|d| d.type_uri == uris::GRANTS_RELINQUISH_RESPONSE)
        .expect("relinquish's answer");
    valid("relinquish", true, &gone.payload);
    round_trip::<GrantsRelinquishResponse>(&gone.payload);
    let refused = answers
        .iter()
        .rfind(|d| d.type_uri == uris::TRUST_TASK_ERROR)
        .expect("the second relinquishment's refusal");
    assert!(errors(&error_schema, &refused.payload).is_empty());
    let e: TrustTaskError = round_trip(&refused.payload);
    assert_eq!(e.code, "hcp:invalidToken");
}
