//! The signed envelope and the seen-id store: every case of the shared vector file
//! (`tests/fixtures/agent-connect/control-messages.json`, copied unchanged from keyring-wallet) is held to its
//! `expect`, and the rules the file cannot show (a reload, a lost store, an act that fails, versions) each have a test
//! with a control.

mod common;

use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use serde_json::{Map, Value, json};
use vta_agent_memory::connect::envelope::{
    self, Expect, Refusal, base_type, receive, sign, types, verify,
};
use vta_agent_memory::connect::seen::SeenIds;
use vta_sdk::trust_task_sign::HolderKey;

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/agent-connect/control-messages.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn at(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

/// A store started long before every vector, so none counts as issued before it.
fn store() -> SeenIds {
    SeenIds::in_memory(DateTime::UNIX_EPOCH)
}

/// Run one vector case: its receiver, its seen ids and its applied state.
async fn run(case: &Value) -> Result<(), String> {
    let r = &case["receiver"];
    let now = at(r["now"].as_str().unwrap());
    let mut seen = store();
    for id in case["seenIds"].as_array().into_iter().flatten() {
        seen.claim(id.as_str().unwrap(), now - Duration::minutes(1), now)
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
    match verify(&case["document"], &expect, &mut seen).await.unwrap() {
        Ok(_) => Ok(()),
        Err(refusal) => Err(refusal.code().to_string()),
    }
}

#[tokio::test]
async fn every_valid_document_is_accepted() {
    let v = vectors();
    let valid = v["valid"].as_array().unwrap();
    assert_eq!(valid.len(), 10);
    for case in valid {
        assert_eq!(run(case).await, Ok(()), "{}", case["name"]);
    }
}

#[tokio::test]
async fn every_refusal_is_refused_for_its_stated_reason() {
    let v = vectors();
    let refuse = v["refuse"].as_array().unwrap();
    assert_eq!(refuse.len(), 6);
    for case in refuse {
        assert_eq!(
            run(case).await,
            Err(case["reason"].as_str().unwrap().to_string()),
            "{}",
            case["name"]
        );
    }
}

fn to_agent(v: &Value) -> (String, String, DateTime<Utc>, Value) {
    let first = &v["valid"][0];
    (
        first["receiver"]["did"].as_str().unwrap().to_string(),
        first["receiver"]["expectedIssuer"]
            .as_str()
            .unwrap()
            .to_string(),
        at(first["receiver"]["now"].as_str().unwrap()),
        first["document"].clone(),
    )
}

// --- the seen-id store ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_document_accepted_once_is_refused_again_even_after_a_restart() {
    let v = vectors();
    let (receiver, issuer, now, doc) = to_agent(&v);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("connect-seen.json");
    let expect = Expect {
        receiver: &receiver,
        issuer: &issuer,
        now,
    };
    {
        let mut seen = SeenIds::open(&path, DateTime::UNIX_EPOCH).unwrap();
        assert!(verify(&doc, &expect, &mut seen).await.unwrap().is_ok());
        assert_eq!(
            verify(&doc, &expect, &mut seen).await.unwrap(),
            Err(Refusal::Repeated)
        );
    }
    // A new process opens the same file.
    let mut reopened = SeenIds::open(&path, now).unwrap();
    assert_eq!(
        verify(&doc, &expect, &mut reopened).await.unwrap(),
        Err(Refusal::Repeated)
    );
}

#[tokio::test]
async fn the_store_has_one_writer_and_a_second_open_is_refused_while_it_is_held() {
    let v = vectors();
    let (receiver, issuer, now, doc) = to_agent(&v);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("connect-seen.json");
    let expect = Expect {
        receiver: &receiver,
        issuer: &issuer,
        now,
    };
    let mut first = SeenIds::open(&path, DateTime::UNIX_EPOCH).unwrap();
    assert!(verify(&doc, &expect, &mut first).await.unwrap().is_ok());
    let err = SeenIds::open(&path, now).unwrap_err().to_string();
    assert!(
        err.contains("already has this agent's seen-id store open"),
        "{err}"
    );
    // `ensure` beside a holder leaves its store alone: the claim the holder wrote is still there.
    SeenIds::ensure(&path, now).unwrap();
    // Every write went through a temporary file renamed over the store, so none is left beside it.
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(!names.iter().any(|n| n.ends_with(".tmp")), "{names:?}");
    drop(first);
    // Control: once the holder is gone the store opens, with the holder's claim in it.
    let mut second = SeenIds::open(&path, now).unwrap();
    assert_eq!(
        verify(&doc, &expect, &mut second).await.unwrap(),
        Err(Refusal::Repeated)
    );
}

/// Each write replaces the store through a rename, never by truncating it in place: the file after a claim is a new
/// one, so a crash mid-write leaves the old store or the new, never a cut one.
#[cfg(unix)]
#[test]
fn a_write_renames_a_new_file_over_the_store_rather_than_rewriting_it_in_place() {
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("connect-seen.json");
    let now = at("2026-11-20T12:00:00Z");
    let mut seen = SeenIds::open(&path, now).unwrap();
    let before = std::fs::metadata(&path).unwrap().ino();
    // Control: a handle opened on the old file still reads the old store after the write.
    let old = std::fs::read_to_string(&path).unwrap();
    let held = std::fs::File::open(&path).unwrap();
    seen.claim("urn:uuid:00000000-0000-4000-8000-000000000001", now, now)
        .unwrap()
        .unwrap();
    assert_ne!(
        std::fs::metadata(&path).unwrap().ino(),
        before,
        "the store is a new file"
    );
    let mut through_held = String::new();
    std::io::Read::read_to_string(&mut &held, &mut through_held).unwrap();
    assert_eq!(through_held, old, "the old file was not rewritten");
    assert!(
        std::fs::read_to_string(&path)
            .unwrap()
            .contains("000000000001")
    );
}

#[test]
fn ensure_keeps_a_store_that_is_there_and_starts_one_that_is_not() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("connect-seen.json");
    let then = at("2026-11-20T11:00:00Z");
    let now = at("2026-11-20T12:00:00Z");
    // Missing: started at the time given.
    SeenIds::ensure(&path, then).unwrap();
    assert_eq!(SeenIds::open(&path, now).unwrap().created_at(), then);
    // There: kept whole, its ids and its creation time, however late `ensure` is asked.
    {
        let mut seen = SeenIds::open(&path, now).unwrap();
        seen.claim("urn:uuid:00000000-0000-4000-8000-000000000001", now, now)
            .unwrap()
            .unwrap();
    }
    SeenIds::ensure(&path, now).unwrap();
    let kept = SeenIds::open(&path, now).unwrap();
    assert_eq!(kept.created_at(), then);
    assert!(kept.is_seen("urn:uuid:00000000-0000-4000-8000-000000000001", now));
    // Control: an unreadable store is started afresh at the time given.
    drop(kept);
    std::fs::write(&path, "not json").unwrap();
    SeenIds::ensure(&path, now).unwrap();
    assert_eq!(SeenIds::open(&path, now).unwrap().created_at(), now);
}

#[tokio::test]
async fn a_lost_store_refuses_what_was_issued_before_it_and_accepts_what_comes_after() {
    let v = vectors();
    let (receiver, issuer, now, doc) = to_agent(&v);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("connect-seen.json");
    // The store is gone: a new one starts now, after the document was issued.
    let mut seen = SeenIds::open(&path, now).unwrap();
    let expect = Expect {
        receiver: &receiver,
        issuer: &issuer,
        now,
    };
    assert_eq!(
        verify(&doc, &expect, &mut seen).await.unwrap(),
        Err(Refusal::Repeated)
    );
    // Control: the same store accepts a document issued after it started.
    let mut later = v["valid"][0]["document"].clone();
    later["issuedAt"] = json!("2026-11-20T12:00:30Z");
    later["id"] = json!("urn:uuid:00000000-0000-4000-8000-000000009999");
    // Changing members breaks the proof, so sign a fresh one with a key of our own to test only the store's rule.
    let (did, private) = common::did_key();
    let key = HolderKey::from_did_key(&did, &private).unwrap();
    let fresh = sign(
        &key,
        types::CHAT,
        "urn:uuid:00000000-0000-4000-8000-000000009999",
        &receiver,
        at("2026-11-20T12:00:30Z"),
        chat_payload(),
    )
    .await
    .unwrap();
    let mine = Expect {
        receiver: &receiver,
        issuer: &did,
        now: at("2026-11-20T12:01:00Z"),
    };
    assert!(verify(&fresh, &mine, &mut seen).await.unwrap().is_ok());
}

fn chat_payload() -> Map<String, Value> {
    json!({ "profile": "keyring.chat/1", "eventId": "01JDQ7Z8XK3V0N5T2W9R4M6B1C", "type": "message",
            "content": { "format": "text/plain", "text": "hello" } })
    .as_object()
    .unwrap()
    .clone()
}

// --- receive: the claim and the act --------------------------------------------------------------------------------

#[tokio::test]
async fn an_act_that_fails_releases_the_id_so_the_next_copy_is_acted_on() {
    let v = vectors();
    let (receiver, issuer, now, doc) = to_agent(&v);
    let mut seen = store();
    let expect = Expect {
        receiver: &receiver,
        issuer: &issuer,
        now,
    };
    let failed: anyhow::Result<Result<(), Refusal>> =
        receive(&doc, &expect, &mut seen, |_| async {
            anyhow::bail!("the inbox could not be written")
        })
        .await;
    assert!(failed.is_err());
    // The resend (same document, same id) is acted on.
    let acted = receive(&doc, &expect, &mut seen, |a| async move { Ok(a.id) })
        .await
        .unwrap();
    assert_eq!(acted, Ok(doc["id"].as_str().unwrap().to_string()));
    // Control: an act that returned keeps the claim, so the third copy is refused.
    let third = receive(&doc, &expect, &mut seen, |_| async { Ok(()) })
        .await
        .unwrap();
    assert_eq!(third, Err(Refusal::Repeated));
}

#[tokio::test]
async fn a_state_type_is_marked_applied_only_once_its_act_returns() {
    let v = vectors();
    let settings = v["valid"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "settings")
        .unwrap();
    let r = &settings["receiver"];
    let (receiver, issuer, now) = (
        r["did"].as_str().unwrap(),
        r["expectedIssuer"].as_str().unwrap(),
        at(r["now"].as_str().unwrap()),
    );
    let doc = &settings["document"];
    let expect = Expect {
        receiver,
        issuer,
        now,
    };
    let mut seen = store();
    let _: anyhow::Result<Result<(), Refusal>> = receive(doc, &expect, &mut seen, |_| async {
        anyhow::bail!("not saved")
    })
    .await;
    assert_eq!(
        seen.last_applied("keyring/agent/settings"),
        None,
        "a failed act applied nothing"
    );
    receive(doc, &expect, &mut seen, |_| async { Ok(()) })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        seen.last_applied("keyring/agent/settings"),
        Some(at(doc["issuedAt"].as_str().unwrap()))
    );
}

// --- versions, with documents of our own ---------------------------------------------------------------------------

async fn own(kind: &str, payload: Value) -> (Value, String) {
    let (did, private) = common::did_key();
    let key = HolderKey::from_did_key(&did, &private).unwrap();
    let mut doc = sign(
        &key,
        kind,
        "urn:uuid:00000000-0000-4000-8000-000000000501",
        "did:key:zAgent",
        at("2026-11-20T11:59:00Z"),
        payload.as_object().unwrap().clone(),
    )
    .await
    .unwrap();
    // `sign` writes this plugin's own version; to test another, rewrite and re-sign.
    if let Some(version) = kind.rsplit('/').next().filter(|v| *v != "1.0") {
        doc.as_object_mut().unwrap().remove("proof");
        doc["payload"]["version"] = json!(version);
        vta_sdk::trust_task_sign::sign_object_for_assertion(&mut doc, &key)
            .await
            .unwrap();
    }
    (doc, did)
}

async fn verdict(doc: &Value, issuer: &str) -> Result<(), String> {
    let expect = Expect {
        receiver: "did:key:zAgent",
        issuer,
        now: at("2026-11-20T12:00:00Z"),
    };
    verify(doc, &expect, &mut store())
        .await
        .unwrap()
        .map(|_| ())
        .map_err(|r| r.code().to_string())
}

#[tokio::test]
async fn versions_follow_the_major_and_the_needed_members() {
    let (doc, did) = own(
        "keyring/agent/settings/2.0",
        json!({ "answersOthers": false }),
    )
    .await;
    assert_eq!(
        verdict(&doc, &did).await,
        Err("version-mismatch".into()),
        "another major"
    );
    let (doc, did) = own(
        "keyring/agent/settings/1.1",
        json!({ "answersOthers": false, "later": 1 }),
    )
    .await;
    assert_eq!(
        verdict(&doc, &did).await,
        Ok(()),
        "a higher minor with an extra member"
    );
    let (doc, did) = own("keyring/agent/settings/1.1", json!({ "locale": "en" })).await;
    assert_eq!(
        verdict(&doc, &did).await,
        Err("version-mismatch".into()),
        "a higher minor lacking a needed member"
    );
    let (doc, did) = own(types::SETTINGS, json!({ "locale": "en" })).await;
    assert_eq!(
        verdict(&doc, &did).await,
        Err("malformed".into()),
        "own minor lacking a needed member"
    );
    let (doc, did) = own("keyring/agent/unheard-of/1.0", json!({})).await;
    assert_eq!(verdict(&doc, &did).await, Err("unknown-type".into()));
    // Control: this plugin's own version with its needed members is accepted.
    let (doc, did) = own(types::SETTINGS, json!({ "answersOthers": true })).await;
    assert_eq!(verdict(&doc, &did).await, Ok(()));
}

#[tokio::test]
async fn what_sign_writes_is_accepted_and_carries_the_wire_timestamp() {
    let (doc, did) = own(types::HEARTBEAT, json!({ "at": "2026-11-20T11:59:00Z" })).await;
    assert_eq!(doc["issuedAt"], "2026-11-20T11:59:00Z", "no fraction");
    assert_eq!(doc["payload"]["version"], envelope::ENVELOPE_VERSION);
    assert_eq!(verdict(&doc, &did).await, Ok(()));
    // Control: the same document from an issuer other than the one expected is refused before anything else.
    assert_eq!(
        verdict(&doc, "did:key:zSomeoneElse").await,
        Err("proof".into())
    );
}
