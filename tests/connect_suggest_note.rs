//! The `suggest_note` message: its type, its exact body, and what it refuses.

mod common;

use chrono::{TimeZone, Utc};
use serde_json::json;
use vta_agent_memory::connect::envelope::{
    MAX_SUGGESTION_CHARS, check_suggestion, suggest_note, types,
};
use vta_sdk::trust_task_sign::HolderKey;

const CHAT: &str = "did:key:z6MkChatDidOfTheOwner";

fn key() -> HolderKey {
    let (did, private) = common::did_key();
    HolderKey::from_did_key(&did, &private).unwrap()
}

#[tokio::test]
async fn the_message_has_the_type_and_exactly_the_body() {
    let k = key();
    let now = Utc.with_ymd_and_hms(2026, 12, 5, 12, 0, 0).unwrap();
    let (id, doc) = suggest_note(&k, CHAT, "I run on Fridays", Some("Hobbies"), now)
        .await
        .unwrap();
    assert_eq!(types::SUGGEST_NOTE, "keyring/agent/suggest-note/1.0");
    assert_eq!(doc["type"], "keyring/agent/suggest-note/1.0");
    assert_eq!(doc["id"], id);
    assert_eq!(doc["issuer"], k.holder_did());
    assert_eq!(doc["recipient"], CHAT);
    assert_eq!(doc["issuedAt"], "2026-12-05T12:00:00Z");
    assert_eq!(
        doc["payload"],
        json!({"version": "1.0", "text": "I run on Fridays", "memoryKey": "Hobbies"})
    );
    assert!(doc["proof"].is_object(), "signed: {doc}");
}

#[tokio::test]
async fn memory_key_is_left_out_when_not_given() {
    let (text, key_) = check_suggestion("  a note \n", Some("   ")).unwrap();
    assert_eq!((text.as_str(), key_), ("a note", None));
    let (_, doc) = suggest_note(&key(), CHAT, &text, None, Utc::now())
        .await
        .unwrap();
    assert_eq!(doc["payload"], json!({"version": "1.0", "text": "a note"}));
}

#[test]
fn empty_and_overlong_text_are_refused() {
    assert!(check_suggestion("", None).is_err());
    assert!(check_suggestion(" \n\t ", None).is_err());
    assert!(check_suggestion(&"x".repeat(MAX_SUGGESTION_CHARS), None).is_ok());
    let why = check_suggestion(&"x".repeat(MAX_SUGGESTION_CHARS + 1), None).unwrap_err();
    assert!(why.contains("2000"), "{why}");
    // Counted in characters, not bytes.
    assert!(check_suggestion(&"é".repeat(MAX_SUGGESTION_CHARS), None).is_ok());
    assert!(check_suggestion("ok", Some(&"k".repeat(201))).is_err());
}
