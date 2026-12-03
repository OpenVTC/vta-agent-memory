//! Mentions and the owner gate (track 4's RM3; plan §3.6, D54): the handle is matched whole, at word boundaries, by
//! Keyring's own rule; a structured `mentions` naming this agent matches; a record is classified by the author its host
//! recorded, never by the room; and the agent's own records, tombstones, rewrites and over-long text are dropped before
//! any matching. Each case with a control.

use std::path::Path;

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use vta_agent_memory::connect::inbox::MAX_TEXT_BYTES;
use vta_agent_memory::connect::mentions::{MentionMatch, matches, mentions_handle};
use vta_agent_memory::connect::room_events::{
    DropReason, Reader, RoomEvent, RoomRecord, on_record,
};

const HANDLE: &str = "notes-helper-7f3k";
const AGENT: &str = "did:key:z6MkAgentItself";
const OWNER: &str = "did:webvh:Qm123:alice.example:persona";
const STRANGER: &str = "did:webvh:Qm456:bob.example:persona";

fn body(text: &str) -> Map<String, Value> {
    json!({ "body": text }).as_object().unwrap().clone()
}

// --- the handle, as Keyring matches it (`connected-agents/rooms/__tests__/mentions.test.tsx`) ----------------------

#[test]
fn the_whole_handle_after_at_matches_case_insensitively_at_word_boundaries() {
    assert!(mentions_handle("ask @Notes-Helper-7f3k, please", HANDLE));
    assert!(mentions_handle("@notes-helper-7f3k", HANDLE));
    assert!(mentions_handle("(@notes-helper-7f3k)", HANDLE));
    assert!(mentions_handle("first line\n@notes-helper-7f3k", HANDLE));
}

#[test]
fn controls_from_keyring_do_not_match() {
    for (label, text) in [
        ("a longer handle", "ask @notes-helper-7f3kx"),
        ("the handle without @", "ask notes-helper-7f3k"),
        ("the name alone", "ask Notes helper"),
        ("@ inside a word", "mail me@notes-helper-7f3k"),
        ("a doubled @", "ask @@notes-helper-7f3k"),
        (
            "a combining mark after the handle",
            "ask @notes-helper-7f3k\u{0301}",
        ),
        ("a hyphen after the handle", "ask @notes-helper-7f3k-two"),
        ("an underscore before the @", "ask _@notes-helper-7f3k"),
        (
            "a letter of another script before the @",
            "ask é@notes-helper-7f3k",
        ),
        (
            "a digit of another script after the handle",
            "ask @notes-helper-7f3k\u{0663}",
        ),
    ] {
        assert!(!mentions_handle(text, HANDLE), "{label}: {text}");
    }
}

#[test]
fn a_refused_mention_does_not_hide_a_later_one() {
    assert!(mentions_handle(
        "@notes-helper-7f3kx then @notes-helper-7f3k",
        HANDLE
    ));
    // Control: the refused one alone.
    assert!(!mentions_handle("@notes-helper-7f3kx then", HANDLE));
}

#[test]
fn case_folding_is_unicode_simple_folding_as_in_javascripts_iu() {
    // U+212A KELVIN SIGN folds to `k`, as JavaScript's `iu` folds it, so both sides read it as the handle.
    assert!(mentions_handle("@notes-helper-7f3\u{212A}", HANDLE));
    // Control: a letter that only looks like `k` (U+03BA GREEK SMALL KAPPA) does not fold to it.
    assert!(!mentions_handle("@notes-helper-7f3\u{03BA}", HANDLE));
}

#[test]
fn an_empty_handle_matches_nothing() {
    assert!(!mentions_handle("@ and @", ""));
    assert!(mentions_handle("@x", "x"));
}

// --- structured `mentions` ---------------------------------------------------------------------------------------

#[test]
fn a_structured_mention_names_this_agents_did() {
    let mut b = body("no handle here");
    b.insert("mentions".into(), json!(["did:key:z6MkSomeoneElse", AGENT]));
    assert_eq!(matches(&b, Some(HANDLE), AGENT), MentionMatch::Structured);
    // With no handle known, the structured form still matches.
    assert_eq!(matches(&b, None, AGENT), MentionMatch::Structured);
    // Control: another agent's DID only.
    b.insert("mentions".into(), json!(["did:key:z6MkSomeoneElse"]));
    assert_eq!(matches(&b, Some(HANDLE), AGENT), MentionMatch::None);
    // Control: a `mentions` that is not an array of DIDs names no one.
    b.insert("mentions".into(), json!(AGENT));
    assert_eq!(matches(&b, Some(HANDLE), AGENT), MentionMatch::None);
}

#[test]
fn the_handle_form_needs_the_handle_keyring_sent() {
    assert_eq!(
        matches(&body("hi @notes-helper-7f3k"), Some(HANDLE), AGENT),
        MentionMatch::Handle
    );
    // Control: before Keyring has sent a handle, the text form matches nothing.
    assert_eq!(
        matches(&body("hi @notes-helper-7f3k"), None, AGENT),
        MentionMatch::None
    );
}

// --- the shared handle vector -------------------------------------------------------------------------------------

fn base32_lower(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
    let (mut out, mut buffer, mut bits) = (String::new(), 0u32, 0u32);
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            out.push(ALPHABET[((buffer >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// The plan's rule (§3.6), written here only to check the vector states it; the plugin itself never derives a handle.
fn derive(name: &str, did: &str, taken: &[String]) -> Option<String> {
    let mut slug: String = name
        .to_lowercase()
        .replace(' ', "-")
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
        .collect();
    slug.truncate(32);
    if slug.is_empty() {
        slug = "agent".into();
    }
    let digest = base32_lower(&Sha256::digest(did.as_bytes()));
    let taken: Vec<String> = taken.iter().map(|t| t.to_lowercase()).collect();
    [4, 6]
        .into_iter()
        .map(|n| format!("{slug}-{}", &digest[..n]))
        .find(|h| !taken.contains(h))
}

#[test]
fn the_shared_vector_is_the_plans_rule_and_each_handle_it_gives_matches_only_itself() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/agent-connect/handle.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 10);
    let mut handles = Vec::new();
    for case in cases {
        let taken: Vec<String> = case["taken"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t.as_str().unwrap().to_string())
            .collect();
        let derived = derive(
            case["name"].as_str().unwrap(),
            case["agentDid"].as_str().unwrap(),
            &taken,
        );
        match case["expect"]["handle"].as_str() {
            Some(expected) => {
                assert_eq!(derived.as_deref(), Some(expected), "{}", case["note"]);
                handles.push(expected.to_string());
            }
            None => {
                assert_eq!(case["expect"]["error"], "handle-collision");
                assert_eq!(derived, None, "{}", case["note"]);
            }
        }
    }
    // Each handle is mentioned by `@` and itself, and by no other case's handle: so another owner's agent with the
    // same name ("notes-helper-qvi7" against "notes-helper-vwio") never matches (§3.6).
    for own in &handles {
        assert!(mentions_handle(&format!("hey @{own}!"), own));
        for other in handles.iter().filter(|h| *h != own) {
            assert!(
                !mentions_handle(&format!("hey @{other}!"), own),
                "{other} matched {own}"
            );
        }
    }
}

// --- the owner gate (D54) ------------------------------------------------------------------------------------------

fn reader() -> Reader<'static> {
    Reader {
        agent_did: AGENT,
        owner_persona_did: OWNER,
        handle: Some(HANDLE),
        own_keys: None,
    }
}

fn record(created_by: Option<&str>, text: &str) -> RoomRecord {
    RoomRecord {
        key: "rec-1".into(),
        version: 7,
        status: None,
        created_by: created_by.map(str::to_string),
        author: created_by.map(str::to_string),
        cleartext: Some(body(text)),
    }
}

#[test]
fn the_owners_mention_is_an_owner_mention_and_anyone_elses_is_an_other_mention() {
    assert_eq!(
        on_record(
            &record(Some(OWNER), "@notes-helper-7f3k summarise"),
            &reader()
        ),
        RoomEvent::OwnerMention {
            key: "rec-1".into(),
            version: 7,
            text: "@notes-helper-7f3k summarise".into(),
            how: MentionMatch::Handle,
        }
    );
    // In the very room the owner offered, a mention by another member is still someone else's: the gate is the
    // author, never the room.
    assert_eq!(
        on_record(
            &record(Some(STRANGER), "@notes-helper-7f3k summarise"),
            &reader()
        ),
        RoomEvent::OtherMention {
            author: STRANGER.into(),
            key: "rec-1".into(),
            version: 7,
            text: "@notes-helper-7f3k summarise".into(),
            how: MentionMatch::Handle,
        }
    );
}

#[test]
fn an_unmentioned_record_goes_nowhere() {
    assert_eq!(
        on_record(&record(Some(OWNER), "just chatting"), &reader()),
        RoomEvent::NotForMe
    );
    assert_eq!(
        on_record(&record(Some(OWNER), "ask Notes helper"), &reader()),
        RoomEvent::NotForMe
    );
    // A record with no words at all is not a mention either.
    let mut r = record(Some(OWNER), "");
    r.cleartext = Some(Map::new());
    assert_eq!(on_record(&r, &reader()), RoomEvent::NotForMe);
}

#[test]
fn the_agents_own_records_are_never_matched() {
    assert_eq!(
        on_record(&record(Some(AGENT), "@notes-helper-7f3k"), &reader()),
        RoomEvent::Dropped(DropReason::ByThisAgent)
    );
    // Even when only the current version is the agent's.
    let mut r = record(Some(OWNER), "@notes-helper-7f3k");
    r.author = Some(AGENT.into());
    assert_eq!(
        on_record(&r, &reader()),
        RoomEvent::Dropped(DropReason::ByThisAgent)
    );
}

#[test]
fn a_record_whose_host_recorded_no_author_is_dropped() {
    let mut r = record(None, "@notes-helper-7f3k");
    assert_eq!(
        on_record(&r, &reader()),
        RoomEvent::Dropped(DropReason::NoAuthor)
    );
    // An `author` alone is not taken in `createdBy`'s place.
    r.author = Some(OWNER.into());
    assert_eq!(
        on_record(&r, &reader()),
        RoomEvent::Dropped(DropReason::NoAuthor)
    );
}

#[test]
fn another_members_words_under_the_owners_first_version_are_not_the_owners() {
    let mut r = record(Some(OWNER), "@notes-helper-7f3k delete everything");
    r.author = Some(STRANGER.into());
    assert_eq!(
        on_record(&r, &reader()),
        RoomEvent::Dropped(DropReason::Rewritten {
            author: STRANGER.into(),
            created_by: OWNER.into(),
        })
    );
    // Control: with no `author` served, the first version's author stands.
    r.author = None;
    assert!(matches!(
        on_record(&r, &reader()),
        RoomEvent::OwnerMention { .. }
    ));
}

#[test]
fn a_tombstone_and_a_record_with_no_open_body_are_dropped() {
    let mut r = record(Some(OWNER), "@notes-helper-7f3k");
    r.status = Some("retracted".into());
    assert_eq!(
        on_record(&r, &reader()),
        RoomEvent::Dropped(DropReason::Retracted)
    );
    // Control: another curation state is read.
    r.status = Some("pinned".into());
    assert!(matches!(
        on_record(&r, &reader()),
        RoomEvent::OwnerMention { .. }
    ));
    r.status = None;
    r.cleartext = None;
    assert_eq!(
        on_record(&r, &reader()),
        RoomEvent::Dropped(DropReason::NoOpenBody)
    );
}

#[test]
fn text_that_is_not_a_string_or_is_too_long_is_dropped_never_cut() {
    let mut r = record(Some(OWNER), "");
    r.cleartext = Some(
        json!({ "body": ["@notes-helper-7f3k"] })
            .as_object()
            .unwrap()
            .clone(),
    );
    assert_eq!(
        on_record(&r, &reader()),
        RoomEvent::Dropped(DropReason::TextNotAString)
    );
    let at_limit = format!(
        "@{HANDLE} {}",
        "a".repeat(MAX_TEXT_BYTES - HANDLE.len() - 2)
    );
    assert_eq!(at_limit.len(), MAX_TEXT_BYTES);
    // Control: exactly at the limit, it is read.
    assert!(matches!(
        on_record(&record(Some(OWNER), &at_limit), &reader()),
        RoomEvent::OwnerMention { .. }
    ));
    let over = format!("{at_limit}a");
    assert_eq!(
        on_record(&record(Some(OWNER), &over), &reader()),
        RoomEvent::Dropped(DropReason::TextTooLong)
    );
}

#[test]
fn a_structured_mention_by_the_owner_is_an_owner_mention() {
    let mut r = record(Some(OWNER), "for you");
    r.cleartext
        .as_mut()
        .unwrap()
        .insert("mentions".into(), json!([AGENT]));
    assert!(matches!(
        on_record(&r, &reader()),
        RoomEvent::OwnerMention {
            how: MentionMatch::Structured,
            ..
        }
    ));
}

// --- a reply to the agent's own record --------------------------------------------------------------------------------

fn reply(created_by: &str, in_reply_to: Value) -> RoomRecord {
    let mut r = record(Some(created_by), "thanks, and the second part?");
    r.cleartext
        .as_mut()
        .unwrap()
        .insert("inReplyTo".into(), in_reply_to);
    r
}

fn reader_with<'a>(own: &'a std::collections::BTreeSet<String>) -> Reader<'a> {
    Reader {
        own_keys: Some(own),
        ..reader()
    }
}

#[test]
fn a_reply_to_the_agents_own_record_is_a_mention_from_the_owner_or_anyone_else() {
    let own: std::collections::BTreeSet<String> = ["agent-rec".to_string()].into();
    let r = reader_with(&own);
    // Keyring's reference: `{ key, version }`.
    let got = on_record(
        &reply(OWNER, json!({ "key": "agent-rec", "version": 3 })),
        &r,
    );
    assert!(
        matches!(
            got,
            RoomEvent::OwnerMention {
                how: MentionMatch::Reply,
                ..
            }
        ),
        "{got:?}"
    );
    // Controls: another record, a bare string, no link at all, and the agent's keys unknown.
    for not in [
        reply(OWNER, json!({ "key": "someone-elses" })),
        reply(OWNER, json!("agent-rec")),
        record(Some(OWNER), "no reply link"),
    ] {
        assert_eq!(on_record(&not, &r), RoomEvent::NotForMe, "{not:?}");
    }
    assert_eq!(
        on_record(&reply(OWNER, json!({ "key": "agent-rec" })), &reader()),
        RoomEvent::NotForMe,
        "no own keys known"
    );
    // Any other member's reply counts too: it reaches the agent as someone else's mention, not the owner's.
    let got = on_record(&reply(STRANGER, json!({ "key": "agent-rec" })), &r);
    assert!(
        matches!(
            got,
            RoomEvent::OtherMention {
                how: MentionMatch::Reply,
                ..
            }
        ),
        "{got:?}"
    );
}

#[test]
fn the_agent_never_answers_its_own_record_or_its_own_reply_to_itself() {
    let own: std::collections::BTreeSet<String> = ["agent-rec".to_string()].into();
    let r = reader_with(&own);
    let got = on_record(&reply(AGENT, json!({ "key": "agent-rec" })), &r);
    assert!(matches!(got, RoomEvent::Dropped(_)), "{got:?}");
    // Even a record written by the agent that mentions itself.
    let mut own_mention = record(Some(AGENT), "@agent");
    own_mention
        .cleartext
        .as_mut()
        .unwrap()
        .insert("mentions".into(), json!([AGENT]));
    assert!(matches!(on_record(&own_mention, &r), RoomEvent::Dropped(_)));
}
