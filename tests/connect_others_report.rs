//! The owner's report of mentions by someone else (plan §3.13; backlog 3 rulings A and B): members' names as the
//! room shows them, one report line per author per room per hour at the window's close with every mention counted,
//! and no report where the room's or the member's name is not known. Each with a control.

use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use vta_agent_memory::connect::others::names::{forget, member_profile_name, name_of, offer};
use vta_agent_memory::connect::others::windows::{
    WINDOW, close_due, count, pending_reports, reports_done,
};
use vta_agent_memory::connect::room_poll::report_closed_windows;

const CHAT: &str = "did:key:z6MkmYfXi4nM8PKsWHzYSta1cwf4pXwXwFWjc8SpqEoRC8XA";
const OWNER: &str = "did:key:z6MkmPWFdqsD1P8hwxfqenM967xtrcCvBh59yAybUV4qJqHC";
const ANA: &str = "did:key:z6MkiCYBdNEg4Mi2tLFFt2RXjDZbechGkR4UbYu1ZL7JqFYh";
const ROOM: &str = "did:webvh:QmRoom:rooms.example";

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-29T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

// --- names ---------------------------------------------------------------------------------------------------

const BO: &str = "did:key:z6MkBoBoBoBoBoBoBoBoBoBoBoBoBoBoBoBoBoBoBoBoBo";
const CY: &str = "did:key:z6MkCyCyCyCyCyCyCyCyCyCyCyCyCyCyCyCyCyCyCyCyCy";

fn name_body(title: &str) -> serde_json::Map<String, Value> {
    json!({ "kind": "memberProfile", "title": title, "body": "" })
        .as_object()
        .unwrap()
        .clone()
}

fn named(config: &Path, key: &str, version: u64, author: &str, title: &str, stored: &str) {
    offer(
        config,
        ROOM,
        key,
        author,
        &name_body(title),
        Some(stored),
        Some(version),
    )
    .unwrap();
}

#[test]
fn an_authors_name_is_their_heaviest_current_record_in_any_order() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    named(&config, "p2", 4, ANA, "Ana B.", "2026-11-29T11:00:00Z");
    named(&config, "p1", 3, ANA, "Ana", "2026-11-29T10:00:00Z");
    assert_eq!(
        name_of(&config, ROOM, ANA).as_deref(),
        Some("Ana B."),
        "the latest stored, whatever order read in"
    );
    // Of two stored at once, the greater version.
    named(&config, "p3", 7, ANA, "Ana C.", "2026-11-29T11:00:00Z");
    assert_eq!(name_of(&config, ROOM, ANA).as_deref(), Some("Ana C."));
    // Control: names are per room.
    assert_eq!(
        name_of(&config, "did:webvh:QmOther:rooms.example", ANA),
        None
    );
}

#[test]
fn a_retracted_record_leaves_the_name_an_older_one_gives() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    named(&config, "old", 1, ANA, "Ana", "2026-11-29T09:00:00Z");
    named(&config, "new", 2, ANA, "Ana B.", "2026-11-29T10:00:00Z");
    assert_eq!(name_of(&config, ROOM, ANA).as_deref(), Some("Ana B."));
    forget(&config, ROOM, "new").unwrap();
    assert_eq!(
        name_of(&config, ROOM, ANA).as_deref(),
        Some("Ana"),
        "the older record still names her"
    );
}

#[test]
fn a_record_another_member_rewrote_names_them_not_its_first_author() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    named(&config, "k", 1, BO, "Bo", "2026-11-29T09:00:00Z");
    assert_eq!(name_of(&config, ROOM, BO).as_deref(), Some("Bo"));
    // Cy rewrites Bo's record: its current version is Cy's.
    named(&config, "k", 2, CY, "Cy", "2026-11-29T10:00:00Z");
    assert_eq!(
        name_of(&config, ROOM, BO),
        None,
        "no name for Bo from Cy's version"
    );
    assert_eq!(name_of(&config, ROOM, CY).as_deref(), Some("Cy"));
}

#[test]
fn only_a_record_passing_the_member_profile_check_gives_a_name() {
    assert_eq!(
        member_profile_name(&name_body("Ana")).as_deref(),
        Some("Ana")
    );
    assert_eq!(
        member_profile_name(&name_body(&"a".repeat(64))).as_deref(),
        Some("a".repeat(64).as_str())
    );
    for (label, body) in [
        ("65 code points", name_body(&"a".repeat(65))),
        ("100 code points", name_body(&"b".repeat(100))),
        ("a line break", name_body("Ana\nB")),
        ("a control character", name_body("Ana\u{0007}")),
        (
            "a body that is not empty",
            json!({ "kind": "memberProfile", "title": "Ana", "body": "hi" })
                .as_object()
                .unwrap()
                .clone(),
        ),
        (
            "another member",
            json!({ "kind": "memberProfile", "title": "Ana", "body": "", "tags": [] })
                .as_object()
                .unwrap()
                .clone(),
        ),
        (
            "another kind",
            json!({ "kind": "message", "title": "Ana", "body": "" })
                .as_object()
                .unwrap()
                .clone(),
        ),
        ("a withdrawal", name_body("   ")),
    ] {
        assert_eq!(member_profile_name(&body), None, "{label}");
    }
    // A record the check refuses still weighs for its author: if it is the heaviest, there is no name.
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    named(&config, "p1", 1, ANA, "Ana", "2026-11-29T09:00:00Z");
    named(
        &config,
        "p2",
        2,
        ANA,
        &"x".repeat(100),
        "2026-11-29T10:00:00Z",
    );
    assert_eq!(name_of(&config, ROOM, ANA), None);
}

// --- windows -----------------------------------------------------------------------------------------------------

#[test]
fn a_window_counts_every_mention_for_an_hour_then_closes() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    count(&config, ROOM, CHAT, ANA, "m1", true, now()).unwrap();
    count(
        &config,
        ROOM,
        CHAT,
        ANA,
        "mm1",
        false,
        now() + Duration::minutes(30),
    )
    .unwrap();
    count(
        &config,
        ROOM,
        CHAT,
        ANA,
        "mm2",
        false,
        now() + Duration::minutes(59),
    )
    .unwrap();
    assert!(
        close_due(&config, now() + WINDOW - Duration::seconds(1))
            .unwrap()
            .is_empty(),
        "still open"
    );
    let closed = close_due(&config, now() + WINDOW).unwrap();
    assert_eq!(closed.len(), 1);
    assert_eq!(
        (closed[0].count, closed[0].replied),
        (3, true),
        "answered or not, and the reply went once"
    );
    // Control: a mention after it closed opens a new one.
    count(
        &config,
        ROOM,
        CHAT,
        ANA,
        "mm3",
        false,
        now() + WINDOW + Duration::minutes(1),
    )
    .unwrap();
    assert!(close_due(&config, now() + WINDOW).unwrap().is_empty());
}

// --- the report --------------------------------------------------------------------------------------------------

fn offered(config: &Path, room_name: Option<&str>, version: &str) {
    let introduction = vta_agent_memory::connect::introduction::Introduction {
        id: "urn:uuid:00000000-0000-4000-8000-000000000301".into(),
        issued_at: Utc::now(),
        chat_did: CHAT.into(),
        owner_persona_did: OWNER.into(),
        mediator_did: "did:webvh:QmMediator:mailbox.example.org".into(),
        vta_did: "did:webvh:QmVta:vta.example.org".into(),
    };
    std::fs::write(
        vta_agent_memory::connect::owner::introduction_path(config),
        serde_json::to_string(&introduction).unwrap(),
    )
    .unwrap();
    let mut offer = json!({ "version": version, "roomId": ROOM, "hostDid": "did:webvh:QmHost:host.example", "tier": "open" });
    if let Some(n) = room_name {
        offer["roomName"] = json!(n);
    }
    vta_agent_memory::connect::room_offer::apply(
        config,
        offer.as_object().unwrap(),
        CHAT,
        now(),
        "urn:uuid:00000000-0000-4000-8000-000000000001",
        Some(&[] as &[String]),
    )
    .unwrap()
    .unwrap();
}

#[test]
fn a_closed_window_becomes_one_report_naming_the_member_and_the_room() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    offered(&config, Some("Book club"), "1.1");
    named(&config, "p1", 1, ANA, "Ana", "2026-11-29T10:00:00Z");
    count(&config, ROOM, CHAT, ANA, "m2", true, now()).unwrap();
    count(
        &config,
        ROOM,
        CHAT,
        ANA,
        "mm4",
        false,
        now() + Duration::minutes(10),
    )
    .unwrap();
    report_closed_windows(&config, now() + Duration::minutes(30));
    assert!(
        pending_reports(&config).unwrap().is_empty(),
        "not before the window closes"
    );
    report_closed_windows(&config, now() + WINDOW);
    let reports = pending_reports(&config).unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].offered_by, CHAT);
    assert_eq!(
        Value::Object(reports[0].payload.clone()),
        json!({ "version": "1.0", "member": "Ana", "room": "Book club", "count": 2, "replied": true })
    );
    reports_done(&config, reports[0].seq).unwrap();
    assert!(pending_reports(&config).unwrap().is_empty());
}

#[test]
fn no_report_without_the_rooms_name_or_the_members() {
    // A 1.0 offer names no room.
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    offered(&config, None, "1.0");
    named(&config, "p1", 1, ANA, "Ana", "2026-11-29T10:00:00Z");
    count(&config, ROOM, CHAT, ANA, "m3", false, now()).unwrap();
    report_closed_windows(&config, now() + WINDOW);
    assert!(pending_reports(&config).unwrap().is_empty(), "no room name");
    // A member with no name record.
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    offered(&config, Some("Book club"), "1.1");
    count(&config, ROOM, CHAT, ANA, "m4", false, now()).unwrap();
    report_closed_windows(&config, now() + WINDOW);
    assert!(
        pending_reports(&config).unwrap().is_empty(),
        "no member name"
    );
}

#[test]
fn a_room_name_is_taken_from_the_offer_only_when_keyring_would_draw_it() {
    use vta_agent_memory::connect::room_offer::current;
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    offered(&config, Some("Book club"), "1.1");
    assert_eq!(current(&config)[0].room_name.as_deref(), Some("Book club"));
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    offered(&config, Some("Book\u{FEFF} club"), "1.1");
    assert_eq!(
        current(&config)[0].room_name,
        None,
        "not a name Keyring would draw"
    );
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    offered(&config, None, "1.0");
    assert_eq!(current(&config)[0].room_name, None, "a 1.0 offer has none");
}

#[test]
fn a_mention_read_again_on_a_later_pass_is_counted_once_in_its_window() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    // A room held for another pass reads the same record three times.
    for _ in 0..3 {
        count(&config, ROOM, CHAT, ANA, "room:s1", false, now()).unwrap();
    }
    count(
        &config,
        ROOM,
        CHAT,
        ANA,
        "room:s2",
        false,
        now() + Duration::minutes(1),
    )
    .unwrap();
    let closed = close_due(&config, now() + WINDOW).unwrap();
    assert_eq!(
        closed[0].count, 2,
        "two mentions, however many passes read them"
    );
}

#[test]
fn the_length_is_counted_both_as_written_and_after_nfc() {
    // U+0958 normalises to two code points: 32 pass (64 after NFC), 33 do not (66 after NFC, though 33 as written).
    assert!(member_profile_name(&name_body(&"\u{0958}".repeat(32))).is_some());
    assert_eq!(
        member_profile_name(&name_body(&"\u{0958}".repeat(33))),
        None
    );
    // A decomposed é is two code points as written and one after NFC: 32 pass (64 written), 33 do not (66 written).
    assert!(member_profile_name(&name_body(&"e\u{301}".repeat(32))).is_some());
    assert_eq!(
        member_profile_name(&name_body(&"e\u{301}".repeat(33))),
        None
    );
}
