//! Keyring's room offers and the agent's room registry (RM1): an `open` offer is recorded and recall reads it, a newer
//! offer for a room replaces the recorded one and an older one changes nothing, a tier other than `open` is refused
//! with nothing recorded, and memories the offer names beyond the agent's own grant nothing.

use chrono::{DateTime, Duration, Utc};
use serde_json::{Map, Value, json};
use vta_agent_memory::connect::room_offer::{
    OfferOutcome, OfferRefusal, offered, registry_path, with_offered,
};
use vta_agent_memory::rooms::RoomSource;

/// The chat identity of the pairing the tests' rooms are offered under.
const CHAT: &str = "did:key:z6MkmYfXi4nM8PKsWHzYSta1cwf4pXwXwFWjc8SpqEoRC8XA";

/// Introduce `chat_did` beside `config`: the pairing whose offered rooms are read.
fn introduce(config: &std::path::Path, chat_did: &str) {
    let introduction = vta_agent_memory::connect::introduction::Introduction {
        id: "urn:uuid:00000000-0000-4000-8000-000000000301".into(),
        issued_at: chrono::Utc::now(),
        chat_did: chat_did.into(),
        owner_persona_did: "did:key:z6MkmPWFdqsD1P8hwxfqenM967xtrcCvBh59yAybUV4qJqHC".into(),
        mediator_did: "did:webvh:QmMediator:mailbox.example.org".into(),
        vta_did: "did:webvh:QmVta:vta.example.org".into(),
    };
    std::fs::write(
        vta_agent_memory::connect::owner::introduction_path(config),
        serde_json::to_string(&introduction).unwrap(),
    )
    .unwrap();
}

/// `room_offer::apply` from [`CHAT`], the current pairing, introduced first.
fn apply(
    config: &std::path::Path,
    payload: &serde_json::Map<String, serde_json::Value>,
    issued_at: chrono::DateTime<chrono::Utc>,
    offer_id: &str,
    bound: Option<&[String]>,
) -> anyhow::Result<
    Result<
        vta_agent_memory::connect::room_offer::OfferOutcome,
        vta_agent_memory::connect::room_offer::OfferRefusal,
    >,
> {
    if !vta_agent_memory::connect::owner::introduction_path(config).exists() {
        introduce(config, CHAT);
    }
    vta_agent_memory::connect::room_offer::apply(config, payload, CHAT, issued_at, offer_id, bound)
}

const ROOM: &str = "did:webvh:QmRoom:rooms.example";
const HOST: &str = "did:webvh:QmHost:community.example";

fn at(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

/// The control vectors' room offer, at `tier`, hosted by `host`.
fn offer(tier: &str, host: &str, contexts: Value) -> Map<String, Value> {
    json!({ "version": "1.0", "roomId": ROOM, "hostDid": host, "tier": tier,
            "handleToMention": "notes-helper-qvi7", "contexts": contexts })
    .as_object()
    .unwrap()
    .clone()
}

fn bound() -> Vec<String> {
    vec!["keyring-memory-abcde12345".to_string()]
}

#[test]
fn an_open_offer_is_recorded_and_recall_reads_its_room() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let t = at("2026-11-29T10:00:00Z");
    let o = offer("open", HOST, json!(["keyring-memory-abcde12345"]));
    assert_eq!(
        apply(
            &config,
            &o,
            t,
            "urn:uuid:00000000-0000-4000-8000-000000000001",
            Some(&bound()[..])
        )
        .unwrap(),
        Ok(OfferOutcome::Added {
            room_id: ROOM.into()
        })
    );
    let recorded = offered(&config);
    assert_eq!(recorded.len(), 1);
    assert!(!recorded[0].contexts_differ);
    assert_eq!(
        recorded[0].handle_to_mention.as_deref(),
        Some("notes-helper-qvi7")
    );
    // Recall reads it beside the configured rooms, once even when the configuration names it too.
    let configured = vec![RoomSource {
        room_id: "did:webvh:QmOther:rooms.example".into(),
        host: HOST.into(),
        member: None,
        label: None,
    }];
    let rooms = with_offered(configured.clone(), &config);
    assert_eq!(rooms.len(), 2);
    assert!(rooms.iter().any(|r| r.room_id == ROOM && r.host == HOST));
    let mut both = configured;
    both.push(RoomSource {
        room_id: ROOM.into(),
        host: HOST.into(),
        member: None,
        label: Some("Book club".into()),
    });
    let rooms = with_offered(both, &config);
    assert_eq!(rooms.iter().filter(|r| r.room_id == ROOM).count(), 1);
    // The configured room's own entry is the one kept, with its label: an offer never replaces it.
    let kept = rooms.iter().find(|r| r.room_id == ROOM).unwrap();
    assert_eq!(kept.label.as_deref(), Some("Book club"));
    // The registry is owner-only.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(registry_path(&config))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "{mode:o}");
    }
}

#[test]
fn a_newer_offer_replaces_the_rooms_record_and_an_older_one_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let t = at("2026-11-29T10:00:00Z");
    apply(
        &config,
        &offer("open", HOST, json!([])),
        t,
        "urn:uuid:00000000-0000-4000-8000-000000000001",
        Some(&bound()[..]),
    )
    .unwrap()
    .unwrap();
    let moved = "did:webvh:QmHost:moved.example";
    assert_eq!(
        apply(
            &config,
            &offer("open", moved, json!([])),
            t + Duration::seconds(1),
            "urn:uuid:00000000-0000-4000-8000-000000000002",
            Some(&bound()[..])
        )
        .unwrap(),
        Ok(OfferOutcome::Updated {
            room_id: ROOM.into()
        })
    );
    assert_eq!(offered(&config)[0].host_did, moved);
    // Older than the one recorded, and at the same time: nothing changes.
    for when in [t, t + Duration::seconds(1)] {
        assert_eq!(
            apply(
                &config,
                &offer("open", HOST, json!([])),
                when,
                "urn:uuid:00000000-0000-4000-8000-000000000003",
                Some(&bound()[..])
            )
            .unwrap(),
            Ok(OfferOutcome::Ignored {
                room_id: ROOM.into()
            })
        );
        assert_eq!(offered(&config)[0].host_did, moved);
    }
}

#[test]
fn a_tier_other_than_open_is_refused_and_nothing_is_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let t = at("2026-11-29T10:00:00Z");
    for tier in ["attributed", "private", "Open", ""] {
        let got = apply(
            &config,
            &offer(tier, HOST, json!([])),
            t,
            "urn:uuid:00000000-0000-4000-8000-000000000001",
            Some(&bound()[..]),
        )
        .unwrap();
        match (tier, got) {
            ("", Err(OfferRefusal::Missing("tier"))) => {}
            (_, Err(OfferRefusal::TierNotOffered(t))) => assert_eq!(t, tier),
            (_, other) => panic!("{tier:?}: {other:?}"),
        }
        assert!(offered(&config).is_empty(), "{tier:?} recorded nothing");
        assert!(!registry_path(&config).exists());
    }
    // A missing room or host is refused too.
    let mut no_host = offer("open", HOST, json!([]));
    no_host.remove("hostDid");
    assert_eq!(
        apply(
            &config,
            &no_host,
            t,
            "urn:uuid:00000000-0000-4000-8000-000000000001",
            Some(&bound()[..])
        )
        .unwrap(),
        Err(OfferRefusal::Missing("hostDid"))
    );
    // Control: the same offer at `open` is recorded.
    assert!(matches!(
        apply(
            &config,
            &offer("open", HOST, json!([])),
            t,
            "urn:uuid:00000000-0000-4000-8000-000000000001",
            Some(&bound()[..])
        )
        .unwrap(),
        Ok(OfferOutcome::Added { .. })
    ));
}

#[test]
fn memories_an_offer_names_beyond_the_agents_own_are_recorded_as_differing_and_grant_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let t = at("2026-11-29T10:00:00Z");
    apply(
        &config,
        &offer(
            "open",
            HOST,
            json!(["keyring-memory-abcde12345", "keyring-memory-zzzzz99999"]),
        ),
        t,
        "urn:uuid:00000000-0000-4000-8000-000000000001",
        Some(&bound()[..]),
    )
    .unwrap()
    .unwrap();
    let recorded = &offered(&config)[0];
    assert!(recorded.contexts_differ);
    // Recall's room list is the same either way: a room, never a memory.
    assert_eq!(with_offered(Vec::new(), &config).len(), 1);
    // Control: the agent's own set, and none named, do not differ.
    for contexts in [json!(["keyring-memory-abcde12345"]), json!([])] {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.json");
        apply(
            &config,
            &offer("open", HOST, contexts.clone()),
            t,
            "urn:uuid:00000000-0000-4000-8000-000000000001",
            Some(&bound()[..]),
        )
        .unwrap()
        .unwrap();
        assert!(!offered(&config)[0].contexts_differ, "{contexts}");
    }
}

#[test]
fn an_agent_whose_memories_cannot_be_read_marks_no_offer_as_differing() {
    let t = at("2026-11-29T10:00:00Z");
    let naming_others = json!(["keyring-memory-zzzzz99999"]);
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    apply(
        &config,
        &offer("open", HOST, naming_others.clone()),
        t,
        "urn:uuid:00000000-0000-4000-8000-000000000001",
        None,
    )
    .unwrap()
    .unwrap();
    assert!(
        !offered(&config)[0].contexts_differ,
        "nothing to compare with, so nothing differs"
    );
    // Control: with the memories known, the same offer differs.
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    apply(
        &config,
        &offer("open", HOST, naming_others),
        t,
        "urn:uuid:00000000-0000-4000-8000-000000000001",
        Some(&bound()[..]),
    )
    .unwrap()
    .unwrap();
    assert!(offered(&config)[0].contexts_differ);
}

#[test]
fn the_registry_is_replaced_whole_and_leaves_no_temporary_file() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let t = at("2026-11-29T10:00:00Z");
    apply(
        &config,
        &offer("open", HOST, json!([])),
        t,
        "urn:uuid:00000000-0000-4000-8000-000000000001",
        Some(&bound()[..]),
    )
    .unwrap()
    .unwrap();
    #[cfg(unix)]
    let before = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(registry_path(&config)).unwrap().ino()
    };
    apply(
        &config,
        &offer("open", "did:webvh:QmHost:moved.example", json!([])),
        t + Duration::seconds(1),
        "urn:uuid:00000000-0000-4000-8000-000000000002",
        Some(&bound()[..]),
    )
    .unwrap()
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_ne!(
            std::fs::metadata(registry_path(&config)).unwrap().ino(),
            before,
            "a new file, renamed over"
        );
    }
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(!names.iter().any(|n| n.ends_with(".tmp")), "{names:?}");
    // Control: the update is what was written.
    assert_eq!(
        offered(&config)[0].host_did,
        "did:webvh:QmHost:moved.example"
    );
}
