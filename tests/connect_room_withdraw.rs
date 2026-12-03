//! Withdrawing a room from the registry (`keyring/agent/room-withdraw/1.0`), and a reply to the agent's own record
//! as a trigger. The envelope gate is tested in `connect_owner.rs`.

use chrono::{DateTime, Duration, Utc};
use serde_json::{Map, Value, json};
use vta_agent_memory::connect::room_offer::{
    OfferOutcome, OfferRefusal, WithdrawOutcome, apply, offered, withdraw,
};

const CHAT: &str = "did:key:z6MkmYfXi4nM8PKsWHzYSta1cwf4pXwXwFWjc8SpqEoRC8XA";
const ROOM: &str = "did:webvh:QmRoom:rooms.example";
const OTHER_ROOM: &str = "did:webvh:QmRoom:other.example";

fn t(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

fn offer_of(
    room: &str,
    issued: DateTime<Utc>,
    config: &std::path::Path,
    from: &str,
) -> OfferOutcome {
    let p = json!({ "roomId": room, "hostDid": "did:webvh:QmHost:h.example", "tier": "open" });
    apply(
        config,
        p.as_object().unwrap(),
        from,
        issued,
        &format!("urn:uuid:{}", issued.timestamp()),
        None,
    )
    .unwrap()
    .unwrap()
}

fn payload(room: &str) -> Map<String, Value> {
    json!({ "roomId": room }).as_object().unwrap().clone()
}

#[test]
fn a_withdrawal_removes_the_room_once_and_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    offer_of(ROOM, t("2026-12-03T10:00:00Z"), &config, CHAT);
    offer_of(OTHER_ROOM, t("2026-12-03T10:00:01Z"), &config, CHAT);
    let at = t("2026-12-03T11:00:00Z");
    assert_eq!(
        withdraw(&config, &payload(ROOM), CHAT, at)
            .unwrap()
            .unwrap(),
        WithdrawOutcome::Removed {
            room_id: ROOM.into()
        }
    );
    let left: Vec<_> = offered(&config).into_iter().map(|r| r.room_id).collect();
    assert_eq!(left, vec![OTHER_ROOM.to_string()], "only that room");
    // Again: nothing recorded, so a no-op.
    assert_eq!(
        withdraw(&config, &payload(ROOM), CHAT, at + Duration::seconds(5))
            .unwrap()
            .unwrap(),
        WithdrawOutcome::Unknown {
            room_id: ROOM.into()
        }
    );
    // A room never offered: a no-op.
    assert_eq!(
        withdraw(&config, &payload("did:webvh:QmNo:x"), CHAT, at)
            .unwrap()
            .unwrap(),
        WithdrawOutcome::Unknown {
            room_id: "did:webvh:QmNo:x".into()
        }
    );
    assert_eq!(offered(&config).len(), 1);
}

#[test]
fn a_withdrawal_needs_a_roomid() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    assert_eq!(
        withdraw(&config, &Map::new(), CHAT, t("2026-12-03T11:00:00Z")).unwrap(),
        Err(OfferRefusal::Missing("roomId"))
    );
}

#[test]
fn a_withdrawal_older_than_the_offer_or_for_another_pairings_room_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    offer_of(ROOM, t("2026-12-03T10:00:00Z"), &config, CHAT);
    assert_eq!(
        withdraw(&config, &payload(ROOM), CHAT, t("2026-12-03T09:00:00Z"))
            .unwrap()
            .unwrap(),
        WithdrawOutcome::Ignored {
            room_id: ROOM.into()
        }
    );
    assert_eq!(
        withdraw(
            &config,
            &payload(ROOM),
            "did:key:z6MkAnotherChat",
            t("2026-12-03T11:00:00Z")
        )
        .unwrap()
        .unwrap(),
        WithdrawOutcome::Ignored {
            room_id: ROOM.into()
        }
    );
    assert_eq!(offered(&config).len(), 1);
}

#[test]
fn an_older_offer_applied_again_does_not_undo_a_withdrawal_but_a_newer_one_does() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let offered_at = t("2026-12-03T10:00:00Z");
    offer_of(ROOM, offered_at, &config, CHAT);
    withdraw(&config, &payload(ROOM), CHAT, t("2026-12-03T11:00:00Z"))
        .unwrap()
        .unwrap();
    // The restart's re-application of the kept offer.
    assert_eq!(
        offer_of(ROOM, offered_at, &config, CHAT),
        OfferOutcome::Ignored {
            room_id: ROOM.into()
        }
    );
    assert!(offered(&config).is_empty());
    // An offer issued later is the explicit way back, and the marker is gone after it.
    assert!(matches!(
        offer_of(ROOM, t("2026-12-03T12:00:00Z"), &config, CHAT),
        OfferOutcome::Added { .. }
    ));
    assert_eq!(offered(&config).len(), 1);
    // And withdrawn again later, it goes again.
    assert!(matches!(
        withdraw(&config, &payload(ROOM), CHAT, t("2026-12-03T13:00:00Z"))
            .unwrap()
            .unwrap(),
        WithdrawOutcome::Removed { .. }
    ));
}

#[test]
fn a_withdrawal_drops_the_rooms_read_place_and_own_record_keys() {
    use vta_agent_memory::connect::{room_own, room_read};
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    offer_of(ROOM, t("2026-12-03T10:00:00Z"), &config, CHAT);
    offer_of(OTHER_ROOM, t("2026-12-03T10:00:01Z"), &config, CHAT);
    for room in [ROOM, OTHER_ROOM] {
        room_own::remember(&config, room, &["k1".to_string()]).unwrap();
        room_read::commit(
            &config,
            &room_read::Polled {
                room_id: room.into(),
                offered_by: CHAT.into(),
                records: vec![],
                through: 9,
                baseline: false,
                complete: true,
                unread: vec![],
                own_keys: vec![],
            },
        )
        .unwrap();
    }
    withdraw(&config, &payload(ROOM), CHAT, t("2026-12-03T11:00:00Z"))
        .unwrap()
        .unwrap();
    assert!(room_read::place(&config, ROOM).is_none());
    assert!(room_own::keys(&config, ROOM).is_empty());
    // Control: the other room keeps both.
    assert!(room_read::place(&config, OTHER_ROOM).is_some());
    assert_eq!(room_own::keys(&config, OTHER_ROOM).len(), 1);
}
