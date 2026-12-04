//! Two agents must not wake each other through the reply link, and people's replies still wake the agent:
//! the fixed reply's key marks it (a reply to the agent's record whose own record is an agent's fixed reply does not
//! trigger), and a per-room breaker bounds what is left when another implementation writes no marker.

use std::collections::BTreeSet;

use chrono::{DateTime, TimeZone, Utc};
use serde_json::{Map, Value, json};
use vta_agent_memory::connect::mentions::MentionMatch;
use vta_agent_memory::connect::others::fixed_reply_key;
use vta_agent_memory::connect::room_breaker::{
    COOL_DOWN_SECS, MAX_REPLY_ACTIVATIONS, MAX_REPLY_ACTIVATIONS_PER_HOUR, RoomBreaker, Verdict,
    WINDOW_SECS, admit,
};
use vta_agent_memory::connect::room_events::{
    DropReason, FIXED_REPLY_KEY_PREFIX, Reader, RoomEvent, RoomRecord, on_record,
};

const ROOM: &str = "room-1";
const OWNER: &str = "did:webvh:Qm1:alice.example:persona";
const PERSON: &str = "did:webvh:Qm2:bob.example:persona";

struct Agent {
    did: &'static str,
    handle: &'static str,
    own: BTreeSet<String>,
    config: std::path::PathBuf,
    activations: usize,
}

fn rec(key: &str, by: &str, text: &str, in_reply_to: Option<&str>) -> RoomRecord {
    let mut body: Map<String, Value> = json!({ "body": text }).as_object().unwrap().clone();
    if let Some(k) = in_reply_to {
        body.insert("inReplyTo".into(), json!({ "key": k }));
    }
    RoomRecord {
        key: key.into(),
        version: 1,
        status: None,
        created_by: Some(by.into()),
        author: Some(by.into()),
        cleartext: Some(body),
    }
}

fn reader<'a>(a: &'a Agent) -> Reader<'a> {
    Reader {
        agent_did: a.did,
        owner_persona_did: OWNER,
        handle: Some(a.handle),
        own_keys: Some(&a.own),
    }
}

fn at(secs: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(1_800_000_000 + secs, 0).unwrap()
}

fn agent(name: &'static str, dir: &std::path::Path) -> Agent {
    Agent {
        did: name,
        handle: name,
        own: BTreeSet::new(),
        config: dir.join(format!("{name}.json")),
        activations: 0,
    }
}

/// B mentions A by name once; then each agent answers every trigger with a reply to the record that triggered it.
/// `mark`: whether the reply's key carries the fixed-reply marker. Returns the agents and how many steps ran.
fn ping_pong(mark: bool, dir: &std::path::Path) -> (Agent, Agent, usize) {
    let mut a = agent("did:key:A", dir);
    let mut b = agent("did:key:B", dir);
    a.handle = "agent-a";
    b.handle = "agent-b";
    b.own.insert("seed".into());
    let mut next: Option<RoomRecord> = Some(rec("seed", b.did, "@agent-a hello", None));
    let mut steps = 0;
    let mut t = 0;
    while let Some(record) = next.take() {
        steps += 1;
        assert!(steps < 200, "the ping-pong did not stop");
        t += 5;
        // Each agent in turn reads the record; the one that is triggered answers it.
        for who in 0..2 {
            let me = if who == 0 { &mut a } else { &mut b };
            let mut event = on_record(&record, &reader(me));
            let by_reply = matches!(
                &event,
                RoomEvent::OtherMention {
                    how: MentionMatch::Reply,
                    ..
                }
            );
            if by_reply && !admit(&me.config, ROOM, &record.key, at(t)) {
                event = RoomEvent::NotForMe;
            }
            if let RoomEvent::OtherMention { key, .. } = event {
                me.activations += 1;
                let reply_key = if mark {
                    fixed_reply_key(ROOM, &key)
                } else {
                    format!("r{steps}-{}", me.did)
                };
                me.own.insert(reply_key.clone());
                next = Some(rec(&reply_key, me.did, "fixed reply", Some(&key)));
            }
        }
    }
    (a, b, steps)
}

#[test]
fn marked_fixed_replies_stop_the_ping_pong_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b, _) = ping_pong(true, dir.path());
    // A answered B's mention by name; B's reader did not take A's marked reply as a trigger.
    assert_eq!((a.activations, b.activations), (1, 0));
}

#[test]
fn without_the_marker_the_breaker_ends_the_ping_pong_within_its_bound() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b, steps) = ping_pong(false, dir.path());
    // Each agent's breaker lets MAX_REPLY_ACTIVATIONS reply triggers through, then refuses, so the chain ends.
    assert!(
        a.activations <= MAX_REPLY_ACTIVATIONS + 1,
        "{}",
        a.activations
    );
    assert!(
        b.activations <= MAX_REPLY_ACTIVATIONS + 1,
        "{}",
        b.activations
    );
    assert!(steps <= 2 * MAX_REPLY_ACTIVATIONS + 3, "{steps}");
}

#[test]
fn a_persons_reply_to_the_agents_reply_still_triggers() {
    let mut a = agent("did:key:A", std::path::Path::new("."));
    a.own.insert(fixed_reply_key(ROOM, "m1"));
    // The agent's own fixed reply is in its own keys; a person replies to it.
    let own_key = fixed_reply_key(ROOM, "m1");
    let r = rec(
        "person-reply-1",
        PERSON,
        "thanks, and the second part?",
        Some(&own_key),
    );
    assert!(matches!(
        on_record(&r, &reader(&a)),
        RoomEvent::OtherMention {
            how: MentionMatch::Reply,
            ..
        }
    ));
    // The owner's too.
    let r = rec("owner-reply-1", OWNER, "and more?", Some(&own_key));
    assert!(matches!(
        on_record(&r, &reader(&a)),
        RoomEvent::OwnerMention {
            how: MentionMatch::Reply,
            ..
        }
    ));
}

#[test]
fn a_marked_fixed_reply_is_not_a_trigger_but_a_mention_by_name_in_it_still_is() {
    let mut a = agent("did:key:A", std::path::Path::new("."));
    a.handle = "agent-a";
    a.own.insert("mine".into());
    let marked = format!("{FIXED_REPLY_KEY_PREFIX}abc");
    let r = rec(&marked, "did:key:B", "fixed", Some("mine"));
    assert_eq!(
        on_record(&r, &reader(&a)),
        RoomEvent::Dropped(DropReason::AgentFixedReply)
    );
    // The same record under another key is a reply trigger (the marker is the key).
    let r = rec("plain", "did:key:B", "fixed", Some("mine"));
    assert!(matches!(
        on_record(&r, &reader(&a)),
        RoomEvent::OtherMention { .. }
    ));
    // A mention by name is not governed by the marker.
    let r = rec(&marked, "did:key:B", "@agent-a look", Some("mine"));
    assert!(matches!(
        on_record(&r, &reader(&a)),
        RoomEvent::OtherMention {
            how: MentionMatch::Handle,
            ..
        }
    ));
}

#[test]
fn the_agent_never_answers_itself() {
    let mut a = agent("did:key:A", std::path::Path::new("."));
    a.own.insert("mine".into());
    let r = rec("mine-2", a.did, "@agent-a x", Some("mine"));
    assert_eq!(
        on_record(&r, &reader(&a)),
        RoomEvent::Dropped(DropReason::ByThisAgent)
    );
}

#[test]
fn the_breaker_trips_cools_down_and_resets() {
    let mut b = RoomBreaker::default();
    for i in 0..MAX_REPLY_ACTIVATIONS {
        assert_eq!(b.judge(&format!("k{i}"), i as i64), Verdict::Allowed);
    }
    // The same record read again is not a new activation.
    assert_eq!(b.judge("k0", 10), Verdict::Allowed);
    assert_eq!(b.judge("over", 10), Verdict::Tripped);
    assert_eq!(b.judge("later", 11), Verdict::Suspended);
    assert_eq!(
        b.judge("later", 10 + COOL_DOWN_SECS - 1),
        Verdict::Suspended
    );
    // After the cool-down it starts clean and allows the full count again.
    let t = 10 + COOL_DOWN_SECS;
    for i in 0..MAX_REPLY_ACTIVATIONS {
        assert_eq!(b.judge(&format!("n{i}"), t), Verdict::Allowed);
    }
    assert_eq!(b.judge("n-over", t), Verdict::Tripped);
}

#[test]
fn a_person_replying_now_and_then_never_trips_the_breaker() {
    let mut b = RoomBreaker::default();
    // One reply every three minutes, for many hours: under both the short window and the hour.
    for i in 0..200 {
        assert_eq!(
            b.judge(&format!("k{i}"), i * 3 * 60),
            Verdict::Allowed,
            "reply {i}"
        );
    }
}

#[test]
fn a_slow_chain_between_agents_trips_the_hourly_bound() {
    let mut b = RoomBreaker::default();
    // One reply per half window (90 s): never six in three minutes, which alone let two slow agents answer each
    // other without end. The hour catches it.
    let verdicts: Vec<Verdict> = (0..60)
        .map(|i| b.judge(&format!("k{i}"), i * WINDOW_SECS / 2))
        .collect();
    let first_refused = verdicts.iter().position(|v| *v != Verdict::Allowed);
    assert_eq!(first_refused, Some(MAX_REPLY_ACTIVATIONS_PER_HOUR));
}

#[test]
fn the_breaker_is_kept_per_room_and_across_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("config.json");
    for i in 0..MAX_REPLY_ACTIVATIONS {
        assert!(admit(&cfg, ROOM, &format!("k{i}"), at(i as i64)));
    }
    assert!(!admit(&cfg, ROOM, "over", at(10)));
    assert!(!admit(&cfg, ROOM, "again", at(20)));
    // Another room is not affected.
    assert!(admit(&cfg, "room-2", "x", at(20)));
    // Reply triggering resumes after the cool-down.
    assert!(admit(&cfg, ROOM, "after", at(10 + COOL_DOWN_SECS)));
}

#[test]
fn a_reaction_in_a_room_is_dropped_even_on_the_agents_own_message_or_with_its_name() {
    let mut a = agent("did:key:A", std::path::Path::new("."));
    a.own.insert("mine".into());
    for (by, text, reply_to) in [
        (OWNER, "\u{1F44D}", Some("mine")),
        (PERSON, "@did:key:A \u{1F44D}", Some("mine")),
        (OWNER, "\u{1F44D}", None),
    ] {
        let mut r = rec("reaction-1", by, text, reply_to);
        r.cleartext
            .as_mut()
            .unwrap()
            .insert("kind".into(), json!("reaction"));
        assert_eq!(
            on_record(&r, &reader(&a)),
            RoomEvent::Dropped(DropReason::Reaction)
        );
    }
    // The same record without the kind is still a reply to the agent.
    let r = rec("reply-1", OWNER, "\u{1F44D}", Some("mine"));
    assert!(matches!(
        on_record(&r, &reader(&a)),
        RoomEvent::OwnerMention { .. }
    ));
}
