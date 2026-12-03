//! The fixed reply to a mention by someone else (plan §3.13, "Answers other people" off): its text by the owner's
//! locale and never an unreviewed wording, its limits, and its write to the room's host through the room writer, with
//! no `@<handle>` and no `mentions`. Each with a control.

mod common;

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use vta_agent_memory::connect::others::limiter::{self, Limit, PER_HOUR};
use vta_agent_memory::connect::others::reply::{MESSAGES, fixed_reply, reply_in};
use vta_agent_memory::connect::others::{Answered, answer, fixed_reply_key};
use vta_agent_memory::connect::room_poll::OtherMention;
use vta_agent_memory::connect::room_write::{HostPort, PUT, RoomVta};
use vta_sdk::error::VtaError;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vta_sdk::trust_task_sign::{HolderKey, build_signed_with};

const CHAT: &str = "did:key:z6MkmYfXi4nM8PKsWHzYSta1cwf4pXwXwFWjc8SpqEoRC8XA";
const OWNER: &str = "did:key:z6MkmPWFdqsD1P8hwxfqenM967xtrcCvBh59yAybUV4qJqHC";
const STRANGER: &str = "did:key:z6MkiCYBdNEg4Mi2tLFFt2RXjDZbechGkR4UbYu1ZL7JqFYh";
const ROOM: &str = "did:webvh:QmRoom:rooms.example";
/// The base the host DID advertises; the plugin posts to it with `/trust-tasks` appended.
const BASE: &str = "https://host.example/v1";
/// Where the plugin posts.
const ENDPOINT: &str = "https://host.example/v1/trust-tasks";
const EN: &str = "I'm an AI agent and I can't respond to anyone but the person I work for.";

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-29T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

// --- the text ------------------------------------------------------------------------------------------------------

#[test]
fn the_reply_is_englishs_until_a_wording_is_reviewed() {
    assert_eq!(fixed_reply("en"), EN);
    // fr and pt-br are PROPOSED in the vector: the reply stays English.
    assert_eq!(fixed_reply("fr"), EN);
    assert_eq!(fixed_reply("pt-br"), EN);
    assert_eq!(fixed_reply("de"), EN, "a locale not there at all");
    // Control: once a wording is marked reviewed, it is the one sent.
    let mut v: Value = serde_json::from_str(MESSAGES).unwrap();
    v["source"]["fr"] = json!({ "reviewed": "2026-12-01" });
    assert_eq!(
        reply_in(&v, "fr"),
        "Je suis un agent IA et je ne peux répondre qu'à la personne pour qui je travaille."
    );
    assert_eq!(reply_in(&v, "pt-br"), EN, "only the reviewed one");
}

#[test]
fn messages_json_is_keyrings_vector() {
    let v: Value = serde_json::from_str(MESSAGES).unwrap();
    assert_eq!(v["en"], EN, "the plan's text");
    assert_eq!(v["source"]["en"], "plan §3.13");
    assert_eq!(v["version"], 1);
}

// --- the limits ----------------------------------------------------------------------------------------------------

#[test]
fn one_reply_per_author_per_room_per_hour_and_twenty_an_hour_in_all() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    assert_eq!(limiter::check(&config, STRANGER, ROOM, now()), Ok(()));
    limiter::record(&config, STRANGER, ROOM, now()).unwrap();
    assert_eq!(
        limiter::check(&config, STRANGER, ROOM, now() + Duration::minutes(59)),
        Err(Limit::AuthorInRoom)
    );
    // Control: another room, and the same room an hour on.
    assert_eq!(
        limiter::check(&config, STRANGER, "did:webvh:QmOther:rooms.example", now()),
        Ok(())
    );
    assert_eq!(
        limiter::check(&config, STRANGER, ROOM, now() + Duration::minutes(60)),
        Ok(())
    );
    // Twenty in an hour across rooms, then none until the hour passes.
    for i in 1..PER_HOUR {
        limiter::record(&config, &format!("did:key:z6Mk{i}"), ROOM, now()).unwrap();
    }
    assert_eq!(
        limiter::check(&config, "did:key:z6MkNew", ROOM, now()),
        Err(Limit::Hourly)
    );
    assert_eq!(
        limiter::check(&config, "did:key:z6MkNew", ROOM, now() + Duration::hours(1)),
        Ok(())
    );
}

#[test]
fn the_limits_survive_a_restart_and_are_owner_only() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    limiter::record(&config, STRANGER, ROOM, now()).unwrap();
    // A new process reads the same file.
    assert_eq!(
        limiter::check(&config, STRANGER, ROOM, now()),
        Err(Limit::AuthorInRoom)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(limiter::limits_path(&config))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "{mode:o}");
    }
}

// --- the write -----------------------------------------------------------------------------------------------------

struct Party {
    did: String,
    key: HolderKey,
}

fn party() -> Party {
    let (did, private) = common::did_key();
    Party {
        key: HolderKey::from_did_key(&did, &private).unwrap(),
        did,
    }
}

fn offered_room(host_did: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let introduction = vta_agent_memory::connect::introduction::Introduction {
        id: "urn:uuid:00000000-0000-4000-8000-000000000301".into(),
        issued_at: Utc::now(),
        chat_did: CHAT.into(),
        owner_persona_did: OWNER.into(),
        mediator_did: "did:webvh:QmMediator:mailbox.example.org".into(),
        vta_did: "did:webvh:QmVta:vta.example.org".into(),
    };
    std::fs::write(
        vta_agent_memory::connect::owner::introduction_path(&config),
        serde_json::to_string(&introduction).unwrap(),
    )
    .unwrap();
    let offer = json!({ "version": "1.0", "roomId": ROOM, "hostDid": host_did, "tier": "open" });
    vta_agent_memory::connect::room_offer::apply(
        &config,
        offer.as_object().unwrap(),
        CHAT,
        now(),
        "urn:uuid:00000000-0000-4000-8000-000000000001",
        Some(&[] as &[String]),
    )
    .unwrap()
    .unwrap();
    (dir, config)
}

#[derive(Default)]
struct FakeVta {
    no_leaf: RefCell<bool>,
}

impl RoomVta for FakeVta {
    async fn present_write(&self, room_id: &str) -> Result<Value, VtaError> {
        if *self.no_leaf.borrow() {
            return Err(VtaError::Validation("no room-present grant".into()));
        }
        Ok(json!({ "presentation": { "room": room_id, "leaf": "w" } }))
    }
    async fn check_members(&self, _: &str, _: &str, _: &Value) -> Result<(), VtaError> {
        Ok(())
    }
}

struct FakeHost {
    document: Value,
    signer: Party,
    answer_to: String,
    posts: RefCell<Vec<(String, Value)>>,
    resolver: TrustTaskVmResolver,
}

impl FakeHost {
    fn new(host: Party, agent_did: &str) -> Self {
        Self {
            document: json!({ "id": host.did, "service": [
                { "id": "#tt", "type": "TrustTaskHTTPS", "serviceEndpoint": BASE } ] }),
            signer: host,
            answer_to: agent_did.into(),
            posts: RefCell::new(Vec::new()),
            resolver: TrustTaskVmResolver::did_key_only(),
        }
    }
}

impl HostPort for FakeHost {
    async fn host_document(&self, _: &str) -> Result<Value, String> {
        Ok(self.document.clone())
    }
    async fn post(&self, url: &str, body: String) -> Result<String, String> {
        let request: Value = serde_json::from_str(&body).unwrap();
        self.posts.borrow_mut().push((url.into(), request.clone()));
        let key = request["payload"]["key"].clone();
        build_signed_with(
            PUT,
            json!({ "key": key, "version": 1 }),
            &self.signer.key,
            &self.answer_to,
        )
        .await
        .map_err(|e| e.to_string())
    }
    fn resolver(&self) -> &TrustTaskVmResolver {
        &self.resolver
    }
}

fn mention(key: &str) -> OtherMention {
    OtherMention {
        room_id: ROOM.into(),
        author: STRANGER.into(),
        key: key.into(),
        version: 1,
        delivered: false,
    }
}

#[tokio::test]
async fn the_fixed_reply_goes_to_the_rooms_host_in_reply_to_the_mention_with_no_handle_and_no_mentions()
 {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let h = FakeHost::new(host, &agent.did);
    let a = answer(
        &config,
        &FakeVta::default(),
        &h,
        &agent.key,
        &mention("m1"),
        "fr",
        now(),
    )
    .await
    .unwrap();
    assert_eq!(a, Answered::Replied);
    let posts = h.posts.borrow().clone();
    assert_eq!(posts.len(), 1);
    assert_eq!(
        posts[0].0, ENDPOINT,
        "the room's host, at the endpoint its document names"
    );
    let payload = &posts[0].1["payload"];
    assert_eq!(payload["roomId"], ROOM);
    assert_eq!(payload["key"], fixed_reply_key(ROOM, "m1"));
    assert_eq!(
        payload["cleartext"],
        json!({ "body": EN, "inReplyTo": { "key": "m1" } })
    );
    let body = payload["cleartext"].to_string();
    assert!(!body.contains('@') && payload["cleartext"].get("mentions").is_none());
}

#[tokio::test]
async fn a_limited_mention_is_not_answered() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let h = FakeHost::new(host, &agent.did);
    let vta = FakeVta::default();
    answer(&config, &vta, &h, &agent.key, &mention("m1"), "en", now())
        .await
        .unwrap();
    let again = answer(
        &config,
        &vta,
        &h,
        &agent.key,
        &mention("m2"),
        "en",
        now() + Duration::minutes(5),
    )
    .await
    .unwrap();
    assert_eq!(again, Answered::Limited(Limit::AuthorInRoom));
    assert_eq!(h.posts.borrow().len(), 1, "nothing written for the second");
}

#[tokio::test]
async fn a_reply_that_could_not_be_written_does_not_use_up_the_hour() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let h = FakeHost::new(host, &agent.did);
    let vta = FakeVta::default();
    *vta.no_leaf.borrow_mut() = true;
    let a = answer(&config, &vta, &h, &agent.key, &mention("m1"), "en", now())
        .await
        .unwrap();
    assert_eq!(a, Answered::NotWritten("no-write-leaf".into()));
    assert!(!a.replied());
    // Control: with a leaf, the next mention in the same hour is answered.
    *vta.no_leaf.borrow_mut() = false;
    let b = answer(
        &config,
        &vta,
        &h,
        &agent.key,
        &mention("m2"),
        "en",
        now() + Duration::minutes(5),
    )
    .await
    .unwrap();
    assert_eq!(b, Answered::Replied);
}

#[tokio::test]
async fn a_room_not_offered_gets_no_fixed_reply() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let h = FakeHost::new(host, &agent.did);
    let mut other = mention("m1");
    other.room_id = "did:webvh:QmNotOffered:rooms.example".into();
    let a = answer(
        &config,
        &FakeVta::default(),
        &h,
        &agent.key,
        &other,
        "en",
        now(),
    )
    .await
    .unwrap();
    assert_eq!(a, Answered::NotWritten("room-not-offered".into()));
    assert!(
        h.posts.borrow().is_empty(),
        "D52: only a host of the current pairing's rooms"
    );
}

#[test]
fn the_fixed_reply_key_is_fixed_by_the_mention() {
    assert_eq!(fixed_reply_key(ROOM, "m1"), fixed_reply_key(ROOM, "m1"));
    assert_ne!(fixed_reply_key(ROOM, "m1"), fixed_reply_key(ROOM, "m2"));
    let _ = Path::new("");
}

#[test]
fn the_twentieth_reply_in_an_hour_goes_and_the_twenty_first_does_not() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    for i in 1..PER_HOUR {
        limiter::record(&config, &format!("did:key:z6Mk{i}"), ROOM, now()).unwrap();
    }
    // 19 sent: the 20th goes.
    assert_eq!(
        limiter::check(&config, "did:key:z6Mk20", ROOM, now()),
        Ok(())
    );
    limiter::record(&config, "did:key:z6Mk20", ROOM, now()).unwrap();
    assert_eq!(
        limiter::check(&config, "did:key:z6Mk21", ROOM, now()),
        Err(Limit::Hourly)
    );
}

#[test]
fn an_unreadable_limits_file_holds_every_reply_back_and_is_not_written_over() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    std::fs::write(limiter::limits_path(&config), "{ not json").unwrap();
    assert_eq!(
        limiter::check(&config, STRANGER, ROOM, now()),
        Err(Limit::Unreadable)
    );
    assert!(limiter::record(&config, STRANGER, ROOM, now()).is_err());
    assert_eq!(
        std::fs::read_to_string(limiter::limits_path(&config)).unwrap(),
        "{ not json"
    );
    // Control: a missing file is no reply sent yet.
    std::fs::remove_file(limiter::limits_path(&config)).unwrap();
    assert_eq!(limiter::check(&config, STRANGER, ROOM, now()), Ok(()));
}
