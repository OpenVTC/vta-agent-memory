//! The room session's replies (plan D56): queued within their caps, written by the owner's `serve` through the room
//! writer under D52's bounds, and refused when their room is no longer the current pairing's or their mention came
//! from an earlier one. Each with a control, against a fake VTA and a fake host signing as its own `did:key`.

mod common;

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use vta_agent_memory::connect::inbox::{MAX_TEXT_BYTES, Paths, keep_room_mention, room_line_id};
use vta_agent_memory::connect::room_outbox::{
    DrainRefusal, MAX_WAITING, QueueRefusal, drain, outbox_path, queue_reply,
};
use vta_agent_memory::connect::room_write::{HostPort, PUT, RoomVta};
use vta_sdk::error::VtaError;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vta_sdk::trust_task_sign::{HolderKey, build_signed_with};

const CHAT: &str = "did:key:z6MkmYfXi4nM8PKsWHzYSta1cwf4pXwXwFWjc8SpqEoRC8XA";
const EARLIER_CHAT: &str = "did:key:z6MkiCYBdNEg4Mi2tLFFt2RXjDZbechGkR4UbYu1ZL7JqFYh";
const OWNER: &str = "did:key:z6MkmPWFdqsD1P8hwxfqenM967xtrcCvBh59yAybUV4qJqHC";
const ROOM: &str = "did:webvh:QmRoom:rooms.example";
const ENDPOINT: &str = "https://host.example/trust-tasks";

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-29T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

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

fn introduce(config: &Path, chat_did: &str) {
    let introduction = vta_agent_memory::connect::introduction::Introduction {
        id: "urn:uuid:00000000-0000-4000-8000-000000000301".into(),
        issued_at: Utc::now(),
        chat_did: chat_did.into(),
        owner_persona_did: OWNER.into(),
        mediator_did: "did:webvh:QmMediator:mailbox.example.org".into(),
        vta_did: "did:webvh:QmVta:vta.example.org".into(),
    };
    std::fs::write(
        vta_agent_memory::connect::owner::introduction_path(config),
        serde_json::to_string(&introduction).unwrap(),
    )
    .unwrap();
}

/// A configuration folder with `ROOM` offered by [`CHAT`], hosted by `host_did`.
fn offered_room(host_did: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    introduce(&config, CHAT);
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

/// Keep an owner mention of `key` in `ROOM`, offered by `offered_by`; its line id.
fn mention(config: &Path, key: &str, offered_by: &str) -> String {
    keep_room_mention(
        config,
        ROOM,
        key,
        1,
        OWNER,
        offered_by,
        "@notes-helper-7f3k please",
        now(),
    )
    .unwrap()
    .unwrap();
    room_line_id(ROOM, key, 1)
}

#[derive(Default)]
struct FakeVta;

impl vta_agent_memory::connect::room_read::ReadVta for FakeVta {
    async fn present_read(&self, room_id: &str) -> Result<Value, VtaError> {
        Ok(json!({ "presentation": { "room": room_id, "leaf": "r" } }))
    }
}

impl RoomVta for FakeVta {
    async fn present_write(&self, room_id: &str) -> Result<Value, VtaError> {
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
    unreachable: RefCell<bool>,
    posts: RefCell<Vec<(String, Value)>>,
    resolver: TrustTaskVmResolver,
}

impl FakeHost {
    fn new(host: Party, agent_did: &str) -> Self {
        Self {
            document: json!({ "id": host.did, "service": [
                { "id": "#tt", "type": "TrustTaskHTTPS", "serviceEndpoint": ENDPOINT } ] }),
            signer: host,
            answer_to: agent_did.into(),
            unreachable: RefCell::new(false),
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
        if *self.unreachable.borrow() {
            return Err("connection refused".into());
        }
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

// --- the caps ------------------------------------------------------------------------------------------------------

#[test]
fn a_reply_answers_one_kept_mention_and_takes_its_room_and_record_from_it() {
    let (_dir, config) = offered_room("did:key:z6MkHost");
    let line = mention(&config, "m1", CHAT);
    let q = queue_reply(&config, &line, "Here is the summary.", now())
        .unwrap()
        .unwrap();
    assert_eq!((q.room_id.as_str(), q.in_reply_to.as_str()), (ROOM, "m1"));
    // Control: a mention not kept is not answered.
    assert_eq!(
        queue_reply(&config, &room_line_id(ROOM, "never", 1), "x", now()).unwrap(),
        Err(QueueRefusal::NoSuchMention)
    );
}

#[test]
fn one_reply_per_mention_and_text_within_the_cap() {
    let (_dir, config) = offered_room("did:key:z6MkHost");
    let line = mention(&config, "m1", CHAT);
    assert_eq!(
        queue_reply(&config, &line, "  ", now()).unwrap(),
        Err(QueueRefusal::Empty)
    );
    let over = "a".repeat(MAX_TEXT_BYTES + 1);
    assert_eq!(
        queue_reply(&config, &line, &over, now()).unwrap(),
        Err(QueueRefusal::TooLong(MAX_TEXT_BYTES + 1))
    );
    // Control: exactly the cap is queued.
    assert!(
        queue_reply(&config, &line, &"a".repeat(MAX_TEXT_BYTES), now())
            .unwrap()
            .is_ok()
    );
    assert_eq!(
        queue_reply(&config, &line, "again", now()).unwrap(),
        Err(QueueRefusal::AlreadyReplied)
    );
}

#[tokio::test]
async fn at_most_max_waiting_replies_wait_and_a_drain_makes_room() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let h = FakeHost::new(host, &agent.did);
    for i in 0..MAX_WAITING {
        let line = mention(&config, &format!("m{i}"), CHAT);
        queue_reply(&config, &line, "ok", now()).unwrap().unwrap();
    }
    let extra = mention(&config, "extra", CHAT);
    assert_eq!(
        queue_reply(&config, &extra, "ok", now()).unwrap(),
        Err(QueueRefusal::TooManyWaiting)
    );
    // Control: once the drain has written them, there is room again.
    let d = drain(&config, &FakeVta, &h, &agent.key, now())
        .await
        .unwrap();
    assert_eq!(d.written.len(), MAX_WAITING);
    assert!(queue_reply(&config, &extra, "ok", now()).unwrap().is_ok());
}

#[test]
fn queueing_writes_the_room_outbox_alone_and_owner_only() {
    let (_dir, config) = offered_room("did:key:z6MkHost");
    let line = mention(&config, "m1", CHAT);
    let chat_inbox = Paths::beside(&config).inbox;
    let room_inbox = std::fs::read_to_string(Paths::room_beside(&config).inbox).unwrap();
    queue_reply(&config, &line, "hi", now()).unwrap().unwrap();
    assert!(!chat_inbox.exists(), "nothing reaches the chat's inbox");
    assert_eq!(
        std::fs::read_to_string(Paths::room_beside(&config).inbox).unwrap(),
        room_inbox
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(outbox_path(&config))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "{mode:o}");
    }
}

// --- the drain -----------------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_queued_reply_is_written_to_its_room_in_reply_to_the_mention_once() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let h = FakeHost::new(host, &agent.did);
    let line = mention(&config, "m1", CHAT);
    queue_reply(&config, &line, "Here is the summary.", now())
        .unwrap()
        .unwrap();
    let d = drain(&config, &FakeVta, &h, &agent.key, now())
        .await
        .unwrap();
    assert_eq!(d.written, vec![1]);
    let posts = h.posts.borrow().clone();
    assert_eq!(posts.len(), 1);
    assert_eq!(posts[0].0, ENDPOINT);
    assert_eq!(posts[0].1["payload"]["roomId"], ROOM);
    assert_eq!(
        posts[0].1["payload"]["cleartext"],
        json!({ "body": "Here is the summary.", "inReplyTo": "m1" })
    );
    // The next drain writes nothing again.
    let again = drain(&config, &FakeVta, &h, &agent.key, now())
        .await
        .unwrap();
    assert!(again.written.is_empty() && again.refused.is_empty());
    assert_eq!(h.posts.borrow().len(), 1);
}

#[tokio::test]
async fn a_reply_whose_room_is_no_longer_the_current_pairings_is_refused() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let h = FakeHost::new(host, &agent.did);
    let line = mention(&config, "m1", CHAT);
    queue_reply(&config, &line, "hi", now()).unwrap().unwrap();
    // The room is gone from the registry (a re-pair removes it; the same chat identity re-introduced is still CHAT).
    std::fs::remove_file(vta_agent_memory::connect::room_offer::registry_path(
        &config,
    ))
    .unwrap();
    let d = drain(&config, &FakeVta, &h, &agent.key, now())
        .await
        .unwrap();
    assert_eq!(d.refused, vec![(1, DrainRefusal::RoomNotCurrent)]);
    assert!(h.posts.borrow().is_empty(), "nothing asked of the host");
}

#[tokio::test]
async fn a_reply_to_a_mention_from_an_earlier_pairing_is_refused() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let h = FakeHost::new(host, &agent.did);
    // A mention kept while EARLIER_CHAT was the pairing, the room since offered again by CHAT.
    let line = mention(&config, "old", EARLIER_CHAT);
    queue_reply(&config, &line, "hi", now()).unwrap().unwrap();
    let current = mention(&config, "new", CHAT);
    queue_reply(&config, &current, "hi", now())
        .unwrap()
        .unwrap();
    let d = drain(&config, &FakeVta, &h, &agent.key, now())
        .await
        .unwrap();
    assert_eq!(d.refused, vec![(1, DrainRefusal::EarlierPairing)]);
    // Control: the current pairing's mention is written.
    assert_eq!(d.written, vec![2]);
    assert_eq!(h.posts.borrow().len(), 1);
}

#[tokio::test]
async fn a_host_that_cannot_be_reached_leaves_the_reply_waiting() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let h = FakeHost::new(host, &agent.did);
    let line = mention(&config, "m1", CHAT);
    queue_reply(&config, &line, "hi", now()).unwrap().unwrap();
    *h.unreachable.borrow_mut() = true;
    let d = drain(&config, &FakeVta, &h, &agent.key, now())
        .await
        .unwrap();
    assert_eq!(d.waiting, Some(1));
    assert!(d.written.is_empty() && d.refused.is_empty());
    // Control: once it can be reached, the next drain writes it.
    *h.unreachable.borrow_mut() = false;
    let d = drain(&config, &FakeVta, &h, &agent.key, now())
        .await
        .unwrap();
    assert_eq!(d.written, vec![1]);
}

// --- review follow-ups ----------------------------------------------------------------------------------------------

use vta_agent_memory::connect::room_outbox::{cursor_path, reply_key};

#[tokio::test]
async fn a_reply_whose_mention_is_no_longer_kept_is_refused() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let h = FakeHost::new(host, &agent.did);
    let line = mention(&config, "m1", CHAT);
    queue_reply(&config, &line, "hi", now()).unwrap().unwrap();
    // The room inbox no longer holds the mention.
    std::fs::write(Paths::room_beside(&config).inbox, "").unwrap();
    let d = drain(&config, &FakeVta, &h, &agent.key, now())
        .await
        .unwrap();
    assert_eq!(d.refused, vec![(1, DrainRefusal::MentionGone)]);
    assert!(h.posts.borrow().is_empty());
}

#[tokio::test]
async fn a_queued_reply_naming_another_room_than_its_mention_is_refused() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let h = FakeHost::new(host, &agent.did);
    let line = mention(&config, "m1", CHAT);
    queue_reply(&config, &line, "hi", now()).unwrap().unwrap();
    // The outbox's copy says another room: the kept mention is the authority.
    // Only the `roomId` member: the mention's line id names the room too, and stays as it was.
    let raw = std::fs::read_to_string(outbox_path(&config)).unwrap();
    let mut queued: Value = serde_json::from_str(raw.trim()).unwrap();
    queued["roomId"] = json!("did:webvh:QmElse:rooms.example");
    std::fs::write(outbox_path(&config), format!("{queued}\n")).unwrap();
    let d = drain(&config, &FakeVta, &h, &agent.key, now())
        .await
        .unwrap();
    assert_eq!(d.refused, vec![(1, DrainRefusal::NotTheMention)]);
    assert!(h.posts.borrow().is_empty());
}

#[tokio::test]
async fn one_drain_at_a_time() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let h = FakeHost::new(host, &agent.did);
    let line = mention(&config, "m1", CHAT);
    queue_reply(&config, &line, "hi", now()).unwrap().unwrap();
    // Another process is draining.
    let other = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(config.with_file_name("connect-room-outbox.lock"))
        .unwrap();
    other.lock().unwrap();
    let d = drain(&config, &FakeVta, &h, &agent.key, now())
        .await
        .unwrap();
    assert!(d.busy && d.written.is_empty());
    assert!(h.posts.borrow().is_empty());
    // Control: once it is done, this drain writes.
    other.unlock().unwrap();
    let d = drain(&config, &FakeVta, &h, &agent.key, now())
        .await
        .unwrap();
    assert_eq!(d.written, vec![1]);
}

#[tokio::test]
async fn a_reply_written_again_after_a_crash_is_the_same_record() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let h = FakeHost::new(host, &agent.did);
    let line = mention(&config, "m1", CHAT);
    queue_reply(&config, &line, "hi", now()).unwrap().unwrap();
    drain(&config, &FakeVta, &h, &agent.key, now())
        .await
        .unwrap();
    // The process stopped after the write and before the cursor moved: the next drain writes it again.
    std::fs::remove_file(cursor_path(&config)).unwrap();
    drain(&config, &FakeVta, &h, &agent.key, now())
        .await
        .unwrap();
    let posts = h.posts.borrow().clone();
    assert_eq!(posts.len(), 2);
    assert_eq!(
        posts[0].1["payload"]["key"], posts[1].1["payload"]["key"],
        "one record, not two"
    );
    assert_eq!(posts[0].1["payload"]["key"], reply_key(&line));
    // Control: another mention's reply is another record.
    assert_ne!(reply_key(&line), reply_key(&room_line_id(ROOM, "m2", 1)));
}

#[test]
fn one_owner_session_reads_the_rooms_at_a_time() {
    use vta_agent_memory::connect::room_poll::PollerLock;
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let first = PollerLock::try_acquire(&config).unwrap();
    assert!(first.is_some());
    assert!(
        PollerLock::try_acquire(&config).unwrap().is_none(),
        "a second session does not read"
    );
    // Control: once the first lets go, another can.
    drop(first);
    assert!(PollerLock::try_acquire(&config).unwrap().is_some());
}

#[test]
fn the_rooms_are_read_only_while_there_are_rooms_and_by_one_session() {
    use vta_agent_memory::connect::room_poll::ReadGate;
    // No rooms offered: nothing is read, so nothing connects.
    let dir = tempfile::tempdir().unwrap();
    let bare = dir.path().join("config.json");
    introduce(&bare, CHAT);
    assert!(!ReadGate::default().ready(&bare));
    // Rooms offered: the first gate reads, a second session's does not.
    let (_d2, config) = offered_room("did:key:z6MkHost");
    let mut first = ReadGate::default();
    assert!(first.ready(&config));
    let mut second = ReadGate::default();
    assert!(!second.ready(&config), "one session at a time");
    // Control: once the first session is gone, the second reads.
    drop(first);
    assert!(second.ready(&config));
}

#[tokio::test]
async fn serves_room_loop_connects_to_nothing_while_no_room_is_offered() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use vta_agent_memory::connect::room_poll::{Linked, run_rooms};
    let run = |config: PathBuf| async move {
        let (agent, host) = (party(), party());
        let h = FakeHost::new(host, &agent.did);
        let links = AtomicUsize::new(0);
        let stop = AtomicBool::new(false);
        tokio::join!(
            run_rooms(
                &config,
                &h,
                &stop,
                std::time::Duration::from_millis(10),
                || async {
                    links.fetch_add(1, Ordering::SeqCst);
                    Err::<Linked<FakeVta>, _>(anyhow::anyhow!("not connected in this test"))
                }
            ),
            async {
                tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                stop.store(true, Ordering::SeqCst);
            }
        );
        links.load(Ordering::SeqCst)
    };
    // No room offered: the loop never connects.
    let dir = tempfile::tempdir().unwrap();
    let bare = dir.path().join("config.json");
    introduce(&bare, CHAT);
    assert_eq!(run(bare).await, 0);
    // Control: with a room offered, it connects on its passes.
    let (_d2, config) = offered_room("did:key:z6MkHost");
    assert!(run(config).await > 0);
}
