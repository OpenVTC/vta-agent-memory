//! The agent's room reads (RM3; plan D53), held to D52's six bounds, each with a control, against a fake VTA and a
//! fake host that serves `rooms/records/list/0.6` and `get/0.3` from a room it holds, signed by the host's own
//! `did:key`. Also the watermark: a first poll is a baseline, a poll is read again until it is committed, and a place
//! belongs to the pairing that offered the room.

mod common;

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use vta_agent_memory::connect::room_events::{Reader, RoomEvent, on_record};
use vta_agent_memory::connect::room_read::{
    GET, LIST, MAX_PAGES, ReadRefusal, ReadVta, commit, place, poll, state_path,
};
use vta_agent_memory::connect::room_write::HostPort;
use vta_sdk::error::VtaError;
use vta_sdk::trust_task_proof::{TrustTaskVmResolver, verify_trust_task_proof_value};
use vta_sdk::trust_task_sign::{HolderKey, build_signed_with};

const CHAT: &str = "did:key:z6MkmYfXi4nM8PKsWHzYSta1cwf4pXwXwFWjc8SpqEoRC8XA";
const OWNER: &str = "did:key:z6MkmPWFdqsD1P8hwxfqenM967xtrcCvBh59yAybUV4qJqHC";
const STRANGER: &str = "did:key:z6MkiCYBdNEg4Mi2tLFFt2RXjDZbechGkR4UbYu1ZL7JqFYh";
const ROOM: &str = "did:webvh:QmRoom:rooms.example";
const ENDPOINT: &str = "https://host.example/trust-tasks";
const HANDLE: &str = "notes-helper-7f3k";

fn introduce(config: &Path, chat_did: &str, id: &str) {
    let introduction = vta_agent_memory::connect::introduction::Introduction {
        id: id.into(),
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

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-29T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

/// A configuration folder whose registry holds `ROOM`, hosted by `host_did`, offered by [`CHAT`].
fn offered_room(host_did: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    introduce(
        &config,
        CHAT,
        "urn:uuid:00000000-0000-4000-8000-000000000301",
    );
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
    no_leaf: bool,
    calls: RefCell<usize>,
}

impl ReadVta for FakeVta {
    async fn present_read(&self, room_id: &str) -> Result<Value, VtaError> {
        *self.calls.borrow_mut() += 1;
        if self.no_leaf {
            return Err(VtaError::Validation(
                "no room-present grant for this room".into(),
            ));
        }
        Ok(json!({ "presentation": { "room": room_id, "leaf": "r" } }))
    }
}

/// One record the fake host holds.
#[derive(Clone)]
struct Held {
    key: String,
    version: u64,
    created_by: String,
    status: Option<String>,
    body: Value,
}

fn held(key: &str, version: u64, by: &str, text: &str) -> Held {
    Held {
        key: key.into(),
        version,
        created_by: by.into(),
        status: None,
        body: json!({ "body": text }),
    }
}

/// A host: its DID document, the room it holds, the requests it saw, and answers signed by `signer` to `answer_to`.
struct FakeHost {
    document: Value,
    signer: Party,
    answer_to: String,
    records: RefCell<Vec<Held>>,
    page: usize,
    endless: bool,
    refuse_get: Option<String>,
    /// A `get` answer names this key instead of the one asked for.
    get_key: Option<String>,
    posts: RefCell<Vec<(String, Value)>>,
    asked: RefCell<Vec<String>>,
    resolver: TrustTaskVmResolver,
}

impl FakeHost {
    fn new(host: Party, agent_did: &str) -> Self {
        Self {
            document: json!({ "id": host.did, "service": [
                { "id": "#tt", "type": "TrustTaskHTTPS", "serviceEndpoint": ENDPOINT } ] }),
            signer: host,
            answer_to: agent_did.to_string(),
            records: RefCell::new(Vec::new()),
            page: 100,
            endless: false,
            refuse_get: None,
            get_key: None,
            posts: RefCell::new(Vec::new()),
            asked: RefCell::new(Vec::new()),
            resolver: TrustTaskVmResolver::did_key_only(),
        }
    }
    fn tasks(&self) -> Vec<String> {
        self.posts
            .borrow()
            .iter()
            .map(|(_, r)| r["type"].as_str().unwrap().to_string())
            .collect()
    }
    fn answer_for(&self, request: &Value) -> Value {
        let p = &request["payload"];
        match request["type"].as_str().unwrap() {
            t if t == LIST => {
                let since = p["sinceVersion"].as_u64().unwrap_or(0);
                let from: usize = p["cursor"]
                    .as_str()
                    .map(|c| c.parse().unwrap())
                    .unwrap_or(0);
                let changed: Vec<Held> = self
                    .records
                    .borrow()
                    .iter()
                    .filter(|r| r.version > since)
                    .cloned()
                    .collect();
                let page: Vec<Value> = changed
                    .iter()
                    .skip(from)
                    .take(self.page)
                    .map(|r| {
                        let mut m = json!({ "key": r.key, "version": r.version, "updatedAt": "2026-11-29T11:00:00Z",
                                            "createdBy": r.created_by, "author": r.created_by });
                        if let Some(s) = &r.status {
                            m["status"] = json!(s);
                        }
                        m
                    })
                    .collect();
                let mut answer = json!({ "records": page });
                if self.endless || from + self.page < changed.len() {
                    answer["nextCursor"] = json!((from + self.page).to_string());
                }
                answer
            }
            t if t == GET => {
                let key = p["key"].as_str().unwrap();
                if self.refuse_get.as_deref() == Some(key) {
                    return json!({ "error": { "code": "rooms/records/get:notFound" } });
                }
                let r = self
                    .records
                    .borrow()
                    .iter()
                    .find(|r| r.key == key)
                    .cloned()
                    .unwrap();
                let named = self.get_key.clone().unwrap_or(r.key.clone());
                json!({ "key": named, "version": r.version, "updatedAt": "2026-11-29T11:00:00Z",
                        "createdBy": r.created_by, "author": r.created_by, "cleartext": r.body })
            }
            other => panic!("the reader asked the host for {other}"),
        }
    }
}

impl HostPort for FakeHost {
    async fn host_document(&self, host_did: &str) -> Result<Value, String> {
        self.asked.borrow_mut().push(host_did.to_string());
        Ok(self.document.clone())
    }
    async fn post(&self, url: &str, body: String) -> Result<String, String> {
        let request: Value = serde_json::from_str(&body).unwrap();
        self.posts
            .borrow_mut()
            .push((url.to_string(), request.clone()));
        let answer = self.answer_for(&request);
        let task = request["type"].as_str().unwrap().to_string();
        build_signed_with(&task, answer, &self.signer.key, &self.answer_to)
            .await
            .map_err(|e| e.to_string())
    }
    fn resolver(&self) -> &TrustTaskVmResolver {
        &self.resolver
    }
}

fn reader(agent_did: &str) -> Reader<'_> {
    Reader {
        agent_did,
        owner_persona_did: OWNER,
        handle: Some(HANDLE),
    }
}

// --- bound 1: only a room the current pairing offered ---------------------------------------------------------------

#[tokio::test]
async fn a_room_not_offered_is_refused_before_anything_is_asked() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let vta = FakeVta::default();
    let h = FakeHost::new(host, &agent.did);
    let refused = poll(
        &config,
        &vta,
        &h,
        &agent.key,
        &agent.did,
        "did:webvh:QmOther:rooms.example",
    )
    .await
    .unwrap();
    assert!(matches!(refused, Err(ReadRefusal::RoomNotOffered(_))));
    assert_eq!(*vta.calls.borrow(), 0);
    assert!(h.asked.borrow().is_empty() && h.posts.borrow().is_empty());
    // Control: the offered room is read.
    assert!(
        poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
            .await
            .unwrap()
            .is_ok()
    );
    // A room offered under an earlier pairing is not read once another chat identity is introduced.
    introduce(
        &config,
        STRANGER,
        "urn:uuid:00000000-0000-4000-8000-000000000302",
    );
    let after = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap();
    assert!(matches!(after, Err(ReadRefusal::RoomNotOffered(_))));
}

// --- the watermark --------------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_first_poll_is_a_baseline_and_later_polls_read_only_what_changed() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let vta = FakeVta::default();
    let h = FakeHost::new(host, &agent.did);
    h.records.borrow_mut().extend([
        held("a", 1, OWNER, "@notes-helper-7f3k an old question"),
        held("b", 2, STRANGER, "hello"),
        held("c", 3, OWNER, "bye"),
    ]);
    let first = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    assert!(
        first.baseline && first.records.is_empty(),
        "history is not answered"
    );
    assert_eq!(first.through, 3);
    assert_eq!(
        h.tasks(),
        vec![LIST.to_string()],
        "a baseline asks for no bodies"
    );
    assert!(
        h.posts.borrow()[0].1["payload"]
            .get("sinceVersion")
            .is_none()
    );
    commit(&config, &first).unwrap();
    // A new owner mention.
    h.records
        .borrow_mut()
        .push(held("d", 4, OWNER, "@notes-helper-7f3k summarise"));
    h.posts.borrow_mut().clear();
    let second = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    assert!(!second.baseline);
    assert_eq!(h.posts.borrow()[0].1["payload"]["sinceVersion"], 3);
    assert_eq!(second.records.len(), 1);
    assert_eq!(second.through, 4);
    assert!(matches!(
        on_record(&second.records[0], &reader(&agent.did)),
        RoomEvent::OwnerMention { .. }
    ));
    // At least once: until it is committed, the next poll reads it again.
    let again = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.records, second.records);
    commit(&config, &again).unwrap();
    let after = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    assert!(after.records.is_empty());
    assert_eq!(after.through, 4);
}

#[tokio::test]
async fn a_place_kept_under_another_pairing_starts_a_new_baseline() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let vta = FakeVta::default();
    let h = FakeHost::new(host, &agent.did);
    h.records
        .borrow_mut()
        .push(held("a", 5, OWNER, "@notes-helper-7f3k hi"));
    let mut taken = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    taken.offered_by = STRANGER.into();
    taken.through = 2;
    taken.complete = true;
    commit(&config, &taken).unwrap();
    let polled = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    assert!(
        polled.baseline,
        "another pairing's watermark is not this one's"
    );
    assert!(polled.records.is_empty());
    // Control: a place kept under this pairing is read from.
    taken.offered_by = CHAT.into();
    commit(&config, &taken).unwrap();
    let polled = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    assert!(!polled.baseline);
    assert_eq!(polled.records.len(), 1);
}

#[tokio::test]
async fn a_listing_read_page_by_page_to_its_end_is_complete_and_an_endless_one_is_a_new_baseline() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let vta = FakeVta::default();
    let mut h = FakeHost::new(host, &agent.did);
    h.page = 1;
    h.records
        .borrow_mut()
        .extend([held("a", 1, OWNER, "x"), held("b", 2, OWNER, "y")]);
    let base = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    commit(&config, &base).unwrap();
    h.records.borrow_mut().extend([
        held("c", 3, OWNER, "@notes-helper-7f3k one"),
        held("d", 4, STRANGER, "@notes-helper-7f3k two"),
        held("e", 5, OWNER, "three"),
    ]);
    h.posts.borrow_mut().clear();
    let paged = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    assert!(paged.complete && !paged.baseline);
    assert_eq!(paged.records.len(), 3);
    assert_eq!(paged.through, 5);
    let cursors: Vec<Value> = h
        .posts
        .borrow()
        .iter()
        .filter(|(_, r)| r["type"] == LIST)
        .map(|(_, r)| r["payload"]["cursor"].clone())
        .collect();
    assert_eq!(cursors, vec![Value::Null, json!("1"), json!("2")]);
    commit(&config, &paged).unwrap();
    // A host whose listing never ends: after MAX_PAGES pages nothing is delivered, and the room takes a new baseline.
    h.endless = true;
    h.records
        .borrow_mut()
        .push(held("f", 6, OWNER, "@notes-helper-7f3k four"));
    h.posts.borrow_mut().clear();
    let endless = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    assert!(!endless.complete && endless.baseline && endless.records.is_empty());
    assert_eq!(h.tasks().len(), MAX_PAGES);
    commit(&config, &endless).unwrap();
    assert!(place(&config, ROOM).unwrap().baselining);
    // The next listing that ends finishes the baseline, delivering nothing, and the one after reads again.
    h.endless = false;
    let finished = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    assert!(finished.complete && finished.baseline && finished.records.is_empty());
    commit(&config, &finished).unwrap();
    assert!(!place(&config, ROOM).unwrap().baselining);
    h.records
        .borrow_mut()
        .push(held("g", 7, OWNER, "@notes-helper-7f3k five"));
    let read = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.records.len(), 1);
}

// --- bounds 2, 3 and 6: the endpoint the host document names, signed as the agent, only a public host -------------

#[tokio::test]
async fn each_request_goes_to_the_named_endpoint_signed_as_the_agent_and_addressed_to_the_host() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let host_did = host.did.clone();
    let vta = FakeVta::default();
    let h = FakeHost::new(host, &agent.did);
    h.records.borrow_mut().push(held("a", 1, OWNER, "x"));
    let base = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    commit(&config, &base).unwrap();
    h.records
        .borrow_mut()
        .push(held("b", 2, OWNER, "@notes-helper-7f3k y"));
    poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        *h.asked.borrow(),
        vec![host_did.clone(), host_did.clone()],
        "only the registered host's document"
    );
    let posts = h.posts.borrow().clone();
    assert_eq!(posts.len(), 3);
    for (url, request) in posts.iter() {
        assert_eq!(url, ENDPOINT);
        assert_eq!(request["recipient"], host_did);
        assert_eq!(request["issuer"], agent.did);
        assert_eq!(request["payload"]["roomId"], ROOM);
        assert!(request["payload"]["presentation"].is_object());
        assert_eq!(
            verify_trust_task_proof_value(request, &TrustTaskVmResolver::did_key_only())
                .await
                .unwrap(),
            agent.did
        );
    }
    assert_eq!(posts[2].1["type"], GET);
    assert_eq!(posts[2].1["payload"]["key"], "b");
}

#[tokio::test]
async fn an_endpoint_on_an_ip_literal_or_not_https_is_refused_and_nothing_is_sent() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let vta = FakeVta::default();
    let mut h = FakeHost::new(host, &agent.did);
    for endpoint in [
        "https://10.0.0.5/trust-tasks",
        "http://host.example/trust-tasks",
        "https://localhost/tt",
    ] {
        h.document["service"][0]["serviceEndpoint"] = json!(endpoint);
        let refused = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
            .await
            .unwrap();
        assert!(
            matches!(refused, Err(ReadRefusal::NoReachableEndpoint(_))),
            "{endpoint}"
        );
    }
    assert!(h.posts.borrow().is_empty());
    assert_eq!(
        *vta.calls.borrow(),
        0,
        "no read leaf is minted for a refused endpoint"
    );
    // Control: two TrustTaskHTTPS services name no single endpoint either.
    h.document["service"] = json!([
        { "id": "#a", "type": "TrustTaskHTTPS", "serviceEndpoint": ENDPOINT },
        { "id": "#b", "type": "TrustTaskHTTPS", "serviceEndpoint": "https://elsewhere.example/tt" } ]);
    assert!(matches!(
        poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
            .await
            .unwrap(),
        Err(ReadRefusal::NoReachableEndpoint(_))
    ));
}

#[tokio::test]
async fn no_read_leaf_means_no_read() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let vta = FakeVta {
        no_leaf: true,
        ..Default::default()
    };
    let h = FakeHost::new(host, &agent.did);
    let refused = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap();
    assert!(matches!(refused, Err(ReadRefusal::NoReadLeaf(_))));
    assert!(h.posts.borrow().is_empty());
}

// --- bound 4: each answer is the host's -----------------------------------------------------------------------------

#[tokio::test]
async fn an_answer_signed_by_anyone_but_the_host_or_to_anyone_but_the_agent_is_refused() {
    let (agent, host, stranger) = (party(), party(), party());
    let (_dir, config) = offered_room(&host.did);
    let vta = FakeVta::default();
    let host_document = json!({ "id": host.did, "service": [
        { "id": "#tt", "type": "TrustTaskHTTPS", "serviceEndpoint": ENDPOINT } ] });
    // Signed by a stranger, under the host's document.
    let mut h = FakeHost::new(stranger, &agent.did);
    h.document = host_document.clone();
    assert!(matches!(
        poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
            .await
            .unwrap(),
        Err(ReadRefusal::AnswerNotFromHost(_))
    ));
    // Signed by the host, addressed to someone else.
    let mut h = FakeHost::new(host, &agent.did);
    h.answer_to = STRANGER.into();
    assert!(matches!(
        poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
            .await
            .unwrap(),
        Err(ReadRefusal::AnswerNotFromHost(_))
    ));
    // Control: signed by the host, to the agent.
    h.answer_to = agent.did.clone();
    assert!(
        poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
            .await
            .unwrap()
            .is_ok()
    );
}

// --- bound 5: nothing fetched by reference, and what is not asked for -----------------------------------------------

#[tokio::test]
async fn a_records_links_and_blobs_are_never_followed_and_own_records_and_tombstones_ask_for_no_body()
 {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let vta = FakeVta::default();
    let h = FakeHost::new(host, &agent.did);
    let base = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    commit(&config, &base).unwrap();
    let mut linked = held(
        "a",
        1,
        OWNER,
        "@notes-helper-7f3k see https://evil.example/x",
    );
    linked.body["blobs"] = json!([{ "id": "blob-1", "url": "https://evil.example/blob" }]);
    let mut tombstone = held("b", 2, OWNER, "");
    tombstone.status = Some("retracted".into());
    h.records.borrow_mut().extend([
        linked,
        tombstone,
        held("c", 3, &agent.did, "@notes-helper-7f3k my own"),
    ]);
    h.posts.borrow_mut().clear();
    let polled = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    assert!(
        h.posts.borrow().iter().all(|(url, _)| url == ENDPOINT),
        "only the host's endpoint"
    );
    let gets: Vec<Value> = h
        .posts
        .borrow()
        .iter()
        .filter(|(_, r)| r["type"] == GET)
        .map(|(_, r)| r["payload"]["key"].clone())
        .collect();
    assert_eq!(
        gets,
        vec![json!("a")],
        "no body for a tombstone or the agent's own record"
    );
    assert_eq!(
        polled.records.len(),
        2,
        "the agent's own record is not returned"
    );
    assert_eq!(polled.through, 3, "and still moves the watermark");
    let events: Vec<RoomEvent> = polled
        .records
        .iter()
        .map(|r| on_record(r, &reader(&agent.did)))
        .collect();
    assert!(matches!(events[0], RoomEvent::OwnerMention { .. }));
    assert!(matches!(events[1], RoomEvent::Dropped(_)));
}

#[tokio::test]
async fn a_body_the_host_will_not_give_is_passed_over_and_the_rest_are_read() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let vta = FakeVta::default();
    let mut h = FakeHost::new(host, &agent.did);
    let base = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    commit(&config, &base).unwrap();
    h.records
        .borrow_mut()
        .extend([held("a", 1, OWNER, "x"), held("b", 2, OWNER, "y")]);
    h.refuse_get = Some("a".into());
    let polled = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        polled.unread,
        vec![("a".to_string(), "rooms/records/get:notFound".to_string())]
    );
    assert_eq!(polled.records.len(), 1);
    assert_eq!(polled.records[0].key, "b");
}

#[tokio::test]
async fn the_places_file_is_owner_only() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let vta = FakeVta::default();
    let h = FakeHost::new(host, &agent.did);
    let base = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    commit(&config, &base).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(state_path(&config))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "{mode:o}");
    }
}

// --- review follow-ups -----------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_read_leaf_is_minted_only_for_a_host_that_passed_the_checks() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let vta = FakeVta::default();
    let h = FakeHost::new(host, &agent.did);
    poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        *vta.calls.borrow(),
        1,
        "control: a host that passes gets one leaf"
    );
}

#[tokio::test]
async fn a_body_answered_for_another_key_is_refused() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let vta = FakeVta::default();
    let mut h = FakeHost::new(host, &agent.did);
    let base = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    commit(&config, &base).unwrap();
    h.records
        .borrow_mut()
        .push(held("asked", 1, OWNER, "@notes-helper-7f3k hi"));
    h.get_key = Some("another".into());
    assert!(matches!(
        poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
            .await
            .unwrap(),
        Err(ReadRefusal::Malformed(_))
    ));
    // Control: answered for the key asked, it is read.
    h.get_key = None;
    let read = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.records.len(), 1);
}

#[tokio::test]
async fn a_page_longer_than_asked_for_is_refused_before_any_body_is_asked_for() {
    use vta_agent_memory::connect::room_read::PAGE_LIMIT;
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let vta = FakeVta::default();
    let mut h = FakeHost::new(host, &agent.did);
    let base = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    commit(&config, &base).unwrap();
    let n = PAGE_LIMIT as usize;
    h.records
        .borrow_mut()
        .extend((1..=n as u64 + 1).map(|v| held(&format!("k{v}"), v, OWNER, "x")));
    h.page = n + 1;
    h.posts.borrow_mut().clear();
    assert!(matches!(
        poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
            .await
            .unwrap(),
        Err(ReadRefusal::Malformed(_))
    ));
    assert!(h.tasks().iter().all(|t| t == LIST), "no body asked for");
    // Control: a page of exactly the limit is read.
    h.page = n;
    let read = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.records.len(), n + 1);
}

#[tokio::test]
async fn an_unreadable_places_file_is_moved_aside_and_the_room_starts_a_new_baseline() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let vta = FakeVta::default();
    let h = FakeHost::new(host, &agent.did);
    h.records
        .borrow_mut()
        .push(held("a", 1, OWNER, "@notes-helper-7f3k hi"));
    let base = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    commit(&config, &base).unwrap();
    h.records
        .borrow_mut()
        .push(held("b", 2, OWNER, "@notes-helper-7f3k again"));
    // Control: a readable file is read from.
    let read = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    assert!(!read.baseline);
    std::fs::write(state_path(&config), "{ not json").unwrap();
    let polled = poll(&config, &vta, &h, &agent.key, &agent.did, ROOM)
        .await
        .unwrap()
        .unwrap();
    assert!(
        polled.baseline && polled.records.is_empty(),
        "nothing delivered from an unknown place"
    );
    let aside: Vec<_> = std::fs::read_dir(config.parent().unwrap())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("connect-room-reads.json.unreadable-")
        })
        .collect();
    assert_eq!(aside.len(), 1);
    assert_eq!(
        std::fs::read_to_string(aside[0].path()).unwrap(),
        "{ not json"
    );
}
