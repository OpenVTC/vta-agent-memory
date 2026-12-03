//! What is queued for the agent before its session connects is kept, not flushed unread (`connect::prefetch`): the
//! queue's messages reach the owner's sink before the connect, a failed or slow read does not hold the connect up, an
//! empty queue is fine, and a message seen twice (by the prefetch and then by the live stream) takes effect once.

mod common;

use std::cell::RefCell;
use std::future::Future;
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use vta_agent_memory::connect::envelope::{sign, types};
use vta_agent_memory::connect::inbox;
use vta_agent_memory::connect::mediator::{InboundSink, MediatorPort, Outbox};
use vta_agent_memory::connect::owner::{
    Granter, GranterSource, Owner, Refusals, SessionSource, run_reconnecting, save_granter,
};
use vta_agent_memory::connect::prefetch::{
    BUDGET, MAX_PAGES, PAGE, QueuePort, Queued, keep_queued,
};
use vta_agent_memory::connect::seen::SeenIds;
use vta_sdk::error::VtaError;
use vta_sdk::trust_task_sign::HolderKey;

// ---- a fake queue ---------------------------------------------------------------------------------------------

/// What the fake queue holds, how often it was asked, and what it does when asked.
struct FakeQueue {
    held: Vec<Queued>,
    asked: RefCell<Vec<Option<String>>>,
    mode: Mode,
}

enum Mode {
    Serves,
    Fails,
    /// Serves the first page, fails the next.
    FailsAfterFirst,
    Hangs,
}

fn queued(n: usize) -> Queued {
    Queued {
        cursor: Some(format!("{n:08}-0")),
        msg_id: format!("m{n}"),
        raw: Some(json!({ "id": format!("m{n}"), "n": n }).to_string()),
    }
}

fn fake(held: Vec<Queued>, mode: Mode) -> FakeQueue {
    FakeQueue {
        held,
        asked: RefCell::new(Vec::new()),
        mode,
    }
}

impl QueuePort for FakeQueue {
    fn page(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<Queued>, String>> {
        self.asked.borrow_mut().push(after.map(str::to_string));
        let calls = self.asked.borrow().len();
        let page: Vec<Queued> = self
            .held
            .iter()
            // The cursor is exclusive, as the mediator's stores have it.
            .filter(|q| after.is_none_or(|a| q.cursor.as_deref().unwrap_or("") > a))
            .take(limit)
            .cloned()
            .collect();
        let mode = match (&self.mode, calls) {
            (Mode::Serves, _) | (Mode::FailsAfterFirst, 1) => 0,
            (Mode::Hangs, _) => 2,
            _ => 1,
        };
        async move {
            match mode {
                0 => Ok(page),
                1 => Err("TransportError".to_string()),
                _ => std::future::pending().await,
            }
        }
    }
}

#[derive(Default)]
struct Recording(Vec<String>);
impl InboundSink for Recording {
    async fn accept(&mut self, raw: &str) {
        self.0.push(raw.to_string());
    }
}

fn ids(r: &Recording) -> Vec<usize> {
    r.0.iter()
        .map(|s| {
            serde_json::from_str::<Value>(s).unwrap()["n"]
                .as_u64()
                .unwrap() as usize
        })
        .collect()
}

// ---- keep_queued ----------------------------------------------------------------------------------------------

#[tokio::test]
async fn every_queued_message_reaches_the_sink_in_order() {
    let q = fake((1..=3).map(queued).collect(), Mode::Serves);
    let mut sink = Recording::default();
    assert_eq!(keep_queued(&q, &mut sink, BUDGET).await, 3);
    assert_eq!(ids(&sink), vec![1, 2, 3]);
}

#[tokio::test]
async fn an_empty_queue_hands_nothing_on_and_is_not_an_error() {
    let q = fake(vec![], Mode::Serves);
    let mut sink = Recording::default();
    assert_eq!(keep_queued(&q, &mut sink, BUDGET).await, 0);
    assert!(sink.0.is_empty());
    assert_eq!(q.asked.borrow().len(), 1, "one look, then done");
}

#[tokio::test]
async fn a_failed_read_hands_nothing_on_and_returns() {
    let q = fake((1..=3).map(queued).collect(), Mode::Fails);
    let mut sink = Recording::default();
    assert_eq!(keep_queued(&q, &mut sink, BUDGET).await, 0);
    assert!(sink.0.is_empty());
}

#[tokio::test]
async fn a_read_that_never_answers_ends_at_the_budget() {
    let q = fake((1..=3).map(queued).collect(), Mode::Hangs);
    let mut sink = Recording::default();
    let started = std::time::Instant::now();
    assert_eq!(
        keep_queued(&q, &mut sink, Duration::from_millis(100)).await,
        0
    );
    assert!(started.elapsed() < Duration::from_secs(5), "it was bounded");
}

#[tokio::test]
async fn pages_after_the_first_are_read_by_cursor_and_a_later_failure_keeps_the_earlier_pages() {
    let n = PAGE + 20;
    let q = fake((1..=n).map(queued).collect(), Mode::FailsAfterFirst);
    let mut sink = Recording::default();
    assert_eq!(keep_queued(&q, &mut sink, BUDGET).await, PAGE);
    assert_eq!(ids(&sink), (1..=PAGE).collect::<Vec<_>>());
    assert_eq!(
        *q.asked.borrow(),
        vec![None, Some(format!("{PAGE:08}-0"))],
        "the second page started after the last cursor"
    );
}

#[tokio::test]
async fn a_long_queue_is_read_in_pages_up_to_the_cap() {
    let n = PAGE * MAX_PAGES + 50;
    let q = fake((1..=n).map(queued).collect(), Mode::Serves);
    let mut sink = Recording::default();
    assert_eq!(keep_queued(&q, &mut sink, BUDGET).await, PAGE * MAX_PAGES);
    assert_eq!(q.asked.borrow().len(), MAX_PAGES);
}

#[tokio::test]
async fn a_message_listed_twice_in_one_pass_is_handed_on_once_and_one_that_did_not_unpack_is_skipped()
 {
    let mut held: Vec<Queued> = (1..=3).map(queued).collect();
    // The same stored message again under another cursor (an inclusive page edge), and one with no usable body.
    let mut again = queued(2);
    again.cursor = Some("00000004-0".into());
    held.push(again);
    held.push(Queued {
        cursor: Some("00000005-0".into()),
        msg_id: "gone".into(),
        raw: None,
    });
    let q = fake(held, Mode::Serves);
    let mut sink = Recording::default();
    assert_eq!(keep_queued(&q, &mut sink, BUDGET).await, 3);
    assert_eq!(ids(&sink), vec![1, 2, 3]);
}

// ---- before the connect, through run_reconnecting -------------------------------------------------------------

struct Dead;
impl MediatorPort for Dead {
    async fn receive(&self, _: u64) -> Result<Option<String>, VtaError> {
        Err(VtaError::DidcommTransport("socket closed".into()))
    }
    async fn send(&self, _: &str, _: &str, _: Value) -> Result<(), VtaError> {
        Ok(())
    }
}

/// A source whose `keep_queued` reads a fake queue, and which records the order of its steps.
struct Source {
    queue: FakeQueue,
    log: Rc<RefCell<Vec<String>>>,
    connects: usize,
    resets: usize,
}

impl SessionSource for Source {
    type Port = Dead;
    async fn connect(&mut self) -> anyhow::Result<(Dead, String)> {
        self.connects += 1;
        self.log.borrow_mut().push("connect".into());
        Ok((Dead, "did:example:mediator".into()))
    }
    async fn reset(&mut self) {
        self.resets += 1;
        self.log.borrow_mut().push("reset".into());
    }
    async fn sleep(&mut self, _: Duration) {}
    fn now(&self) -> std::time::Instant {
        std::time::Instant::now()
    }
    async fn keep_queued(&mut self, inbound: &mut impl InboundSink) {
        self.log.borrow_mut().push("keep_queued".into());
        keep_queued(&self.queue, inbound, Duration::from_millis(200)).await;
    }
}

struct Logging(Rc<RefCell<Vec<String>>>);
impl InboundSink for Logging {
    async fn accept(&mut self, raw: &str) {
        let n = serde_json::from_str::<Value>(raw).unwrap()["n"].clone();
        self.0.borrow_mut().push(format!("accept {n}"));
    }
}

/// Runs the loop for `connects` connects.
async fn run(queue: FakeQueue, connects: usize) -> Vec<String> {
    let log = Rc::new(RefCell::new(Vec::new()));
    let mut source = Source {
        queue,
        log: log.clone(),
        connects: 0,
        resets: 0,
    };
    let outbox = std::sync::Arc::new(std::sync::Mutex::new(Outbox::new()));
    let mut sink = Logging(log.clone());
    let mut refusals = Refusals(outbox);
    // Stop once `connects` sessions have been made and torn down.
    let l = log.clone();
    run_reconnecting(&mut source, &mut sink, &mut refusals, move || {
        let count = |what: &str| l.borrow().iter().filter(|s| *s == what).count();
        count("connect") >= connects && count("reset") >= connects
    })
    .await;
    log.borrow().clone()
}

#[tokio::test]
async fn queued_messages_reach_the_sink_before_the_connect_and_before_each_later_connect() {
    let log = run(fake((1..=2).map(queued).collect(), Mode::Serves), 2).await;
    assert_eq!(
        log,
        vec![
            "keep_queued",
            "accept 1",
            "accept 2",
            "connect",
            "reset",
            // The session died; the rebuild reads the queue again first.
            "keep_queued",
            "accept 1",
            "accept 2",
            "connect",
            "reset",
        ]
    );
}

#[tokio::test]
async fn a_failed_or_hung_read_does_not_hold_up_the_connect() {
    for mode in [Mode::Fails, Mode::Hangs] {
        let log = run(fake((1..=2).map(queued).collect(), mode), 1).await;
        assert_eq!(log, vec!["keep_queued", "connect", "reset"]);
    }
}

#[tokio::test]
async fn an_empty_queue_connects_as_before() {
    let log = run(fake(vec![], Mode::Serves), 1).await;
    assert_eq!(log, vec!["keep_queued", "connect", "reset"]);
}

// ---- the real owner: the same message twice takes effect once -------------------------------------------------

const CHAT_SEED_HEX: &str = "3c407caf34bc803b907ab4a50d79bcb79061d4647a85a6ee595863bbaca2a608";

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/agent-connect/introduction.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn at(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

/// The owner as a sink, at the vectors' clock (the wall clock would find their documents stale).
struct OwnerAt {
    owner: Owner,
    now: DateTime<Utc>,
}
impl InboundSink for OwnerAt {
    async fn accept(&mut self, raw: &str) {
        let _ = self.owner.handle(raw, self.now).await;
    }
}

#[tokio::test]
async fn a_message_kept_by_the_prefetch_and_delivered_again_by_the_live_stream_takes_effect_once() {
    let v = vectors();
    let r = &v["valid"][0]["receiver"];
    let now = at(r["now"].as_str().unwrap());
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    SeenIds::open(
        vta_agent_memory::connect::seen::path_beside(&config),
        DateTime::UNIX_EPOCH,
    )
    .unwrap();
    save_granter(
        &config,
        &Granter {
            did: v["dids"]["granter"].as_str().unwrap().into(),
            source: GranterSource::DeclaredByHand,
        },
    )
    .unwrap();
    let owner = Owner::open(
        &config,
        r["did"].as_str().unwrap(),
        r["vtaDid"].as_str().unwrap(),
        DateTime::UNIX_EPOCH,
    )
    .unwrap();
    let mut sink = OwnerAt { owner, now };

    let wrap =
        |doc: &Value| json!({ "id": doc["id"], "type": doc["type"], "body": doc }).to_string();
    let intro = wrap(&v["valid"][0]["document"]);
    let seed: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&CHAT_SEED_HEX[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let key = HolderKey::from_did_key(
        v["dids"]["chatDid"].as_str().unwrap(),
        multibase::encode(multibase::Base::Base58Btc, &seed),
    )
    .unwrap();
    let chat_doc = sign(
        &key,
        types::CHAT,
        "urn:uuid:00000000-0000-4000-8000-000000000777",
        v["dids"]["agentDid"].as_str().unwrap(),
        now - chrono::Duration::seconds(30),
        json!({ "profile": "keyring.chat/1", "eventId": "01JDQ7Z8XK3V0N5T2W9R4M6B1C", "type": "message",
                "content": { "format": "text/plain", "text": "queued while serve was down" } })
        .as_object()
        .unwrap()
        .clone(),
    )
    .await
    .unwrap();
    let chat = wrap(&chat_doc);

    // The prefetch: the owner's introduction and a chat, as the queue lists them.
    let q = fake(
        vec![
            Queued {
                cursor: Some("00000001-0".into()),
                msg_id: "m1".into(),
                raw: Some(intro.clone()),
            },
            Queued {
                cursor: Some("00000002-0".into()),
                msg_id: "m2".into(),
                raw: Some(chat.clone()),
            },
        ],
        Mode::Serves,
    );
    assert_eq!(keep_queued(&q, &mut sink, BUDGET).await, 2);
    let kept = |paths: &inbox::Paths| inbox::read_events(&paths.inbox).unwrap().len();
    let paths = inbox::Paths::beside(&config);
    assert_eq!(kept(&paths), 1, "the chat was kept after the introduction");
    assert!(
        sink.owner.introduced().is_some(),
        "and the introduction took"
    );

    // The live stream then delivers the same two messages (the mediator redelivers what the flush did not take), and
    // a second prefetch pass (the next rebuild) reads them again.
    sink.accept(&intro).await;
    sink.accept(&chat).await;
    assert_eq!(keep_queued(&q, &mut sink, BUDGET).await, 2);
    assert_eq!(kept(&paths), 1, "the same chat is not kept twice");
}
