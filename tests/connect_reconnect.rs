//! `serve`'s reconnect loop (`connect::owner::run_reconnecting`), driven by a fake session source and fake ports:
//! the outbox is cleared after every successful connect and after nothing else, the waits grow as documented and start
//! over after a steady session, a session error rebuilds the session, and `stop` ends the loop.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use vta_agent_memory::connect::mediator::{InboundSink, MediatorPort, Outbox, PROBLEM_REPORT};
use vta_agent_memory::connect::owner::{Refusals, SessionSource, run_reconnecting};
use vta_sdk::error::VtaError;

const MEDIATOR: &str = "did:webvh:QmMediator:mailbox.example.org";

/// What one port does when received on: hand on a message, advance the fake clock, or end the session.
enum Step {
    Message(String),
    Lasts(Duration),
    Dies,
}

/// Everything the fakes share, and what they saw.
#[derive(Default)]
struct World {
    elapsed: Duration,
    /// Whether the outbox let a send through at each moment that was asked about, by label.
    ready_seen: Vec<(String, bool)>,
    sleeps: Vec<Duration>,
    connects: usize,
    resets: usize,
}

struct FakePort {
    steps: RefCell<VecDeque<Step>>,
    world: Rc<RefCell<World>>,
    outbox: Arc<Mutex<Outbox>>,
    label: String,
    asked: RefCell<bool>,
}

impl MediatorPort for FakePort {
    fn receive(&self, _: u64) -> impl Future<Output = Result<Option<String>, VtaError>> {
        // On the first receive, after the loop's own work on connect: is the outbox letting sends through?
        if !*self.asked.borrow() {
            *self.asked.borrow_mut() = true;
            let ready = self.outbox.lock().unwrap().ready(Instant::now()).is_ok();
            self.world
                .borrow_mut()
                .ready_seen
                .push((self.label.clone(), ready));
        }
        let next = self.steps.borrow_mut().pop_front();
        let world = self.world.clone();
        async move {
            match next {
                Some(Step::Message(m)) => Ok(Some(m)),
                Some(Step::Lasts(d)) => {
                    world.borrow_mut().elapsed += d;
                    Ok(None)
                }
                Some(Step::Dies) | None => Err(VtaError::DidcommTransport("socket closed".into())),
            }
        }
    }
    async fn send(&self, _: &str, _: &str, _: Value) -> Result<(), VtaError> {
        Ok(())
    }
}

/// One connect's outcome: a session that runs these steps, or a failed connect.
enum Connect {
    Ok(Vec<Step>),
    Fails,
}

struct FakeSource {
    script: VecDeque<Connect>,
    world: Rc<RefCell<World>>,
    outbox: Arc<Mutex<Outbox>>,
    start: Instant,
}

impl SessionSource for FakeSource {
    type Port = FakePort;
    async fn connect(&mut self) -> anyhow::Result<(FakePort, String)> {
        let n = {
            let mut w = self.world.borrow_mut();
            w.connects += 1;
            w.connects
        };
        // Before this connect returns: is a refusal from before still held?
        let ready = self.outbox.lock().unwrap().ready(Instant::now()).is_ok();
        self.world
            .borrow_mut()
            .ready_seen
            .push((format!("before connect {n}"), ready));
        match self.script.pop_front() {
            Some(Connect::Ok(steps)) => Ok((
                FakePort {
                    steps: RefCell::new(steps.into()),
                    world: self.world.clone(),
                    outbox: self.outbox.clone(),
                    label: format!("session {n}"),
                    asked: RefCell::new(false),
                },
                MEDIATOR.into(),
            )),
            Some(Connect::Fails) | None => Err(anyhow::anyhow!("the VTA did not answer")),
        }
    }
    async fn reset(&mut self) {
        self.world.borrow_mut().resets += 1;
    }
    async fn sleep(&mut self, wait: Duration) {
        let mut w = self.world.borrow_mut();
        w.sleeps.push(wait);
        w.elapsed += wait;
    }
    fn now(&self) -> Instant {
        self.start + self.world.borrow().elapsed
    }
}

#[derive(Default)]
struct Nowhere;
impl InboundSink for Nowhere {
    async fn accept(&mut self, _: &str) {}
}

fn refusal() -> String {
    json!({ "id": "p1", "type": PROBLEM_REPORT, "from": MEDIATOR, "pthid": "m1",
            "body": { "code": "e.p.authorization.send" } })
    .to_string()
}

fn block_on<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

/// Run the loop over `script`, stopping once every connect in it has been made.
fn run(script: Vec<Connect>) -> World {
    let world = Rc::new(RefCell::new(World::default()));
    let outbox = Arc::new(Mutex::new(Outbox::new()));
    let total = script.len();
    let mut source = FakeSource {
        script: script.into(),
        world: world.clone(),
        outbox: outbox.clone(),
        start: Instant::now(),
    };
    let mut refusals = Refusals(outbox);
    let w = world.clone();
    block_on(run_reconnecting(
        &mut source,
        &mut Nowhere,
        &mut refusals,
        move || w.borrow().connects >= total && w.borrow().sleeps.len() >= total,
    ));
    drop(source);
    Rc::try_unwrap(world).ok().unwrap().into_inner()
}

#[test]
fn the_outbox_is_cleared_after_each_successful_connect_and_not_after_a_failed_one() {
    let w = run(vec![
        // Session 1: the mediator refuses a send, then the session dies.
        Connect::Ok(vec![Step::Message(refusal()), Step::Dies]),
        // A connect that fails.
        Connect::Fails,
        // Session 3.
        Connect::Ok(vec![Step::Dies]),
    ]);
    let seen = |label: &str| {
        w.ready_seen
            .iter()
            .find(|(l, _)| l == label)
            .unwrap_or_else(|| panic!("{label} was not looked at: {:?}", w.ready_seen))
            .1
    };
    assert!(seen("session 1"), "a fresh session sends");
    assert!(!seen("before connect 2"), "the refusal holds sends");
    // Control: the failed connect changed nothing, so the refusal is still held when the next connect starts.
    assert!(
        !seen("before connect 3"),
        "a failed connect does not clear the outbox"
    );
    // The successful connect cleared it before the session ran.
    assert!(seen("session 3"), "a new session sends again");
    // Only the two sessions that ran were reset: a failed connect must not close the store the memory tools share.
    assert_eq!(w.resets, 2, "a failed connect resets nothing");
}

#[test]
fn the_waits_grow_from_ten_seconds_to_five_minutes_and_start_over_after_a_steady_session() {
    let mut script: Vec<Connect> = (0..7).map(|_| Connect::Fails).collect();
    // A session that holds for five minutes, then dies; then one more quick failure.
    script.push(Connect::Ok(vec![
        Step::Lasts(Duration::from_secs(300)),
        Step::Dies,
    ]));
    script.push(Connect::Fails);
    let w = run(script);
    let secs: Vec<u64> = w.sleeps.iter().map(Duration::as_secs).collect();
    assert_eq!(secs, vec![10, 20, 40, 80, 160, 300, 300, 5, 10]);
}

#[test]
fn a_session_error_rebuilds_the_session_and_stop_ends_the_loop() {
    let w = run(vec![
        Connect::Ok(vec![Step::Dies]),
        Connect::Ok(vec![Step::Dies]),
    ]);
    assert_eq!(w.connects, 2, "the dead session was connected again");
    assert_eq!(w.resets, 2, "each dead session was reset first");
    // Control: a loop told to stop at once connects nothing.
    let world = Rc::new(RefCell::new(World::default()));
    let outbox = Arc::new(Mutex::new(Outbox::new()));
    let mut source = FakeSource {
        script: VecDeque::new(),
        world: world.clone(),
        outbox: outbox.clone(),
        start: Instant::now(),
    };
    block_on(run_reconnecting(
        &mut source,
        &mut Nowhere,
        &mut Refusals(outbox),
        || true,
    ));
    assert_eq!(world.borrow().connects, 0);
}
