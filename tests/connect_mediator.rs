//! The owner of the agent's one mediator session: refusals of its own sends are told apart from everything else and
//! never reach the inbox; everything else is handed on, in order; a lasting refusal stops further sends, and a full
//! queue holds them for the plan's 30 s rather than retrying at once.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use vta_agent_memory::connect::mediator::{
    CANNOT_SEND_LINE, InboundSink, MediatorPort, Outbox, PROBLEM_REPORT, QUEUE_FULL_WAIT,
    QueueScope, REFUSAL_RECHECK, RefusalSink, SendError, SendRefusal, Stopped, report_detail,
    run_owner, send_refusal,
};
use vta_sdk::error::VtaError;

enum Next {
    Message(String),
    Nothing,
    Fail,
}

#[derive(Default)]
struct FakePort {
    script: RefCell<VecDeque<Next>>,
    sent: RefCell<Vec<(String, String, Value)>>,
    send_fails: RefCell<bool>,
}

impl FakePort {
    fn with(script: Vec<Next>) -> Self {
        Self {
            script: RefCell::new(script.into()),
            ..Self::default()
        }
    }
}

impl MediatorPort for FakePort {
    fn receive(
        &self,
        _timeout_secs: u64,
    ) -> impl Future<Output = Result<Option<String>, VtaError>> {
        let next = self.script.borrow_mut().pop_front();
        async move {
            match next {
                Some(Next::Message(m)) => Ok(Some(m)),
                Some(Next::Nothing) | None => Ok(None),
                Some(Next::Fail) => Err(VtaError::DidcommTransport("socket closed".into())),
            }
        }
    }
    fn send(
        &self,
        recipient: &str,
        msg_type: &str,
        body: Value,
    ) -> impl Future<Output = Result<(), VtaError>> {
        self.sent
            .borrow_mut()
            .push((recipient.into(), msg_type.into(), body));
        let fail = *self.send_fails.borrow();
        async move {
            if fail {
                Err(VtaError::DidcommTransport("failed to send message".into()))
            } else {
                Ok(())
            }
        }
    }
}

#[derive(Default)]
struct Inbox(Vec<String>);
impl InboundSink for Inbox {
    fn accept(&mut self, raw: &str) -> impl Future<Output = ()> {
        self.0.push(raw.into());
        async {}
    }
}

#[derive(Default)]
struct Refusals(Vec<SendRefusal>);
impl RefusalSink for Refusals {
    fn refused(&mut self, refusal: SendRefusal) {
        self.0.push(refusal);
    }
}

/// The mediator this session signed in through.
const MEDIATOR: &str = "did:web:mediator.example";

/// A problem report from the mediator.
fn problem(code: &str) -> String {
    problem_from(MEDIATOR, code)
}

fn problem_from(from: &str, code: &str) -> String {
    json!({ "id": "p1", "type": PROBLEM_REPORT, "from": from, "pthid": "m1",
            "body": { "code": code, "comment": "refused" } })
    .to_string()
}

fn chat(text: &str) -> String {
    json!({ "id": "c1", "type": "https://trusttasks.org/didcomm/trust-task", "from": "did:key:zChat",
            "body": { "type": "keyring/chat/1.0", "payload": { "text": text } } })
    .to_string()
}

fn block_on<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

// --- the refusals, by code ----------------------------------------------------------------------------------------

#[test]
fn a_problem_report_is_classified_by_its_code() {
    let cases = [
        (
            "e.p.authorization.send_forwarded",
            Some(SendRefusal::ForwardNotAllowed),
        ),
        ("e.p.authorization.send", Some(SendRefusal::SendNotAllowed)),
        (
            "e.p.limits.queue.peer",
            Some(SendRefusal::QueueFull(QueueScope::Peer)),
        ),
        (
            "e.p.limits.queue.sender",
            Some(SendRefusal::QueueFull(QueueScope::Sender)),
        ),
        (
            "e.p.limits.queue.recipient",
            Some(SendRefusal::QueueFull(QueueScope::Recipient)),
        ),
        // The wallet mailbox's code for "the next hop has no account on this mediator" (HTTP 403), with and without
        // the `e.p.` prefix.
        ("e.p.delivery.refused", Some(SendRefusal::DeliveryRefused)),
        ("delivery.refused", Some(SendRefusal::DeliveryRefused)),
        // The mediator's socket notices, as it writes them (`w.websocket.duplicate-channel`): a second socket for this
        // DID, not a refusal of a send.
        (
            "w.websocket.duplicate-channel",
            Some(SendRefusal::SocketReplaced),
        ),
        (
            "w.websocket.duplicate-channel-refused",
            Some(SendRefusal::SocketRefused),
        ),
        // Any other code from the mediator is held, not ignored: whether it refused a send is not known.
        (
            "e.p.authorization.sender.mismatch",
            Some(SendRefusal::Unclassified(
                "e.p.authorization.sender.mismatch".into(),
            )),
        ),
        (
            "e.p.message.header.ephemeral.invalid",
            Some(SendRefusal::Unclassified(
                "e.p.message.header.ephemeral.invalid".into(),
            )),
        ),
    ];
    for (code, want) in cases {
        let m: Value = serde_json::from_str(&problem(code)).unwrap();
        assert_eq!(send_refusal(&m, MEDIATOR), want, "{code}");
    }
    // A report from the mediator with no code at all is held too.
    let no_code = json!({ "type": PROBLEM_REPORT, "from": MEDIATOR, "body": {} });
    assert_eq!(
        send_refusal(&no_code, MEDIATOR),
        Some(SendRefusal::Unclassified(String::new()))
    );
    // Control: the same code in a message that is not a problem report is not a refusal.
    let not_a_report = json!({ "type": "keyring/chat/1.0", "from": MEDIATOR,
                               "body": { "code": "e.p.authorization.send" } });
    assert_eq!(send_refusal(&not_a_report, MEDIATOR), None);
}

#[test]
fn a_problem_report_from_anyone_but_the_mediator_is_not_believed() {
    for (what, raw) in [
        (
            "a stranger",
            problem_from("did:key:zStranger", "e.p.authorization.send_forwarded"),
        ),
        (
            "no from at all",
            json!({ "type": PROBLEM_REPORT, "body": { "code": "e.p.authorization.send_forwarded" } })
                .to_string(),
        ),
    ] {
        let m: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(send_refusal(&m, MEDIATOR), None, "{what}");
    }
    // Control: the same report from the mediator is a refusal.
    let m: Value = serde_json::from_str(&problem("e.p.authorization.send_forwarded")).unwrap();
    assert_eq!(
        send_refusal(&m, MEDIATOR),
        Some(SendRefusal::ForwardNotAllowed)
    );
}

#[test]
fn the_cannot_send_line_is_the_plans_and_a_full_queue_is_worded_as_a_wait() {
    assert_eq!(
        CANNOT_SEND_LINE,
        "Your mediator doesn't let this key send. Its administrator has to allow it."
    );
    assert_eq!(SendRefusal::ForwardNotAllowed.line(), CANNOT_SEND_LINE);
    assert_eq!(SendRefusal::SendNotAllowed.line(), CANNOT_SEND_LINE);
    let wait = SendRefusal::QueueFull(QueueScope::Peer).line();
    assert_ne!(wait, CANNOT_SEND_LINE);
    assert!(!wait.contains("administrator"), "{wait}");
    let unknown = SendRefusal::Unclassified("e.p.x".into()).line();
    assert_ne!(unknown, CANNOT_SEND_LINE);
    assert!(!unknown.contains("administrator"), "{unknown}");
    assert!(SendRefusal::Unclassified("e.p.x".into()).is_temporary());
    for dup in [SendRefusal::SocketReplaced, SendRefusal::SocketRefused] {
        assert!(dup.is_temporary(), "{dup:?}");
        assert!(
            dup.line().contains("Claude Code"),
            "{dup:?}: says what to do"
        );
        assert_ne!(dup.line(), unknown, "{dup:?}: not the unclassified line");
    }
}

// --- the owner's loop -----------------------------------------------------------------------------------------------

#[test]
fn the_owner_hands_messages_to_the_inbox_in_order_and_refusals_to_their_sink() {
    let port = FakePort::with(vec![
        Next::Message(chat("one")),
        Next::Nothing,
        Next::Message(problem("e.p.authorization.send_forwarded")),
        Next::Message("not json".into()),
        Next::Message(problem_from(
            "did:key:zStranger",
            "e.p.authorization.send_forwarded",
        )),
        Next::Message(chat("two")),
    ]);
    let (mut inbox, mut refusals) = (Inbox::default(), Refusals::default());
    let polls = RefCell::new(0);
    let stopped = block_on(run_owner(
        &port,
        MEDIATOR,
        &mut inbox,
        &mut refusals,
        || {
            *polls.borrow_mut() += 1;
            *polls.borrow() > 6
        },
    ));
    assert!(matches!(stopped, Stopped::Asked));
    // The stranger's report is not a refusal; it goes on to the inbox, which drops it as not an envelope.
    assert_eq!(
        inbox.0,
        vec![
            chat("one"),
            "not json".to_string(),
            problem_from("did:key:zStranger", "e.p.authorization.send_forwarded"),
            chat("two")
        ]
    );
    assert_eq!(refusals.0, vec![SendRefusal::ForwardNotAllowed]);
}

#[test]
fn a_failed_session_ends_the_owner_so_its_caller_reconnects() {
    let port = FakePort::with(vec![
        Next::Message(chat("one")),
        Next::Fail,
        Next::Message(chat("never")),
    ]);
    let (mut inbox, mut refusals) = (Inbox::default(), Refusals::default());
    let stopped = block_on(run_owner(
        &port,
        MEDIATOR,
        &mut inbox,
        &mut refusals,
        || false,
    ));
    assert!(matches!(stopped, Stopped::Session(_)));
    assert_eq!(
        inbox.0,
        vec![chat("one")],
        "nothing after the failure is taken"
    );
}

// --- the outbox -----------------------------------------------------------------------------------------------------

#[test]
fn a_lasting_refusal_is_held_for_the_recheck_then_the_next_send_asks_again() {
    let port = FakePort::default();
    let mut outbox = Outbox::new();
    let t0 = Instant::now();
    outbox.note(SendRefusal::SendNotAllowed, t0);
    assert_eq!(REFUSAL_RECHECK, Duration::from_secs(300));
    let held = block_on(outbox.send(
        &port,
        "did:key:zChat",
        "t",
        json!({}),
        t0 + REFUSAL_RECHECK - Duration::from_secs(1),
    ));
    assert!(matches!(
        held,
        Err(SendError::Refused(SendRefusal::SendNotAllowed))
    ));
    assert!(port.sent.borrow().is_empty());
    // Control: once the hold has passed, the next send goes out, and so the mediator is asked again.
    block_on(outbox.send(&port, "did:key:zChat", "t", json!({}), t0 + REFUSAL_RECHECK)).unwrap();
    assert_eq!(port.sent.borrow().len(), 1);
}

#[test]
fn after_a_lasting_refusal_no_send_is_made_until_cleared() {
    let port = FakePort::default();
    let mut outbox = Outbox::new();
    let now = Instant::now();
    block_on(outbox.send(&port, "did:key:zChat", "keyring/chat/1.0", json!({}), now)).unwrap();
    outbox.note(SendRefusal::ForwardNotAllowed, now);
    let refused = block_on(outbox.send(&port, "did:key:zChat", "keyring/chat/1.0", json!({}), now));
    assert!(matches!(
        refused,
        Err(SendError::Refused(SendRefusal::ForwardNotAllowed))
    ));
    assert_eq!(port.sent.borrow().len(), 1, "the refused send was not made");
    // Control: once cleared (a new self-grant), sends go again.
    outbox.clear();
    block_on(outbox.send(&port, "did:key:zChat", "keyring/chat/1.0", json!({}), now)).unwrap();
    assert_eq!(port.sent.borrow().len(), 2);
}

#[test]
fn a_full_queue_holds_sends_for_thirty_seconds_then_lets_them_go() {
    let port = FakePort::default();
    let mut outbox = Outbox::new();
    let t0 = Instant::now();
    outbox.note(SendRefusal::QueueFull(QueueScope::Peer), t0);
    assert_eq!(QUEUE_FULL_WAIT, Duration::from_secs(30));
    let held = block_on(outbox.send(
        &port,
        "did:key:zChat",
        "t",
        json!({}),
        t0 + Duration::from_secs(29),
    ));
    assert!(matches!(held, Err(SendError::WaitUntil(_))));
    assert!(port.sent.borrow().is_empty());
    block_on(outbox.send(
        &port,
        "did:key:zChat",
        "t",
        json!({}),
        t0 + Duration::from_secs(30),
    ))
    .unwrap();
    assert_eq!(port.sent.borrow().len(), 1);
}

#[test]
fn a_frame_that_did_not_go_out_is_a_transport_error_and_not_a_refusal() {
    let port = FakePort::default();
    *port.send_fails.borrow_mut() = true;
    let outbox = Outbox::new();
    let got = block_on(outbox.send(&port, "did:key:zChat", "t", json!({}), Instant::now()));
    assert!(matches!(got, Err(SendError::Transport(_))));
}

#[test]
fn reconnect_waits_double_up_to_five_minutes_and_start_over_after_a_steady_session() {
    use vta_agent_memory::connect::mediator::{RECONNECT_FIRST, RECONNECT_MAX, next_backoff};
    let quick = Duration::from_secs(1);
    let mut wait = RECONNECT_FIRST;
    let mut seen = vec![];
    for _ in 0..8 {
        wait = next_backoff(wait, quick);
        seen.push(wait.as_secs());
    }
    assert_eq!(seen, vec![10, 20, 40, 80, 160, 300, 300, 300]);
    assert_eq!(
        next_backoff(RECONNECT_MAX, Duration::from_secs(300)),
        RECONNECT_FIRST,
        "a steady session starts over"
    );
    // Control: just short of steady keeps growing.
    assert_eq!(
        next_backoff(Duration::from_secs(40), Duration::from_secs(299)),
        Duration::from_secs(80)
    );
}

// --- what the owner sends on its own (the VDC acceptance) ----------------------------------------------------------

/// A sink that queues one message to send for each message it takes, and keeps what is handed back.
#[derive(Default)]
struct Answering {
    queued: Vec<vta_agent_memory::connect::mediator::Outgoing>,
    handed_back: usize,
}
impl InboundSink for Answering {
    async fn accept(&mut self, raw: &str) {
        self.queued
            .push(vta_agent_memory::connect::mediator::Outgoing {
                recipient: "did:key:zChat".into(),
                msg_type: "keyring/agent/vdc-acceptance/1.0".into(),
                body: json!({ "answers": raw }),
            });
    }
    fn take_outgoing(&mut self) -> Vec<vta_agent_memory::connect::mediator::Outgoing> {
        std::mem::take(&mut self.queued)
    }
    fn hand_back(&mut self, unsent: Vec<vta_agent_memory::connect::mediator::Outgoing>) {
        self.handed_back += unsent.len();
        let mut unsent = unsent;
        unsent.append(&mut self.queued);
        self.queued = unsent;
    }
}

/// Refusals that hold sends while `held` says so.
struct Holding<'a>(&'a RefCell<bool>);
impl RefusalSink for Holding<'_> {
    fn refused(&mut self, _: SendRefusal) {}
    fn may_send(&self) -> bool {
        !*self.0.borrow()
    }
}

#[test]
fn what_a_handled_message_leaves_to_send_goes_out_after_it_in_order() {
    let port = FakePort::with(vec![Next::Message(chat("one")), Next::Message(chat("two"))]);
    let held = RefCell::new(false);
    let mut sink = Answering::default();
    let polls = RefCell::new(0);
    block_on(run_owner(
        &port,
        MEDIATOR,
        &mut sink,
        &mut Holding(&held),
        || {
            *polls.borrow_mut() += 1;
            *polls.borrow() > 2
        },
    ));
    let sent = port.sent.borrow();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].0, "did:key:zChat");
    assert_eq!(sent[0].2["answers"], chat("one"));
    assert_eq!(sent[1].2["answers"], chat("two"));
}

#[test]
fn while_sends_are_held_the_answer_waits_and_goes_once_the_hold_has_passed() {
    let port = FakePort::with(vec![
        Next::Message(chat("one")),
        Next::Nothing,
        Next::Nothing,
    ]);
    let held = RefCell::new(true);
    let mut sink = Answering::default();
    let polls = RefCell::new(0);
    block_on(run_owner(
        &port,
        MEDIATOR,
        &mut sink,
        &mut Holding(&held),
        || {
            let mut p = polls.borrow_mut();
            *p += 1;
            // The hold ends after the second receive.
            if *p == 3 {
                *held.borrow_mut() = false;
            }
            *p > 3
        },
    ));
    assert_eq!(
        sink.handed_back, 2,
        "held after the first and the second receive"
    );
    let sent = port.sent.borrow();
    assert_eq!(sent.len(), 1, "sent once, when the hold passed, not twice");
    assert_eq!(sent[0].2["answers"], chat("one"));
}

#[test]
fn an_answer_whose_frame_did_not_go_out_is_handed_back_not_dropped() {
    let port = FakePort::with(vec![Next::Message(chat("one"))]);
    *port.send_fails.borrow_mut() = true;
    let held = RefCell::new(false);
    let mut sink = Answering::default();
    let polls = RefCell::new(0);
    block_on(run_owner(
        &port,
        MEDIATOR,
        &mut sink,
        &mut Holding(&held),
        || {
            *polls.borrow_mut() += 1;
            *polls.borrow() > 1
        },
    ));
    assert_eq!(sink.handed_back, 1);
    assert_eq!(sink.queued.len(), 1, "kept for the next try");
}

#[test]
fn the_owner_is_told_of_each_send_that_went_and_of_none_that_did_not() {
    #[derive(Default)]
    struct Recording {
        queued: Vec<vta_agent_memory::connect::mediator::Outgoing>,
        sent: Vec<vta_agent_memory::connect::mediator::Outgoing>,
    }
    impl InboundSink for Recording {
        async fn accept(&mut self, raw: &str) {
            self.queued
                .push(vta_agent_memory::connect::mediator::Outgoing {
                    recipient: "did:key:zChat".into(),
                    msg_type: "keyring/agent/vdc-acceptance/1.0".into(),
                    body: json!({ "answers": raw }),
                });
        }
        fn take_outgoing(&mut self) -> Vec<vta_agent_memory::connect::mediator::Outgoing> {
            std::mem::take(&mut self.queued)
        }
        fn hand_back(&mut self, unsent: Vec<vta_agent_memory::connect::mediator::Outgoing>) {
            self.queued = unsent;
        }
        fn sent(&mut self, sent: &vta_agent_memory::connect::mediator::Outgoing) {
            self.sent.push(sent.clone());
        }
    }
    let held = RefCell::new(false);
    // A frame that does not go out is not reported sent.
    let port = FakePort::with(vec![Next::Message(chat("one"))]);
    *port.send_fails.borrow_mut() = true;
    let mut sink = Recording::default();
    let polls = RefCell::new(0);
    block_on(run_owner(
        &port,
        MEDIATOR,
        &mut sink,
        &mut Holding(&held),
        || {
            *polls.borrow_mut() += 1;
            *polls.borrow() > 1
        },
    ));
    assert!(sink.sent.is_empty());
    // Control: one that goes is reported, once.
    let port = FakePort::with(vec![Next::Message(chat("two"))]);
    let mut sink = Recording::default();
    let polls = RefCell::new(0);
    block_on(run_owner(
        &port,
        MEDIATOR,
        &mut sink,
        &mut Holding(&held),
        || {
            *polls.borrow_mut() += 1;
            *polls.borrow() > 1
        },
    ));
    assert_eq!(sink.sent.len(), 1);
    assert_eq!(sink.sent[0].body["answers"], chat("two"));
}

/// A sink whose `refill` queues one message from elsewhere, as the owner's does with a mention report.
#[derive(Default)]
struct Refilling {
    queued: Vec<vta_agent_memory::connect::mediator::Outgoing>,
    refills: usize,
}
impl InboundSink for Refilling {
    async fn accept(&mut self, _raw: &str) {}
    async fn refill(&mut self) {
        self.refills += 1;
        if self.refills == 1 {
            self.queued
                .push(vta_agent_memory::connect::mediator::Outgoing {
                    recipient: "did:key:zChat".into(),
                    msg_type: "keyring/agent/mention-report/1.0".into(),
                    body: json!({ "from": "elsewhere" }),
                });
        }
    }
    fn take_outgoing(&mut self) -> Vec<vta_agent_memory::connect::mediator::Outgoing> {
        std::mem::take(&mut self.queued)
    }
}

#[test]
fn what_the_sink_refills_from_elsewhere_goes_out_with_no_message_received() {
    let port = FakePort::with(vec![Next::Nothing, Next::Nothing]);
    let held = RefCell::new(false);
    let mut sink = Refilling::default();
    let polls = RefCell::new(0);
    block_on(run_owner(
        &port,
        MEDIATOR,
        &mut sink,
        &mut Holding(&held),
        || {
            *polls.borrow_mut() += 1;
            *polls.borrow() > 2
        },
    ));
    assert!(sink.refills >= 1);
    let sent = port.sent.borrow();
    assert_eq!(sent.len(), 1, "sent once, though nothing was received");
    assert_eq!(sent[0].1, "keyring/agent/mention-report/1.0");
}

#[test]
fn a_refused_delivery_is_told_in_the_plugins_own_words_and_held() {
    let line = SendRefusal::DeliveryRefused.line();
    assert!(
        line.contains("Keyring isn't accepting relayed messages yet"),
        "{line}"
    );
    assert!(line.contains("current build"), "{line}");
    assert!(line.contains("has no account there"), "{line}");
    assert!(line.contains("try again later"), "{line}");
    assert!(!line.contains("administrator"), "{line}");
    assert!(!line.contains("reason this plugin doesn't know"), "{line}");
    assert!(SendRefusal::DeliveryRefused.is_temporary());
    let mut outbox = Outbox::new();
    let t0 = Instant::now();
    outbox.note(SendRefusal::DeliveryRefused, t0);
    assert!(matches!(
        outbox.ready(t0 + Duration::from_secs(1)),
        Err(SendError::WaitUntil(_))
    ));
    assert!(outbox.ready(t0 + QUEUE_FULL_WAIT).is_ok());
}

#[test]
fn an_unclassified_report_keeps_its_code_and_comment_for_the_log() {
    let m = json!({ "type": PROBLEM_REPORT, "from": MEDIATOR,
        "body": { "code": "e.p.something.new", "comment": "no\nroute\tfor x" } });
    assert_eq!(
        report_detail(&m),
        "code=e.p.something.new comment=no route for x"
    );
    // Still unclassified, still carrying the code.
    assert_eq!(
        send_refusal(&m, MEDIATOR),
        Some(SendRefusal::Unclassified("e.p.something.new".into()))
    );
    // Missing fields show as empty; a long comment is cut.
    let bare = json!({ "body": {} });
    assert_eq!(report_detail(&bare), "code= comment=");
    let long = json!({ "body": { "code": "c", "comment": "x".repeat(500) } });
    assert_eq!(report_detail(&long).len(), "code=c comment=".len() + 200);
}
