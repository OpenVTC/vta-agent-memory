//! The agent's one mediator session: what arrives for `K_a`, what it sends, and the mediator's refusals.
//!
//! A mediator keeps one live socket per DID, and two sessions for one DID fight over it ("Two live sessions for the
//! same DID fight on the mediator", `vta-sdk` 0.94.0 `src/didcomm_session.rs:36-38`). So exactly one process owns
//! `K_a`'s session (al-5 finding 6, option (a): `serve`). It hands what arrives to the inbox and sends replies; every
//! other process reads the inbox file and never connects. This module is that owner's core, behind a
//! [`MediatorPort`] so it is tested without a mediator; `VtaClient` is the real port, since the same DIDComm client
//! carries the memory calls, and one client is one socket.
//!
//! **What arrives is not trusted here.** `receive_next`'s `from` is the plaintext header and "is **not**
//! authenticated: do not authorise on it" (`didcomm_session.rs:850-855`). The owner only separates the mediator's
//! refusals of this agent's own sends from everything else, and gives everything else to an [`InboundSink`]: the
//! inbox, which verifies each document's own proof before anything reaches the model.
//!
//! **The mediator's refusals of a send** come back as a DIDComm problem report (`e.p.<code>`), threaded by `pthid`
//! to a message id the SDK does not return, so they are classified by their code alone ([`SendRefusal`]):
//! `authorization.send_forwarded` (no self-grant), `authorization.send` (a deny default), `delivery.refused` (the next
//! hop has no account there, likely: Keyring is not accepting relayed messages yet), and `limits.queue.*` (the
//! recipient's queue is full; the starter mediator refuses the 51st undelivered message, and over a socket there is
//! no `Retry-After`, so [`QUEUE_FULL_WAIT`] is the plan's measured 30 s).
//!
//! **Only the mediator's own reports count.** The mediator writes its problem reports `from` its own DID and packs
//! them authcrypt as that DID (`affinidi-messaging-mediator` at the pin `f6ed815`, `messages/error_response.rs` and
//! `handlers/websocket/reports.rs`), so [`send_refusal`] believes a report only when its `from` is the mediator the
//! session signed in through. That stops a stranger's report written plainly. It does not authenticate the report:
//! the SDK hands on the plaintext `from` without saying it bound it to the sender's key, so a report that lies in
//! `from` could still pass. That is why **no refusal latches for good**: a lasting one holds sends for
//! [`REFUSAL_RECHECK`] and the next send after it goes out, so the mediator is asked again; a forger can at most hold
//! sends while it keeps forging, and a real refusal is back on the next send. [`Outbox::clear`] ends a hold at once,
//! and `serve`'s reconnect calls it after a new session, since the SDK's `acl-setup` makes the self-grant again on
//! every connect.
//!
//! **A code this module does not know is held, not ignored.** The same mediator files emit codes beyond these five
//! (at `f6ed815`: `authorization.sender.mismatch` in `routing.rs`, `authorization.relay.untrusted_peer` in `tsp.rs`,
//! `authorization.access_list.denied` in `mux/connection.rs`, `authorization.did.session_mismatch` in
//! `delivery_gate.rs`, `authorization.blocked` in `v1_mediation.rs`), and which of them reach a send of ours is not
//! settled here. So any other problem report from the mediator is [`SendRefusal::Unclassified`]: sends are held for
//! [`QUEUE_FULL_WAIT`], as for a full queue, and nothing claims a delivery the mediator may have refused. A hold is
//! recoverable; a refusal let through is not.
//!
//! **A frame that is not a DIDComm message ends the session.** `vta-sdk` 0.94.0's `receive_next` returns `Err` when
//! one inbound frame's plaintext does not parse as a DIDComm `Message` (`didcomm_session.rs:896-897`), and
//! [`run_owner`] then stops with [`Stopped::Session`], which `serve` rebuilds. The SDK has unpacked the frame before
//! that parse, so reaching it takes a mediator or SDK fault rather than a stranger's message; this module does not
//! settle whether it can happen.

use std::future::Future;
use std::time::Duration;

use serde_json::Value;
use vta_sdk::client::VtaClient;
use vta_sdk::error::VtaError;

/// How long the owner waits for something to arrive before looking at its stop signal again.
pub const POLL_SECS: u64 = 20;

/// How long sends are held after a lasting refusal before the next one goes out and asks the mediator again.
pub const REFUSAL_RECHECK: Duration = Duration::from_secs(300);

/// How long a send waits after the mediator says the recipient's queue is full, when it gives no `Retry-After` (it
/// never does over a socket). The plan's measurement of the starter mediator: `Retry-After: 30` (§2.4).
pub const QUEUE_FULL_WAIT: Duration = Duration::from_secs(30);

/// The base of the reconnect waits. It is doubled before the first sleep after a session that failed quickly, so
/// that first wait is 10 s (then 20, 40, 80, 160 and 300); a session that held for [`RECONNECT_STEADY`] waits 5 s.
pub const RECONNECT_FIRST: Duration = Duration::from_secs(5);
/// The longest wait between reconnects.
pub const RECONNECT_MAX: Duration = Duration::from_secs(300);
/// A session that stayed up this long was a good one: the next failure starts the waits over.
pub const RECONNECT_STEADY: Duration = Duration::from_secs(300);

/// The wait before the next reconnect, after a session that lasted `lasted` and a previous wait of `previous`:
/// doubled each time, up to [`RECONNECT_MAX`], and back to [`RECONNECT_FIRST`] after a session that held for
/// [`RECONNECT_STEADY`]. This re-opens the socket; it retries no operation (each operation's own retry is the SDK's).
pub fn next_backoff(previous: Duration, lasted: Duration) -> Duration {
    if lasted >= RECONNECT_STEADY {
        RECONNECT_FIRST
    } else {
        (previous * 2).clamp(RECONNECT_FIRST, RECONNECT_MAX)
    }
}

/// The DIDComm problem report's type.
pub const PROBLEM_REPORT: &str = "https://didcomm.org/report-problem/2.0/problem-report";

/// The plugin's own line for a mediator that will not let `K_a` send (plan §3.2, "the self-grant"; §6 lists it
/// among the plugin's English-only terminal messages).
pub const CANNOT_SEND_LINE: &str =
    "Your mediator doesn't let this key send. Its administrator has to allow it.";

/// What the owner needs from a mediator session: the next unsolicited message, and a one-way send.
pub trait MediatorPort {
    /// The next message for this DID, as unpacked JSON, or `None` when nothing arrived within `timeout_secs`.
    fn receive(&self, timeout_secs: u64) -> impl Future<Output = Result<Option<String>, VtaError>>;
    /// Send `body` as `msg_type` to `recipient`, authcrypt-packed and forwarded by the mediator.
    fn send(
        &self,
        recipient: &str,
        msg_type: &str,
        body: Value,
    ) -> impl Future<Output = Result<(), VtaError>>;
}

impl MediatorPort for VtaClient {
    fn receive(&self, timeout_secs: u64) -> impl Future<Output = Result<Option<String>, VtaError>> {
        self.receive_next(timeout_secs)
    }
    fn send(
        &self,
        recipient: &str,
        msg_type: &str,
        body: Value,
    ) -> impl Future<Output = Result<(), VtaError>> {
        self.send_message(recipient, msg_type, body)
    }
}

/// Which queue the mediator says is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueScope {
    /// Messages from this agent waiting for that one recipient (`limits.queue.peer`).
    Peer,
    /// Everything this agent has waiting (`limits.queue.sender`).
    Sender,
    /// Everything waiting for that recipient (`limits.queue.recipient`).
    Recipient,
}

/// A mediator's refusal of one of this agent's own sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendRefusal {
    /// `authorization.send_forwarded`: a send made without the self-grant, on a mediator that needs one.
    ForwardNotAllowed,
    /// `authorization.send`: the mediator's default is deny.
    SendNotAllowed,
    /// `limits.queue.*`: wait and try again; the send was not taken.
    QueueFull(QueueScope),
    /// `delivery.refused` (`e.p.delivery.refused`, HTTP 403): the mediator would not carry a send to the next hop. On
    /// the wallet mailbox this is measured (production probe, 2026-12-02: reproduced): the forward's next hop has no
    /// account on that mediator. On another mediator that is the likely cause, not a measured one. Held like a full
    /// queue: nothing changes on this side.
    DeliveryRefused,
    /// `websocket.duplicate-channel`: not a refusal of a send. The mediator allows one websocket per DID and tells the
    /// socket it displaced that a newer one for the same DID replaced it (`handlers/websocket/reports.rs`,
    /// `CloseReason::Replaced`). Something else on this machine, or another machine, connected as this agent: the
    /// session-start memory hook and a second Claude Code session each connect as the agent (read from the code, not
    /// measured). The session reconnects by itself; sends wait a moment so the two do not talk over each other.
    SocketReplaced,
    /// `websocket.duplicate-channel-refused`: the same, on a mediator that keeps the older socket and refuses the
    /// newer one. This session is the newer one, and it is not connected until the other lets go.
    SocketRefused,
    /// Any other problem report from the mediator, with its code (empty when it had none): held like a full queue,
    /// because whether it refused a send of ours is not known.
    Unclassified(String),
}

impl SendRefusal {
    /// What the owner of the terminal is told. Each case in its own words: a full queue is not an access problem.
    pub fn line(&self) -> &'static str {
        match self {
            Self::ForwardNotAllowed | Self::SendNotAllowed => CANNOT_SEND_LINE,
            Self::QueueFull(_) => {
                "Your phone has too many of this agent's messages waiting. The next one goes when it has caught up."
            }
            Self::DeliveryRefused => {
                "Keyring isn't accepting relayed messages yet: the mediator refused delivery because the next hop (on \
                 Keyring's own mailbox, Keyring's chat key) has no account there, or on another mediator most likely \
                 for that reason. Update the Keyring app on the phone to the current build, then try again later. The \
                 next message waits a moment before it goes."
            }
            Self::SocketReplaced => {
                "Another connection for this agent's identity took over the mediator socket (a second Claude Code \
                 session, another vta-agent-memory process, or the same agent on another machine). This session \
                 reconnects by itself and the next message waits a moment. If it keeps happening, close the other \
                 session or process that uses this agent."
            }
            Self::SocketRefused => {
                "The mediator already has a live connection for this agent's identity, so this session's connection \
                 was refused and nothing is sent from here until the other lets go. Close the other Claude Code \
                 session or vta-agent-memory process that uses this agent (it may be on another machine), then try \
                 again."
            }
            Self::Unclassified(_) => {
                "Your mediator turned down something this agent sent, for a reason this plugin doesn't know. The next \
                 message waits a moment before it goes."
            }
        }
    }

    /// Whether sending again later can work without anyone changing anything: a full queue drains as the phone
    /// collects, so it counts as "not taken yet" rather than as a refusal, and the crate's rule of no retry after a
    /// refusal is kept. An unclassified report is held the same way, because a hold is the side that can be undone.
    pub fn is_temporary(&self) -> bool {
        matches!(
            self,
            Self::QueueFull(_)
                | Self::DeliveryRefused
                | Self::SocketReplaced
                | Self::SocketRefused
                | Self::Unclassified(_)
        )
    }
}

/// A problem report from `mediator_did` (the mediator this session signed in through), as a refusal of a send, or
/// `None` for anything else. A problem report from anyone else is not believed and goes to the inbox, which drops it
/// as not an envelope; a report from the mediator with a code not named here is [`SendRefusal::Unclassified`].
pub fn send_refusal(message: &Value, mediator_did: &str) -> Option<SendRefusal> {
    if message.get("type").and_then(Value::as_str) != Some(PROBLEM_REPORT) {
        return None;
    }
    if message.get("from").and_then(Value::as_str) != Some(mediator_did) {
        return None;
    }
    let raw = message
        .pointer("/body/code")
        .and_then(Value::as_str)
        .unwrap_or_default();
    // `e.p.<code>`, sometimes with a scope letter other than `p`; the code proper is what follows the second dot.
    let code = raw.splitn(3, '.').nth(2).unwrap_or(raw);
    Some(match code {
        "authorization.send_forwarded" => SendRefusal::ForwardNotAllowed,
        "authorization.send" => SendRefusal::SendNotAllowed,
        "limits.queue.peer" => SendRefusal::QueueFull(QueueScope::Peer),
        "limits.queue.sender" => SendRefusal::QueueFull(QueueScope::Sender),
        "limits.queue.recipient" => SendRefusal::QueueFull(QueueScope::Recipient),
        "delivery.refused" => {
            tracing::warn!(detail = %report_detail(message), "the mediator refused delivery of a send");
            SendRefusal::DeliveryRefused
        }
        "duplicate-channel" => {
            tracing::warn!(detail = %report_detail(message), "another connection for this agent replaced this session's mediator socket");
            SendRefusal::SocketReplaced
        }
        "duplicate-channel-refused" => {
            tracing::warn!(detail = %report_detail(message), "the mediator refused this session's socket: another one for this agent is live");
            SendRefusal::SocketRefused
        }
        _ => {
            // The terminal line cannot say why, so the log does: the code and the mediator's own comment.
            tracing::warn!(detail = %report_detail(message), "a problem report from the mediator this plugin does not classify");
            SendRefusal::Unclassified(raw.to_string())
        }
    })
}

/// The code and comment of a problem report, for the log: `code=<code> comment=<comment>`, each as the mediator wrote
/// it (a missing one shows as empty), the comment cut to 200 characters and control characters turned to spaces.
pub fn report_detail(message: &Value) -> String {
    let field = |pointer: &str| {
        message
            .pointer(pointer)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .chars()
            .take(200)
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect::<String>()
    };
    format!(
        "code={} comment={}",
        field("/body/code"),
        field("/body/comment")
    )
}

/// Where the owner hands every message that is not a refusal of its own sends: the inbox, which verifies each
/// document before anything reaches the model.
///
/// Async, because the inbox verifies each document's proof before it keeps anything.
pub trait InboundSink {
    fn accept(&mut self, raw: &str) -> impl Future<Output = ()>;
    /// What handling a message left to send (the VDC acceptance, say), oldest first. Taken by [`run_owner`], which
    /// sends each one through the session; none by default.
    fn take_outgoing(&mut self) -> Vec<Outgoing> {
        Vec::new()
    }
    /// Before each [`InboundSink::take_outgoing`]: anything the sink queues from elsewhere (the owner's report of
    /// others' mentions, which the rooms reader hands it). Nothing by default.
    fn refill(&mut self) -> impl Future<Output = ()> {
        std::future::ready(())
    }
    /// One [`run_owner`] could not send yet, handed back to be tried again, at the front.
    fn hand_back(&mut self, _unsent: Vec<Outgoing>) {}
    /// One [`run_owner`] sent: the mediator took the frame, and the sink may forget it now. Until then a sink that
    /// keeps its queue across a restart still holds it, so a message reaches the mediator at least once. A refusal
    /// the mediator sends later is not matched to a message ([`SendRefusal`]), so it does not bring one back.
    fn sent(&mut self, _sent: &Outgoing) {}
    /// The agent's mediator session came up (`serve`'s reconnect loop, after each connect that worked). The owner
    /// asks for a heartbeat ([`super::owner::HeartbeatReason::SessionUp`]); nothing by default.
    fn session_up(&mut self) {}
}

/// A message the owner sends on its own: to one recipient, of one type, with a signed body.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Outgoing {
    pub recipient: String,
    pub msg_type: String,
    pub body: Value,
}

/// Where the owner reports a refusal of one of its sends.
pub trait RefusalSink {
    fn refused(&mut self, refusal: SendRefusal);
    /// Whether a send may be made now: not inside a refusal's hold. Yes by default.
    fn may_send(&self) -> bool {
        true
    }
}

/// Why the owner stopped.
#[derive(Debug)]
pub enum Stopped {
    /// Asked to stop.
    Asked,
    /// The mediator session failed; the caller reconnects (with its own backoff) or reports the agent offline.
    Session(VtaError),
}

/// The owner's loop: receive until `stop` says so, sorting the mediator's refusals of this agent's sends (from
/// `mediator_did` only) from everything else. Message by message, in order; a message that is not JSON is still
/// handed on (the inbox refuses it and says so). After each receive, what the sink left to send goes out, in order,
/// while the refusals allow it; what cannot go yet (a hold, or a frame that did not go out) is handed back and tried
/// after the next receive, so it is sent once the hold has passed or the socket carries it, never twice.
pub async fn run_owner<P: MediatorPort>(
    port: &P,
    mediator_did: &str,
    inbox: &mut impl InboundSink,
    refusals: &mut impl RefusalSink,
    mut stop: impl FnMut() -> bool,
) -> Stopped {
    loop {
        if stop() {
            return Stopped::Asked;
        }
        match port.receive(POLL_SECS).await {
            Ok(Some(raw)) => match serde_json::from_str::<Value>(&raw)
                .ok()
                .as_ref()
                .and_then(|m| send_refusal(m, mediator_did))
            {
                Some(refusal) => refusals.refused(refusal),
                None => inbox.accept(&raw).await,
            },
            Ok(None) => {}
            Err(e) => return Stopped::Session(e),
        }
        inbox.refill().await;
        let mut pending: std::collections::VecDeque<Outgoing> = inbox.take_outgoing().into();
        while let Some(next) = pending.front() {
            if !refusals.may_send() {
                break;
            }
            match port
                .send(&next.recipient, &next.msg_type, next.body.clone())
                .await
            {
                Ok(()) => {
                    if let Some(done) = pending.pop_front() {
                        inbox.sent(&done);
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, kind = %next.msg_type, "a message the owner sends did not go; it is tried again");
                    break;
                }
            }
        }
        if !pending.is_empty() {
            inbox.hand_back(pending.into());
        }
    }
}

/// Why a send did not go.
#[derive(Debug)]
pub enum SendError {
    /// The mediator refused this agent's sends: held until [`REFUSAL_RECHECK`] has passed or [`Outbox::clear`] runs,
    /// then the next send asks again. Its line is [`CANNOT_SEND_LINE`].
    Refused(SendRefusal),
    /// The recipient's queue was full: wait until then.
    WaitUntil(std::time::Instant),
    /// The frame did not go out at all.
    Transport(VtaError),
}

/// The send side. It remembers the mediator's last word about this agent's sends, as the owner reports it, so a
/// send inside a lasting refusal's [`REFUSAL_RECHECK`] is not made at all, and one inside a full queue's wait is held,
/// not retried at once. Neither is for good: the first send after the hold goes out and asks the mediator again.
#[derive(Debug, Default)]
pub struct Outbox {
    refused: Option<(SendRefusal, std::time::Instant)>,
    wait_until: Option<std::time::Instant>,
    /// The last refusal noted and not yet told to the session (the channel takes it).
    unreported: Option<SendRefusal>,
}

impl Outbox {
    pub fn new() -> Self {
        Self::default()
    }

    /// The owner's report of a refusal.
    pub fn note(&mut self, refusal: SendRefusal, now: std::time::Instant) {
        self.unreported = Some(refusal.clone());
        if refusal.is_temporary() {
            self.wait_until = Some(now + QUEUE_FULL_WAIT);
        } else {
            self.refused = Some((refusal, now + REFUSAL_RECHECK));
        }
    }

    /// The last refusal noted since this was last asked, for the session to be told of once.
    pub fn take_unreported(&mut self) -> Option<SendRefusal> {
        self.unreported.take()
    }

    /// The self-grant was made again (a new session, or the owner fixed the mediator): sends may go. `serve` calls it
    /// after each reconnect.
    pub fn clear(&mut self) {
        self.refused = None;
        self.wait_until = None;
    }

    /// Whether a send may be made at `now`: not inside a lasting refusal's [`REFUSAL_RECHECK`], and not inside a full
    /// queue's wait. For a caller that keeps the outbox behind a lock and must not hold it across the send.
    pub fn ready(&self, now: std::time::Instant) -> Result<(), SendError> {
        if let Some((refusal, until)) = &self.refused
            && now < *until
        {
            return Err(SendError::Refused(refusal.clone()));
        }
        if let Some(until) = self.wait_until.filter(|until| now < *until) {
            return Err(SendError::WaitUntil(until));
        }
        Ok(())
    }

    /// Send once, unless the mediator has already said no or asked to wait. Never retried here: the caller decides.
    pub async fn send<P: MediatorPort>(
        &self,
        port: &P,
        recipient: &str,
        msg_type: &str,
        body: Value,
        now: std::time::Instant,
    ) -> Result<(), SendError> {
        self.ready(now)?;
        port.send(recipient, msg_type, body)
            .await
            .map_err(SendError::Transport)
    }
}
