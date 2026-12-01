//! Matching what arrives to what was asked.
//!
//! TSP carries no thread of its own, and the mediator's inbox is durable: on connect it flushes every document a
//! previous run never collected. So "the first document that arrives is the reply" is wrong, and the matching is
//! ours, not the transport's:
//!
//! - A request waits on its **thread**: its `threadId`, else its own `id` (a thread's first document). A document
//!   is a **candidate** reply when its `threadId` is a thread something waits on. The thread is kept across
//!   resubmissions. VTI's demo agent sends its first grant request with a `threadId` other than its `id`; the reply
//!   threads on the `threadId`.
//! - A waiting request receives **every** candidate on its thread until it stops waiting, not only the first: a
//!   re-delivered or replayed document, or a forged one, can arrive on the thread before the real reply, and must
//!   not use up the wait. The caller checks each candidate and keeps waiting past one that fails
//!   ([`super::agent`] does). At most [`MAX_QUEUED_CANDIDATES`] wait unread; beyond that one is dropped and logged.
//! - A document no request waits for is dropped, with a log line. That is a stale reply flushed on connect, a
//!   late one whose request gave up, or one with no thread.
//! - A push (`hcp/grants/revoked`, `task-consent/granted`, any version) is never a reply: it goes to the push
//!   handler, whatever its thread.
//! - The transport failing means it is gone: [`pump`] returns. [`super::agent::Agent`] then closes its
//!   [`Correlator`], so every waiting request fails at once as gone; a request in flight does **not** survive the
//!   transport, and a new agent (with a new transport) asks again. (L1 keeps no state across agents: a grant
//!   request's thread and payload live in the agent, so a new agent opens a new request.)
//!
//! Nothing here checks a document's proof, sender, freshness or schema; the caller checks a reply before using it.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

use super::document::{Signed, thread_of};
use super::transport::{HcpTransport, TransportError};
use super::uris;
use super::wire::TrustTaskDoc;

/// How many candidate replies may wait unread for one request; past that, one more is dropped and logged.
pub const MAX_QUEUED_CANDIDATES: usize = 16;

/// A document as it arrived: its text (what a proof is verified over) and its parsed envelope.
///
/// Its `Debug` shows the envelope with any access token redacted, and only the text's length: the text may carry a
/// token.
#[derive(Clone, PartialEq)]
pub struct Received {
    pub doc: TrustTaskDoc,
    pub text: String,
}

impl fmt::Debug for Received {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Received")
            .field("doc", &self.doc)
            .field("text_len", &self.text.len())
            .finish()
    }
}

/// What [`Correlator::route`] did with a document.
#[derive(Debug, Clone, PartialEq)]
pub enum Routed {
    /// A candidate reply on `thread`, handed to the request waiting there (which checks it).
    Delivered { thread: String },
    /// A push, for the push handler.
    Push(Box<Received>),
    /// Nothing wanted it; it was dropped and logged.
    Dropped(Dropped),
}

/// Why a document was dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dropped {
    /// Not a Trust Task document.
    Malformed(String),
    /// No request waits on its thread (or it names none): a stale or late reply.
    Unmatched {
        type_uri: String,
        thread_id: Option<String>,
    },
}

/// Why an exchange produced no reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExchangeError {
    /// The transport is gone, or the correlator was closed.
    Gone(String),
    /// No reply arrived in time. The thread no longer waits, so a reply arriving later is dropped.
    Timeout,
    /// A request already waits on this thread; one at a time.
    Busy { thread: String },
}

impl fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExchangeError::Gone(why) => write!(f, "the HCP transport is gone: {why}"),
            ExchangeError::Timeout => write!(f, "no reply from the VTA in time"),
            ExchangeError::Busy { thread } => {
                write!(f, "a request already waits on thread {thread}")
            }
        }
    }
}

impl std::error::Error for ExchangeError {}

impl From<TransportError> for ExchangeError {
    fn from(e: TransportError) -> Self {
        ExchangeError::Gone(e.message().to_string())
    }
}

/// Whether a document of `type_uri` is a push the VTA sends unasked, never a reply. Matched on the type's family,
/// whatever its version: a push of another version than the agent handles is still never taken as a reply (the
/// push handler drops it as unsupported).
pub fn is_push(type_uri: &str) -> bool {
    !uris::is_response(type_uri)
        && [uris::GRANTS_REVOKED, uris::TASK_CONSENT_GRANTED]
            .iter()
            .any(|push| uris::family(push) == uris::family(type_uri))
}

#[derive(Default)]
struct Waiters {
    by_thread: HashMap<String, (u64, mpsc::Sender<Received>)>,
    next_ticket: u64,
    closed: Option<String>,
}

/// The requests waiting for replies, keyed on thread. Cheap to clone; clones share the waiters.
#[derive(Clone, Default)]
pub struct Correlator {
    waiters: Arc<Mutex<Waiters>>,
}

impl fmt::Debug for Correlator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let w = self.lock();
        f.debug_struct("Correlator")
            .field("waiting", &w.by_thread.len())
            .field("closed", &w.closed)
            .finish()
    }
}

impl Correlator {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Waiters> {
        self.waiters.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Waits for replies to `request`, on its thread. Call it **before** sending, or a fast reply could arrive
    /// first and be dropped.
    pub fn expect(&self, request: &TrustTaskDoc) -> Result<Pending, ExchangeError> {
        let thread = thread_of(request).to_string();
        let mut w = self.lock();
        if let Some(why) = &w.closed {
            return Err(ExchangeError::Gone(why.clone()));
        }
        if w.by_thread.contains_key(&thread) {
            return Err(ExchangeError::Busy { thread });
        }
        let ticket = w.next_ticket;
        w.next_ticket += 1;
        let (tx, rx) = mpsc::channel(MAX_QUEUED_CANDIDATES);
        w.by_thread.insert(thread.clone(), (ticket, tx));
        Ok(Pending {
            thread,
            ticket,
            rx,
            waiters: self.waiters.clone(),
        })
    }

    /// Routes one document that arrived: to the request waiting on its thread (as a candidate reply; the request
    /// keeps waiting for more), to the push handler, or nowhere.
    pub fn route(&self, text: String) -> Routed {
        let doc = match TrustTaskDoc::from_json(&text) {
            Ok(doc) => doc,
            Err(e) => {
                tracing::info!(error = %e, "HCP: dropped a document that is not a Trust Task");
                return Routed::Dropped(Dropped::Malformed(e.to_string()));
            }
        };
        if is_push(&doc.type_uri) {
            return Routed::Push(Box::new(Received { doc, text }));
        }
        let waiter = doc
            .thread_id
            .as_ref()
            .and_then(|t| self.lock().by_thread.get(t).map(|(_, tx)| tx.clone()));
        if let Some(tx) = waiter {
            let thread = doc.thread_id.clone().unwrap_or_default();
            let unmatched = Dropped::Unmatched {
                type_uri: doc.type_uri.clone(),
                thread_id: doc.thread_id.clone(),
            };
            match tx.try_send(Received { doc, text }) {
                Ok(()) => return Routed::Delivered { thread },
                Err(TrySendError::Full(_)) => {
                    tracing::warn!(
                        thread_id = %thread,
                        type_uri = %unmatched_type(&unmatched),
                        "HCP: dropped a candidate reply: too many wait unread on its thread"
                    );
                }
                // The request gave up between our lookup and the send.
                Err(TrySendError::Closed(_)) => log_unmatched(&unmatched),
            }
            return Routed::Dropped(unmatched);
        }
        let unmatched = Dropped::Unmatched {
            type_uri: doc.type_uri,
            thread_id: doc.thread_id,
        };
        log_unmatched(&unmatched);
        Routed::Dropped(unmatched)
    }

    /// Closes for good: every waiting request, and every later one, fails as gone.
    pub fn close(&self, why: impl Into<String>) {
        let mut w = self.lock();
        w.closed = Some(why.into());
        w.by_thread.clear();
    }

    /// How many requests are waiting.
    pub fn waiting(&self) -> usize {
        self.lock().by_thread.len()
    }
}

fn unmatched_type(d: &Dropped) -> &str {
    match d {
        Dropped::Unmatched { type_uri, .. } => type_uri,
        Dropped::Malformed(_) => "",
    }
}

fn log_unmatched(d: &Dropped) {
    if let Dropped::Unmatched {
        type_uri,
        thread_id,
    } = d
    {
        tracing::info!(
            type_uri = %type_uri,
            thread_id = thread_id.as_deref().unwrap_or("<none>"),
            "HCP: dropped a document no request waits for (a stale reply flushed on connect, or a late one)"
        );
    }
}

/// A request waiting for its reply. Dropping it stops the wait; a reply arriving after that is dropped.
pub struct Pending {
    thread: String,
    ticket: u64,
    rx: mpsc::Receiver<Received>,
    waiters: Arc<Mutex<Waiters>>,
}

impl fmt::Debug for Pending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pending")
            .field("thread", &self.thread)
            .finish()
    }
}

impl Pending {
    /// The thread this request waits on.
    pub fn thread(&self) -> &str {
        &self.thread
    }

    /// The first candidate reply, waiting at most `timeout`. Unchecked: see [`Pending::next_until`] to keep
    /// waiting past a candidate that fails its checks.
    pub async fn reply(mut self, timeout: Duration) -> Result<Received, ExchangeError> {
        self.next_until(tokio::time::Instant::now() + timeout).await
    }

    /// The next candidate reply on the thread, waiting until `deadline`. The request keeps waiting after it: call
    /// again for the one after.
    pub async fn next_until(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Result<Received, ExchangeError> {
        match tokio::time::timeout_at(deadline, self.rx.recv()).await {
            Err(_elapsed) => Err(ExchangeError::Timeout),
            Ok(Some(received)) => Ok(received),
            Ok(None) => {
                let why = self
                    .waiters
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .closed
                    .clone();
                Err(ExchangeError::Gone(why.unwrap_or_else(|| {
                    "the correlator was dropped".to_string()
                })))
            }
        }
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        let mut w = self.waiters.lock().unwrap_or_else(|p| p.into_inner());
        if w.by_thread.get(&self.thread).map(|(t, _)| *t) == Some(self.ticket) {
            w.by_thread.remove(&self.thread);
        }
    }
}

/// Sends a signed request and waits at most `timeout` for the first document on its thread, **unchecked**.
/// Something must be running [`pump`] on the same transport and correlator meanwhile. An agent does not use this:
/// it keeps waiting past a candidate that fails its checks ([`super::agent`]).
pub async fn exchange<T: HcpTransport + ?Sized>(
    transport: &T,
    correlator: &Correlator,
    request: &Signed,
    timeout: Duration,
) -> Result<Received, ExchangeError> {
    let pending = correlator.expect(&request.doc)?;
    transport.send(request.text.as_bytes()).await?;
    pending.reply(timeout).await
}

/// Reads the transport until it is gone, routing each document: replies to their waiters, pushes to `on_push`,
/// the rest dropped. `idle` is how long each read waits before polling again.
///
/// Returns only when the transport fails, with that failure: the transport is gone. Waiting requests are left
/// waiting (on their own timeouts) until the owner [`Correlator::close`]s the correlator, which fails them at once
/// as gone; [`super::agent::Agent::pump`] and [`super::agent::Agent::serve`] do that.
pub async fn pump<T, F>(
    transport: &T,
    correlator: &Correlator,
    idle: Duration,
    mut on_push: F,
) -> TransportError
where
    T: HcpTransport + ?Sized,
    F: FnMut(Received) + Send,
{
    loop {
        match transport.next(idle).await {
            Ok(None) => {}
            Ok(Some(text)) => {
                if let Routed::Push(received) = correlator.route(text) {
                    on_push(*received);
                }
            }
            Err(gone) => {
                tracing::warn!(error = %gone, "HCP: the transport is gone");
                return gone;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hcp::transport::MemTransport;
    use serde_json::json;

    const SHORT: Duration = Duration::from_millis(50);
    const LONG: Duration = Duration::from_secs(5);

    fn doc(id: &str, type_uri: &str, thread_id: Option<&str>) -> TrustTaskDoc {
        let mut v = json!({ "id": id, "type": type_uri, "payload": {} });
        if let Some(t) = thread_id {
            v["threadId"] = json!(t);
        }
        serde_json::from_value(v).unwrap()
    }

    fn text(d: &TrustTaskDoc) -> String {
        serde_json::to_string(d).unwrap()
    }

    #[tokio::test]
    async fn a_reply_matches_on_the_thread_when_the_request_id_differs() {
        // Golden §1: the request is id-1 on thread id-2, and the next step answers on id-2.
        let c = Correlator::new();
        let request = doc("urn:uuid:id-1", uris::GRANTS_REQUEST, Some("urn:uuid:id-2"));
        let pending = c.expect(&request).unwrap();
        assert_eq!(pending.thread(), "urn:uuid:id-2");
        let reply = doc(
            "urn:uuid:id-3",
            uris::TRUST_TASK_NEXT_STEP,
            Some("urn:uuid:id-2"),
        );
        assert_eq!(
            c.route(text(&reply)),
            Routed::Delivered {
                thread: "urn:uuid:id-2".into()
            }
        );
        assert_eq!(pending.reply(SHORT).await.unwrap().doc, reply);
        assert_eq!(c.waiting(), 0);
    }

    #[tokio::test]
    async fn a_request_with_no_thread_id_is_matched_on_its_id() {
        let c = Correlator::new();
        let request = doc("urn:uuid:q-1", uris::ENTRIES_QUERY, None);
        let pending = c.expect(&request).unwrap();
        assert_eq!(pending.thread(), "urn:uuid:q-1");
        let reply = doc(
            "urn:uuid:r-1",
            uris::ENTRIES_QUERY_RESPONSE,
            Some("urn:uuid:q-1"),
        );
        assert!(matches!(c.route(text(&reply)), Routed::Delivered { .. }));
        assert_eq!(pending.reply(SHORT).await.unwrap().doc.id, "urn:uuid:r-1");
    }

    #[tokio::test]
    async fn a_stale_reply_is_dropped_and_does_not_answer_another_request() {
        let c = Correlator::new();
        let pending = c
            .expect(&doc("urn:uuid:now", uris::ENTRIES_QUERY, None))
            .unwrap();
        // A reply a previous run never collected, flushed on connect.
        let stale = doc(
            "urn:uuid:old-reply",
            uris::ENTRIES_QUERY_RESPONSE,
            Some("urn:uuid:a-previous-run"),
        );
        assert_eq!(
            c.route(text(&stale)),
            Routed::Dropped(Dropped::Unmatched {
                type_uri: uris::ENTRIES_QUERY_RESPONSE.into(),
                thread_id: Some("urn:uuid:a-previous-run".into()),
            })
        );
        // One with no thread at all is dropped too.
        let unthreaded = doc("urn:uuid:x", uris::TRUST_TASK_ERROR, None);
        assert!(matches!(
            c.route(text(&unthreaded)),
            Routed::Dropped(Dropped::Unmatched { .. })
        ));
        assert!(matches!(
            c.route("not json".into()),
            Routed::Dropped(Dropped::Malformed(_))
        ));
        assert_eq!(c.waiting(), 1);
        assert_eq!(pending.reply(SHORT).await, Err(ExchangeError::Timeout));
    }

    #[tokio::test]
    async fn a_revocation_notice_is_a_push_even_on_a_waiting_thread() {
        let c = Correlator::new();
        let _pending = c
            .expect(&doc("urn:uuid:n-1", uris::GRANTS_REQUEST, None))
            .unwrap();
        let notice = doc("urn:uuid:p", uris::GRANTS_REVOKED, Some("urn:uuid:n-1"));
        assert!(matches!(c.route(text(&notice)), Routed::Push(r) if r.doc == notice));
        let consent = doc("urn:uuid:g", uris::TASK_CONSENT_GRANTED, Some("urn:uuid:x"));
        assert!(matches!(c.route(text(&consent)), Routed::Push(_)));
        assert_eq!(c.waiting(), 1);
        // An acknowledgement of a notice is an answer, never a push.
        assert!(!is_push(uris::GRANTS_REVOKED_RESPONSE));
        assert!(!is_push(uris::GRANTS_REQUEST_RESPONSE));
    }

    #[tokio::test]
    async fn a_late_reply_after_a_timeout_is_dropped() {
        let c = Correlator::new();
        let request = doc("urn:uuid:q", uris::ENTRIES_QUERY, None);
        let pending = c.expect(&request).unwrap();
        assert_eq!(pending.reply(SHORT).await, Err(ExchangeError::Timeout));
        assert_eq!(c.waiting(), 0);
        let late = doc(
            "urn:uuid:r",
            uris::ENTRIES_QUERY_RESPONSE,
            Some("urn:uuid:q"),
        );
        assert!(matches!(c.route(text(&late)), Routed::Dropped(_)));
        // And the thread can be asked on again.
        assert!(c.expect(&request).is_ok());
    }

    #[test]
    fn one_request_at_a_time_on_a_thread() {
        let c = Correlator::new();
        let first = doc("urn:uuid:a", uris::GRANTS_REQUEST, Some("urn:uuid:t"));
        let resubmit = doc("urn:uuid:b", uris::GRANTS_REQUEST, Some("urn:uuid:t"));
        let _p = c.expect(&first).unwrap();
        assert_eq!(
            c.expect(&resubmit).unwrap_err(),
            ExchangeError::Busy {
                thread: "urn:uuid:t".into()
            }
        );
    }

    #[tokio::test]
    async fn closing_fails_every_waiter_as_gone() {
        let c = Correlator::new();
        let pending = c
            .expect(&doc("urn:uuid:a", uris::ENTRIES_QUERY, None))
            .unwrap();
        c.close("offline after 5 tries");
        assert_eq!(
            pending.reply(LONG).await,
            Err(ExchangeError::Gone("offline after 5 tries".into()))
        );
        assert!(matches!(
            c.expect(&doc("urn:uuid:b", uris::ENTRIES_QUERY, None)),
            Err(ExchangeError::Gone(_))
        ));
    }

    /// Signs nothing: the correlator does not look at proofs.
    fn signed(d: TrustTaskDoc) -> Signed {
        Signed {
            text: text(&d),
            doc: d,
        }
    }

    #[tokio::test]
    async fn a_transport_error_surfaces_as_gone() {
        let (agent, vta) = MemTransport::pair();
        let c = Correlator::new();
        vta.close();
        let request = signed(doc("urn:uuid:a", uris::ENTRIES_QUERY, None));
        assert!(matches!(
            exchange(&agent, &c, &request, LONG).await,
            Err(ExchangeError::Gone(_))
        ));
        // The waiter did not outlive the failed send.
        assert_eq!(c.waiting(), 0);
        let gone = pump(&agent, &c, SHORT, |_| {}).await;
        assert!(!gone.message().is_empty());
    }

    #[tokio::test]
    async fn the_pump_delivers_replies_and_pushes_over_a_transport() {
        let (agent, vta) = MemTransport::pair();
        let agent = Arc::new(agent);
        let c = Correlator::new();
        let (push_tx, mut push_rx) = tokio::sync::mpsc::unbounded_channel();
        let pumping = {
            let (agent, c) = (agent.clone(), c.clone());
            tokio::spawn(async move {
                pump(agent.as_ref(), &c, SHORT, move |r| {
                    let _ = push_tx.send(r);
                })
                .await
            })
        };
        // The VTA: flushes a stale reply, pushes a notice, then answers the request on its thread.
        let vta_side = tokio::spawn(async move {
            let request = vta.next(LONG).await.unwrap().unwrap();
            let request = TrustTaskDoc::from_json(&request).unwrap();
            for d in [
                doc(
                    "urn:uuid:stale",
                    uris::ENTRIES_QUERY_RESPONSE,
                    Some("urn:uuid:old"),
                ),
                doc("urn:uuid:n", uris::GRANTS_REVOKED, Some("urn:uuid:notice")),
                doc(
                    "urn:uuid:reply",
                    uris::TRUST_TASK_NEXT_STEP,
                    Some(thread_of(&request)),
                ),
            ] {
                vta.send(text(&d).as_bytes()).await.unwrap();
            }
            vta
        });
        let request = signed(doc("urn:uuid:a", uris::GRANTS_REQUEST, Some("urn:uuid:t")));
        let reply = exchange(agent.as_ref(), &c, &request, LONG).await.unwrap();
        assert_eq!(reply.doc.id, "urn:uuid:reply");
        let push = push_rx.recv().await.unwrap();
        assert_eq!(push.doc.type_uri, uris::GRANTS_REVOKED);
        // The VTA going away ends the pump with the transport's error.
        drop(vta_side.await.unwrap());
        let gone = tokio::time::timeout(LONG, pumping).await.unwrap().unwrap();
        assert!(gone.to_string().contains("gone"));
    }

    #[tokio::test]
    async fn every_candidate_on_a_waiting_thread_is_handed_over_until_the_wait_ends() {
        let c = Correlator::new();
        let mut pending = c
            .expect(&doc("urn:uuid:q", uris::ENTRIES_QUERY, None))
            .unwrap();
        let deadline = || tokio::time::Instant::now() + SHORT;
        for id in ["urn:uuid:replayed", "urn:uuid:forged", "urn:uuid:real"] {
            let d = doc(id, uris::ENTRIES_QUERY_RESPONSE, Some("urn:uuid:q"));
            assert!(matches!(c.route(text(&d)), Routed::Delivered { .. }));
        }
        // The first did not end the wait: the request still waits, and reads each in order.
        assert_eq!(c.waiting(), 1);
        for id in ["urn:uuid:replayed", "urn:uuid:forged", "urn:uuid:real"] {
            assert_eq!(pending.next_until(deadline()).await.unwrap().doc.id, id);
        }
        assert_eq!(
            pending.next_until(deadline()).await,
            Err(ExchangeError::Timeout)
        );
        drop(pending);
        assert_eq!(c.waiting(), 0);
    }

    #[tokio::test]
    async fn candidates_past_the_queue_bound_are_dropped_not_held() {
        let c = Correlator::new();
        let mut pending = c
            .expect(&doc("urn:uuid:q", uris::ENTRIES_QUERY, None))
            .unwrap();
        let d = doc(
            "urn:uuid:r",
            uris::ENTRIES_QUERY_RESPONSE,
            Some("urn:uuid:q"),
        );
        for _ in 0..MAX_QUEUED_CANDIDATES {
            assert!(matches!(c.route(text(&d)), Routed::Delivered { .. }));
        }
        assert!(matches!(c.route(text(&d)), Routed::Dropped(_)));
        // Reading one makes room for one.
        pending
            .next_until(tokio::time::Instant::now() + SHORT)
            .await
            .unwrap();
        assert!(matches!(c.route(text(&d)), Routed::Delivered { .. }));
    }

    #[test]
    fn a_push_of_another_version_is_still_a_push_never_a_reply() {
        let c = Correlator::new();
        let _pending = c
            .expect(&doc("urn:uuid:n-1", uris::GRANTS_REQUEST, None))
            .unwrap();
        for type_uri in [
            "https://trusttasks.org/spec/hcp/grants/revoked/0.2",
            "https://trusttasks.org/spec/task-consent/granted/1.0",
        ] {
            assert!(is_push(type_uri), "{type_uri}");
            let d = doc("urn:uuid:p", type_uri, Some("urn:uuid:n-1"));
            assert!(matches!(c.route(text(&d)), Routed::Push(_)));
        }
        assert!(!is_push(
            "https://trusttasks.org/spec/hcp/grants/revoked/0.2#response"
        ));
        assert!(!is_push(
            "https://trusttasks.org/spec/hcp/grants/revokedish/0.1"
        ));
        assert_eq!(c.waiting(), 1);
    }

    #[test]
    fn no_debug_output_carries_a_token() {
        const TOKEN: &str = "hcp_at_never_shown";
        let mut d = doc("urn:uuid:q", uris::ENTRIES_QUERY, None);
        d.payload =
            json!({ "accessToken": TOKEN, "query": "seat", "nested": [{ "accessToken": TOKEN }] });
        d.extra
            .insert("ext".into(), json!({ "accessToken": TOKEN }));
        let received = Received {
            text: text(&d),
            doc: d.clone(),
        };
        assert!(received.text.contains(TOKEN), "the test carries a token");
        let shown = [
            format!("{d:?}"),
            format!("{d:#?}"),
            format!("{:?}", signed(d.clone())),
            format!("{received:?}"),
            format!("{:?}", Routed::Push(Box::new(received.clone()))),
            format!("{:?}", c_route_push(&d)),
        ];
        for s in &shown {
            assert!(!s.contains(TOKEN), "{s}");
            assert!(!s.contains("hcp_at_"), "{s}");
        }
        assert!(shown[0].contains("accessTokenDigest"), "{}", shown[0]);
        // A payload that cannot be read is reported without quoting its token.
        let mut bad = doc("urn:uuid:r", uris::GRANTS_REQUEST_RESPONSE, None);
        bad.payload = json!({ "accessToken": TOKEN, "tokenExpiresAt": TOKEN, "grant": TOKEN });
        let e = bad
            .payload_as::<crate::hcp::wire::GrantResponse>(uris::GRANTS_REQUEST_RESPONSE)
            .unwrap_err();
        assert!(!e.to_string().contains(TOKEN), "{e}");
        assert!(!format!("{e:?}").contains(TOKEN), "{e:?}");
    }

    /// A push routed by a correlator, as the pump hands it on.
    fn c_route_push(d: &TrustTaskDoc) -> Routed {
        let mut push = d.clone();
        push.type_uri = uris::GRANTS_REVOKED.to_string();
        Correlator::new().route(text(&push))
    }
}
