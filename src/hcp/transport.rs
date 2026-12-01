//! How HCP documents travel: a small trait the core is written against, and an in-memory pair for tests.
//!
//! The core does not know whether a document goes over a TSP session's own socket, the TSP leg of a DIDComm
//! session, or a test's channel. vta-sdk's `TspSession` (`request`, `send_document`, `receive_next`) and
//! `DIDCommSession`'s TSP leg fit [`HcpTransport`]; the adapters onto them live outside this module (layer 2).
//!
//! **Reply matching is the SDK's** (vta-sdk 0.98, VTI #2906). [`HcpTransport::request`] sends one document and
//! returns its reply: the first document whose `threadId` is the request's thread (its `threadId`, else its `id`).
//! TSP carries no thread of its own and the mediator's inbox is durable (it flushes on connect what a previous run
//! never collected), so matching is on the thread, never "the first document to arrive". A document no request
//! takes (a push, a stale reply flushed on connect, a late one whose request gave up) is kept for
//! [`HcpTransport::next`]. L1 checks the one reply it is handed ([`super::reply::ReplyChecker`]); it keeps no
//! registry of its own.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};

/// Why a transport failed. It means the transport is **gone**: polling or sending again will not help, and the
/// owner rebuilds it. A `String`, so it stays `Send` across awaits (as vta-sdk flattens its own).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportError(String);

impl TransportError {
    pub fn new(why: impl Into<String>) -> Self {
        TransportError(why.into())
    }

    pub fn message(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the HCP transport is gone: {}", self.0)
    }
}

impl std::error::Error for TransportError {}

/// Why [`HcpTransport::request`] returned no reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestError {
    /// No document on the request's thread in time. The request is not waited on any more: its reply, arriving
    /// later, goes to [`HcpTransport::next`].
    Timeout,
    /// The transport is gone (see [`TransportError`]).
    Gone(TransportError),
    /// The request failed, and the transport is not known to be gone: the send was refused, or the document could
    /// not be sent. Asking again on the same transport may work.
    Failed(String),
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RequestError::Timeout => write!(f, "no reply in time"),
            RequestError::Gone(e) => e.fmt(f),
            RequestError::Failed(why) => write!(f, "the request failed: {why}"),
        }
    }
}

impl std::error::Error for RequestError {}

impl From<TransportError> for RequestError {
    fn from(e: TransportError) -> Self {
        RequestError::Gone(e)
    }
}

/// Carries HCP documents between this agent and the person's VTA. Every future is `Send`, so a receive loop can be
/// a plain `tokio::spawn`.
pub trait HcpTransport: Send + Sync {
    /// Sends one document (its JSON bytes, as signed) to the VTA, expecting no reply (an acknowledgement).
    /// `Err` means the transport is gone.
    fn send(&self, doc: &[u8]) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// Sends one document (its JSON bytes, as signed) and returns its reply, as JSON text: the **first** document
    /// whose `threadId` is the request's thread (the request's `threadId`, else its `id`), waiting at most about
    /// `timeout` (an SDK reconnect to collect a stranded reply may add a little). Unchecked: the caller checks it.
    ///
    /// Other documents that arrive meanwhile are not this request's: they go to [`HcpTransport::next`]. One request
    /// per thread at a time (a second on the same thread would take the first one's reply).
    fn request(
        &self,
        doc: &[u8],
        timeout: Duration,
    ) -> impl Future<Output = Result<String, RequestError>> + Send;

    /// The next document that arrived and that no [`HcpTransport::request`] took (a push, a stale or late reply),
    /// as JSON text, waiting at most `timeout`.
    ///
    /// - `Ok(Some(text))`: a document.
    /// - `Ok(None)`: idle; nothing arrived in time. Poll again.
    /// - `Err(_)`: the transport is gone. Polling again cannot help.
    fn next(
        &self,
        timeout: Duration,
    ) -> impl Future<Output = Result<Option<String>, TransportError>> + Send;
}

/// The keys a request's reply is matched on, as vta-sdk's `TspDemux::request_keys`: the thread (the request's
/// `threadId`, else its `id`; a document with no `id` is malformed), and any `payload.nonce`.
fn request_keys(doc: &[u8]) -> Result<(String, Option<String>), String> {
    let parsed: serde_json::Value = serde_json::from_slice(doc)
        .map_err(|e| format!("the request document is not JSON: {e}"))?;
    let id = parsed
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or("the request document has no `id` to match its reply on")?;
    let thread = parsed
        .get("threadId")
        .and_then(|v| v.as_str())
        .unwrap_or(id)
        .to_string();
    let nonce = parsed
        .get("payload")
        .and_then(|p| p.get("nonce"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    Ok((thread, nonce))
}

/// Whether `doc` answers the request keyed `thread` (and `nonce`), as vta-sdk's `tsp_demux::correlates`: its
/// `threadId` is the thread, or (a fallback for a responder that does not thread) it echoes the request's nonce.
fn correlates(doc: &serde_json::Value, thread: &str, nonce: Option<&str>) -> bool {
    if doc.get("threadId").and_then(|v| v.as_str()) == Some(thread) {
        return true;
    }
    nonce.is_some_and(|n| {
        doc.get("payload")
            .and_then(|p| p.get("nonce"))
            .and_then(|v| v.as_str())
            == Some(n)
    })
}

/// How long one read of a [`MemTransport`] holds its receiver before letting another reader (a request, or `next`)
/// take a turn.
const MEM_SLICE: Duration = Duration::from_millis(10);

/// The requests waiting on a [`MemTransport`], and what arrived that none took.
#[derive(Default)]
struct Demux {
    waiting: HashMap<String, (Option<String>, oneshot::Sender<String>)>,
    parked: VecDeque<String>,
    closed: bool,
}

/// One end of an in-memory transport: what one end sends, the other reads, in order.
///
/// It stands in for vta-sdk's `TspSession` and **mirrors its reply matching** (`tsp_demux`, vta-sdk 0.98): a
/// [`HcpTransport::request`] takes the first document on its thread (`threadId` = the request's `threadId`, else its
/// `id`; or one echoing the request's `payload.nonce`), whoever reads it; whatever no request takes is kept for
/// [`HcpTransport::next`], in order. Like the SDK, a request reads the channel itself, so it needs no pump; and
/// readers take turns at the channel, so a request and `next` run side by side.
///
/// Either end going away (dropped, or [`MemTransport::close`]) is the transport being gone for the other: once it
/// has read what was already sent, its `next` returns `Err`, its requests fail as gone, and its `send` returns `Err`
/// at once.
pub struct MemTransport {
    tx: Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>,
    rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
    demux: Mutex<Demux>,
}

/// What one read of a [`MemTransport`]'s channel did.
enum Read {
    /// A request took it (another's, or the reader's own).
    Delivered,
    /// No request takes it.
    Uncorrelated(String),
    Idle,
    Gone,
}

impl MemTransport {
    /// Two connected ends.
    pub fn pair() -> (MemTransport, MemTransport) {
        let (a_tx, a_rx) = mpsc::unbounded_channel();
        let (b_tx, b_rx) = mpsc::unbounded_channel();
        (
            MemTransport {
                tx: Mutex::new(Some(a_tx)),
                rx: tokio::sync::Mutex::new(b_rx),
                demux: Mutex::default(),
            },
            MemTransport {
                tx: Mutex::new(Some(b_tx)),
                rx: tokio::sync::Mutex::new(a_rx),
                demux: Mutex::default(),
            },
        )
    }

    /// Closes this end, as a dropped socket would: neither end can send any more, and every request waiting here
    /// fails as gone (as the SDK's `shutdown` clears its waiters).
    pub fn close(&self) {
        self.tx.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Ok(mut rx) = self.rx.try_lock() {
            rx.close();
        }
        let mut demux = self.demux();
        demux.closed = true;
        demux.waiting.clear();
    }

    fn sender(&self) -> Option<mpsc::UnboundedSender<Vec<u8>>> {
        self.tx.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn demux(&self) -> std::sync::MutexGuard<'_, Demux> {
        self.demux.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Hands `text` to the request it answers (the first registered that matches), or back as uncorrelated.
    fn route(&self, text: String) -> Read {
        let Ok(doc) = serde_json::from_str::<serde_json::Value>(&text) else {
            return Read::Uncorrelated(text);
        };
        let mut demux = self.demux();
        let hit = demux
            .waiting
            .iter()
            .find(|(thread, (nonce, _))| correlates(&doc, thread, nonce.as_deref()))
            .map(|(thread, _)| thread.clone());
        match hit.and_then(|thread| demux.waiting.remove(&thread)) {
            Some((_, tx)) => {
                // A request that gave up meanwhile no longer wants it.
                let _ = tx.send(text);
                Read::Delivered
            }
            None => Read::Uncorrelated(text),
        }
    }

    /// Reads at most one document within `slice`, holding the receiver (`rx`, already locked) only that long.
    async fn read_once(&self, rx: &mut mpsc::UnboundedReceiver<Vec<u8>>, slice: Duration) -> Read {
        match tokio::time::timeout(slice, rx.recv()).await {
            Err(_idle) => Read::Idle,
            Ok(Some(bytes)) => self.route(String::from_utf8_lossy(&bytes).into_owned()),
            Ok(None) => Read::Gone,
        }
    }
}

impl HcpTransport for MemTransport {
    async fn send(&self, doc: &[u8]) -> Result<(), TransportError> {
        let tx = self
            .sender()
            .ok_or_else(|| TransportError::new("this end was closed"))?;
        tx.send(doc.to_vec())
            .map_err(|_| TransportError::new("the other end was closed"))
    }

    async fn request(&self, doc: &[u8], timeout: Duration) -> Result<String, RequestError> {
        let (thread, nonce) = request_keys(doc).map_err(RequestError::Failed)?;
        let mut reply = {
            let mut demux = self.demux();
            if demux.closed {
                return Err(TransportError::new("this end was closed").into());
            }
            let (tx, rx) = oneshot::channel();
            // As the SDK: a second request on the thread replaces the first's waiter.
            demux.waiting.insert(thread.clone(), (nonce, tx));
            rx
        };
        // Registered before sending: a fast reply finds its waiter.
        if let Err(gone) = self.send(doc).await {
            self.demux().waiting.remove(&thread);
            return Err(gone.into());
        }
        let deadline = tokio::time::Instant::now() + timeout;
        let outcome = loop {
            tokio::select! {
                biased;
                delivered = &mut reply => {
                    break delivered.map_err(|_| {
                        RequestError::Gone(TransportError::new("closed while waiting for a reply"))
                    });
                }
                mut rx = self.rx.lock() => {
                    let slice = MEM_SLICE.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
                    match self.read_once(&mut rx, slice).await {
                        Read::Uncorrelated(text) => self.demux().parked.push_back(text),
                        Read::Gone => {
                            break Err(RequestError::Gone(TransportError::new("the other end was closed")));
                        }
                        Read::Delivered | Read::Idle => {}
                    }
                    if tokio::time::Instant::now() >= deadline {
                        // One last look: a reply routed in the slice that just ended.
                        break reply.try_recv().map_err(|_| RequestError::Timeout);
                    }
                }
                () = tokio::time::sleep_until(deadline) => break Err(RequestError::Timeout),
            }
        };
        self.demux().waiting.remove(&thread);
        outcome
    }

    async fn next(&self, timeout: Duration) -> Result<Option<String>, TransportError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(text) = self.demux().parked.pop_front() {
                return Ok(Some(text));
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let mut rx = self.rx.lock().await;
            match self.read_once(&mut rx, MEM_SLICE.min(deadline - now)).await {
                Read::Uncorrelated(text) => return Ok(Some(text)),
                Read::Gone => return Err(TransportError::new("the other end was closed")),
                Read::Delivered | Read::Idle => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHORT: Duration = Duration::from_millis(20);

    #[tokio::test]
    async fn what_one_end_sends_the_other_reads_in_order() {
        let (a, b) = MemTransport::pair();
        a.send(b"one").await.unwrap();
        a.send(b"two").await.unwrap();
        assert_eq!(b.next(SHORT).await.unwrap().as_deref(), Some("one"));
        assert_eq!(b.next(SHORT).await.unwrap().as_deref(), Some("two"));
        b.send(b"back").await.unwrap();
        assert_eq!(a.next(SHORT).await.unwrap().as_deref(), Some("back"));
    }

    #[tokio::test]
    async fn nothing_sent_is_idle_not_gone() {
        let (_a, b) = MemTransport::pair();
        assert_eq!(b.next(SHORT).await, Ok(None));
    }

    #[tokio::test]
    async fn a_closed_end_is_gone_for_the_other_after_what_it_already_sent() {
        let (a, b) = MemTransport::pair();
        a.send(b"last").await.unwrap();
        a.close();
        assert!(a.send(b"more").await.is_err());
        assert_eq!(b.next(SHORT).await.unwrap().as_deref(), Some("last"));
        assert!(b.next(SHORT).await.is_err());
        assert!(b.send(b"anyone?").await.is_err());
    }

    #[tokio::test]
    async fn a_dropped_end_is_gone_for_the_other() {
        let (a, b) = MemTransport::pair();
        drop(a);
        assert!(b.next(SHORT).await.is_err());
        assert!(b.send(b"x").await.is_err());
    }

    fn assert_send<T: Send>(_: T) {}

    #[test]
    fn its_futures_are_send() {
        let (a, _b) = MemTransport::pair();
        assert_send(a.send(b"x"));
        assert_send(a.request(b"x", SHORT));
        assert_send(a.next(SHORT));
    }

    const LONG: Duration = Duration::from_secs(5);

    fn doc(id: &str, thread_id: Option<&str>) -> String {
        let mut v = serde_json::json!({ "id": id, "type": "t", "payload": {} });
        if let Some(t) = thread_id {
            v["threadId"] = serde_json::json!(t);
        }
        v.to_string()
    }

    fn id_of(text: &str) -> String {
        serde_json::from_str::<serde_json::Value>(text).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// The other end: reads one request, then sends `replies` in order.
    fn answer_with(
        vta: MemTransport,
        replies: Vec<String>,
    ) -> tokio::task::JoinHandle<MemTransport> {
        tokio::spawn(async move {
            vta.next(LONG).await.unwrap().unwrap();
            for r in replies {
                vta.send(r.as_bytes()).await.unwrap();
            }
            vta
        })
    }

    #[tokio::test]
    async fn a_reply_matches_on_the_thread_when_the_request_id_differs() {
        // Golden §1: the request is id-1 on thread id-2, and the next step answers on id-2.
        let (agent, vta) = MemTransport::pair();
        let _vta = answer_with(vta, vec![doc("urn:uuid:id-3", Some("urn:uuid:id-2"))]);
        let reply = agent
            .request(doc("urn:uuid:id-1", Some("urn:uuid:id-2")).as_bytes(), LONG)
            .await
            .unwrap();
        assert_eq!(id_of(&reply), "urn:uuid:id-3");
    }

    #[tokio::test]
    async fn a_request_with_no_thread_id_is_matched_on_its_id() {
        let (agent, vta) = MemTransport::pair();
        let _vta = answer_with(vta, vec![doc("urn:uuid:r-1", Some("urn:uuid:q-1"))]);
        let reply = agent
            .request(doc("urn:uuid:q-1", None).as_bytes(), LONG)
            .await
            .unwrap();
        assert_eq!(id_of(&reply), "urn:uuid:r-1");
    }

    #[tokio::test]
    async fn the_first_document_on_the_thread_is_the_reply_and_stale_or_later_ones_go_to_next() {
        let (agent, vta) = MemTransport::pair();
        let vta = answer_with(
            vta,
            vec![
                // A reply a previous run never collected, flushed on connect.
                doc("urn:uuid:stale", Some("urn:uuid:a-previous-run")),
                doc("urn:uuid:first", Some("urn:uuid:q")),
                doc("urn:uuid:second", Some("urn:uuid:q")),
            ],
        );
        let reply = agent
            .request(doc("urn:uuid:q", None).as_bytes(), LONG)
            .await
            .unwrap();
        assert_eq!(id_of(&reply), "urn:uuid:first");
        let _vta = vta.await.unwrap();
        assert_eq!(
            id_of(&agent.next(LONG).await.unwrap().unwrap()),
            "urn:uuid:stale"
        );
        assert_eq!(
            id_of(&agent.next(LONG).await.unwrap().unwrap()),
            "urn:uuid:second"
        );
        assert_eq!(agent.next(SHORT).await, Ok(None));
    }

    #[tokio::test]
    async fn a_reply_echoing_the_requests_nonce_matches_as_the_sdks_fallback() {
        let (agent, vta) = MemTransport::pair();
        let reply =
            serde_json::json!({ "id": "urn:uuid:r", "type": "t", "payload": { "nonce": "n-1" } });
        let _vta = answer_with(vta, vec![reply.to_string()]);
        let request =
            serde_json::json!({ "id": "urn:uuid:q", "type": "t", "payload": { "nonce": "n-1" } });
        let got = agent
            .request(request.to_string().as_bytes(), LONG)
            .await
            .unwrap();
        assert_eq!(id_of(&got), "urn:uuid:r");
    }

    #[tokio::test]
    async fn a_late_reply_after_a_timeout_goes_to_next() {
        let (agent, vta) = MemTransport::pair();
        assert_eq!(
            agent
                .request(doc("urn:uuid:q", None).as_bytes(), SHORT)
                .await,
            Err(RequestError::Timeout)
        );
        vta.next(LONG).await.unwrap().unwrap();
        vta.send(doc("urn:uuid:late", Some("urn:uuid:q")).as_bytes())
            .await
            .unwrap();
        assert_eq!(
            id_of(&agent.next(LONG).await.unwrap().unwrap()),
            "urn:uuid:late"
        );
    }

    #[tokio::test]
    async fn a_request_in_flight_fails_as_gone_when_the_other_end_closes() {
        let (agent, vta) = MemTransport::pair();
        let agent = std::sync::Arc::new(agent);
        let asking = {
            let agent = agent.clone();
            tokio::spawn(async move {
                agent
                    .request(doc("urn:uuid:q", None).as_bytes(), LONG)
                    .await
            })
        };
        vta.next(LONG).await.unwrap().unwrap();
        vta.close();
        let outcome = tokio::time::timeout(Duration::from_secs(2), asking)
            .await
            .expect("at once, not at the timeout")
            .unwrap();
        assert!(matches!(outcome, Err(RequestError::Gone(_))), "{outcome:?}");
        assert!(matches!(
            agent
                .request(doc("urn:uuid:r", None).as_bytes(), LONG)
                .await,
            Err(RequestError::Gone(_))
        ));
    }

    #[tokio::test]
    async fn a_request_with_no_id_is_refused_before_anything_is_sent() {
        let (agent, vta) = MemTransport::pair();
        assert!(matches!(
            agent.request(b"{\"type\":\"t\"}", SHORT).await,
            Err(RequestError::Failed(_))
        ));
        assert_eq!(vta.next(SHORT).await, Ok(None));
    }
}
