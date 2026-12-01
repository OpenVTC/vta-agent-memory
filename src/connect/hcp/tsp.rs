//! L1's [`HcpTransport`] over a TSP session, rebuilt when it fails (v2 plan §3.2 "Reconnect").
//!
//! `vta-sdk` 0.98's [`TspSession`] owns the HCP identity's own websocket: `request` sends a document through the
//! mediator to the VTA and returns its reply, `send_document` sends one expecting none (an acknowledgement), and
//! `receive_next` answers `Ok(Some(doc))` for what no request took, `Ok(None)` for idle and `Err` once the socket
//! is gone. Its `reconnect` is private, so on `Err` this transport **rebuilds**: it shuts the old session down, then
//! connects and relates again, waiting between tries ([`Rebuild`]: at most five, doubling). While a rebuild succeeds
//! the agent never sees the loss: `next` answers idle and the pump goes on, so the grants and tokens the agent holds
//! (in memory only) survive. A reply that was on the old socket may be lost; the request then times out, and the CLI
//! asks once more. Only when every try fails does `next` answer `Err`, and every request after it fails as gone.
//!
//! **Bounded.** Every connect, the first one included, is given [`CONNECT_TIMEOUT`]; one that takes longer counts as
//! a failed try. A rebuild therefore ends, one way or the other, within its tries' timeouts and waits.
//!
//! **Never a half-open socket.** A connect runs as its own task, so cutting it off (a timeout, [`TspTransport::close`]
//! during a rebuild, the caller giving up) never drops it half-way: a session it builds after nobody waits for it any
//! more is shut down by the task itself, and the owner lock the transport holds is held by that task until then. On a
//! timeout the next try waits (at most half the connect timeout) for that clean-up, so it does not open a second
//! socket for the DID beside the first. [`SdkConnect`] bounds its own steps by the same deadline and, when one fails or
//! runs out, shuts down what the earlier ones built (the session after `relate`, the messaging hub after attaching).
//!
//! **One socket per DID.** A caller that reads the session while a rebuild is under way waits for the rebuild to end,
//! then gets the new session (or `offline`): it is never told the socket is gone while a new one is being built. The
//! transport may hold the identity's owner lock ([`TspTransport::holding`]); the lock is let go only once the socket
//! is shut ([`TspTransport::close`], or on drop), so a new owner never connects beside a socket still open.
//!
//! **Only socket failures rebuild.** A `send` that fails because the socket is gone ([`SendError::Gone`]) is sent once
//! more on a rebuilt session; any other failure (the mediator refused it, the VTA's DID did not resolve) is returned as
//! it is, since a new socket would not change it.
//!
//! **Replies are matched by the SDK** (vta-sdk 0.98, VTI #2906): [`HcpTransport::request`] is
//! `TspSession::request`, which keys the reply on the request's `threadId` (else its `id`), parks what no request
//! wants for `receive_next`, and reconnects its socket once itself to collect a reply stranded in the mediator's
//! inbox. Its errors come back flattened to text, so a failed request can no longer be told "socket gone" from
//! "refused" by the messaging SDK's error kind. The rule ([`LinkRequestError`]):
//!
//! - **Timeout** (the SDK's "timed out waiting for the TSP reply" text): no reply; nothing is rebuilt (the SDK has
//!   already reconnected once to look for it).
//! - **The session was shut** under the request (by a rebuild that `next` started, or by [`TspTransport::close`]):
//!   the session is rebuilt if no one has yet, and the request ends as a timeout. It is **not** sent again: it may
//!   have reached the VTA, and the same document again would be a replay. The caller asks again, as after any
//!   timeout. Once the rebuild fails, or after `close`, it is gone.
//! - **Anything else** (the send refused, the document unsendable, a socket the SDK could not reopen): returned as a
//!   failure; nothing is rebuilt here and nothing is sent again. If the socket really is gone, the pump's `next`
//!   sees it and rebuilds.
//!
//! The session is behind [`TspConnect`] and [`TspLink`] so the rebuild rule is tested without a mediator.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Mutex, RwLock, watch};
use vta_sdk::session::TspSession;
use vta_sdk::session_hub::SessionHub;

use super::identity::OwnerLock;
use crate::hcp::transport::{HcpTransport, RequestError, TransportError};

/// How long one connect (to the mediator, and relating to the VTA) may take before it counts as failed.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// Why a send failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendError {
    /// The socket (or the connection to the mediator) is gone: a rebuilt session may get it through.
    Gone(String),
    /// Anything else: refused, or not sendable. A new session would not change it.
    Failed(String),
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SendError::Gone(e) | SendError::Failed(e) => f.write_str(e),
        }
    }
}

/// Why a request on a [`TspLink`] got no reply. vta-sdk flattens its errors to text; [`SdkLink`] sorts them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkRequestError {
    /// No reply in time.
    Timeout(String),
    /// The session itself was shut down while the request waited (or before it began).
    Shut(String),
    /// Anything else: the send refused, the document unsendable, a socket the SDK could not reopen.
    Failed(String),
}

/// One live session: send a request and get its reply, send a document, read the next one no request took.
pub trait TspLink: Send + Sync + 'static {
    /// Sends `body` and returns its reply, matched on its thread, waiting at most about `timeout`.
    fn request(
        &self,
        body: &[u8],
        timeout: Duration,
    ) -> impl Future<Output = Result<String, LinkRequestError>> + Send;
    fn send(&self, body: &[u8]) -> impl Future<Output = Result<(), SendError>> + Send;
    /// `Ok(None)` idle, `Err` gone.
    fn receive(
        &self,
        timeout: Duration,
    ) -> impl Future<Output = Result<Option<String>, String>> + Send;
    fn shutdown(&self) -> impl Future<Output = ()> + Send;
}

/// How a session is opened, again when needed.
pub trait TspConnect: Send + Sync + 'static {
    type Link: TspLink;
    fn connect(&self) -> impl Future<Output = Result<Self::Link, String>> + Send;
}

/// The rebuild rule: how many tries, the waits between them (doubling from `first`, never more than `max`), and how
/// long one connect may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rebuild {
    pub tries: u32,
    pub first: Duration,
    pub max: Duration,
    pub connect_timeout: Duration,
}

impl Default for Rebuild {
    /// Five tries with four waits between them, 1, 2, 4 and 8 s (v2 plan §3.2), each try at most
    /// [`CONNECT_TIMEOUT`]: about two minutes at worst.
    fn default() -> Self {
        Self {
            tries: 5,
            first: Duration::from_secs(1),
            max: Duration::from_secs(8),
            connect_timeout: CONNECT_TIMEOUT,
        }
    }
}

/// What the transport reports about its socket, for the events file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkState {
    /// Lost and rebuilt, on try `attempt`.
    Rebuilt { attempt: u32 },
    /// Lost, and every try failed.
    Offline { why: String },
}

type OnState = Box<dyn Fn(&LinkState) + Send + Sync>;

/// [`HcpTransport`] over a [`TspLink`], rebuilt by its [`TspConnect`] on failure.
pub struct TspTransport<C: TspConnect> {
    connect: Arc<C>,
    link: RwLock<Option<Arc<C::Link>>>,
    /// Bumped on each rebuild, so two callers that saw one failure rebuild once. Held for the whole of a rebuild, and
    /// by every reader of `link`, so nobody sees the gap a rebuild leaves.
    generation: Mutex<u64>,
    rebuild: Rebuild,
    on_state: Option<OnState>,
    /// Set by [`Self::close`]: no more rebuilds, and one under way stops.
    closed: watch::Sender<bool>,
    /// The identity's owner lock, let go once the socket is shut.
    lock: std::sync::Mutex<Option<Arc<OwnerLock>>>,
}

/// `connect`, bounded by `limit`: one that takes longer is a failure.
///
/// The connect runs as its own task, which shuts down what it built if nobody waits for it any more (this future was
/// dropped, or timed out), and holds `hold` (the owner lock) until it has. On a timeout this waits, at most half of
/// `limit`, for that clean-up before answering, so the caller's next try never opens a second socket beside it.
async fn connect_within<C: TspConnect>(
    connect: &Arc<C>,
    limit: Duration,
    hold: Option<Arc<OwnerLock>>,
) -> Result<C::Link, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let connect = connect.clone();
    let task = tokio::spawn(async move {
        let got = connect.connect().await;
        if let Err(Ok(link)) = tx.send(got) {
            tracing::info!(
                "HCP: a TSP session finished connecting after it was given up; shutting it down"
            );
            link.shutdown().await;
        }
        drop(hold);
    });
    match tokio::time::timeout(limit, rx).await {
        Ok(Ok(got)) => got,
        Ok(Err(_)) => Err("the connect ended without an answer".to_string()),
        Err(_) => {
            if tokio::time::timeout(limit / 2, task).await.is_err() {
                tracing::warn!(
                    "HCP: a timed-out TSP connect is still running; it shuts down what it builds"
                );
            }
            Err(format!("no connection within {} s", limit.as_secs_f32()))
        }
    }
}

impl<C: TspConnect> TspTransport<C> {
    /// Opens the first session. Fails at once (no retry): a first connect that fails is a setup problem to show.
    pub async fn open(connect: C, rebuild: Rebuild) -> Result<Self, TransportError> {
        Self::open_holding(connect, rebuild, None).await
    }

    /// [`Self::open`], holding the identity's owner `lock` from the start ([`Self::holding`]): also while the first
    /// connect runs, and after it if it is given up, until what it built is shut.
    pub async fn open_holding(
        connect: C,
        rebuild: Rebuild,
        lock: Option<Arc<OwnerLock>>,
    ) -> Result<Self, TransportError> {
        let connect = Arc::new(connect);
        let link = connect_within(&connect, rebuild.connect_timeout, lock.clone())
            .await
            .map_err(TransportError::new)?;
        Ok(Self {
            connect,
            link: RwLock::new(Some(Arc::new(link))),
            generation: Mutex::new(0),
            rebuild,
            on_state: None,
            closed: watch::Sender::new(false),
            lock: std::sync::Mutex::new(lock),
        })
    }

    /// Be told when the socket is rebuilt or given up on.
    pub fn on_state(mut self, f: impl Fn(&LinkState) + Send + Sync + 'static) -> Self {
        self.on_state = Some(Box::new(f));
        self
    }

    /// Hold the identity's owner lock for as long as the socket is open: it is let go by [`Self::close`] or on drop,
    /// after the socket is shut.
    pub fn holding(self, lock: Arc<OwnerLock>) -> Self {
        *self.lock.lock().unwrap_or_else(|p| p.into_inner()) = Some(lock);
        self
    }

    /// Whether the owner lock is still held by this transport.
    pub fn holds_lock(&self) -> bool {
        self.lock
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
    }

    /// Shut the socket and let the owner lock go. A rebuild under way stops at its next step; after this `send` and
    /// `next` answer `offline`.
    pub async fn close(&self) {
        self.closed.send_replace(true);
        let _generation = self.generation.lock().await;
        if let Some(old) = self.link.write().await.take() {
            old.shutdown().await;
        }
        self.lock.lock().unwrap_or_else(|p| p.into_inner()).take();
    }

    fn is_closed(&self) -> bool {
        *self.closed.borrow()
    }

    /// The session and its generation. Waits while a rebuild is under way; `offline` once it failed or after
    /// [`Self::close`].
    async fn current(&self) -> Result<(Arc<C::Link>, u64), TransportError> {
        let generation = self.generation.lock().await;
        match self.link.read().await.clone() {
            Some(link) => Ok((link, *generation)),
            None => Err(TransportError::new("offline: no TSP session")),
        }
    }

    fn report(&self, state: LinkState) {
        if let Some(f) = &self.on_state {
            f(&state);
        }
    }

    /// Rebuild after a failure seen on generation `seen`. Another caller that already rebuilt since is enough.
    async fn rebuild(&self, seen: u64, why: &str) -> Result<Arc<C::Link>, TransportError> {
        let mut generation = self.generation.lock().await;
        if *generation != seen {
            return match self.link.read().await.clone() {
                Some(link) => Ok(link),
                None => Err(TransportError::new("offline: no TSP session")),
            };
        }
        if self.is_closed() {
            return Err(TransportError::new("offline: the TSP session was closed"));
        }
        tracing::warn!(why, "HCP: the TSP session is gone; rebuilding it");
        if let Some(old) = self.link.write().await.take() {
            old.shutdown().await;
        }
        let mut closed = self.closed.subscribe();
        let mut wait = self.rebuild.first;
        let mut last = why.to_string();
        for attempt in 1..=self.rebuild.tries {
            let hold = self.lock.lock().unwrap_or_else(|p| p.into_inner()).clone();
            let tried = tokio::select! {
                tried = connect_within(&self.connect, self.rebuild.connect_timeout, hold) => tried,
                _ = closed.wait_for(|c| *c) => Err("closed".to_string()),
            };
            if self.is_closed() {
                if let Ok(link) = tried {
                    link.shutdown().await;
                }
                break;
            }
            match tried {
                Ok(link) => {
                    let link = Arc::new(link);
                    *self.link.write().await = Some(link.clone());
                    *generation += 1;
                    tracing::info!(attempt, "HCP: the TSP session was rebuilt");
                    self.report(LinkState::Rebuilt { attempt });
                    return Ok(link);
                }
                Err(e) => {
                    tracing::warn!(attempt, error = %e, "HCP: rebuilding the TSP session failed");
                    last = e;
                }
            }
            if attempt < self.rebuild.tries {
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = closed.wait_for(|c| *c) => break,
                }
                wait = (wait * 2).min(self.rebuild.max);
            }
        }
        *generation += 1;
        if self.is_closed() {
            return Err(TransportError::new("offline: the TSP session was closed"));
        }
        let why = format!(
            "offline: the TSP session could not be rebuilt in {} tries ({last})",
            self.rebuild.tries
        );
        self.report(LinkState::Offline { why: why.clone() });
        Err(TransportError::new(why))
    }
}

impl<C: TspConnect> Drop for TspTransport<C> {
    /// Shut the socket (on the runtime, when there is one), and only then let the owner lock go.
    fn drop(&mut self) {
        let link = self.link.get_mut().take();
        let lock = self
            .lock
            .get_mut()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        match (link, tokio::runtime::Handle::try_current()) {
            (Some(link), Ok(runtime)) => {
                runtime.spawn(async move {
                    link.shutdown().await;
                    drop(lock);
                });
            }
            _ => drop(lock),
        }
    }
}

impl<C: TspConnect> HcpTransport for TspTransport<C> {
    /// Sends on the current session. When the socket is gone the session is rebuilt and the document sent once more on
    /// the new one; a second failure is the error. Any other failure is returned as it is.
    async fn send(&self, doc: &[u8]) -> Result<(), TransportError> {
        let (link, generation) = self.current().await?;
        match link.send(doc).await {
            Ok(()) => Ok(()),
            Err(SendError::Failed(e)) => Err(TransportError::new(e)),
            Err(SendError::Gone(e)) => {
                let link = self.rebuild(generation, &e).await?;
                link.send(doc)
                    .await
                    .map_err(|e| TransportError::new(e.to_string()))
            }
        }
    }

    /// Sends a request on the current session and returns its reply, as the SDK matches it. See the module docs for
    /// what a failure rebuilds: only a session shut under the request, which then ends as a timeout, not sent again.
    async fn request(&self, doc: &[u8], timeout: Duration) -> Result<String, RequestError> {
        let (link, generation) = self.current().await?;
        match link.request(doc, timeout).await {
            Ok(reply) => Ok(reply),
            Err(LinkRequestError::Timeout(_)) => Err(RequestError::Timeout),
            Err(LinkRequestError::Failed(e)) => Err(RequestError::Failed(e)),
            Err(LinkRequestError::Shut(e)) => {
                self.rebuild(generation, &e).await?;
                tracing::info!(
                    "HCP: the TSP session was shut while a request waited; it is asked again, not re-sent"
                );
                Err(RequestError::Timeout)
            }
        }
    }

    /// The next document; idle after a successful rebuild, gone only when the rebuild failed.
    async fn next(&self, timeout: Duration) -> Result<Option<String>, TransportError> {
        let (link, generation) = self.current().await?;
        match link.receive(timeout).await {
            Ok(got) => Ok(got),
            Err(e) => self.rebuild(generation, &e).await.map(|_| None),
        }
    }
}

/// The real session: `vta-sdk`'s [`TspSession`] for the HCP identity, related to the VTA, on a messaging hub of its own.
pub struct SdkLink {
    session: TspSession,
    hub: Arc<SessionHub>,
    vta_did: String,
    mediator_did: String,
}

/// Whether a send error means the connection is gone (worth a new session), from the messaging SDK's error kind.
fn send_error(e: Box<dyn std::error::Error>) -> SendError {
    use affinidi_messaging_sdk::errors::ATMError;
    let text = e.to_string();
    match e.downcast_ref::<ATMError>() {
        Some(ATMError::TransportError(_) | ATMError::Disconnected(_) | ATMError::SSLError(_)) => {
            SendError::Gone(text)
        }
        _ => SendError::Failed(text),
    }
}

/// The start of vta-sdk's reply-timeout text (`TSP_REPLY_TIMEOUT_PREFIX`, crate-private there).
const SDK_REPLY_TIMEOUT: &str = "timed out waiting for the TSP reply";
/// vta-sdk's texts for a request on a session that was shut down (before it waited, and while it waited).
const SDK_SESSION_SHUT: [&str; 2] = [
    "TSP session was shut down",
    "TSP session shut down while waiting",
];

/// Sorts a flattened `TspSession::request` error (see the module docs).
fn request_error(text: String) -> LinkRequestError {
    if text.starts_with(SDK_REPLY_TIMEOUT) {
        LinkRequestError::Timeout(text)
    } else if SDK_SESSION_SHUT.iter().any(|shut| text.starts_with(shut)) {
        LinkRequestError::Shut(text)
    } else {
        LinkRequestError::Failed(text)
    }
}

impl TspLink for SdkLink {
    async fn request(&self, body: &[u8], timeout: Duration) -> Result<String, LinkRequestError> {
        self.session
            .request(&self.vta_did, &self.mediator_did, body, timeout)
            .await
            .map_err(|e| request_error(e.to_string()))
    }

    async fn send(&self, body: &[u8]) -> Result<(), SendError> {
        self.session
            .send_document(&self.vta_did, &self.mediator_did, body)
            .await
            .map_err(send_error)
    }

    async fn receive(&self, timeout: Duration) -> Result<Option<String>, String> {
        // `receive_next` counts whole seconds; never ask for zero, which would only read what is parked.
        let secs = timeout.as_secs().max(1);
        self.session
            .receive_next(secs)
            .await
            .map_err(|e| e.to_string())
    }

    async fn shutdown(&self) {
        self.session.shutdown().await;
        self.hub.shutdown().await;
    }
}

/// Opens an [`SdkLink`]: connect as the HCP identity through `mediator_did`, then relate to the VTA (TSP needs the
/// relationship before any application message).
///
/// Every step is bounded by one deadline, [`CONNECT_TIMEOUT`] from the start, and one that fails or runs out shuts
/// what the earlier ones built: the session (after `relate`), and the messaging hub, which this link owns so that a
/// websocket left by an attach cut off half-way is stopped too ([`SessionHub::shutdown`]).
pub struct SdkConnect {
    pub client_did: String,
    pub private_key_multibase: String,
    pub mediator_did: String,
    pub vta_did: String,
}

impl std::fmt::Debug for SdkConnect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SdkConnect")
            .field("client_did", &self.client_did)
            .field("mediator_did", &self.mediator_did)
            .field("vta_did", &self.vta_did)
            .finish_non_exhaustive()
    }
}

impl TspConnect for SdkConnect {
    type Link = SdkLink;

    async fn connect(&self) -> Result<SdkLink, String> {
        let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
        let late = |what: &str| format!("{what} took longer than {} s", CONNECT_TIMEOUT.as_secs());
        // Errors are made text at once: a boxed error is not `Send`, and must not be held across an await.
        let hub = tokio::time::timeout_at(deadline, SessionHub::new())
            .await
            .map_err(|_| late("starting the messaging hub"))?
            .map_err(|e| format!("starting the messaging hub: {e}"))?;
        let attached = tokio::time::timeout_at(
            deadline,
            TspSession::connect_on(
                &hub,
                &self.client_did,
                &self.private_key_multibase,
                &self.mediator_did,
            ),
        )
        .await
        .map(|r| r.map_err(|e| e.to_string()));
        let session = match attached {
            Ok(Ok(session)) => session,
            Ok(Err(e)) => {
                hub.shutdown().await;
                return Err(format!(
                    "connecting to the mediator {}: {e}",
                    self.mediator_did
                ));
            }
            Err(_) => {
                hub.shutdown().await;
                return Err(late(&format!(
                    "connecting to the mediator {}",
                    self.mediator_did
                )));
            }
        };
        let related = tokio::time::timeout_at(deadline, session.relate(&self.vta_did))
            .await
            .map(|r| r.map_err(|e| e.to_string()));
        let failed = match related {
            Ok(Ok(())) => None,
            Ok(Err(e)) => Some(format!("relating to the VTA {}: {e}", self.vta_did)),
            Err(_) => Some(late(&format!("relating to the VTA {}", self.vta_did))),
        };
        if let Some(e) = failed {
            session.shutdown().await;
            hub.shutdown().await;
            return Err(e);
        }
        Ok(SdkLink {
            session,
            hub,
            vta_did: self.vta_did.clone(),
            mediator_did: self.mediator_did.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A link that fails once told to, and records what it sent.
    #[derive(Default)]
    struct FakeLink {
        id: u32,
        broken: std::sync::atomic::AtomicBool,
        /// Sends are refused (the socket is fine).
        refusing: std::sync::atomic::AtomicBool,
        sent: StdMutex<Vec<Vec<u8>>>,
        shut: std::sync::atomic::AtomicBool,
        /// Requests get no reply.
        silent: std::sync::atomic::AtomicBool,
    }

    impl TspLink for Arc<FakeLink> {
        /// As the SDK: a shut session fails a request as shut; else the request is sent and answered (or not).
        async fn request(&self, body: &[u8], _: Duration) -> Result<String, LinkRequestError> {
            if self.broken.load(Ordering::SeqCst) {
                return Err(LinkRequestError::Shut(format!("link {} shut", self.id)));
            }
            if self.refusing.load(Ordering::SeqCst) {
                return Err(LinkRequestError::Failed(format!(
                    "link {} refused it",
                    self.id
                )));
            }
            self.sent.lock().unwrap().push(body.to_vec());
            if self.silent.load(Ordering::SeqCst) {
                return Err(LinkRequestError::Timeout("no reply".into()));
            }
            Ok(format!(
                "reply from link {} to {}",
                self.id,
                String::from_utf8_lossy(body)
            ))
        }
        async fn send(&self, body: &[u8]) -> Result<(), SendError> {
            if self.broken.load(Ordering::SeqCst) {
                return Err(SendError::Gone(format!("link {} broken", self.id)));
            }
            if self.refusing.load(Ordering::SeqCst) {
                return Err(SendError::Failed(format!("link {} refused it", self.id)));
            }
            self.sent.lock().unwrap().push(body.to_vec());
            Ok(())
        }
        async fn receive(&self, _: Duration) -> Result<Option<String>, String> {
            if self.broken.load(Ordering::SeqCst) {
                return Err(format!("link {} broken", self.id));
            }
            Ok(Some(format!("from link {}", self.id)))
        }
        async fn shutdown(&self) {
            self.shut.store(true, Ordering::SeqCst);
        }
    }

    /// Connects: fails the tries listed in `fail_on` (1-based, counted over all connects), else a new link.
    #[derive(Clone, Default)]
    struct FakeConnect {
        tries: Arc<AtomicU32>,
        fail_on: Arc<StdMutex<Vec<u32>>>,
        /// Tries that never answer.
        hang_on: Arc<StdMutex<Vec<u32>>>,
        /// How long each connect takes.
        delay: Arc<StdMutex<Duration>>,
        /// Tries that take this long (besides `delay`).
        slow_on: Arc<StdMutex<Vec<(u32, Duration)>>>,
        /// For each try, how many sockets were open (built and not shut) as it began.
        open_at_start: Arc<StdMutex<Vec<usize>>>,
        links: Arc<StdMutex<Vec<Arc<FakeLink>>>>,
    }

    impl TspConnect for FakeConnect {
        type Link = Arc<FakeLink>;
        async fn connect(&self) -> Result<Arc<FakeLink>, String> {
            let n = self.tries.fetch_add(1, Ordering::SeqCst) + 1;
            let open = self
                .links
                .lock()
                .unwrap()
                .iter()
                .filter(|l| !l.shut.load(Ordering::SeqCst))
                .count();
            self.open_at_start.lock().unwrap().push(open);
            let slow = self
                .slow_on
                .lock()
                .unwrap()
                .iter()
                .find(|(t, _)| *t == n)
                .map(|(_, d)| *d);
            if let Some(slow) = slow {
                tokio::time::sleep(slow).await;
            }
            if self.hang_on.lock().unwrap().contains(&n) {
                std::future::pending::<()>().await;
            }
            let delay = *self.delay.lock().unwrap();
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            if self.fail_on.lock().unwrap().contains(&n) {
                return Err(format!("connect {n} refused"));
            }
            let link = Arc::new(FakeLink {
                id: n,
                ..FakeLink::default()
            });
            self.links.lock().unwrap().push(link.clone());
            Ok(link)
        }
    }

    impl FakeConnect {
        fn link(&self, i: usize) -> Arc<FakeLink> {
            self.links.lock().unwrap()[i].clone()
        }
    }

    const FAST: Rebuild = Rebuild {
        tries: 3,
        first: Duration::from_millis(1),
        max: Duration::from_millis(4),
        connect_timeout: Duration::from_millis(200),
    };

    async fn open(c: &FakeConnect) -> (TspTransport<FakeConnect>, Arc<StdMutex<Vec<LinkState>>>) {
        let states = Arc::new(StdMutex::new(Vec::new()));
        let seen = states.clone();
        let t = TspTransport::open(c.clone(), FAST)
            .await
            .unwrap()
            .on_state(move |s| seen.lock().unwrap().push(s.clone()));
        (t, states)
    }

    #[tokio::test]
    async fn a_lost_socket_is_rebuilt_and_the_pump_sees_only_idle() {
        let c = FakeConnect::default();
        c.fail_on.lock().unwrap().push(2);
        let (t, states) = open(&c).await;
        assert_eq!(
            t.next(FAST.first).await.unwrap().as_deref(),
            Some("from link 1")
        );
        c.link(0).broken.store(true, Ordering::SeqCst);
        assert_eq!(
            t.next(FAST.first).await,
            Ok(None),
            "rebuilt: idle, not gone"
        );
        assert!(
            c.link(0).shut.load(Ordering::SeqCst),
            "the old session is shut down"
        );
        assert_eq!(
            t.next(FAST.first).await.unwrap().as_deref(),
            Some("from link 3")
        );
        assert_eq!(
            *states.lock().unwrap(),
            vec![LinkState::Rebuilt { attempt: 2 }]
        );
    }

    #[tokio::test]
    async fn a_failed_send_is_sent_once_more_on_the_rebuilt_session() {
        let c = FakeConnect::default();
        let (t, _) = open(&c).await;
        c.link(0).broken.store(true, Ordering::SeqCst);
        t.send(b"doc").await.unwrap();
        assert!(c.link(0).sent.lock().unwrap().is_empty());
        assert_eq!(*c.link(1).sent.lock().unwrap(), vec![b"doc".to_vec()]);
    }

    #[tokio::test]
    async fn after_every_try_fails_it_is_offline_and_gone() {
        let c = FakeConnect::default();
        c.fail_on.lock().unwrap().extend([2, 3, 4]);
        let (t, states) = open(&c).await;
        c.link(0).broken.store(true, Ordering::SeqCst);
        let gone = t.next(FAST.first).await.unwrap_err();
        assert!(gone.message().contains("3 tries"), "{gone}");
        assert_eq!(
            c.tries.load(Ordering::SeqCst),
            4,
            "the first connect and three tries"
        );
        assert!(matches!(
            states.lock().unwrap()[0],
            LinkState::Offline { .. }
        ));
        assert!(t.send(b"x").await.is_err());
        assert!(t.next(FAST.first).await.is_err());
    }

    #[tokio::test]
    async fn two_callers_that_saw_one_failure_rebuild_once() {
        let c = FakeConnect::default();
        let (t, _) = open(&c).await;
        let (_, generation) = t.current().await.unwrap();
        c.link(0).broken.store(true, Ordering::SeqCst);
        let a = t.rebuild(generation, "a").await.unwrap();
        let b = t.rebuild(generation, "b").await.unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        assert_eq!(c.tries.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_first_connect_that_fails_is_shown_not_retried() {
        let c = FakeConnect::default();
        c.fail_on.lock().unwrap().push(1);
        assert!(TspTransport::open(c.clone(), FAST).await.is_err());
        assert_eq!(c.tries.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn the_default_rule_waits_one_two_four_and_eight_seconds() {
        let r = Rebuild::default();
        let mut waits = Vec::new();
        let mut wait = r.first;
        for _ in 1..r.tries {
            waits.push(wait.as_secs());
            wait = (wait * 2).min(r.max);
        }
        assert_eq!(waits, vec![1, 2, 4, 8]);
        assert_eq!(r.max, Duration::from_secs(8), "the cap is the last wait");
        assert_eq!(r.connect_timeout, CONNECT_TIMEOUT);
    }

    #[tokio::test]
    async fn a_send_refused_on_a_healthy_socket_is_returned_and_nothing_is_rebuilt() {
        let c = FakeConnect::default();
        let (t, states) = open(&c).await;
        c.link(0).refusing.store(true, Ordering::SeqCst);
        let e = t.send(b"doc").await.unwrap_err();
        assert!(e.message().contains("refused it"), "{e}");
        assert_eq!(c.tries.load(Ordering::SeqCst), 1, "no new connect");
        assert!(!c.link(0).shut.load(Ordering::SeqCst), "the socket stays");
        assert!(states.lock().unwrap().is_empty());
        c.link(0).refusing.store(false, Ordering::SeqCst);
        t.send(b"again").await.unwrap();
        assert_eq!(*c.link(0).sent.lock().unwrap(), vec![b"again".to_vec()]);
    }

    #[tokio::test]
    async fn a_connect_that_hangs_counts_as_a_failed_try() {
        let c = FakeConnect::default();
        c.hang_on.lock().unwrap().push(2);
        let (t, states) = open(&c).await;
        c.link(0).broken.store(true, Ordering::SeqCst);
        let started = std::time::Instant::now();
        assert_eq!(t.next(FAST.first).await, Ok(None));
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(
            *states.lock().unwrap(),
            vec![LinkState::Rebuilt { attempt: 2 }]
        );
    }

    #[tokio::test]
    async fn a_first_connect_that_hangs_fails_in_time() {
        let c = FakeConnect::default();
        c.hang_on.lock().unwrap().push(1);
        let e = TspTransport::open(c.clone(), FAST).await.err().unwrap();
        assert!(e.message().contains("no connection within"), "{e}");
    }

    #[tokio::test]
    async fn callers_during_a_rebuild_wait_for_it_and_are_never_told_the_socket_is_gone() {
        let c = FakeConnect::default();
        let (t, _) = open(&c).await;
        let t = Arc::new(t);
        *c.delay.lock().unwrap() = Duration::from_millis(50);
        c.link(0).broken.store(true, Ordering::SeqCst);
        // The pump sees the loss and rebuilds; a sender and a second reader come in while it is under way.
        let pump = tokio::spawn({
            let t = t.clone();
            async move { t.next(FAST.first).await }
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        let sender = tokio::spawn({
            let t = t.clone();
            async move { t.send(b"during").await }
        });
        let reader = tokio::spawn({
            let t = t.clone();
            async move { t.next(FAST.first).await }
        });
        assert_eq!(pump.await.unwrap(), Ok(None));
        sender.await.unwrap().unwrap();
        assert!(reader.await.unwrap().is_ok(), "never gone while rebuilt");
        assert_eq!(c.tries.load(Ordering::SeqCst), 2, "one rebuild");
        assert_eq!(*c.link(1).sent.lock().unwrap(), vec![b"during".to_vec()]);
    }

    #[tokio::test]
    async fn a_request_is_answered_on_the_current_session() {
        let c = FakeConnect::default();
        let (t, states) = open(&c).await;
        assert_eq!(
            t.request(b"q", FAST.first).await.unwrap(),
            "reply from link 1 to q"
        );
        assert_eq!(*c.link(0).sent.lock().unwrap(), vec![b"q".to_vec()]);
        assert!(states.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_request_whose_session_was_shut_rebuilds_it_ends_as_a_timeout_and_is_not_sent_again()
    {
        let c = FakeConnect::default();
        let (t, states) = open(&c).await;
        c.link(0).broken.store(true, Ordering::SeqCst);
        assert_eq!(
            t.request(b"q", FAST.first).await,
            Err(RequestError::Timeout)
        );
        assert!(
            c.link(0).shut.load(Ordering::SeqCst),
            "the old session is shut"
        );
        assert!(
            c.link(1).sent.lock().unwrap().is_empty(),
            "not re-sent: it may have reached the VTA"
        );
        assert_eq!(
            *states.lock().unwrap(),
            vec![LinkState::Rebuilt { attempt: 1 }]
        );
        // Asked again, it goes out on the new session.
        assert_eq!(
            t.request(b"again", FAST.first).await.unwrap(),
            "reply from link 2 to again"
        );
    }

    #[tokio::test]
    async fn a_request_refused_or_unanswered_is_returned_as_it_is_and_nothing_is_rebuilt() {
        let c = FakeConnect::default();
        let (t, states) = open(&c).await;
        c.link(0).refusing.store(true, Ordering::SeqCst);
        assert!(matches!(
            t.request(b"q", FAST.first).await,
            Err(RequestError::Failed(e)) if e.contains("refused it")
        ));
        c.link(0).refusing.store(false, Ordering::SeqCst);
        c.link(0).silent.store(true, Ordering::SeqCst);
        assert_eq!(
            t.request(b"q", FAST.first).await,
            Err(RequestError::Timeout)
        );
        assert_eq!(c.tries.load(Ordering::SeqCst), 1, "no new connect");
        assert!(!c.link(0).shut.load(Ordering::SeqCst), "the socket stays");
        assert!(states.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_request_is_gone_once_the_rebuild_fails_or_after_close() {
        let c = FakeConnect::default();
        c.fail_on.lock().unwrap().extend([2, 3, 4]);
        let (t, _) = open(&c).await;
        c.link(0).broken.store(true, Ordering::SeqCst);
        assert!(matches!(
            t.request(b"q", FAST.first).await,
            Err(RequestError::Gone(_))
        ));
        assert!(matches!(
            t.request(b"q", FAST.first).await,
            Err(RequestError::Gone(_))
        ));
        let c = FakeConnect::default();
        let (t, _) = open(&c).await;
        t.close().await;
        assert!(matches!(
            t.request(b"q", FAST.first).await,
            Err(RequestError::Gone(_))
        ));
        assert_eq!(c.tries.load(Ordering::SeqCst), 1, "no rebuild after close");
    }

    #[test]
    fn the_sdks_request_errors_are_sorted_by_their_text() {
        assert!(matches!(
            request_error("timed out waiting for the TSP reply to request 'urn:uuid:x'".into()),
            LinkRequestError::Timeout(_)
        ));
        for shut in [
            "TSP session was shut down",
            "TSP session shut down while waiting for a reply",
        ] {
            assert!(matches!(
                request_error(shut.into()),
                LinkRequestError::Shut(_)
            ));
        }
        assert!(matches!(
            request_error("HTTP 503 from the mediator".into()),
            LinkRequestError::Failed(_)
        ));
    }

    fn lock_in(dir: &std::path::Path) -> (Arc<OwnerLock>, std::path::PathBuf) {
        let sessions = dir.join("sessions");
        let lock = OwnerLock::acquire(&sessions, "svc", "hcp:did:webvh:vta").unwrap();
        (Arc::new(lock), sessions)
    }

    #[tokio::test]
    async fn close_shuts_the_socket_then_lets_the_lock_go() {
        let dir = tempfile::tempdir().unwrap();
        let (lock, sessions) = lock_in(dir.path());
        let c = FakeConnect::default();
        let (t, _) = open(&c).await;
        let t = t.holding(lock);
        assert!(OwnerLock::is_held(&sessions, "svc", "hcp:did:webvh:vta"));
        t.close().await;
        assert!(c.link(0).shut.load(Ordering::SeqCst));
        assert!(!t.holds_lock());
        assert!(!OwnerLock::is_held(&sessions, "svc", "hcp:did:webvh:vta"));
        assert!(t.send(b"x").await.is_err(), "offline once closed");
        assert_eq!(c.tries.load(Ordering::SeqCst), 1, "no rebuild after close");
    }

    #[tokio::test]
    async fn a_dropped_transport_shuts_its_socket_before_the_lock_goes() {
        let dir = tempfile::tempdir().unwrap();
        let (lock, sessions) = lock_in(dir.path());
        let c = FakeConnect::default();
        let (t, _) = open(&c).await;
        drop(t.holding(lock));
        for _ in 0..100 {
            if !OwnerLock::is_held(&sessions, "svc", "hcp:did:webvh:vta") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(c.link(0).shut.load(Ordering::SeqCst));
        assert!(!OwnerLock::is_held(&sessions, "svc", "hcp:did:webvh:vta"));
    }

    #[tokio::test]
    async fn a_connect_that_finishes_after_its_timeout_is_shut_before_the_next_try() {
        let c = FakeConnect::default();
        // Try 2 builds its socket after the 200 ms timeout, within the 100 ms the next try waits for it.
        c.slow_on
            .lock()
            .unwrap()
            .push((2, Duration::from_millis(250)));
        let (t, states) = open(&c).await;
        c.link(0).broken.store(true, Ordering::SeqCst);
        assert_eq!(t.next(FAST.first).await, Ok(None));
        // Connect 2 (the rebuild's first try) timed out; connect 3 (its second) is the one in use.
        assert_eq!(
            *states.lock().unwrap(),
            vec![LinkState::Rebuilt { attempt: 2 }]
        );
        assert_eq!(c.links.lock().unwrap().len(), 3, "connect 2 built a socket");
        assert!(c.link(1).shut.load(Ordering::SeqCst), "and it was shut");
        assert_eq!(
            *c.open_at_start.lock().unwrap(),
            vec![0, 0, 0],
            "no try began beside an open socket"
        );
        assert!(!c.link(2).shut.load(Ordering::SeqCst), "the one in use");
    }

    #[tokio::test]
    async fn a_connect_cut_off_by_close_shuts_what_it_builds() {
        let c = FakeConnect::default();
        c.slow_on
            .lock()
            .unwrap()
            .push((2, Duration::from_millis(100)));
        let (t, _) = open(&c).await;
        let t = Arc::new(t);
        c.link(0).broken.store(true, Ordering::SeqCst);
        let pump = tokio::spawn({
            let t = t.clone();
            async move { t.next(FAST.first).await }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        t.close().await;
        assert!(pump.await.unwrap().is_err(), "offline once closed");
        for _ in 0..100 {
            if c.links.lock().unwrap().len() == 2 && c.link(1).shut.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            c.links.lock().unwrap().len(),
            2,
            "the cut-off try built one"
        );
        assert!(c.link(1).shut.load(Ordering::SeqCst), "and shut it");
        assert_eq!(c.tries.load(Ordering::SeqCst), 2, "no try after close");
    }

    #[tokio::test]
    async fn an_open_given_up_while_connecting_shuts_its_socket_and_only_then_lets_the_lock_go() {
        let dir = tempfile::tempdir().unwrap();
        let (lock, sessions) = lock_in(dir.path());
        let c = FakeConnect::default();
        c.slow_on
            .lock()
            .unwrap()
            .push((1, Duration::from_millis(100)));
        let given_up = tokio::time::timeout(
            Duration::from_millis(20),
            TspTransport::open_holding(c.clone(), FAST, Some(lock)),
        )
        .await;
        assert!(given_up.is_err(), "the caller gave up");
        assert!(
            OwnerLock::is_held(&sessions, "svc", "hcp:did:webvh:vta"),
            "held while the connect still runs"
        );
        for _ in 0..100 {
            if !OwnerLock::is_held(&sessions, "svc", "hcp:did:webvh:vta") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(!OwnerLock::is_held(&sessions, "svc", "hcp:did:webvh:vta"));
        assert!(
            c.link(0).shut.load(Ordering::SeqCst),
            "the socket it built was shut before the lock went"
        );
    }
}
