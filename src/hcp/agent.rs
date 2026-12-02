//! The agent: one HCP identity talking to one provider (the person's VTA) over one transport.
//!
//! It holds what every exchange needs — the agent's signing key, the provider's DID, the transport, the clock, and
//! the [`ReplyChecker`] — and the state the protocol keeps between exchanges:
//! each grant request's payload by thread (a resubmission must carry the same payload), and the grants a revocation
//! notice has named, and the [`Wallet`] of grants and tokens. The operations live beside it: [`super::grant`],
//! [`super::query`], [`super::notice`].
//!
//! **Matching a reply to its request is the SDK's** (vta-sdk 0.98, VTI #2906): [`HcpTransport::request`] hands back
//! the first document on the request's thread (its `threadId`, else its `id`). The agent keeps no thread registry;
//! it only refuses a second request on a thread that already has one in flight ([`ExchangeError::Busy`]), since the
//! SDK keys its waiters on the thread and a second would take the first one's reply.
//!
//! Something should run [`Agent::serve`] (or [`Agent::pump`]) beside the exchanges: it reads what no request took
//! (pushes; stale and late replies, which it drops) and (`serve`) handles each notice. A request reads the transport
//! itself, so it is answered with or without the pump. When the transport is gone, a request in flight fails as
//! gone, and so does every later one. An agent is bound to its transport for life; after a transport failure the
//! host builds a new agent.
//!
//! **One reply per request, checked once.** The reply the SDK hands back is checked ([`ReplyChecker::check`]); if
//! it fails (a replay, a re-delivered earlier answer, a forgery), the exchange ends there as a refusal
//! ([`AgentError::Reply`]), and nothing from it is used: a later document on the thread, the real answer included,
//! is not this request's any more and the pump drops it. The caller asks again (a new request) to recover. An
//! **unsigned** pipeline `trust-task-error` passes the checks (the receiving pipeline sends those without a proof)
//! and is the exchange's answer, though anyone could have sent it claiming to be the provider: it can only ever end
//! an exchange as an error, never grant or disclose anything, and asking again recovers from a forged one. A push
//! (a revocation notice) on the request's thread is never a reply: it is handled as a push, and the exchange ends
//! without one ([`AgentError::Protocol`]).
//!
//! **Housekeeping is the host's.** [`Agent::purge_expired`] drops expired copies, ended grants, and old revocation
//! tombstones and grant threads. [`Agent::query`] runs it before each query; a host that keeps an agent idle for long
//! should call it on a timer too.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::Value;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vta_sdk::trust_task_sign::HolderKey;

use super::clock::Clock;
use super::correlate::{self, ExchangeError, Received};
use super::document::{self, DocumentError};
use super::notice::{MemNoticeLog, NoticeLog, OnConsentGranted, OnRevoked, SeenConsents};
use super::reply::{DEFAULT_CLOCK_SKEW, ReplyChecker, ReplyError};
use super::transport::{HcpTransport, TransportError};
use super::wallet::{GrantView, Wallet};

/// How many pushes [`Agent::serve`] holds while one is handled; past that, one more is dropped and logged (the VTA
/// re-sends an unacknowledged revocation notice).
pub const MAX_QUEUED_PUSHES: usize = 256;

/// How long a host shutting down waits for the pushes [`Agent::serve`] has read to be handled ([`Agent::settle`]):
/// a revocation's acknowledgement in flight is then sent, not cut off with the socket.
pub const SETTLE_WAIT: Duration = Duration::from_secs(3);

/// How long a grant request's thread (and the payload a resubmission sends again) is kept after it was opened: a
/// temporary grant lasts at most 24 hours, so a day and an hour covers every resubmission that could get a token.
pub const GRANT_THREAD_RETENTION: Duration = Duration::from_secs(25 * 3600);

/// How long the agent waits, and how much clock difference it allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentConfig {
    /// How long one request waits for its reply.
    pub reply_timeout: Duration,
    /// How long a held grant request is waited through, resubmitting, before the agent gives up and reports it
    /// still held (600 s, as the TS client). A `retryAfter` reaching past it is waited only until then.
    pub max_hold: Duration,
    /// The allowance on a reply's `issuedAt` (60 s).
    pub clock_skew: Duration,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            reply_timeout: Duration::from_secs(30),
            max_hold: Duration::from_secs(600),
            clock_skew: DEFAULT_CLOCK_SKEW,
        }
    }
}

/// Why an operation failed. A refusal by the provider is not an error: it is an outcome of the operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentError {
    /// Building or signing our document failed.
    Document(DocumentError),
    /// No reply: the transport is gone, the wait timed out, the thread is busy, or the request failed.
    Exchange(ExchangeError),
    /// The reply failed its checks and was not used: the exchange ended there, refused.
    Reply(ReplyError),
    /// The reply passed its checks but is not one this agent can act on.
    Protocol(String),
    /// A grant request asked for a persistent grant, which this agent never does (agent-connect plan D42).
    PersistentGrant,
    /// No grant request was opened on this thread.
    UnknownThread(String),
    /// The VTA's discovery answer does not list the task, so nothing was sent ([`super::discovery`]).
    NotServed { type_uri: String },
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AgentError::Document(e) => e.fmt(f),
            AgentError::Exchange(e) => e.fmt(f),
            AgentError::Reply(e) => e.fmt(f),
            AgentError::Protocol(why) => {
                write!(f, "the provider's reply cannot be followed: {why}")
            }
            AgentError::PersistentGrant => {
                write!(f, "this agent never asks for a persistent grant")
            }
            AgentError::UnknownThread(t) => write!(f, "no grant request on thread {t}"),
            AgentError::NotServed { type_uri } => write!(
                f,
                "the VTA does not list {type_uri} in trust-task-discovery, so it was not sent: this VTA may be \
                 older than the task or built without HCP"
            ),
        }
    }
}

impl std::error::Error for AgentError {}

impl From<DocumentError> for AgentError {
    fn from(e: DocumentError) -> Self {
        AgentError::Document(e)
    }
}

impl From<ExchangeError> for AgentError {
    fn from(e: ExchangeError) -> Self {
        AgentError::Exchange(e)
    }
}

impl From<ReplyError> for AgentError {
    fn from(e: ReplyError) -> Self {
        AgentError::Reply(e)
    }
}

/// One HCP identity and its provider. See the module docs.
pub struct Agent<T> {
    pub(crate) key: HolderKey,
    pub(crate) transport: Arc<T>,
    /// The threads a request is in flight on: one at a time on each.
    pub(crate) in_flight: Arc<Mutex<HashSet<String>>>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) checker: ReplyChecker,
    pub(crate) config: AgentConfig,
    /// Each grant request's payload, by thread, with when it was opened: a resubmission sends it again, unchanged.
    /// Kept [`GRANT_THREAD_RETENTION`].
    pub(crate) grant_threads: Mutex<HashMap<String, (Value, DateTime<Utc>)>>,
    /// The grants held, their tokens, the copies disclosed under them, and the grants a revocation notice named
    /// (refused if answered later). In memory only.
    pub(crate) wallet: Mutex<Wallet>,
    /// The revocation notices processed (in memory unless [`Agent::with_notice_log`] gave another).
    pub(crate) notice_log: Arc<dyn NoticeLog>,
    pub(crate) on_revoked: Option<OnRevoked>,
    pub(crate) on_consent_granted: Option<OnConsentGranted>,
    pub(crate) seen_consents: Mutex<SeenConsents>,
    /// How many pushes [`Agent::serve`] has read and not yet finished handling (a notice's acknowledgement included).
    pub(crate) pushes_pending: tokio::sync::watch::Sender<usize>,
    /// Whether an HCP task is checked against the VTA's discovery answer before it is sent (on by default).
    pub(crate) discovery_gate: bool,
    /// The `hcp/*` tasks the VTA's discovery answer listed, once it gave one.
    pub(crate) served: Mutex<Option<HashSet<String>>>,
}

impl<T> fmt::Debug for Agent<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Agent")
            .field("vid", &self.vid())
            .field("provider", &self.provider())
            .finish_non_exhaustive()
    }
}

impl<T: HcpTransport> Agent<T> {
    /// An agent signing with `key`, talking to `provider` over `transport`, verifying the provider's proofs through
    /// `resolver`.
    pub fn new(
        key: HolderKey,
        provider: impl Into<String>,
        transport: Arc<T>,
        resolver: TrustTaskVmResolver,
        clock: Arc<dyn Clock>,
        config: AgentConfig,
    ) -> Self {
        let checker = ReplyChecker::new(provider, key.holder_did(), resolver, config.clock_skew);
        Self {
            key,
            transport,
            in_flight: Arc::default(),
            clock,
            checker,
            config,
            grant_threads: Mutex::default(),
            wallet: Mutex::default(),
            notice_log: Arc::new(MemNoticeLog::default()),
            on_revoked: None,
            on_consent_granted: None,
            seen_consents: Mutex::default(),
            pushes_pending: tokio::sync::watch::Sender::new(0),
            discovery_gate: true,
            served: Mutex::default(),
        }
    }

    /// Remembers processed revocation notices in `log`, so a notice seen again after a restart is acknowledged
    /// and not handled again.
    pub fn with_notice_log(mut self, log: Arc<dyn NoticeLog>) -> Self {
        self.notice_log = log;
        self
    }

    /// Calls `f` once for each revocation notice, after its grant was forgotten and the acknowledgement was sent
    /// (or failed to send), so a host may stop as soon as it is told.
    pub fn on_revoked(
        mut self,
        f: impl Fn(&super::notice::ProcessedNotice) + Send + Sync + 'static,
    ) -> Self {
        self.on_revoked = Some(Box::new(f));
        self
    }

    /// Calls `f` once for each consent notice's digest. Advisory: nothing waits on it.
    pub fn on_consent_granted(
        mut self,
        f: impl Fn(&super::notice::ConsentGrantedNotice) + Send + Sync + 'static,
    ) -> Self {
        self.on_consent_granted = Some(Box::new(f));
        self
    }

    /// Waits, at most `limit`, until every push [`Agent::serve`] has read is handled: a revocation notice's
    /// acknowledgement sent (or failed). A host calls it before it stops the receive loop and shuts the transport, so
    /// an acknowledgement in flight is not cut off (the VTA re-sends a notice only while the agent is online). Answers
    /// whether everything was handled in time.
    pub async fn settle(&self, limit: Duration) -> bool {
        let mut pending = self.pushes_pending.subscribe();
        tokio::time::timeout(limit, pending.wait_for(|n| *n == 0))
            .await
            .is_ok_and(|r| r.is_ok())
    }

    /// Reads the transport until it is gone, as [`Agent::pump`], and handles each push with [`Agent::on_push`].
    ///
    /// The pump's push handler cannot await, so pushes go through a channel (at most [`MAX_QUEUED_PUSHES`]; one
    /// more is dropped and logged) to a loop beside it that handles them in order of arrival. A request in flight
    /// reads its own reply meanwhile, so it is answered while a notice is handled. Once the transport is gone, the
    /// pushes already read are still handled before this returns.
    pub async fn serve(&self, idle: Duration) -> TransportError {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Received>(MAX_QUEUED_PUSHES);
        let pending = &self.pushes_pending;
        let pumping = self.pump(idle, move |push| {
            pending.send_modify(|n| *n += 1);
            if let Err(e) = tx.try_send(push) {
                pending.send_modify(|n| *n = n.saturating_sub(1));
                let type_uri = match &e {
                    tokio::sync::mpsc::error::TrySendError::Full(p)
                    | tokio::sync::mpsc::error::TrySendError::Closed(p) => p.doc.type_uri.clone(),
                };
                tracing::warn!(type_uri, "HCP: dropped a push: too many wait to be handled");
            }
        });
        let handling = async {
            while let Some(push) = rx.recv().await {
                let type_uri = push.doc.type_uri.clone();
                if let Err(e) = self.on_push(push).await {
                    tracing::warn!(error = %e, type_uri, "HCP: a push was dropped");
                }
                pending.send_modify(|n| *n = n.saturating_sub(1));
            }
        };
        let (gone, ()) = tokio::join!(pumping, handling);
        gone
    }

    /// Reads what no request took until the transport is gone, handing pushes to `on_push` and dropping the rest
    /// ([`correlate::pump`]). Requests in flight fail on their own once the transport is gone.
    pub async fn pump<F>(&self, idle: Duration, on_push: F) -> TransportError
    where
        F: FnMut(Received) + Send,
    {
        correlate::pump(&*self.transport, idle, on_push).await
    }

    /// Sends a request of `type_uri` carrying `payload` on `thread` and returns its reply: the one document the
    /// transport matched to it ([`HcpTransport::request`]), once it passes every check ([`ReplyChecker::check`]).
    /// With no `thread`, the request starts its own: it carries no `threadId`, and the reply must thread on its `id`.
    ///
    /// A reply that fails its checks ends the exchange: [`AgentError::Reply`], and nothing from it is used. An
    /// unsigned pipeline error passes them and is returned (see the module docs). No reply in time is
    /// [`ExchangeError::Timeout`].
    pub(crate) async fn exchange(
        &self,
        type_uri: &str,
        payload: Value,
        thread: Option<&str>,
    ) -> Result<Received, AgentError> {
        self.require_served(type_uri).await?;
        self.exchange_ungated(type_uri, payload, thread).await
    }

    /// [`Agent::exchange`] without the discovery check (the discovery request itself, and the gate being off).
    pub(crate) async fn exchange_ungated(
        &self,
        type_uri: &str,
        payload: Value,
        thread: Option<&str>,
    ) -> Result<Received, AgentError> {
        let issued_at = self.clock.now();
        let doc = document::unsigned(
            type_uri,
            payload,
            self.vid(),
            self.provider(),
            thread,
            issued_at,
        )?;
        let signed = document::sign(doc, &self.key).await?;
        let thread = signed.thread().to_string();
        let _in_flight = InFlight::claim(&self.in_flight, &thread)?;
        let reply =
            correlate::exchange(&*self.transport, &signed, self.config.reply_timeout).await?;
        if correlate::is_push(&reply.doc.type_uri) {
            tracing::warn!(
                thread_id = %thread,
                type_uri = %reply.doc.type_uri,
                "HCP: a push came on a request's thread; handled as a push, not taken as the reply"
            );
            let type_uri = reply.doc.type_uri.clone();
            if let Err(e) = self.on_push(reply).await {
                tracing::warn!(error = %e, type_uri, "HCP: a push was dropped");
            }
            return Err(AgentError::Protocol(
                "a push came on the request's thread instead of a reply".to_string(),
            ));
        }
        match self
            .checker
            .check(&reply, &thread, Some(issued_at), self.clock.now())
            .await
        {
            Ok(()) => {
                if reply.doc.proof.is_none() {
                    tracing::info!(
                        thread_id = %thread,
                        "HCP: the reply is an unsigned pipeline error; it ends the exchange"
                    );
                }
                Ok(reply)
            }
            Err(refused) => {
                tracing::info!(
                    error = %refused,
                    thread_id = %thread,
                    type_uri = %reply.doc.type_uri,
                    "HCP: the reply failed its checks; the exchange ends, refused"
                );
                Err(AgentError::Reply(refused))
            }
        }
    }
}

/// A thread with a request in flight, released when dropped.
struct InFlight {
    threads: Arc<Mutex<HashSet<String>>>,
    thread: String,
}

impl InFlight {
    fn claim(threads: &Arc<Mutex<HashSet<String>>>, thread: &str) -> Result<Self, ExchangeError> {
        let mut held = threads.lock().unwrap_or_else(|p| p.into_inner());
        if !held.insert(thread.to_string()) {
            return Err(ExchangeError::Busy {
                thread: thread.to_string(),
            });
        }
        Ok(InFlight {
            threads: threads.clone(),
            thread: thread.to_string(),
        })
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.threads
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.thread);
    }
}

impl<T> Agent<T> {
    /// The agent's VID.
    pub fn vid(&self) -> &str {
        self.key.holder_did()
    }

    /// The provider's DID.
    pub fn provider(&self) -> &str {
        self.checker.provider()
    }

    /// The transport.
    pub fn transport(&self) -> &Arc<T> {
        &self.transport
    }

    /// How many requests are in flight (each on its own thread).
    pub fn requests_in_flight(&self) -> usize {
        Self::lock(&self.in_flight).len()
    }

    /// The grants held, without tokens, ordered by grant id.
    pub fn grants(&self) -> Vec<GrantView> {
        Self::lock(&self.wallet).list()
    }

    /// One grant held, without its tokens.
    pub fn grant(&self, grant_id: &str) -> Option<GrantView> {
        Self::lock(&self.wallet).view(grant_id)
    }

    /// Whether a revocation notice named `grant_id` (its tombstone, kept [`super::wallet::REVOKED_RETENTION`]). True
    /// from the moment the notice is handled, before its acknowledgement is sent and before `on_revoked` runs, so a
    /// host can tell a revoked grant from one it never held while the acknowledgement is still on its way.
    pub fn is_revoked(&self, grant_id: &str) -> bool {
        Self::lock(&self.wallet).is_revoked(grant_id)
    }

    /// Stops using a grant: drops its tokens and the copies disclosed under it. Returns whether it was held.
    pub fn forget_grant(&self, grant_id: &str) -> bool {
        Self::lock(&self.wallet).forget(grant_id)
    }

    /// Drops copies whose `useUntil` has passed, grants that have ended, revocation tombstones past
    /// [`super::wallet::REVOKED_RETENTION`], and grant threads past [`GRANT_THREAD_RETENTION`]. Returns how many copies
    /// were dropped. The host's job (see the module docs); [`Agent::query`] also runs it.
    pub fn purge_expired(&self) -> usize {
        let now = self.clock.now();
        self.prune_grant_threads(now);
        Self::lock(&self.wallet).purge_expired(now)
    }

    /// Forgets grant threads opened more than [`GRANT_THREAD_RETENTION`] before `now`.
    pub(crate) fn prune_grant_threads(&self, now: DateTime<Utc>) {
        let retention =
            chrono::Duration::from_std(GRANT_THREAD_RETENTION).unwrap_or(chrono::Duration::MAX);
        Self::lock(&self.grant_threads).retain(|_, (_, opened)| now - *opened < retention);
    }

    /// Whether `text` contains a token the agent holds, or one of the last it dropped. Every model-facing result
    /// is checked with it ([`super::results::guard`]).
    pub fn contains_token(&self, text: &str) -> bool {
        Self::lock(&self.wallet).contains_token(text)
    }

    pub(crate) fn lock<'a, V>(m: &'a Mutex<V>) -> MutexGuard<'a, V> {
        m.lock().unwrap_or_else(|p| p.into_inner())
    }
}
