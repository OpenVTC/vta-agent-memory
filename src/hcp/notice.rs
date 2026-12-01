//! What the VTA pushes unasked: the revocation notice (hcp/grants/revoked 0.1) and the word that a consent was
//! granted (task-consent/granted 0.1). A port of the TS client's `receive`, `onNotice` and `onGrantedNotice`.
//!
//! **A revocation notice** is checked, then handled once and acknowledged every time:
//!
//! 1. addressed to this agent (else dropped: it was never ours to answer);
//! 2. an `authentication` proof (else answered `proofInvalid`), from the provider (else `permissionDenied`), that
//!    verifies as the provider's (else `proofInvalid`);
//! 3. an `issuedAt` not ahead of our clock by more than the skew. There is no lower bound: a notice may wait at the
//!    mediator while the agent is offline, and must still be acknowledged when it arrives;
//! 4. a closed `GrantsRevoked` payload whose `noticeId` is the document's `threadId` (the transcript's §11).
//!
//! The first time a `noticeId` is seen the grant is marked revoked (a grant
//! answer under it is then refused, [`super::grant::GRANT_REVOKED`]) and, in the same step under the wallet's lock,
//! the grant and its copies are forgotten; then it is recorded in the [`NoticeLog`]. Every time, first or repeat, the agent acknowledges: `…/grants/revoked/0.1#response`,
//! payload `{}`, from its VID to the provider, on the notice's thread (= `noticeId`), signed for `authentication`,
//! and sent without waiting for anything back (an answer is not answered, §12). The VTA re-sends a notice, as a fresh
//! document, until an acknowledgement reaches it, so a repeat is normal: a lost acknowledgement, or a mediator
//! re-delivering after a restart. A repeat document id needs no check of its own: the `noticeId` is what dedupes.
//! The `on_revoked` callback runs (first time only) after the acknowledgement was sent, or failed to send, so a host
//! that stops when told (the `hcp` CLI exits) never cuts the acknowledgement off; found live in P9. The revocation is
//! observable before that, as soon as the grant is forgotten: [`Agent::is_revoked`] answers true while the
//! acknowledgement is still being sent (which can take minutes while the transport is rebuilt), so a host never
//! takes a revoked grant for one it simply no longer holds.
//!
//! **A consent notice** is advisory only: addressed to this agent, from the provider if it names an issuer, of its
//! closed shape; then reported once per `payloadDigest` to the `on_consent_granted` callback. It is unsigned (it has
//! no proof in V0), never answered, and changes no thread, hold or grant: the grant itself comes only as the answer
//! to a resubmitted request.
//!
//! Anything handed to a log has its tokens redacted ([`super::results::redact_tokens`]).

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use super::agent::Agent;
use super::correlate::Received;
use super::document::{self, DocumentError, verify_value};
use super::reply::{PIPELINE_CODES, PROOF_PURPOSE};
use super::results::redact_tokens;
use super::transport::HcpTransport;
use super::uris;
use super::wire::{ConsentGranted, GrantsRevoked, TrustTaskDoc};

/// How long a processed `noticeId` is remembered (hcp/grants/revoked "Deduplication": at least 25 hours).
pub const NOTICE_RETENTION: Duration = Duration::from_secs(25 * 3600);

/// How many consent digests are remembered, to report each approval once (the oldest go first).
pub const MAX_SEEN_CONSENT_GRANTS: usize = 1000;

/// A revocation notice the agent acted on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessedNotice {
    pub notice_id: String,
    pub grant_id: String,
    /// As the notice states it.
    pub revoked_at: String,
    /// When this agent first handled it.
    pub processed_at: DateTime<Utc>,
}

/// Why the notice log could not be read or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticeLogError(pub String);

impl fmt::Display for NoticeLogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the notice log failed: {}", self.0)
    }
}

impl std::error::Error for NoticeLogError {}

/// Where processed `noticeId`s are remembered, so a notice seen again (re-sent, or re-delivered after a restart) is
/// acknowledged and not handled again. L1 has [`MemNoticeLog`]; the CLI keeps an owner-only file.
///
/// A failing log never stops a notice: handling one twice is harmless (forgetting a grant is idempotent; only the
/// callback runs again), while not acknowledging one makes the VTA retry it for ever.
pub trait NoticeLog: Send + Sync {
    /// Whether `notice_id` was processed and is still remembered.
    fn seen(&self, notice_id: &str) -> Result<bool, NoticeLogError>;
    /// Remembers a processed notice.
    fn record(&self, notice: &ProcessedNotice) -> Result<(), NoticeLogError>;
    /// Forgets every notice processed before `before`.
    fn prune(&self, before: DateTime<Utc>) -> Result<(), NoticeLogError>;
    /// The notices remembered, oldest first.
    fn processed(&self) -> Result<Vec<ProcessedNotice>, NoticeLogError>;
}

/// A [`NoticeLog`] in memory. Shared through an `Arc`, it outlives an [`Agent`], which is how a test restarts one.
#[derive(Debug, Default)]
pub struct MemNoticeLog {
    notices: Mutex<Vec<ProcessedNotice>>,
}

impl MemNoticeLog {
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<ProcessedNotice>> {
        self.notices.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl NoticeLog for MemNoticeLog {
    fn seen(&self, notice_id: &str) -> Result<bool, NoticeLogError> {
        Ok(self.lock().iter().any(|n| n.notice_id == notice_id))
    }

    fn record(&self, notice: &ProcessedNotice) -> Result<(), NoticeLogError> {
        let mut all = self.lock();
        if !all.iter().any(|n| n.notice_id == notice.notice_id) {
            all.push(notice.clone());
        }
        Ok(())
    }

    fn prune(&self, before: DateTime<Utc>) -> Result<(), NoticeLogError> {
        self.lock().retain(|n| n.processed_at >= before);
        Ok(())
    }

    fn processed(&self) -> Result<Vec<ProcessedNotice>, NoticeLogError> {
        Ok(self.lock().clone())
    }
}

/// A consent notice, as reported to the `on_consent_granted` callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentGrantedNotice {
    pub task_type: String,
    pub payload_digest: String,
    pub received_at: DateTime<Utc>,
    pub thread_id: Option<String>,
    pub issued_at: Option<String>,
}

/// Called once per revocation notice, after its grant was forgotten.
pub type OnRevoked = Box<dyn Fn(&ProcessedNotice) + Send + Sync>;
/// Called once per consent digest. Advisory.
pub type OnConsentGranted = Box<dyn Fn(&ConsentGrantedNotice) + Send + Sync>;

/// What the agent did with a push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoticeHandled {
    /// A revocation notice, checked. `first` is whether it was handled now (else it was a repeat);
    /// `acknowledged` whether the acknowledgement was sent (the transport may be gone).
    Revoked {
        notice: ProcessedNotice,
        first: bool,
        acknowledged: bool,
    },
    /// A notice refused with a `trust-task-error` of `code` sent back on its thread. Nothing else changed.
    Refused { code: String },
    /// A consent notice. `first` is whether its digest was new (and so reported).
    ConsentGranted {
        notice: ConsentGrantedNotice,
        first: bool,
    },
}

/// Why a push was dropped, with nothing sent back and nothing changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoticeError {
    /// Not a push this agent handles.
    Unsupported { type_uri: String },
    /// Not addressed to this agent.
    NotForThisAgent { recipient: Option<String> },
    /// A consent notice naming an issuer other than the provider.
    NotFromTheProvider { issuer: Option<String> },
    /// No `issuedAt`, or one that is not RFC 3339.
    NoIssuedAt,
    /// Issued ahead of our clock by more than the skew.
    FromTheFuture,
    /// The payload is not of its type's shape, or the notice's thread is not its `noticeId`.
    Payload(String),
    /// Our answer could not be built or signed.
    Document(DocumentError),
}

impl fmt::Display for NoticeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let or_none = |s: &Option<String>| s.clone().unwrap_or_else(|| "(none)".to_string());
        match self {
            NoticeError::Unsupported { type_uri } => write!(f, "no handler for {type_uri}"),
            NoticeError::NotForThisAgent { recipient } => {
                write!(
                    f,
                    "a notice addressed to {}, not this agent",
                    or_none(recipient)
                )
            }
            NoticeError::NotFromTheProvider { issuer } => {
                write!(
                    f,
                    "a notice issued by {}, not the provider",
                    or_none(issuer)
                )
            }
            NoticeError::NoIssuedAt => write!(f, "the notice has no valid issuedAt"),
            NoticeError::FromTheFuture => write!(f, "the notice's issuedAt is in the future"),
            NoticeError::Payload(why) => write!(f, "the notice is malformed: {why}"),
            NoticeError::Document(e) => write!(f, "the answer to a notice failed: {e}"),
        }
    }
}

impl std::error::Error for NoticeError {}

/// The consent digests already reported, oldest first.
#[derive(Debug, Default)]
pub(crate) struct SeenConsents {
    digests: HashSet<String>,
    order: VecDeque<String>,
}

impl SeenConsents {
    /// Remembers `digest`; returns whether it was new.
    fn insert(&mut self, digest: &str) -> bool {
        if !self.digests.insert(digest.to_string()) {
            return false;
        }
        self.order.push_back(digest.to_string());
        while self.order.len() > MAX_SEEN_CONSENT_GRANTS {
            if let Some(old) = self.order.pop_front() {
                self.digests.remove(&old);
            }
        }
        true
    }
}

impl<T: HcpTransport> Agent<T> {
    /// Handles one push (as [`Agent::pump`] routes it). [`Agent::serve`] calls it for each.
    pub async fn on_push(&self, push: Received) -> Result<NoticeHandled, NoticeError> {
        let doc = &push.doc;
        if uris::is_response(&doc.type_uri) {
            return Err(NoticeError::Unsupported {
                type_uri: doc.type_uri.clone(),
            });
        }
        match uris::base(&doc.type_uri) {
            uris::GRANTS_REVOKED => self.on_revoked_notice(&push).await,
            uris::TASK_CONSENT_GRANTED => self.on_consent_notice(doc),
            _ => Err(NoticeError::Unsupported {
                type_uri: doc.type_uri.clone(),
            }),
        }
    }

    async fn on_revoked_notice(&self, push: &Received) -> Result<NoticeHandled, NoticeError> {
        let doc = &push.doc;
        log_push(push);
        if doc.recipient.as_deref() != Some(self.vid()) {
            return Err(NoticeError::NotForThisAgent {
                recipient: doc.recipient.clone(),
            });
        }
        let purpose = doc
            .proof
            .as_ref()
            .and_then(|p| p.get("proofPurpose"))
            .and_then(Value::as_str);
        if purpose != Some(PROOF_PURPOSE) {
            return self
                .refuse(
                    doc,
                    "proofInvalid",
                    "The proof is missing or is not an authentication proof.",
                )
                .await;
        }
        if doc.issuer.as_deref() != Some(self.provider()) {
            return self
                .refuse(doc, "permissionDenied", "The request is not authorized.")
                .await;
        }
        let verified = match serde_json::from_str::<Value>(&push.text) {
            Ok(value) => verify_value(&value, self.checker.resolver()).await.is_ok(),
            Err(_) => false,
        };
        if !verified {
            return self
                .refuse(doc, "proofInvalid", "The proof does not verify.")
                .await;
        }
        let now = self.clock.now();
        let issued_at = doc
            .issued_at
            .as_deref()
            .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
            .ok_or(NoticeError::NoIssuedAt)?;
        let skew =
            chrono::Duration::from_std(self.config.clock_skew).unwrap_or(chrono::Duration::MAX);
        if issued_at.with_timezone(&Utc) > now + skew {
            return Err(NoticeError::FromTheFuture);
        }
        let payload: GrantsRevoked = doc
            .payload_as(uris::GRANTS_REVOKED)
            .map_err(|e| NoticeError::Payload(e.to_string()))?;
        if doc.thread_id.as_deref() != Some(payload.notice_id.as_str()) {
            return Err(NoticeError::Payload(format!(
                "its threadId {} is not its noticeId {}",
                doc.thread_id.as_deref().unwrap_or("(none)"),
                payload.notice_id
            )));
        }

        let log = &self.notice_log;
        let retention =
            chrono::Duration::from_std(NOTICE_RETENTION).unwrap_or(chrono::Duration::MAX);
        if let Err(e) = log.prune(now - retention) {
            tracing::warn!(error = %e, "HCP: pruning the notice log");
        }
        let seen = log.seen(&payload.notice_id).unwrap_or_else(|e| {
            tracing::warn!(error = %e, "HCP: reading the notice log; handling the notice as new");
            false
        });
        let notice = ProcessedNotice {
            notice_id: payload.notice_id.clone(),
            grant_id: payload.grant_id.clone(),
            revoked_at: payload.revoked_at.clone(),
            processed_at: now,
        };
        if !seen {
            // Marked revoked and forgotten in one step: a grant answer racing this notice is refused or forgotten.
            // First, before the log records it: whoever reads the record (the events file's `revoked` line) finds
            // the revocation already observable ([`Agent::is_revoked`]).
            self.grant_was_revoked(&notice.grant_id);
            if let Err(e) = log.record(&notice) {
                tracing::warn!(error = %e, "HCP: recording a processed notice");
            }
        }
        // Acknowledge before telling the host: a host that stops on `on_revoked` must not cut the answer off.
        let acknowledged = self
            .answer(doc, uris::GRANTS_REVOKED_RESPONSE, json!({}), true)
            .await;
        if !seen && let Some(on_revoked) = &self.on_revoked {
            on_revoked(&notice);
        }
        let acknowledged = acknowledged?;
        Ok(NoticeHandled::Revoked {
            notice,
            first: !seen,
            acknowledged,
        })
    }

    fn on_consent_notice(&self, doc: &TrustTaskDoc) -> Result<NoticeHandled, NoticeError> {
        tracing::debug!(notice = %redact_tokens(&serde_json::to_value(doc).unwrap_or_default()), "HCP: consent notice");
        if doc.recipient.as_deref() != Some(self.vid()) {
            return Err(NoticeError::NotForThisAgent {
                recipient: doc.recipient.clone(),
            });
        }
        if doc.issuer.as_deref().is_some_and(|i| i != self.provider()) {
            return Err(NoticeError::NotFromTheProvider {
                issuer: doc.issuer.clone(),
            });
        }
        let payload: ConsentGranted = doc
            .payload_as(uris::TASK_CONSENT_GRANTED)
            .map_err(|e| NoticeError::Payload(e.to_string()))?;
        let notice = ConsentGrantedNotice {
            task_type: payload.task_type,
            payload_digest: payload.payload_digest,
            received_at: self.clock.now(),
            thread_id: doc.thread_id.clone(),
            issued_at: doc.issued_at.clone(),
        };
        let first = Self::lock(&self.seen_consents).insert(&notice.payload_digest);
        if first && let Some(on_consent) = &self.on_consent_granted {
            on_consent(&notice);
        }
        Ok(NoticeHandled::ConsentGranted { notice, first })
    }

    /// Answers `doc` with a `trust-task-error` of `code`.
    async fn refuse(
        &self,
        doc: &TrustTaskDoc,
        code: &str,
        message: &str,
    ) -> Result<NoticeHandled, NoticeError> {
        let payload = json!({
            "code": code,
            "message": message,
            "retryable": false,
            "inResponseTo": { "id": doc.id, "typeUri": uris::base(&doc.type_uri) },
        });
        // A pipeline code goes unsigned, as the receiving pipeline sends it; any other is signed.
        let sign = !PIPELINE_CODES.contains(&code);
        self.answer(doc, uris::TRUST_TASK_ERROR, payload, sign)
            .await?;
        Ok(NoticeHandled::Refused {
            code: code.to_string(),
        })
    }

    /// Sends a document of `type_uri` back on `doc`'s thread, to its issuer (the provider when it names none),
    /// expecting nothing back. Returns whether it was sent.
    async fn answer(
        &self,
        doc: &TrustTaskDoc,
        type_uri: &str,
        payload: Value,
        sign: bool,
    ) -> Result<bool, NoticeError> {
        let to = doc.issuer.as_deref().unwrap_or(self.provider());
        let thread = document::thread_of(doc);
        let unsigned = document::unsigned(
            type_uri,
            payload,
            self.vid(),
            to,
            Some(thread),
            self.clock.now(),
        )
        .map_err(NoticeError::Document)?;
        let text = if sign {
            document::sign(unsigned, &self.key)
                .await
                .map_err(NoticeError::Document)?
                .text
        } else {
            serde_json::to_string(&unsigned)
                .map_err(|e| NoticeError::Document(DocumentError::Malformed(e.to_string())))?
        };
        match self.transport.send(text.as_bytes()).await {
            Ok(()) => Ok(true),
            Err(gone) => {
                tracing::warn!(error = %gone, type_uri, "HCP: an answer to a notice was not sent");
                Ok(false)
            }
        }
    }
}

impl<T> Agent<T> {
    /// The revocation notices processed and still remembered, oldest first.
    pub fn processed_notices(&self) -> Vec<ProcessedNotice> {
        self.notice_log.processed().unwrap_or_default()
    }
}

fn log_push(push: &Received) {
    let value = serde_json::from_str::<Value>(&push.text).unwrap_or_default();
    tracing::debug!(notice = %redact_tokens(&value), "HCP: notice");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(h: i64) -> DateTime<Utc> {
        DateTime::<Utc>::UNIX_EPOCH + chrono::Duration::hours(h)
    }

    fn notice(id: &str, h: i64) -> ProcessedNotice {
        ProcessedNotice {
            notice_id: id.to_string(),
            grant_id: format!("grant-{id}"),
            revoked_at: "2026-11-30T12:00:00Z".to_string(),
            processed_at: at(h),
        }
    }

    #[test]
    fn the_memory_log_records_each_notice_once_and_prunes_by_processing_time() {
        let log = MemNoticeLog::default();
        log.record(&notice("a", 0)).unwrap();
        log.record(&notice("a", 5)).unwrap();
        log.record(&notice("b", 10)).unwrap();
        assert!(log.seen("a").unwrap() && log.seen("b").unwrap() && !log.seen("c").unwrap());
        assert_eq!(
            log.processed().unwrap(),
            vec![notice("a", 0), notice("b", 10)]
        );
        log.prune(at(1)).unwrap();
        assert!(!log.seen("a").unwrap());
        assert_eq!(log.processed().unwrap(), vec![notice("b", 10)]);
    }

    #[test]
    fn consent_digests_are_remembered_up_to_the_cap_oldest_first() {
        let mut seen = SeenConsents::default();
        assert!(seen.insert("d0"));
        assert!(!seen.insert("d0"));
        for i in 1..=MAX_SEEN_CONSENT_GRANTS {
            assert!(seen.insert(&format!("d{i}")));
        }
        assert!(seen.insert("d0"), "the oldest was forgotten");
        assert!(!seen.insert(&format!("d{MAX_SEEN_CONSENT_GRANTS}")));
    }
}
