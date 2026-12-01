//! Querying the person's context under a grant (hcp/entries/query 0.1). A port of the TS client's `query`.
//!
//! The agent presents the grant's newest token, which it reads from its wallet and nothing else ever sees. As
//! VTI's A9 transcript shows its demo agent doing (§5), the query is the plain `hcp/entries/query/0.1` type and
//! starts its own thread: it carries no `threadId`, and the answer threads on its `id`.
//!
//! Entries come back in the provider's order, never filtered, reordered or padded here. Each copy's `useUntil` is
//! capped at the lesser of the response + [`MAX_USE_SECONDS`] and the grant's end ([`super::wallet::ends_at`]), the response time being
//! the earlier of the provider's `respondedAt` and the agent's clock. On `hcp:invalidToken` the agent forgets the
//! grant at once (hcp/grants/revoked "Independence"). An answer that arrives after the grant was forgotten (a
//! revocation notice came in while the query was in flight) is dropped: [`QueryOutcome::NoGrant`] (HCP 6.2.2).
//!
//! A token is never presented at or after its `tokenExpiresAt`. When every token under a live grant has expired,
//! nothing is sent and the outcome is [`QueryOutcome::TokenExpired`]: the host resubmits the grant request on its
//! thread ([`Agent::resubmit`]) for a fresh token, and queries again. The grant is kept.
//!
//! Each query first runs [`Agent::purge_expired`].

use chrono::{DateTime, Utc};
use serde_json::Value;

use super::agent::{Agent, AgentError};
use super::document::timestamp;
use super::transport::HcpTransport;
use super::uris;
use super::wallet::{Copy, TokenFor};
use super::wire::{Directive, EntriesQuery, EntriesQueryResponse, QueryEntry, TrustTaskError};

/// The longest a disclosed copy may be used, from the answer that disclosed it (V0 `maxUseSeconds`).
pub const MAX_USE_SECONDS: i64 = 3600;

/// The refusal code on which the agent forgets the grant at once.
pub const INVALID_TOKEN: &str = "hcp:invalidToken";

/// What to ask. The token is not here: the agent adds it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QueryInput {
    pub query: String,
    /// The purpose's URI; it must be one of the grant's.
    pub purpose: String,
    pub categories: Option<Vec<String>>,
    /// At least 1; the provider answers at most the lesser of this (default 5) and 20.
    pub max_entries: Option<u32>,
}

/// One disclosed entry as the agent returns it: no token, the provider's order kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisclosedEntry {
    pub reference: String,
    /// The entry's text, when its content carries a string `value`.
    pub text: Option<String>,
    pub categories: Vec<String>,
    /// The provider's `useUntil`, capped (see the module docs).
    pub use_until: String,
}

/// The entries a query disclosed.
#[derive(Debug, Clone, PartialEq)]
pub struct QueryEntries {
    pub grant_id: String,
    pub purpose: String,
    pub retrieval_id: String,
    /// In the provider's order; never filtered, reordered or padded by the agent.
    pub entries: Vec<DisclosedEntry>,
    pub categories_searched: Vec<String>,
    pub minimization: Value,
    /// For the host to apply in code, never to place in a model's context (HCP 6.4, 10.5).
    pub directives: Vec<Directive>,
}

/// How a query ended. A refusal is an outcome, not an error.
#[derive(Debug, Clone, PartialEq)]
pub enum QueryOutcome {
    Entries(QueryEntries),
    Refused {
        grant_id: String,
        code: String,
        message: String,
        /// Whether the refusal made the agent forget the grant (on [`INVALID_TOKEN`]).
        grant_forgotten: bool,
    },
    /// The grant is live but every token under it has expired, so nothing was sent: resubmit on `thread_id`
    /// ([`Agent::resubmit`]) for a fresh token, then query again.
    TokenExpired {
        grant_id: String,
        thread_id: String,
    },
    /// The agent holds no usable grant of that id (never had it, forgot it, or it has ended), so nothing was
    /// sent; or the grant was forgotten while the query was in flight, so its answer was dropped.
    NoGrant {
        grant_id: String,
    },
}

fn parse(t: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(t)
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

impl<T: HcpTransport> Agent<T> {
    /// Queries the person's context under `grant_id`. See the module docs.
    pub async fn query(
        &self,
        grant_id: &str,
        input: &QueryInput,
    ) -> Result<QueryOutcome, AgentError> {
        let no_grant = || QueryOutcome::NoGrant {
            grant_id: grant_id.to_string(),
        };
        self.purge_expired();
        let access_token = match Self::lock(&self.wallet).token_for(grant_id, self.clock.now()) {
            TokenFor::Token(token) => token,
            TokenFor::Expired { thread_id } => {
                return Ok(QueryOutcome::TokenExpired {
                    grant_id: grant_id.to_string(),
                    thread_id,
                });
            }
            TokenFor::None => return Ok(no_grant()),
        };
        let payload = EntriesQuery {
            query: input.query.clone(),
            purpose: input.purpose.clone(),
            access_token,
            categories: input.categories.clone(),
            max_entries: input.max_entries,
            purpose_description: None,
        };
        let payload = serde_json::to_value(payload)
            .map_err(|e| AgentError::Protocol(format!("the query: {e}")))?;
        let reply = self.exchange(uris::ENTRIES_QUERY, payload, None).await?;
        let malformed = |e: super::wire::WireError| AgentError::Protocol(e.to_string());
        match reply.doc.type_uri.as_str() {
            uris::ENTRIES_QUERY_RESPONSE => {
                let r: EntriesQueryResponse = reply
                    .doc
                    .payload_as(uris::ENTRIES_QUERY_RESPONSE)
                    .map_err(malformed)?;
                Ok(self.disclosed(grant_id, input, r).unwrap_or_else(no_grant))
            }
            uris::TRUST_TASK_ERROR => {
                let e: TrustTaskError = reply
                    .doc
                    .payload_as(uris::TRUST_TASK_ERROR)
                    .map_err(malformed)?;
                let grant_forgotten = e.code == INVALID_TOKEN && self.forget_grant(grant_id);
                Ok(QueryOutcome::Refused {
                    grant_id: grant_id.to_string(),
                    code: e.code,
                    message: e.message.unwrap_or_default(),
                    grant_forgotten,
                })
            }
            other => Err(AgentError::Protocol(format!(
                "{other} does not answer a query"
            ))),
        }
    }

    /// The entries of an answer, capped and kept as copies; None when the grant is no longer held.
    fn disclosed(
        &self,
        grant_id: &str,
        input: &QueryInput,
        r: EntriesQueryResponse,
    ) -> Option<QueryOutcome> {
        let mut wallet = Self::lock(&self.wallet);
        // Revoked (or forgotten) while the query was in flight: nothing disclosed under it may be used.
        let grant = wallet.view(grant_id)?.grant;
        let now = self.clock.now();
        let base = parse(&r.responded_at).map_or(now, |t| t.min(now));
        let mut cap = base + chrono::Duration::seconds(MAX_USE_SECONDS);
        if let Some(expires_at) = super::wallet::ends_at(&grant) {
            cap = cap.min(expires_at);
        }
        let entries: Vec<DisclosedEntry> = r
            .entries
            .iter()
            .map(|e| {
                let (reference, content, categories, use_until) = match e {
                    QueryEntry::Disclosure(d) => (
                        &d.reference,
                        &d.content,
                        &d.classification.categories,
                        parse(&d.use_until),
                    ),
                    QueryEntry::Entry(e) => (&e.id, &e.content, &e.classification.categories, None),
                };
                DisclosedEntry {
                    reference: reference.clone(),
                    text: content
                        .value
                        .as_ref()
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    categories: categories.clone(),
                    use_until: timestamp(use_until.map_or(cap, |u| u.min(cap))),
                }
            })
            .collect();
        let directives = r.directives.unwrap_or_default();
        let copies = entries
            .iter()
            .map(|e| Copy {
                reference: e.reference.clone(),
                text: e.text.clone(),
                categories: e.categories.clone(),
                use_until: e.use_until.clone(),
                purpose: input.purpose.clone(),
                retrieval_id: r.retrieval_id.clone(),
            })
            .collect();
        wallet.add_copies(grant_id, copies, directives.clone());
        Some(QueryOutcome::Entries(QueryEntries {
            grant_id: grant_id.to_string(),
            purpose: input.purpose.clone(),
            retrieval_id: r.retrieval_id,
            entries,
            categories_searched: r.categories_searched,
            minimization: r.minimization,
            directives,
        }))
    }
}
