//! The agent's own grant, HCP V1: reading it (hcp/grants/read-own 0.1, HCP 5.2.6) and giving it up
//! (hcp/grants/relinquish 0.1, HCP 5.2.7). Both present the grant's newest token, as a query does
//! ([`super::query`]), and both start their own thread.
//!
//! **No VTI build serves these yet.** The shapes are the Trust Tasks registry's bundles, vendored under
//! `tests/fixtures/hcp/bundles/` (SOURCE.json names the commit); the fake VTA answers them in those shapes, and
//! `tests/hcp_v1_shapes.rs` is where a difference from VTI's V1 will show once it ships.
//!
//! - **Read.** The answer is the grant in its current state and the directives that apply to it. The held record is
//!   replaced by it (tokens and copies kept), so a narrowed grant or a new directive is seen without a new query. A
//!   grant the answer says is no longer `active` is forgotten at once (the provider should refuse such a read with
//!   `hcp:invalidToken`; the agent does not rely on it).
//! - **Relinquish.** On the provider's empty answer the agent marks the grant revoked and forgets it in one step
//!   ([`super::wallet::Wallet::revoke`]): its tokens and copies are dropped, and a grant answer arriving later on its
//!   thread is refused. No revocation notice follows (HCP 5.2.7). The token is kept until that answer comes, so a
//!   relinquishment whose answer was lost can be sent again; the provider answers the second, a new document,
//!   `hcp:invalidToken`, which the agent takes as already ended.
//! - **`hcp:invalidToken`**, to either, forgets the grant at once, as for a query (hcp/grants/revoked
//!   "Independence"). Any other refusal leaves the grant as it was.
//! - A token is never presented at or after its `tokenExpiresAt`; with none left, nothing is sent and the outcome
//!   is `TokenExpired`, as for a query: resubmit on the thread for a fresh token, then try again.

use super::agent::{Agent, AgentError};
use super::query::INVALID_TOKEN;
use super::transport::HcpTransport;
use super::uris;
use super::wallet::TokenFor;
use super::wire::{
    Directive, Grant, GrantsReadOwn, GrantsReadOwnResponse, GrantsRelinquish,
    GrantsRelinquishResponse, TrustTaskError, WireError,
};

/// The only grant status under which the agent keeps using a grant.
pub const ACTIVE: &str = "active";

/// The framework code a provider answers a relinquishment with when it cannot take it now: try again later.
pub const UNAVAILABLE: &str = "unavailable";

/// How reading the agent's own grant ended. A refusal is an outcome, not an error.
#[derive(Debug, Clone, PartialEq)]
pub enum ReadOwnOutcome {
    /// The grant as the provider holds it now, and the directives that apply to it; the held record now matches.
    Grant {
        grant: Box<Grant>,
        /// For the host to apply in code, never to place in a model's context (HCP 6.4, 10.5).
        directives: Vec<Directive>,
    },
    /// The provider says the grant is no longer active (`status`); the agent has forgotten it.
    Ended { grant_id: String, status: String },
    Refused {
        grant_id: String,
        code: String,
        message: String,
        /// Whether the refusal made the agent forget the grant (on [`INVALID_TOKEN`]).
        grant_forgotten: bool,
    },
    /// Every token under the live grant has expired, so nothing was sent (see [`super::query::QueryOutcome`]).
    TokenExpired { grant_id: String, thread_id: String },
    /// The agent holds no usable grant of that id, so nothing was sent; or it was forgotten while the read was in
    /// flight, and the answer was dropped.
    NoGrant { grant_id: String },
}

/// How giving up the agent's own grant ended.
#[derive(Debug, Clone, PartialEq)]
pub enum RelinquishOutcome {
    /// The provider ended the grant; the agent has forgotten it, and refuses any later answer granting it.
    Relinquished { grant_id: String },
    /// The provider answered [`INVALID_TOKEN`]: the grant had already ended (revoked, expired, or relinquished by
    /// an earlier document whose answer was lost). The agent has forgotten it.
    AlreadyEnded { grant_id: String },
    /// The provider answered `unavailable` (it throttles relinquishments, VTI hcp.md): nothing ended, the grant is
    /// kept, and relinquishing again later is the way on. Not a final refusal.
    Unavailable {
        grant_id: String,
        message: String,
        /// When to try again, an instant, if the provider said.
        retry_after: Option<String>,
    },
    /// Any other refusal. The grant is kept.
    Refused {
        grant_id: String,
        code: String,
        message: String,
    },
    /// Every token under the live grant has expired, so nothing was sent.
    TokenExpired { grant_id: String, thread_id: String },
    /// The agent holds no usable grant of that id, so nothing was sent.
    NoGrant { grant_id: String },
}

/// The token to present, or the outcome that says why none can be.
enum Presented {
    Token(String),
    Expired(String),
    None,
}

impl<T: HcpTransport> Agent<T> {
    fn present(&self, grant_id: &str) -> Presented {
        self.purge_expired();
        match Self::lock(&self.wallet).token_for(grant_id, self.clock.now()) {
            TokenFor::Token(token) => Presented::Token(token),
            TokenFor::Expired { thread_id } => Presented::Expired(thread_id),
            TokenFor::None => Presented::None,
        }
    }

    /// Reads the grant `grant_id` as the provider holds it now (hcp/grants/read-own). See the module docs.
    pub async fn read_own_grant(&self, grant_id: &str) -> Result<ReadOwnOutcome, AgentError> {
        let access_token = match self.present(grant_id) {
            Presented::Token(token) => token,
            Presented::Expired(thread_id) => {
                return Ok(ReadOwnOutcome::TokenExpired {
                    grant_id: grant_id.to_string(),
                    thread_id,
                });
            }
            Presented::None => {
                return Ok(ReadOwnOutcome::NoGrant {
                    grant_id: grant_id.to_string(),
                });
            }
        };
        let payload = serde_json::to_value(GrantsReadOwn { access_token })
            .map_err(|e| AgentError::Protocol(format!("the grant read: {e}")))?;
        let reply = self.exchange(uris::GRANTS_READ_OWN, payload, None).await?;
        let malformed = |e: WireError| AgentError::Protocol(e.to_string());
        match reply.doc.type_uri.as_str() {
            uris::GRANTS_READ_OWN_RESPONSE => {
                let r: GrantsReadOwnResponse = reply
                    .doc
                    .payload_as(uris::GRANTS_READ_OWN_RESPONSE)
                    .map_err(malformed)?;
                if r.grant.grant_id != grant_id {
                    return Err(AgentError::Protocol(format!(
                        "the grant read for {grant_id} answered {}",
                        r.grant.grant_id
                    )));
                }
                if r.grant.status != ACTIVE {
                    self.forget_grant(grant_id);
                    return Ok(ReadOwnOutcome::Ended {
                        grant_id: grant_id.to_string(),
                        status: r.grant.status,
                    });
                }
                let refreshed =
                    Self::lock(&self.wallet).refresh(r.grant.clone(), r.directives.clone());
                // Forgotten (a revocation notice) while the read was in flight: its answer is not used.
                if !refreshed {
                    return Ok(ReadOwnOutcome::NoGrant {
                        grant_id: grant_id.to_string(),
                    });
                }
                Ok(ReadOwnOutcome::Grant {
                    grant: Box::new(r.grant),
                    directives: r.directives,
                })
            }
            uris::TRUST_TASK_ERROR => {
                let e: TrustTaskError = reply
                    .doc
                    .payload_as(uris::TRUST_TASK_ERROR)
                    .map_err(malformed)?;
                let grant_forgotten = e.code == INVALID_TOKEN && self.forget_grant(grant_id);
                Ok(ReadOwnOutcome::Refused {
                    grant_id: grant_id.to_string(),
                    code: e.code,
                    message: e.message.unwrap_or_default(),
                    grant_forgotten,
                })
            }
            other => Err(AgentError::Protocol(format!(
                "{other} does not answer a grant read"
            ))),
        }
    }

    /// Gives up the grant `grant_id` (hcp/grants/relinquish). See the module docs.
    pub async fn relinquish(&self, grant_id: &str) -> Result<RelinquishOutcome, AgentError> {
        let access_token = match self.present(grant_id) {
            Presented::Token(token) => token,
            Presented::Expired(thread_id) => {
                return Ok(RelinquishOutcome::TokenExpired {
                    grant_id: grant_id.to_string(),
                    thread_id,
                });
            }
            Presented::None => {
                return Ok(RelinquishOutcome::NoGrant {
                    grant_id: grant_id.to_string(),
                });
            }
        };
        let payload = serde_json::to_value(GrantsRelinquish {
            grant_id: grant_id.to_string(),
            access_token,
        })
        .map_err(|e| AgentError::Protocol(format!("the relinquishment: {e}")))?;
        let reply = self
            .exchange(uris::GRANTS_RELINQUISH, payload, None)
            .await?;
        let malformed = |e: WireError| AgentError::Protocol(e.to_string());
        match reply.doc.type_uri.as_str() {
            uris::GRANTS_RELINQUISH_RESPONSE => {
                let _: GrantsRelinquishResponse = reply
                    .doc
                    .payload_as(uris::GRANTS_RELINQUISH_RESPONSE)
                    .map_err(malformed)?;
                Self::lock(&self.wallet).revoke(grant_id, self.clock.now());
                Ok(RelinquishOutcome::Relinquished {
                    grant_id: grant_id.to_string(),
                })
            }
            uris::TRUST_TASK_ERROR => {
                let e: TrustTaskError = reply
                    .doc
                    .payload_as(uris::TRUST_TASK_ERROR)
                    .map_err(malformed)?;
                if e.code == INVALID_TOKEN {
                    self.forget_grant(grant_id);
                    return Ok(RelinquishOutcome::AlreadyEnded {
                        grant_id: grant_id.to_string(),
                    });
                }
                if e.code == UNAVAILABLE {
                    return Ok(RelinquishOutcome::Unavailable {
                        grant_id: grant_id.to_string(),
                        message: e.message.unwrap_or_default(),
                        retry_after: e.retry_after,
                    });
                }
                Ok(RelinquishOutcome::Refused {
                    grant_id: grant_id.to_string(),
                    code: e.code,
                    message: e.message.unwrap_or_default(),
                })
            }
            other => Err(AgentError::Protocol(format!(
                "{other} does not answer a relinquishment"
            ))),
        }
    }
}
