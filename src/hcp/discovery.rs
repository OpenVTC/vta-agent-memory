//! Asking the VTA which `hcp/*` tasks it serves (trust-task-discovery 0.4), before sending one.
//!
//! VTI main admits discovery for an agent with no ACL entry and answers it with the `hcp/*` tasks (VTI #2962). So
//! the agent asks once, keeps the list for its life, and refuses locally ([`AgentError::NotServed`]) a task the VTA
//! does not list: a VTA built without `hcp`, or one older than the task. Without the check the request would wait
//! the whole reply timeout for an answer that never comes.
//!
//! The check only ever refuses on a list the VTA gave. A VTA that cannot answer discovery (an older one answers
//! `permissionDenied`), or whose answer cannot be read, does not block the request: it is sent as before, and the
//! next request asks again. A transport that is gone, a timeout or a reply that fails its checks is still an error.

use std::collections::HashSet;

use serde::Deserialize;
use serde_json::json;

use super::agent::{Agent, AgentError};
use super::transport::HcpTransport;
use super::uris;

/// The tasks asked about: everything under `hcp/`.
const PATTERN: &str = "hcp/*";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DiscoveryResponse {
    supported_types: Vec<Supported>,
}

/// An entry of `supportedTypes`: a bare Type URI, or an object with a `type`.
#[derive(Deserialize)]
#[serde(untagged)]
enum Supported {
    Uri(String),
    Expanded {
        #[serde(rename = "type")]
        type_uri: String,
    },
}

/// Whether `type_uri` is a task the discovery gate covers.
pub(crate) fn is_hcp_task(type_uri: &str) -> bool {
    uris::base(type_uri).starts_with("https://trusttasks.org/spec/hcp/")
}

impl<T: HcpTransport> Agent<T> {
    /// Turns the discovery check off, for a host that knows its VTA serves what it sends.
    pub fn without_discovery_gate(mut self) -> Self {
        self.discovery_gate = false;
        self
    }

    /// Whether `type_uri` may be sent: it is no HCP task, the gate is off, discovery could not say, or the VTA lists
    /// it. A VTA that answers and does not list it is [`AgentError::NotServed`].
    pub(crate) async fn require_served(&self, type_uri: &str) -> Result<(), AgentError> {
        if !self.discovery_gate || !is_hcp_task(type_uri) {
            return Ok(());
        }
        let wanted = uris::base(type_uri);
        let known = self
            .served
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let served = match known {
            Some(served) => served,
            None => match self.discover().await? {
                Some(served) => {
                    *self.served.lock().unwrap_or_else(|p| p.into_inner()) = Some(served.clone());
                    served
                }
                None => return Ok(()),
            },
        };
        if served.contains(wanted) {
            Ok(())
        } else {
            Err(AgentError::NotServed {
                type_uri: wanted.to_string(),
            })
        }
    }

    /// Asks discovery 0.4 for the `hcp/*` tasks. `None` when the VTA answered but not with a list.
    async fn discover(&self) -> Result<Option<HashSet<String>>, AgentError> {
        let payload = json!({ "patterns": [PATTERN] });
        let reply = self
            .exchange_ungated(uris::TRUST_TASK_DISCOVERY, payload, None)
            .await?;
        if reply.doc.type_uri != uris::TRUST_TASK_DISCOVERY_RESPONSE {
            tracing::info!(
                type_uri = %reply.doc.type_uri,
                "HCP: discovery was not answered with a list; the request is sent without the check"
            );
            return Ok(None);
        }
        Ok(
            match serde_json::from_value::<DiscoveryResponse>(reply.doc.payload) {
                Ok(r) => Some(
                    r.supported_types
                        .into_iter()
                        .map(|s| match s {
                            Supported::Uri(u) | Supported::Expanded { type_uri: u } => {
                                uris::base(&u).to_string()
                            }
                        })
                        .collect(),
                ),
                Err(e) => {
                    tracing::info!(
                        error = %e,
                        "HCP: the discovery answer cannot be read; the request is sent without the check"
                    );
                    None
                }
            },
        )
    }
}
