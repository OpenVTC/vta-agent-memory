//! A transport that holds back the agent's acknowledgements of revocation notices until the test lets them go: the
//! window between a notice being handled and its acknowledgement being sent (live, a send during a rebuild of the
//! socket can take about two minutes). Everything else passes straight through.

#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use vta_agent_memory::hcp::transport::{HcpTransport, MemTransport, RequestError, TransportError};
use vta_agent_memory::hcp::uris;

/// Held acknowledgements, and whether they may go.
#[derive(Debug)]
pub struct Gate {
    /// How many acknowledgements are waiting at the gate (or went through it).
    held: watch::Sender<u32>,
    open: watch::Sender<bool>,
}

impl Gate {
    /// Waits (at most `limit`) until an acknowledgement is held. Panics if none is.
    pub async fn wait_held(&self, limit: Duration) {
        let mut held = self.held.subscribe();
        tokio::time::timeout(limit, held.wait_for(|n| *n > 0))
            .await
            .expect("an acknowledgement reached the gate")
            .expect("the gate is alive");
    }

    /// Lets every held acknowledgement, and every later one, go.
    pub fn release(&self) {
        self.open.send_replace(true);
    }
}

pub struct GatedAcks {
    inner: MemTransport,
    gate: Arc<Gate>,
}

impl GatedAcks {
    pub fn new(inner: MemTransport) -> Self {
        Self {
            inner,
            gate: Arc::new(Gate {
                held: watch::Sender::new(0),
                open: watch::Sender::new(false),
            }),
        }
    }

    pub fn gate(&self) -> Arc<Gate> {
        self.gate.clone()
    }
}

fn is_revocation_ack(doc: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(doc)
        .ok()
        .and_then(|v| v["type"].as_str().map(str::to_string))
        .is_some_and(|t| t == uris::GRANTS_REVOKED_RESPONSE)
}

impl HcpTransport for GatedAcks {
    async fn send(&self, doc: &[u8]) -> Result<(), TransportError> {
        if is_revocation_ack(doc) {
            self.gate.held.send_modify(|n| *n += 1);
            let mut open = self.gate.open.subscribe();
            let _ = open.wait_for(|o| *o).await;
        }
        self.inner.send(doc).await
    }

    async fn request(&self, doc: &[u8], timeout: Duration) -> Result<String, RequestError> {
        self.inner.request(doc, timeout).await
    }

    async fn next(&self, timeout: Duration) -> Result<Option<String>, TransportError> {
        self.inner.next(timeout).await
    }
}
