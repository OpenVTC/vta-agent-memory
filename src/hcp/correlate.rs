//! What arrives, and what an exchange can fail with.
//!
//! **Reply matching is the SDK's** (vta-sdk 0.98, VTI #2906): [`HcpTransport::request`] sends a request and returns
//! the first document on its thread (its `threadId`, else its `id`). TSP carries no thread of its own and the
//! mediator's inbox is durable (on connect it flushes every document a previous run never collected), so "the first
//! document that arrives is the reply" would be wrong; the SDK matches on the thread, and this crate keeps no thread
//! registry of its own. What is left here:
//!
//! - [`Received`]: a document as it arrived, text and envelope.
//! - [`ExchangeError`]: why a request got no reply.
//! - [`is_push`]: a push (`hcp/grants/revoked`, `task-consent/granted`, any version) is never a reply.
//! - [`pump`]: reads what no request took ([`HcpTransport::next`]): each push goes to the push handler; anything
//!   else (a stale reply flushed on connect, a late one whose request gave up, one with no thread) is dropped, with a
//!   log line. The transport failing means it is gone: [`pump`] returns, and a new agent (with a new transport) asks
//!   again. (L1 keeps no state across agents: a grant request's thread and payload live in the agent.)
//! - [`exchange`]: one request and its reply, **unchecked**.
//!
//! Nothing here checks a document's proof, sender, freshness or schema; the caller checks a reply before using it.

use std::fmt;
use std::time::Duration;

use super::document::Signed;
use super::transport::{HcpTransport, RequestError, TransportError};
use super::uris;
use super::wire::TrustTaskDoc;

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

impl Received {
    /// Parses a document that arrived.
    pub fn parse(text: String) -> Result<Self, String> {
        let doc = TrustTaskDoc::from_json(&text).map_err(|e| e.to_string())?;
        Ok(Received { doc, text })
    }
}

/// Why an exchange produced no reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExchangeError {
    /// The transport is gone.
    Gone(String),
    /// No reply arrived in time. The request is not waited on any more, so a reply arriving later is dropped.
    Timeout,
    /// A request already waits on this thread; one at a time.
    Busy { thread: String },
    /// The request failed and the transport is not known to be gone (the send was refused, say).
    Failed(String),
}

impl fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExchangeError::Gone(why) => write!(f, "the HCP transport is gone: {why}"),
            ExchangeError::Timeout => write!(f, "no reply from the VTA in time"),
            ExchangeError::Busy { thread } => {
                write!(f, "a request already waits on thread {thread}")
            }
            ExchangeError::Failed(why) => write!(f, "the request could not be sent: {why}"),
        }
    }
}

impl std::error::Error for ExchangeError {}

impl From<TransportError> for ExchangeError {
    fn from(e: TransportError) -> Self {
        ExchangeError::Gone(e.message().to_string())
    }
}

impl From<RequestError> for ExchangeError {
    fn from(e: RequestError) -> Self {
        match e {
            RequestError::Timeout => ExchangeError::Timeout,
            RequestError::Gone(gone) => gone.into(),
            RequestError::Failed(why) => ExchangeError::Failed(why),
        }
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

/// What [`route`] did with a document no request took.
#[derive(Debug, Clone, PartialEq)]
pub enum Routed {
    /// A push, for the push handler.
    Push(Box<Received>),
    /// Not a push: a stale or late reply, or not a Trust Task. Dropped and logged.
    Dropped(Dropped),
}

/// Why a document was dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dropped {
    /// Not a Trust Task document.
    Malformed(String),
    /// Not a push, and no request took it: a stale reply flushed on connect, a late one, or one with no thread.
    Unmatched {
        type_uri: String,
        thread_id: Option<String>,
    },
}

/// Routes one document no request took ([`HcpTransport::next`]): a push to the push handler, the rest dropped.
pub fn route(text: String) -> Routed {
    let received = match Received::parse(text) {
        Ok(received) => received,
        Err(e) => {
            tracing::info!(error = %e, "HCP: dropped a document that is not a Trust Task");
            return Routed::Dropped(Dropped::Malformed(e));
        }
    };
    if is_push(&received.doc.type_uri) {
        return Routed::Push(Box::new(received));
    }
    let thread_id = received.doc.thread_id;
    tracing::info!(
        type_uri = %received.doc.type_uri,
        thread_id = thread_id.as_deref().unwrap_or("<none>"),
        "HCP: dropped a document no request took (a stale reply flushed on connect, or a late one)"
    );
    Routed::Dropped(Dropped::Unmatched {
        type_uri: received.doc.type_uri,
        thread_id,
    })
}

/// Sends a signed request and waits at most about `timeout` for its reply (the first document on its thread, as
/// [`HcpTransport::request`] matches it), **unchecked**. An agent checks the reply ([`super::agent`]).
pub async fn exchange<T: HcpTransport + ?Sized>(
    transport: &T,
    request: &Signed,
    timeout: Duration,
) -> Result<Received, ExchangeError> {
    let text = transport.request(request.text.as_bytes(), timeout).await?;
    Received::parse(text)
        .map_err(|e| ExchangeError::Failed(format!("the reply is not a Trust Task: {e}")))
}

/// Reads what no request took until the transport is gone: pushes to `on_push`, the rest dropped ([`route`]).
/// `idle` is how long each read waits before polling again.
///
/// Returns only when the transport fails, with that failure: the transport is gone. A request in flight then fails
/// on its own (the transport it reads is gone).
pub async fn pump<T, F>(transport: &T, idle: Duration, mut on_push: F) -> TransportError
where
    T: HcpTransport + ?Sized,
    F: FnMut(Received) + Send,
{
    loop {
        match transport.next(idle).await {
            Ok(None) => {}
            Ok(Some(text)) => {
                if let Routed::Push(received) = route(text) {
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
    use std::sync::Arc;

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

    /// Signs nothing: matching does not look at proofs.
    fn signed(d: TrustTaskDoc) -> Signed {
        Signed {
            text: text(&d),
            doc: d,
        }
    }

    #[test]
    fn what_no_request_took_is_a_push_or_dropped() {
        // A reply a previous run never collected, flushed on connect.
        let stale = doc(
            "urn:uuid:old-reply",
            uris::ENTRIES_QUERY_RESPONSE,
            Some("urn:uuid:a-previous-run"),
        );
        assert_eq!(
            route(text(&stale)),
            Routed::Dropped(Dropped::Unmatched {
                type_uri: uris::ENTRIES_QUERY_RESPONSE.into(),
                thread_id: Some("urn:uuid:a-previous-run".into()),
            })
        );
        let unthreaded = doc("urn:uuid:x", uris::TRUST_TASK_ERROR, None);
        assert!(matches!(
            route(text(&unthreaded)),
            Routed::Dropped(Dropped::Unmatched { .. })
        ));
        assert!(matches!(
            route("not json".into()),
            Routed::Dropped(Dropped::Malformed(_))
        ));
        let notice = doc("urn:uuid:p", uris::GRANTS_REVOKED, Some("urn:uuid:n-1"));
        assert!(matches!(route(text(&notice)), Routed::Push(r) if r.doc == notice));
        let consent = doc("urn:uuid:g", uris::TASK_CONSENT_GRANTED, Some("urn:uuid:x"));
        assert!(matches!(route(text(&consent)), Routed::Push(_)));
        // An acknowledgement of a notice is an answer, never a push.
        assert!(!is_push(uris::GRANTS_REVOKED_RESPONSE));
        assert!(!is_push(uris::GRANTS_REQUEST_RESPONSE));
    }

    #[tokio::test]
    async fn a_transport_error_surfaces_as_gone() {
        let (agent, vta) = MemTransport::pair();
        vta.close();
        let request = signed(doc("urn:uuid:a", uris::ENTRIES_QUERY, None));
        assert!(matches!(
            exchange(&agent, &request, LONG).await,
            Err(ExchangeError::Gone(_))
        ));
        let gone = pump(&agent, SHORT, |_| {}).await;
        assert!(!gone.message().is_empty());
    }

    #[tokio::test]
    async fn the_pump_hands_over_pushes_and_drops_stale_replies_while_a_request_gets_its_own() {
        let (agent, vta) = MemTransport::pair();
        let agent = Arc::new(agent);
        let (push_tx, mut push_rx) = tokio::sync::mpsc::unbounded_channel();
        let (seen_tx, mut seen_rx) = tokio::sync::mpsc::unbounded_channel();
        let pumping = {
            let agent = agent.clone();
            tokio::spawn(async move {
                pump(agent.as_ref(), SHORT, move |r| {
                    let _ = push_tx.send(r);
                })
                .await
            })
        };
        // The VTA: flushes a stale reply, pushes a notice, then answers the request on its thread.
        let vta_side = tokio::spawn(async move {
            let request = vta.next(LONG).await.unwrap().unwrap();
            let request = TrustTaskDoc::from_json(&request).unwrap();
            let _ = seen_tx.send(());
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
                    Some(crate::hcp::document::thread_of(&request)),
                ),
            ] {
                vta.send(text(&d).as_bytes()).await.unwrap();
            }
            vta
        });
        // Golden §1: the request is id-1 on thread id-2, and the next step answers on id-2.
        let request = signed(doc("urn:uuid:a", uris::GRANTS_REQUEST, Some("urn:uuid:t")));
        let reply = exchange(agent.as_ref(), &request, LONG).await.unwrap();
        assert_eq!(reply.doc.id, "urn:uuid:reply");
        seen_rx.recv().await.unwrap();
        let push = push_rx.recv().await.unwrap();
        assert_eq!(push.doc.type_uri, uris::GRANTS_REVOKED);
        // The VTA going away ends the pump with the transport's error.
        drop(vta_side.await.unwrap());
        let gone = tokio::time::timeout(LONG, pumping).await.unwrap().unwrap();
        assert!(gone.to_string().contains("gone"));
    }

    #[test]
    fn a_push_of_another_version_is_still_a_push_never_a_reply() {
        for type_uri in [
            "https://trusttasks.org/spec/hcp/grants/revoked/0.2",
            "https://trusttasks.org/spec/task-consent/granted/1.0",
        ] {
            assert!(is_push(type_uri), "{type_uri}");
            let d = doc("urn:uuid:p", type_uri, Some("urn:uuid:n-1"));
            assert!(matches!(route(text(&d)), Routed::Push(_)));
        }
        assert!(!is_push(
            "https://trusttasks.org/spec/hcp/grants/revoked/0.2#response"
        ));
        assert!(!is_push(
            "https://trusttasks.org/spec/hcp/grants/revokedish/0.1"
        ));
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
            format!("{:?}", route_push(&d)),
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

    /// A push routed as the pump hands it on.
    fn route_push(d: &TrustTaskDoc) -> Routed {
        let mut push = d.clone();
        push.type_uri = uris::GRANTS_REVOKED.to_string();
        route(text(&push))
    }
}
