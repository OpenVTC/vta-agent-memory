//! How HCP documents travel: a small trait the core is written against, and an in-memory pair for tests.
//!
//! The core does not know whether a document goes over a TSP session's own socket, the TSP leg of a DIDComm
//! session, or a test's channel. vta-sdk's `TspSession` (`send_document`, `receive_next`) and `DIDCommSession`'s
//! TSP leg (`send_tsp_document`, `receive_next_tsp`) both fit [`HcpTransport`]; the adapters onto them live outside
//! this module (layer 2).
//!
//! Reply matching is not the transport's: [`super::correlate`] does it, keyed on the thread, so a request in flight
//! survives the transport being rebuilt.

use std::fmt;
use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;

use tokio::sync::mpsc;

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

/// Carries HCP documents between this agent and the person's VTA. Every future is `Send`, so a receive loop can be
/// a plain `tokio::spawn`.
pub trait HcpTransport: Send + Sync {
    /// Sends one document (its JSON bytes, as signed) to the VTA. `Err` means the transport is gone.
    fn send(&self, doc: &[u8]) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// The next document that arrived, as JSON text, waiting at most `timeout`.
    ///
    /// - `Ok(Some(text))`: a document.
    /// - `Ok(None)`: idle; nothing arrived in time. Poll again.
    /// - `Err(_)`: the transport is gone. Polling again cannot help.
    fn next(
        &self,
        timeout: Duration,
    ) -> impl Future<Output = Result<Option<String>, TransportError>> + Send;
}

/// One end of an in-memory transport: what one end sends, the other's [`HcpTransport::next`] returns, in order.
///
/// Either end going away (dropped, or [`MemTransport::close`]) is the transport being gone for the other: once it
/// has read what was already sent, its `next` returns `Err`, and its `send` returns `Err` at once.
pub struct MemTransport {
    tx: Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>,
    rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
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
            },
            MemTransport {
                tx: Mutex::new(Some(b_tx)),
                rx: tokio::sync::Mutex::new(a_rx),
            },
        )
    }

    /// Closes this end, as a dropped socket would: neither end can send any more.
    pub fn close(&self) {
        self.tx.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Ok(mut rx) = self.rx.try_lock() {
            rx.close();
        }
    }

    fn sender(&self) -> Option<mpsc::UnboundedSender<Vec<u8>>> {
        self.tx.lock().unwrap_or_else(|p| p.into_inner()).clone()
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

    async fn next(&self, timeout: Duration) -> Result<Option<String>, TransportError> {
        let mut rx = self.rx.lock().await;
        match tokio::time::timeout(timeout, rx.recv()).await {
            Err(_idle) => Ok(None),
            Ok(Some(bytes)) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
            Ok(None) => Err(TransportError::new("the other end was closed")),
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
        assert_send(a.next(SHORT));
    }
}
