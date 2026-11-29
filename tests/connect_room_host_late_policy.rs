//! A private-hosts setting turned on after the room-host port started does not widen its document lookup. In its own
//! test binary, because the SDK's opt-in is process-wide. The DID's host is `localtest.me`, a public name that
//! resolves to 127.0.0.1, so the lookup is held by the DNS answer's policy, which is the one that could widen; the
//! name must resolve, so this test needs DNS.

use std::net::{TcpListener, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use vta_agent_memory::connect::room_write::{HostPort, NetworkHost};

fn counting_listener() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            seen.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    (port, count)
}

#[tokio::test]
async fn a_private_hosts_setting_turned_on_after_start_does_not_widen_the_lookup() {
    let loopback = ("localtest.me", 80)
        .to_socket_addrs()
        .map(|mut a| a.any(|a| a.ip().is_loopback()))
        .unwrap_or(false);
    assert!(
        loopback,
        "this test needs DNS for localtest.me (which answers 127.0.0.1)"
    );
    vta_sdk::http::set_allow_private_endpoints(false);
    let port = NetworkHost::new()
        .await
        .expect("starts in a public-only process");
    let (listen, hits) = counting_listener();
    let did = format!("did:webvh:QmHost:localtest.me%3A{listen}");

    vta_sdk::http::set_allow_private_endpoints(true);
    // Control: a resolver built now, under the widened setting, does reach the local host, so the listener sees a
    // lookup when one is made.
    let widened = vta_sdk::resolver::shared_did_resolver(None).await.unwrap();
    let _ = widened.resolve(&did).await;
    for _ in 0..50 {
        if hits.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let before = hits.load(Ordering::SeqCst);
    assert!(before > 0, "the widened resolver reached the local host");

    // The port's lookup is refused, and reaches nothing.
    match port.host_document(&did).await {
        Err(why) => assert!(why.contains("now allows private DID hosts"), "{why}"),
        Ok(doc) => panic!("looked up under the widened setting: {doc}"),
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        before,
        "no connection from the port's lookup"
    );

    // Back to public-only: the kept client still does not reach the private answer.
    vta_sdk::http::set_allow_private_endpoints(false);
    assert!(port.host_document(&did).await.is_err());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        before,
        "no connection once public-only again"
    );
}
