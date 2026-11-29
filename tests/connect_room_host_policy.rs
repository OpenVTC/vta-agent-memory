//! The real room-host port does not widen with the environment: it will not start in a process that allows private
//! DID hosts, and it looks up only a `did:webvh` on a public host name, refusing any other DID before anything
//! resolves it. In its own test binary, because the SDK's private-hosts opt-in is process-wide.

use vta_agent_memory::connect::room_write::{HostPort, NetworkHost};

#[tokio::test]
async fn the_real_host_port_refuses_a_private_hosts_process_and_any_other_did_method() {
    // Control: in a process that does not allow private hosts, the port starts.
    vta_sdk::http::set_allow_private_endpoints(false);
    let port = NetworkHost::new()
        .await
        .expect("starts in a public-only process");
    // A DID other than a did:webvh on a public host name is refused before any lookup.
    for did in [
        "did:scid:vh:1:QmHost?src=localhost%3A8080",
        "did:web:127.0.0.1",
        "did:webvh:QmHost:localhost%3A8443",
    ] {
        match port.host_document(did).await {
            // The allowlist's own words, so a resolver error that names the DID cannot pass for a refusal.
            Err(why) => assert!(
                why.contains("is not a did:webvh") || why.contains("is not on a public host name"),
                "{did}: {why}"
            ),
            Ok(doc) => panic!("{did} was looked up: {doc}"),
        }
    }
    // With the process-wide opt-in set, the port does not start.
    vta_sdk::http::set_allow_private_endpoints(true);
    let refused = NetworkHost::new().await;
    vta_sdk::http::set_allow_private_endpoints(false);
    match refused {
        Err(why) => assert!(why.to_string().contains("private DID hosts"), "{why}"),
        Ok(_) => panic!("started in a process that allows private hosts"),
    }
}
