//! P9: the owner CLI's chain, live over real TSP against a running HCP demo stack (openvti-starter `hcp:demo`:
//! a VTA built with `hcp`, its mediator), with the person played outside this test (Keyring, or the starter's
//! management stand-in). Ignored by default, and skipped unless the environment names the stack:
//!
//! - `HCP_LIVE_VTA_DID`: the VTA (`HCP_VTA_DID` from the demo's `.hcp-demo.env`);
//! - `HCP_LIVE_MEDIATOR_DID` (optional): the mediator; else the one the VTA's DID document names;
//! - `HCP_LIVE_CONFIG`: a config path in a scratch directory; the events file the person's side reads
//!   (`hcp-events.jsonl`: the link, the match number, the grant id) is written beside it;
//! - `HCP_LIVE_SIGNALS`: a directory; the test writes `revoke-now` there when the person should revoke, and waits
//!   for `revoked` from the person's side.
//!
//! Run it with `VTI_SECURE_STORE=file` and `HOME`/`XDG_CONFIG_HOME` in a scratch directory, so the HCP identity it
//! mints lands there:
//!
//! ```text
//! cargo test --features hcp --test hcp_live -- --ignored --nocapture
//! ```
//!
//! The chain: connect and show the link; the person approves; granted; a question answers from the person's
//! context; the person revokes; a query right after is refused (by the VTA, `hcp:invalidToken`, when it gets there
//! before the notice; else the agent has already forgotten the grant); the notice arrives and is acknowledged before
//! the host is told; a later query finds no grant.

#![cfg(feature = "hcp")]

use std::path::PathBuf;
use std::time::Duration;

use vta_agent_memory::cli_hcp::owner::{self, Options};
use vta_agent_memory::cli_hcp::{self, Ask, Paired, Qr};
use vta_agent_memory::hcp::query::{QueryInput, QueryOutcome};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

async fn wait_for_file(path: &std::path::Path, limit: Duration) -> bool {
    let end = tokio::time::Instant::now() + limit;
    while tokio::time::Instant::now() < end {
        if path.exists() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "live: needs a running HCP demo stack and the person's side (see the module docs)"]
async fn the_owner_cli_chain_live_over_tsp() {
    let (Some(vta), Some(config), Some(signals)) = (
        env("HCP_LIVE_VTA_DID"),
        env("HCP_LIVE_CONFIG"),
        env("HCP_LIVE_SIGNALS"),
    ) else {
        eprintln!("skipped: set HCP_LIVE_VTA_DID, HCP_LIVE_CONFIG and HCP_LIVE_SIGNALS");
        return;
    };
    vta_sdk::crypto_init::install_default_crypto_provider();
    let signals = PathBuf::from(signals);
    let opts = Options {
        config_path: PathBuf::from(config),
        vta_did: Some(vta),
        mediator_did: env("HCP_LIVE_MEDIATOR_DID"),
    };
    let mut err = std::io::stderr();
    let mut owner = tokio::time::timeout(Duration::from_secs(60), owner::open(&opts, &mut err))
        .await
        .expect("connected within 60 s")
        .expect("connected and related");

    // Connect: link + match number (to the events file), held until the person approves.
    let ask = Ask::default();
    let paired = tokio::time::timeout(
        Duration::from_secs(300),
        cli_hcp::pair(
            &owner.agent,
            &ask.request(),
            Qr::None,
            &mut err,
            &owner.paths,
            &mut |_| {},
        ),
    )
    .await
    .expect("approved or refused within 300 s")
    .expect("paired");
    let Paired::Granted { grant_id, .. } = paired else {
        panic!("not granted: {paired:?}");
    };

    // A question answers from the person's context.
    let answer = cli_hcp::ask(
        &owner.agent,
        &grant_id,
        "Where do I like to sit on a plane?",
        &ask.purpose,
        &owner.paths,
    )
    .await;
    eprintln!("answer: {}", serde_json::to_string(&answer).unwrap());
    assert!(!answer.is_error, "{answer:?}");
    assert!(!answer.entries.is_empty(), "{answer:?}");

    // The person revokes.
    std::fs::write(signals.join("revoke-now"), b"").unwrap();
    assert!(
        wait_for_file(&signals.join("revoked"), Duration::from_secs(60)).await,
        "the person revoked within 60 s"
    );

    // A query right after: the VTA refuses the old token, or the notice was quicker and the grant is gone.
    let input = QueryInput {
        query: "seat".into(),
        purpose: ask.purpose.clone(),
        categories: None,
        max_entries: None,
    };
    let right_after = tokio::time::timeout(
        Duration::from_secs(60),
        owner.agent.query(&grant_id, &input),
    )
    .await
    .expect("answered within 60 s")
    .expect("a query outcome");
    eprintln!("query right after the revocation: {right_after:?}");
    match &right_after {
        QueryOutcome::Refused { code, .. } => assert_eq!(code, "hcp:invalidToken"),
        QueryOutcome::NoGrant { .. } => {}
        other => panic!("not refused: {other:?}"),
    }

    // The notice arrives, is acknowledged, and the host is told.
    tokio::time::timeout(
        Duration::from_secs(120),
        owner
            .revoked
            .wait_for(|ids| ids.iter().any(|g| g == &grant_id)),
    )
    .await
    .expect("the revocation notice within 120 s")
    .expect("the agent still serving");

    // A later query: the agent holds no grant.
    let later = owner
        .agent
        .query(&grant_id, &input)
        .await
        .expect("an outcome");
    eprintln!("later query: {later:?}");
    assert!(matches!(later, QueryOutcome::NoGrant { .. }), "{later:?}");
    // Let the person's side read the audit before the socket goes.
    tokio::time::sleep(Duration::from_secs(2)).await;
    owner.serving.abort();
}
