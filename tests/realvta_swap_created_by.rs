//! R5 against a real VTA (D63): after the first sign-in swaps `K_t` for `K_a`, the session store's `granted_by` names
//! the granter (the `createdBy` of the `acl/swap-key` answer; vta-sdk 0.101+). Reading it with `acl/show` as the
//! swapped key is refused ("admin or initiator role required"), which is why it is not read that
//! way. Needs a VTA with `acl/swap-key` answering `createdBy` (vta-service 0.92.0 or newer).
//!
//! Ignored by default: it needs a live VTA and an owner who grants the throwaway `K_t` an `application` entry. The
//! real-VTA smoke driver does both (`smoke.mjs` item 5, outside this repo). Env:
//!
//! - `REALVTA_DID`      the VTA's DID
//! - `REALVTA_GRANTER`  the DID the owner grants with (what the phone would have named)
//! - `REALVTA_TEMP_OUT` file the throwaway DID is written to, one line, for the owner to grant
//! - `REALVTA_RESULT`   file the outcome is written to (JSON)
//!
//! Run with `HOME` and `XDG_CONFIG_HOME` pointing at an empty directory and `VTI_SECURE_STORE=file`:
//! `cargo test --test realvta_swap_created_by -- --ignored --nocapture`.

use vta_agent_memory::connect::{agent_enrol, pair};

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set"))
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test]
#[ignore = "needs a live VTA and an owner who grants the throwaway DID"]
async fn granted_by_recorded_at_the_swap_names_the_granter() {
    let (vta_did, granter) = (env("REALVTA_DID"), env("REALVTA_GRANTER"));
    let cfg = tempfile::tempdir().unwrap();
    let sessions = vta_agent_memory::enrol::sessions_dir().unwrap();
    let started = pair::begin(
        pair::PairArgs {
            vta_did: vta_did.clone(),
            requested: None,
            lifetime_secs: 300,
            config_path: cfg.path().join("config.json"),
            force: false,
            agent_name: None,
        },
        now(),
        sessions,
    )
    .unwrap();
    let pending = started.pending;
    std::fs::write(
        env("REALVTA_TEMP_OUT"),
        format!("{}\n", pending.ephemeral_did),
    )
    .unwrap();

    let (mediator, url) = vta_agent_memory::setup::discover_didcomm_endpoint(&vta_did, None, None)
        .await
        .unwrap();
    let onboarding = vti_secrets::onboarding::IntegrationOnboarding::with_default_backend(
        vta_agent_memory::enrol::SERVICE_NAME,
        pending.sessions_dir.clone(),
        pending.session_key.clone(),
    );
    // First sign-in as K_t: the session store swaps to K_a inside it.
    let client = pair::wait_for_grant(
        &pending,
        now,
        || async {
            onboarding
                .connect(url.as_deref(), Some(mediator.as_str()))
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))
        },
        || tokio::time::sleep(std::time::Duration::from_secs(3)),
    )
    .await
    .unwrap();
    client.shutdown().await;
    let session = vta_sdk::session::SessionStore::new(
        vta_agent_memory::enrol::SERVICE_NAME,
        pending.sessions_dir.clone(),
    )
    .loaded_session(&pending.session_key)
    .expect("a session after the first sign-in");
    let agent_did = session.client_did.clone();

    // The granter the session store recorded from the `acl/swap-key` answer, as `pair` reads it.
    let store = vta_sdk::session::SessionStore::new(
        vta_agent_memory::enrol::SERVICE_NAME,
        pending.sessions_dir.clone(),
    );
    let read = agent_enrol::granted_by(&store, &pending.session_key);
    let outcome = match &read {
        Ok(c) => serde_json::json!({
            "tempDid": pending.ephemeral_did, "agentDid": agent_did, "swapped": agent_did != pending.ephemeral_did,
            "createdBy": c, "granter": granter, "matches": agent_enrol::granter_matches(c, &granter),
        }),
        Err(e) => serde_json::json!({
            "tempDid": pending.ephemeral_did, "agentDid": agent_did, "swapped": agent_did != pending.ephemeral_did,
            "error": format!("{e:#}"), "granter": granter,
        }),
    };
    std::fs::write(env("REALVTA_RESULT"), outcome.to_string()).unwrap();
    println!("{outcome}");
    let c = read.expect("granted_by recorded at the swap");
    assert!(
        agent_enrol::granter_matches(&c, &granter),
        "{c} != {granter}"
    );
    // The check as `pair` applies it: right granter passes, a wrong one fails with the mismatch line.
    agent_enrol::check_granter(&c, &granter).expect("right granter passes");
    let wrong = agent_enrol::check_granter(&c, "did:key:z6MkWrongGranterNotTheOwner").unwrap_err();
    println!("wrong granter -> {wrong:#}");
    assert!(format!("{wrong:#}").contains("another administrator"));
    // A session with no granter (nothing stored under this key) gives the re-pair line.
    let empty_dir = tempfile::tempdir().unwrap();
    let empty = vta_sdk::session::SessionStore::new(
        vta_agent_memory::enrol::SERVICE_NAME,
        empty_dir.path().to_path_buf(),
    );
    let none = agent_enrol::granted_by(&empty, &pending.session_key).unwrap_err();
    println!("no granted_by -> {none:#}");
    assert!(format!("{none:#}").starts_with("Re-pair needed"));
}
