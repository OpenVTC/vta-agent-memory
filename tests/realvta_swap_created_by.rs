//! R5 against a real VTA (D63, PR C): after the swap to `K_a`, `acl/show` for the agent's own subject still names
//! the granter that made the entry. B1 and B2 tested this against a loopback double only.
//!
//! Result on a real VTA (2026-12-02): the swap works (`agentDid` differs from the throwaway DID) but
//! `acl/show` as the `application` entry is refused with "admin or initiator role required", so this test FAILS there
//! until a VTA serves the granter to the entry itself (VTI-Q49) or the SDK returns the swap answer.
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
async fn created_by_read_as_the_swapped_key_names_the_granter() {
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

    // Again as K_a, exactly as `pair` does after "Approved".
    let client = onboarding
        .connect(url.as_deref(), Some(mediator.as_str()))
        .await
        .expect("signing in as the swapped key");
    let read = agent_enrol::created_by(&client, &agent_did).await;
    client.shutdown().await;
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
    let c = read.expect("createdBy readable as K_a");
    assert!(
        agent_enrol::granter_matches(&c, &granter),
        "{c} != {granter}"
    );
}
