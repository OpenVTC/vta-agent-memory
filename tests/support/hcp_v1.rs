//! The setup the HCP V1 tests share (`tests/hcp_v1.rs`, `tests/hcp_v1_shapes.rs`): an agent served against the
//! fake VTA (`vta_a9.rs`, which the including test declares as `mod vta_a9` beside this one), granted with the
//! transcript's own request.

#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::Value;
use vta_agent_memory::hcp::agent::{Agent, AgentConfig};
use vta_agent_memory::hcp::clock::{Clock, ManualClock};
use vta_agent_memory::hcp::correlate::exchange;
use vta_agent_memory::hcp::document::{self, sign};
use vta_agent_memory::hcp::grant::{GrantOutcome, Granted, Held};
use vta_agent_memory::hcp::transport::MemTransport;
use vta_agent_memory::hcp::wire::GrantRequest;
use vta_sdk::did_key::generate_did_key;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vta_sdk::trust_task_sign::HolderKey;

use super::vta_a9::{FakeVta, a9_ask};

pub struct Setup {
    pub vta: FakeVta,
    pub agent: Arc<Agent<MemTransport>>,
    pub key: HolderKey,
    pub clock: ManualClock,
}

pub fn start() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-30T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

pub fn new_key() -> HolderKey {
    let (did, private_key, _) = generate_did_key().unwrap();
    HolderKey::from_did_key(&did, private_key).unwrap()
}

pub fn agent_on(
    key: HolderKey,
    vta: &FakeVta,
    end: MemTransport,
    clock: &ManualClock,
    config: AgentConfig,
) -> Arc<Agent<MemTransport>> {
    let agent = Arc::new(Agent::new(
        key,
        vta.vid.clone(),
        Arc::new(end),
        TrustTaskVmResolver::did_key_only(),
        Arc::new(clock.clone()),
        config,
    ));
    let serving = agent.clone();
    tokio::spawn(async move { serving.serve(Duration::from_millis(20)).await });
    agent
}

pub fn setup_with(config: AgentConfig) -> Setup {
    let clock = ManualClock::at(start());
    let (vta, end) = FakeVta::start(clock.clone());
    let key = new_key();
    let agent = agent_on(key.clone(), &vta, end, &clock, config);
    Setup {
        vta,
        agent,
        key,
        clock,
    }
}

pub fn setup() -> Setup {
    setup_with(AgentConfig::default())
}

/// The person approves the transcript's own grant request on its first hold.
pub async fn granted(s: &Setup) -> Granted {
    let ask: GrantRequest = serde_json::from_value(a9_ask()).unwrap();
    let thread = s.agent.open_grant(&ask).unwrap();
    let vta = s.vta.clone();
    let mut on_held = move |h: &Held| {
        if h.attempt == 1 {
            vta.approve(&h.thread_id)
        }
    };
    match s.agent.hold_through(&thread.thread_id, &mut on_held).await {
        Ok(GrantOutcome::Granted(g)) => *g,
        other => panic!("expected a grant, got {other:?}"),
    }
}

/// Sends `payload` as a document of `type_uri` from `agent`, signed with `key`, outside the agent's own checks; the
/// answer's type and payload.
pub async fn raw(
    s: &Setup,
    agent: &Agent<MemTransport>,
    key: &HolderKey,
    type_uri: &str,
    payload: Value,
) -> (String, Value) {
    let doc = document::unsigned(
        type_uri,
        payload,
        agent.vid(),
        &s.vta.vid,
        None,
        s.clock.now(),
    )
    .unwrap();
    let signed = sign(doc, key).await.unwrap();
    let reply = exchange(
        &**agent.transport(),
        agent.correlator(),
        &signed,
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    (reply.doc.type_uri, reply.doc.payload)
}

/// The first token the fake minted under `grant_id`.
pub fn token_of(s: &Setup, grant_id: &str) -> String {
    s.vta
        .grants()
        .into_iter()
        .find(|g| g.grant_id == grant_id)
        .expect("the fake's grant")
        .tokens[0]
        .clone()
}
