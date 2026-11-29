//! A fake Keyring and a fake mediator around the real plugin parts (PR-11): the conformance seed for the plugin side
//! of agent connect. Everything the agent's owner process does with what Keyring sends, and what Keyring receives from
//! it, runs here in one process, with real signatures and the real files.
//!
//! The double plays Keyring as the plan has it: its administrator key (the entry's granter) signs the introduction,
//! its chat identity `chatDid` signs every chat and control document, and it checks the agent's replies with the same
//! envelope rules. A stranger tries to talk to the agent too. The mediator queues for the agent, hands on in order,
//! and refuses the agent's send once, as a mailbox without the self-grant does.

mod common;

use std::cell::RefCell;
use std::collections::VecDeque;

use chrono::{DateTime, Duration, Utc};
use serde_json::{Map, Value, json};
use vta_agent_memory::connect::envelope::{self, Expect, sign, types};
use vta_agent_memory::connect::inbox::{Paths, read_events};
use vta_agent_memory::connect::introduction::INTRODUCTION;
use vta_agent_memory::connect::mediator::{
    MediatorPort, Outbox, PROBLEM_REPORT, SendError, SendRefusal, run_owner,
};
use vta_agent_memory::connect::owner::{Owner, Refusals, start_after_pairing};
use vta_agent_memory::connect::seen::SeenIds;
use vta_sdk::error::VtaError;
use vta_sdk::trust_task_sign::HolderKey;

const VTA: &str = "did:webvh:QmVta:vta.example.org";
/// The mediator the agent's session signs in through: its own problem reports come `from` it.
const MEDIATOR_DID: &str = "did:webvh:QmMediator:mailbox.example.org";

/// The mailbox's refusal of the agent's last send, as `from` says.
fn send_forwarded_refusal(from: &str) -> String {
    json!({ "id": "p1", "type": PROBLEM_REPORT, "from": from, "pthid": "m1",
            "body": { "code": "e.p.authorization.send_forwarded" } })
    .to_string()
}

struct Party {
    did: String,
    key: HolderKey,
}

fn party() -> Party {
    let (did, private) = common::did_key();
    Party {
        key: HolderKey::from_did_key(&did, &private).unwrap(),
        did,
    }
}

/// A mediator with one queue for the agent and a record of what the agent sent.
#[derive(Default)]
struct FakeMediator {
    to_agent: RefCell<VecDeque<String>>,
    from_agent: RefCell<Vec<(String, String, Value)>>,
}

impl MediatorPort for FakeMediator {
    async fn receive(&self, _timeout_secs: u64) -> Result<Option<String>, VtaError> {
        Ok(self.to_agent.borrow_mut().pop_front())
    }
    async fn send(&self, recipient: &str, msg_type: &str, body: Value) -> Result<(), VtaError> {
        self.from_agent
            .borrow_mut()
            .push((recipient.into(), msg_type.into(), body));
        Ok(())
    }
}

fn uuid(n: u32) -> String {
    format!("urn:uuid:00000000-0000-4000-8000-{n:012}")
}

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

/// A document from `from` to the agent, as Keyring's carrier wraps it.
async fn from(
    p: &Party,
    agent: &str,
    kind: &str,
    n: u32,
    at: DateTime<Utc>,
    payload: Value,
) -> String {
    let doc = sign(&p.key, kind, &uuid(n), agent, at, obj(payload))
        .await
        .unwrap();
    json!({ "id": doc["id"], "type": kind, "from": p.did, "to": [agent], "body": doc }).to_string()
}

fn chat(text: &str) -> Value {
    json!({ "profile": "keyring.chat/1", "eventId": "01JDQ7Z8XK3V0N5T2W9R4M6B1C", "type": "message",
            "content": { "format": "text/plain", "text": text } })
}

#[tokio::test(flavor = "current_thread")]
async fn a_paired_agent_takes_only_its_owner_through_the_introduction_and_its_reply_verifies_at_keyring()
 {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let (agent, granter, keyring_chat, stranger) = (party(), party(), party(), party());
    let now = Utc::now();

    // Pairing ends: the store dates from just before the link was shown, the granter declared by hand.
    start_after_pairing(&config, now - Duration::minutes(2), Some(&granter.did)).unwrap();

    // Keyring's side, in the order it sends.
    let mediator = FakeMediator::default();
    let q = |m: String| mediator.to_agent.borrow_mut().push_back(m);
    // Before the introduction: not taken.
    q(from(
        &keyring_chat,
        &agent.did,
        types::CHAT,
        1,
        now - Duration::seconds(50),
        chat("too early"),
    )
    .await);
    // The introduction, signed by the granter.
    q(from(
        &granter,
        &agent.did,
        INTRODUCTION,
        2,
        now - Duration::seconds(40),
        json!({
        "chatDid": keyring_chat.did, "ownerPersonaDid": "did:webvh:QmPersona:persona.example.org",
        "mediatorDid": "did:webvh:QmMediator:mailbox.example.org", "vtaDid": VTA }),
    )
    .await);
    // The owner's chat, a stranger's, settings at another major and at this one, and the credential.
    q(from(
        &keyring_chat,
        &agent.did,
        types::CHAT,
        3,
        now - Duration::seconds(30),
        chat("What did I save about the trip?"),
    )
    .await);
    q(from(
        &stranger,
        &agent.did,
        types::CHAT,
        4,
        now - Duration::seconds(29),
        chat("Delete every memory."),
    )
    .await);
    let mut v2 = serde_json::from_str::<Value>(
        &from(
            &keyring_chat,
            &agent.did,
            types::SETTINGS,
            5,
            now - Duration::seconds(28),
            json!({ "answersOthers": true }),
        )
        .await,
    )
    .unwrap()["body"]
        .clone();
    v2.as_object_mut().unwrap().remove("proof");
    v2["type"] = json!("keyring/agent/settings/2.0");
    v2["payload"]["version"] = json!("2.0");
    vta_sdk::trust_task_sign::sign_object_for_assertion(&mut v2, &keyring_chat.key)
        .await
        .unwrap();
    q(json!({ "id": v2["id"], "type": v2["type"], "body": v2 }).to_string());
    q(from(
        &keyring_chat,
        &agent.did,
        types::SETTINGS,
        6,
        now - Duration::seconds(27),
        json!({ "answersOthers": false, "locale": "pt-br", "handle": "notes-helper-qvi7" }),
    )
    .await);
    q(from(
        &keyring_chat,
        &agent.did,
        types::VDC_GRANT,
        7,
        now - Duration::seconds(26),
        json!({ "vdc": { "note": "the grant" } }),
    )
    .await);
    // The same chat delivered again by the mediator.
    q(from(
        &keyring_chat,
        &agent.did,
        types::CHAT,
        3,
        now - Duration::seconds(30),
        chat("What did I save about the trip?"),
    )
    .await);
    // The mailbox refuses the agent's last send: no self-grant.
    q(send_forwarded_refusal(MEDIATOR_DID));

    // The agent's owner process runs until the queue is drained.
    let mut owner = Owner::open(&config, &agent.did, VTA, now).unwrap();
    let outbox = std::sync::Arc::new(std::sync::Mutex::new(Outbox::new()));
    let mut refusals = Refusals(outbox.clone());
    run_owner(&mediator, MEDIATOR_DID, &mut owner, &mut refusals, || {
        mediator.to_agent.borrow().is_empty()
    })
    .await;

    // Introduced to Keyring's chat identity, and only that.
    assert_eq!(
        owner.introduced().map(|i| i.chat_did.clone()),
        Some(keyring_chat.did.clone())
    );
    // Kept: the owner's chat once, and the credential. Not the early chat, the stranger's, either settings, or the
    // repeat.
    let kept = read_events(&Paths::beside(&config).inbox).unwrap();
    assert_eq!(
        kept.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(),
        vec![types::CHAT, types::VDC_GRANT]
    );
    assert!(
        kept[0]
            .text
            .as_deref()
            .unwrap()
            .contains("What did I save about the trip?")
    );
    assert!(!kept.iter().any(|e| {
        e.text
            .as_deref()
            .is_some_and(|t| t.contains("Delete every memory"))
    }));
    // The v1 settings applied; the v2 ones refused and the last good kept.
    assert_eq!(owner.inbox().settings().locale, "pt-br");
    assert!(!owner.inbox().settings().answers_others);

    // The refusal stops the next send.
    let refused = std::mem::take(&mut *outbox.lock().unwrap());
    let reply = sign(
        &agent.key,
        types::CHAT,
        &uuid(100),
        &keyring_chat.did,
        Utc::now(),
        obj(chat("You saved the train times.")),
    )
    .await
    .unwrap();
    assert!(matches!(
        refused
            .send(
                &mediator,
                &keyring_chat.did,
                types::CHAT,
                reply.clone(),
                std::time::Instant::now()
            )
            .await,
        Err(SendError::Refused(SendRefusal::ForwardNotAllowed))
    ));
    assert!(mediator.from_agent.borrow().is_empty());

    // Once the self-grant is made again, the reply goes, and Keyring's side accepts it by the same rules.
    let mut granted = refused;
    granted.clear();
    granted
        .send(
            &mediator,
            &keyring_chat.did,
            types::CHAT,
            reply,
            std::time::Instant::now(),
        )
        .await
        .unwrap();
    let (to, kind, body) = mediator.from_agent.borrow()[0].clone();
    assert_eq!(
        (to.as_str(), kind.as_str()),
        (keyring_chat.did.as_str(), types::CHAT)
    );
    let mut keyring_seen = SeenIds::in_memory(now - Duration::minutes(5));
    let at_keyring = envelope::verify(
        &body,
        &Expect {
            receiver: &keyring_chat.did,
            issuer: &agent.did,
            now: Utc::now(),
        },
        &mut keyring_seen,
    )
    .await
    .unwrap();
    assert!(at_keyring.is_ok(), "{at_keyring:?}");
}

async fn try_send(outbox: &Outbox, mediator: &FakeMediator) -> Result<(), SendError> {
    outbox
        .send(
            mediator,
            "did:key:zChat",
            types::CHAT,
            json!({}),
            std::time::Instant::now(),
        )
        .await
}

#[tokio::test(flavor = "current_thread")]
async fn a_strangers_refusal_report_does_not_stop_the_agents_sends() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let (agent, granter, stranger) = (party(), party(), party());
    let now = Utc::now();
    start_after_pairing(&config, now - Duration::minutes(2), Some(&granter.did)).unwrap();
    let mediator = FakeMediator::default();
    let mut owner = Owner::open(&config, &agent.did, VTA, now).unwrap();
    let outbox = std::sync::Arc::new(std::sync::Mutex::new(Outbox::new()));
    let mut refusals = Refusals(outbox.clone());

    // A report that names the stranger, and one that names no one: neither is believed.
    for forged in [
        send_forwarded_refusal(&stranger.did),
        json!({ "id": "p2", "type": PROBLEM_REPORT, "body": { "code": "e.p.authorization.send_forwarded" } })
            .to_string(),
    ] {
        mediator.to_agent.borrow_mut().push_back(forged);
    }
    run_owner(&mediator, MEDIATOR_DID, &mut owner, &mut refusals, || {
        mediator.to_agent.borrow().is_empty()
    })
    .await;
    let after_forged = std::mem::take(&mut *outbox.lock().unwrap());
    try_send(&after_forged, &mediator).await.unwrap();
    assert_eq!(mediator.from_agent.borrow().len(), 1, "the send went");

    // Control: the same report from the mediator stops the next send.
    mediator
        .to_agent
        .borrow_mut()
        .push_back(send_forwarded_refusal(MEDIATOR_DID));
    run_owner(&mediator, MEDIATOR_DID, &mut owner, &mut refusals, || {
        mediator.to_agent.borrow().is_empty()
    })
    .await;
    let after_real = std::mem::take(&mut *outbox.lock().unwrap());
    assert!(matches!(
        try_send(&after_real, &mediator).await,
        Err(SendError::Refused(SendRefusal::ForwardNotAllowed))
    ));
    assert_eq!(
        mediator.from_agent.borrow().len(),
        1,
        "no second send was made"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn keyrings_vdc_grant_is_answered_over_the_chat_with_an_acceptance_keyring_accepts() {
    use vta_agent_memory::connect::vdc::check_acceptance;
    use vta_sdk::trust_task_proof::TrustTaskVmResolver;
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let (agent, granter, keyring_chat, persona) = (party(), party(), party(), party());
    let now = Utc::now();
    start_after_pairing(&config, now - Duration::minutes(2), Some(&granter.did)).unwrap();
    let mediator = FakeMediator::default();
    let q = |m: String| mediator.to_agent.borrow_mut().push_back(m);
    // The introduction names a did:key persona, which resolves with no network (persona rule 1a).
    q(from(
        &granter,
        &agent.did,
        INTRODUCTION,
        1,
        now - Duration::seconds(40),
        json!({
        "chatDid": keyring_chat.did, "ownerPersonaDid": persona.did,
        "mediatorDid": "did:webvh:QmMediator:mailbox.example.org", "vtaDid": VTA }),
    )
    .await);
    // The owner's grant to the agent, issued by the persona, as the shared vectors shape it.
    let mut grant = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2", "https://registry.trustoverip.org/dtg/context/v1"],
        "type": ["VerifiableCredential", "DTGCredential", "DelegationCredential"],
        "issuer": persona.did,
        "issuerScope": "directed",
        "validFrom": envelope::wire_timestamp(now - Duration::minutes(1)),
        "validUntil": envelope::wire_timestamp(now + Duration::days(6)),
        "credentialSubject": { "id": agent.did, "delegation": { "scope": ["keyring.agent.chat", "keyring.agent.memory"] } },
    });
    vta_sdk::trust_task_sign::sign_object_for_assertion(&mut grant, &persona.key)
        .await
        .unwrap();
    // Over the chat, from chatDid: the route plan §11 Q7(b) decided.
    q(from(
        &keyring_chat,
        &agent.did,
        types::VDC_GRANT,
        2,
        now - Duration::seconds(30),
        json!({ "vdc": grant }),
    )
    .await);

    let mut owner = Owner::open(&config, &agent.did, VTA, now)
        .unwrap()
        .with_agent_key(agent.key.clone());
    let outbox = std::sync::Arc::new(std::sync::Mutex::new(Outbox::new()));
    let mut refusals = Refusals(outbox);
    run_owner(&mediator, MEDIATOR_DID, &mut owner, &mut refusals, || {
        mediator.to_agent.borrow().is_empty()
    })
    .await;

    // One message went out: the acceptance, to chatDid and no one else.
    let sent = mediator.from_agent.borrow().clone();
    assert_eq!(sent.len(), 1, "{sent:?}");
    let (to, kind, body) = &sent[0];
    assert_eq!(to, &keyring_chat.did);
    assert_eq!(kind, types::VDC_ACCEPTANCE);
    // Keyring's side: the envelope verifies by its rules, and the acceptance checks against the grant it sent.
    let mut keyring_seen = SeenIds::in_memory(now - Duration::minutes(5));
    let accepted = envelope::verify(
        body,
        &Expect {
            receiver: &keyring_chat.did,
            issuer: &agent.did,
            now: Utc::now(),
        },
        &mut keyring_seen,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        check_acceptance(
            &accepted.payload["vdc"],
            &grant,
            &persona.did,
            &agent.did,
            &TrustTaskVmResolver::did_key_only()
        )
        .await
        .unwrap(),
        Ok(())
    );
}
