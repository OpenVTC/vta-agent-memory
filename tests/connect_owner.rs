//! The session's owner: nothing is taken before an introduction from the entry's granter, an introduction is kept
//! across a restart and refused twice, chat from the introduced `chatDid` is kept, the mediator's refusals stop sends,
//! and a new pairing starts a seen-id store dated before its link was shown.

mod common;

use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use vta_agent_memory::connect::envelope::{sign, types};
use vta_agent_memory::connect::inbox::{Dropped, Taken};
use vta_agent_memory::connect::mediator::{Outbox, RefusalSink, SendError, SendRefusal};
use vta_agent_memory::connect::owner::{
    Granter, GranterSource, Handled, Owner, Refusals, granter_path, introduction_path,
    parse_granter_did, save_granter, start_after_pairing,
};
use vta_agent_memory::connect::seen::SeenIds;
use vta_sdk::trust_task_sign::HolderKey;

/// The generator's pinned seed for `chatDid` (`scripts/agent-connect/control_message_vectors.py`, `seed("chatDid")`:
/// SHA-256 of "keyring agent-connect vectors 1: chatDid"), so a chat message here is signed by the very `chatDid` the
/// vectors' introduction introduces.
const CHAT_SEED_HEX: &str = "3c407caf34bc803b907ab4a50d79bcb79061d4647a85a6ee595863bbaca2a608";

fn intro() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/agent-connect/introduction.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn at(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

fn chat_key(v: &Value) -> HolderKey {
    let seed: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&CHAT_SEED_HEX[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let private = multibase::encode(multibase::Base::Base58Btc, &seed);
    let key = HolderKey::from_did_key(v["dids"]["chatDid"].as_str().unwrap(), &private).unwrap();
    assert_eq!(
        key.holder_did(),
        v["dids"]["chatDid"].as_str().unwrap(),
        "the seed is the vectors' chatDid"
    );
    key
}

fn wrap(doc: &Value) -> String {
    json!({ "id": doc["id"], "type": doc["type"], "body": doc }).to_string()
}

struct Fixture {
    _dir: tempfile::TempDir,
    config: std::path::PathBuf,
    v: Value,
    now: DateTime<Utc>,
}

/// An agent paired as the vectors' receiver: its seen-id store started long before the vectors' times.
fn paired(granter: Option<&str>) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let v = intro();
    let now = at(v["valid"][0]["receiver"]["now"].as_str().unwrap());
    SeenIds::open(
        vta_agent_memory::connect::seen::path_beside(&config),
        DateTime::UNIX_EPOCH,
    )
    .unwrap();
    if let Some(did) = granter {
        save_granter(
            &config,
            &Granter {
                did: did.into(),
                source: GranterSource::DeclaredByHand,
            },
        )
        .unwrap();
    }
    Fixture {
        _dir: dir,
        config,
        v,
        now,
    }
}

fn owner(f: &Fixture) -> Owner {
    let r = &f.v["valid"][0]["receiver"];
    Owner::open(
        &f.config,
        r["did"].as_str().unwrap(),
        r["vtaDid"].as_str().unwrap(),
        DateTime::UNIX_EPOCH,
    )
    .unwrap()
}

async fn chat_from_chat_did(f: &Fixture, n: u32, text: &str) -> String {
    let doc = sign(
        &chat_key(&f.v),
        types::CHAT,
        &format!("urn:uuid:00000000-0000-4000-8000-{n:012}"),
        f.v["dids"]["agentDid"].as_str().unwrap(),
        f.now - Duration::seconds(30),
        json!({ "profile": "keyring.chat/1", "eventId": "01JDQ7Z8XK3V0N5T2W9R4M6B1C", "type": "message",
                "content": { "format": "text/plain", "text": text } })
        .as_object()
        .unwrap()
        .clone(),
    )
    .await
    .unwrap();
    wrap(&doc)
}

#[tokio::test]
async fn with_no_granter_known_every_introduction_is_refused_and_nothing_is_taken() {
    let f = paired(None);
    let mut o = owner(&f);
    let got = o
        .handle(&wrap(&f.v["valid"][0]["document"]), f.now)
        .await
        .unwrap();
    assert!(
        matches!(&got, Handled::IntroductionRefused(why) if why.contains("granter")),
        "{got:?}"
    );
    let chat = chat_from_chat_did(&f, 501, "hello").await;
    assert_eq!(
        o.handle(&chat, f.now).await.unwrap(),
        Handled::Dropped(Dropped::NotIntroduced)
    );
}

#[tokio::test]
async fn the_granters_introduction_is_kept_across_a_restart_and_chat_from_chat_did_is_then_taken() {
    let f = paired(Some(f_granter()));
    let mut o = owner(&f);
    let got = o
        .handle(&wrap(&f.v["valid"][0]["document"]), f.now)
        .await
        .unwrap();
    let Handled::Introduced(i) = got else {
        panic!("{got:?}")
    };
    assert_eq!(i.chat_did, f.v["dids"]["chatDid"].as_str().unwrap());
    assert!(introduction_path(&f.config).exists());
    // A restart keeps it, and the same introduction again is refused. The first process ends before the next opens.
    drop(o);
    let mut reopened = owner(&f);
    assert_eq!(
        reopened.introduced().map(|i| i.id.clone()),
        Some(i.id.clone())
    );
    assert!(matches!(
        reopened
            .handle(&wrap(&f.v["valid"][0]["document"]), f.now)
            .await
            .unwrap(),
        Handled::IntroductionRefused(_)
    ));
    // Chat signed by the introduced chatDid is taken.
    let chat = chat_from_chat_did(&f, 502, "What did I save?").await;
    assert!(matches!(
        reopened.handle(&chat, f.now).await.unwrap(),
        Handled::Taken(Taken::Kept(_))
    ));
}

fn f_granter() -> &'static str {
    // The vectors' granter, read once.
    static GRANTER: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    GRANTER.get_or_init(|| intro()["dids"]["granter"].as_str().unwrap().to_string())
}

#[tokio::test]
async fn an_introduction_from_anyone_but_the_granter_introduces_no_one() {
    let f = paired(Some(f_granter()));
    let mut o = owner(&f);
    let other_admin = f.v["refuse"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| {
            c["name"]
                .as_str()
                .unwrap()
                .contains("another administrator")
        })
        .unwrap();
    assert_eq!(
        o.handle(&wrap(&other_admin["document"]), f.now)
            .await
            .unwrap(),
        Handled::IntroductionRefused("wrong-issuer".into())
    );
    assert!(o.introduced().is_none());
    let chat = chat_from_chat_did(&f, 503, "hello").await;
    assert_eq!(
        o.handle(&chat, f.now).await.unwrap(),
        Handled::Dropped(Dropped::NotIntroduced)
    );
}

#[tokio::test]
async fn a_refusal_of_a_send_reaches_the_outbox_and_stops_the_next_send() {
    let outbox = Arc::new(Mutex::new(Outbox::new()));
    let mut refusals = Refusals(outbox.clone());
    refusals.refused(SendRefusal::ForwardNotAllowed);
    struct NeverSend;
    impl vta_agent_memory::connect::mediator::MediatorPort for NeverSend {
        async fn receive(&self, _: u64) -> Result<Option<String>, vta_sdk::error::VtaError> {
            Ok(None)
        }
        async fn send(&self, _: &str, _: &str, _: Value) -> Result<(), vta_sdk::error::VtaError> {
            panic!("no send may be made after a lasting refusal")
        }
    }
    // Out of the lock before awaiting: what the refusal left in it is what is tested.
    let taken = std::mem::take(&mut *outbox.lock().unwrap());
    let got = taken
        .send(
            &NeverSend,
            "did:key:zChat",
            types::CHAT,
            json!({}),
            std::time::Instant::now(),
        )
        .await;
    assert!(matches!(
        got,
        Err(SendError::Refused(SendRefusal::ForwardNotAllowed))
    ));
}

#[test]
fn a_new_pairing_keeps_the_seen_store_and_clears_the_last_introduction_and_granter() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let seen_path = vta_agent_memory::connect::seen::path_beside(&config);
    let shown = at("2026-11-28T10:00:00Z");
    // No store yet: one is started 5 minutes before the link was shown.
    assert_eq!(start_after_pairing(&config, shown, None).unwrap(), None);
    assert_eq!(
        SeenIds::open(&seen_path, Utc::now()).unwrap().created_at(),
        shown - Duration::seconds(300),
        "5 minutes before the link was shown"
    );
    // A store with ids in it, and a last pairing's introduction and granter.
    {
        let mut seen = SeenIds::open(&seen_path, Utc::now()).unwrap();
        seen.claim(
            "urn:uuid:00000000-0000-4000-8000-000000000001",
            shown,
            shown,
        )
        .unwrap()
        .unwrap();
    }
    std::fs::write(introduction_path(&config), "{}").unwrap();
    save_granter(
        &config,
        &Granter {
            did: "did:key:zOld".into(),
            source: GranterSource::DeclaredByHand,
        },
    )
    .unwrap();
    let later = shown + Duration::hours(1);
    assert_eq!(start_after_pairing(&config, later, None).unwrap(), None);
    assert!(
        !introduction_path(&config).exists(),
        "the last pairing's introduction is gone"
    );
    assert!(
        !granter_path(&config).exists(),
        "and its granter, none being declared now"
    );
    // A re-pair resets neither replay defence: the ids and the store's date are kept.
    let kept = SeenIds::open(&seen_path, Utc::now()).unwrap();
    assert_eq!(kept.created_at(), shown - Duration::seconds(300));
    assert!(kept.is_seen("urn:uuid:00000000-0000-4000-8000-000000000001", later));
    drop(kept);
    // Declared by hand, it is recorded as such.
    let g = start_after_pairing(&config, later, Some("did:key:zGranter"))
        .unwrap()
        .unwrap();
    assert_eq!(g.source, GranterSource::DeclaredByHand);
}

#[test]
fn a_mistyped_granter_is_refused_and_leaves_no_earlier_granter_behind() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let shown = at("2026-11-28T10:00:00Z");
    for bad in ["granter", "did key:z", " did:key:zA zB "] {
        assert!(parse_granter_did(Some(bad)).is_err(), "{bad:?}");
        save_granter(
            &config,
            &Granter {
                did: "did:key:zOld".into(),
                source: GranterSource::DeclaredByHand,
            },
        )
        .unwrap();
        assert!(
            start_after_pairing(&config, shown, Some(bad)).is_err(),
            "{bad:?}"
        );
        assert!(
            !granter_path(&config).exists(),
            "{bad:?}: the last pairing's granter is not left in place"
        );
    }
    // Controls: nothing given is no granter, and a DID is taken as given.
    assert_eq!(parse_granter_did(None).unwrap(), None);
    assert_eq!(parse_granter_did(Some("  ")).unwrap(), None);
    assert_eq!(
        parse_granter_did(Some(" did:key:zGranter "))
            .unwrap()
            .as_deref(),
        Some("did:key:zGranter")
    );
    assert!(start_after_pairing(&config, shown, Some("did:key:zGranter")).is_ok());
    assert!(granter_path(&config).exists());
}

#[tokio::test]
async fn an_introduction_must_meet_the_envelope_rules_the_check_does_not_apply() {
    let f = paired(Some(f_granter()));
    let mut o = owner(&f);
    let doc = f.v["valid"][0]["document"].clone();
    let mut other_id = json!({ "id": "urn:uuid:00000000-0000-4000-8000-000000009999", "type": doc["type"], "body": doc });
    for (what, raw, words) in [
        (
            "another DIDComm type",
            json!({ "id": doc["id"], "type": "keyring/agent/settings/1.0", "body": doc }),
            "malformed: the message's type",
        ),
        (
            "another DIDComm id",
            other_id.take(),
            "malformed: the message's id",
        ),
        (
            "no DIDComm id",
            json!({ "type": doc["type"], "body": doc }),
            "malformed: the message's id",
        ),
    ] {
        match o.handle(&raw.to_string(), f.now).await.unwrap() {
            Handled::IntroductionRefused(why) => assert!(why.starts_with(words), "{what}: {why}"),
            other => panic!("{what}: {other:?}"),
        }
    }
    // An id that is not a urn:uuid, carried the same on both.
    let mut not_uuid = doc.clone();
    not_uuid["id"] = json!("intro-1");
    match o.handle(&wrap(&not_uuid), f.now).await.unwrap() {
        Handled::IntroductionRefused(why) => assert!(why.contains("urn:uuid"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert!(o.introduced().is_none());
    // Control: the same document, wrapped as Keyring's carrier sends it, introduces.
    assert!(matches!(
        o.handle(&wrap(&doc), f.now).await.unwrap(),
        Handled::Introduced(_)
    ));
}

#[tokio::test]
async fn an_introduction_of_another_payload_major_is_refused_after_its_proof() {
    // Signed afresh by a key the test holds, declared as the granter, so only the version differs.
    let (did, private) = common::did_key();
    let key = HolderKey::from_did_key(&did, &private).unwrap();
    let f = paired(Some(&did));
    let mut o = owner(&f);
    let base = f.v["valid"][0]["document"].clone();
    let doc_at = |version: &str, n: u32| {
        let mut d = base.clone();
        d.as_object_mut().unwrap().remove("proof");
        d["issuer"] = json!(did);
        d["id"] = json!(format!("urn:uuid:00000000-0000-4000-8000-{n:012}"));
        d["payload"]["version"] = json!(version);
        d
    };
    let signed = |mut d: Value| {
        let key = &key;
        async move {
            vta_sdk::trust_task_sign::sign_object_for_assertion(&mut d, key)
                .await
                .unwrap();
            d
        }
    };
    let v2 = signed(doc_at("2.0", 801)).await;
    match o.handle(&wrap(&v2), f.now).await.unwrap() {
        Handled::IntroductionRefused(why) => {
            assert!(why.starts_with("version-mismatch"), "{why}")
        }
        other => panic!("{other:?}"),
    }
    assert!(o.introduced().is_none());
    // Control: the same document at 1.1, a higher minor, introduces.
    let v11 = signed(doc_at("1.1", 802)).await;
    assert!(matches!(
        o.handle(&wrap(&v11), f.now).await.unwrap(),
        Handled::Introduced(_)
    ));
}

// --- the VDC grant over the chat (plan §11 Q7(b), option A; persona rule 1a) ---------------------------------------

/// The generator's pinned seed for `agentDid` (SHA-256 of "keyring agent-connect vectors 1: agentDid"), so the owner
/// here is the very agent `vdc.json`'s grant is issued to.
const VDC_AGENT_SEED_HEX: &str = "2e300a2408279dc78cb144e112d487702331be147d7967296288bb49ecd02491";

fn vdc_vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/agent-connect/vdc.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn vdc_agent_key(v: &Value) -> HolderKey {
    let seed: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&VDC_AGENT_SEED_HEX[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let private = multibase::encode(multibase::Base::Base58Btc, &seed);
    HolderKey::from_did_key(v["agentDid"].as_str().unwrap(), &private).unwrap()
}

struct VdcFixture {
    _dir: tempfile::TempDir,
    owner: Owner,
    chat: HolderKey,
    agent_did: String,
    now: DateTime<Utc>,
    /// The granter that signed the introduction, so a test can introduce again.
    granter: HolderKey,
    persona: String,
}

/// An introduction of `agent_did` to `chat_did` and `persona`, signed by `granter`.
async fn introduction_doc(
    granter: &HolderKey,
    agent_did: &str,
    vta: &str,
    chat_did: &str,
    persona: &str,
    id: &str,
    issued_at: &str,
) -> Value {
    let mut doc = intro()["valid"][0]["document"].clone();
    doc.as_object_mut().unwrap().remove("proof");
    doc["issuer"] = json!(granter.holder_did());
    doc["recipient"] = json!(agent_did);
    doc["id"] = json!(id);
    doc["issuedAt"] = json!(issued_at);
    doc["payload"]["chatDid"] = json!(chat_did);
    doc["payload"]["ownerPersonaDid"] = json!(persona);
    doc["payload"]["vtaDid"] = json!(vta);
    vta_sdk::trust_task_sign::sign_object_for_assertion(&mut doc, granter)
        .await
        .unwrap();
    doc
}

/// An owner that is `vdc.json`'s agent, holding its key, introduced (by a granter this test holds) to a chat identity
/// this test holds and to `persona` as the owner's persona, at the introduction vectors' VTA.
async fn vdc_owner(persona: &str) -> VdcFixture {
    let v = vdc_vectors();
    let agent = vdc_agent_key(&v);
    let agent_did = v["agentDid"].as_str().unwrap().to_string();
    let (granter_did, granter_private) = common::did_key();
    let granter = HolderKey::from_did_key(&granter_did, &granter_private).unwrap();
    let (chat_did, chat_private) = common::did_key();
    let chat = HolderKey::from_did_key(&chat_did, &chat_private).unwrap();
    let now = at("2026-11-20T11:01:00Z");
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    SeenIds::open(
        vta_agent_memory::connect::seen::path_beside(&config),
        DateTime::UNIX_EPOCH,
    )
    .unwrap();
    save_granter(
        &config,
        &Granter {
            did: granter_did.clone(),
            source: GranterSource::DeclaredByHand,
        },
    )
    .unwrap();
    let vta = intro()["valid"][0]["receiver"]["vtaDid"]
        .as_str()
        .unwrap()
        .to_string();
    let doc = introduction_doc(
        &granter,
        &agent_did,
        &vta,
        &chat_did,
        persona,
        "urn:uuid:00000000-0000-4000-8000-000000000901",
        "2026-11-20T11:00:30Z",
    )
    .await;
    let mut owner = Owner::open(&config, &agent_did, &vta, DateTime::UNIX_EPOCH)
        .unwrap()
        .with_agent_key(agent);
    assert!(matches!(
        owner.handle(&wrap(&doc), now).await.unwrap(),
        Handled::Introduced(_)
    ));
    VdcFixture {
        _dir: dir,
        owner,
        chat,
        agent_did,
        now,
        granter,
        persona: persona.to_string(),
    }
}

/// `grant` in a `vdc-grant` envelope from the fixture's chat identity, as Keyring's carrier sends it.
async fn grant_message(f: &VdcFixture, grant: &Value, n: u32) -> String {
    let doc = sign(
        &f.chat,
        types::VDC_GRANT,
        &format!("urn:uuid:00000000-0000-4000-8000-{n:012}"),
        &f.agent_did,
        f.now - Duration::seconds(15),
        json!({ "vdc": grant }).as_object().unwrap().clone(),
    )
    .await
    .unwrap();
    json!({ "id": doc["id"], "type": doc["type"], "from": f.chat.holder_did(), "to": [f.agent_did], "body": doc })
        .to_string()
}

#[tokio::test]
async fn the_vectors_grant_is_accepted_and_its_acceptance_queued_for_chat_did_only() {
    use vta_agent_memory::connect::mediator::InboundSink;
    use vta_agent_memory::connect::owner::VdcOutcome;
    let v = vdc_vectors();
    let mut f = vdc_owner(v["ownerPersonaDid"].as_str().unwrap()).await;
    let msg = grant_message(&f, &v["grant"], 902).await;
    let handled = f.owner.handle(&msg, f.now).await.unwrap();
    assert!(
        matches!(&handled, Handled::Vdc(e, VdcOutcome::Accepted) if e.kind == types::VDC_GRANT),
        "{handled:?}"
    );
    let out = f.owner.take_outgoing();
    assert_eq!(out.len(), 1);
    let chat_did = f.chat.holder_did().to_string();
    assert_eq!(out[0].recipient, chat_did, "to chatDid and no one else");
    assert_eq!(out[0].msg_type, types::VDC_ACCEPTANCE);
    // Keyring's side: the envelope verifies by its rules, and the acceptance it carries is the vectors' acceptance in
    // every member but its proof, and checks against the grant.
    let mut keyring_seen = SeenIds::in_memory(DateTime::UNIX_EPOCH);
    let at_keyring = vta_agent_memory::connect::envelope::verify(
        &out[0].body,
        &vta_agent_memory::connect::envelope::Expect {
            receiver: &chat_did,
            issuer: &f.agent_did,
            now: f.now,
        },
        &mut keyring_seen,
    )
    .await
    .unwrap()
    .unwrap();
    let acceptance = at_keyring.payload["vdc"].clone();
    let without_proof = |a: &Value| {
        let mut a = a.clone();
        a.as_object_mut().unwrap().remove("proof");
        a
    };
    assert_eq!(without_proof(&acceptance), without_proof(&v["acceptance"]));
    // RM6: the pair is kept for the agent's name records, from this pairing's chatDid, with the acceptance sent.
    let kept =
        vta_agent_memory::connect::profile::kept(&f._dir.path().join("config.json")).unwrap();
    assert_eq!(kept.chat_did, chat_did);
    assert_eq!(kept.grant, v["grant"]);
    assert_eq!(kept.acceptance, acceptance);
    assert_eq!(
        vta_agent_memory::connect::vdc::check_acceptance(
            &acceptance,
            &v["grant"],
            v["ownerPersonaDid"].as_str().unwrap(),
            &f.agent_did,
            &vta_sdk::trust_task_proof::TrustTaskVmResolver::did_key_only(),
        )
        .await
        .unwrap(),
        Ok(())
    );
    assert!(f.owner.take_outgoing().is_empty(), "taken once");
}

#[tokio::test]
async fn a_grant_from_a_persona_off_the_vtas_host_is_kept_but_not_accepted() {
    use vta_agent_memory::connect::mediator::InboundSink;
    use vta_agent_memory::connect::owner::VdcOutcome;
    let v = vdc_vectors();
    // The introduction vectors' persona is published at persona.example.org; their VTA at vta.example.org.
    let mut f = vdc_owner("did:webvh:QmPersona:persona.example.org").await;
    let msg = grant_message(&f, &v["grant"], 903).await;
    match f.owner.handle(&msg, f.now).await.unwrap() {
        Handled::Vdc(e, VdcOutcome::PersonaNotResolved(words)) => {
            assert_eq!(e.kind, types::VDC_GRANT, "the line is kept");
            assert!(words.contains("persona.example.org"), "{words}");
            assert!(words.contains("vta.example.org"), "{words}");
        }
        other => panic!("{other:?}"),
    }
    assert!(f.owner.take_outgoing().is_empty(), "nothing is sent");
}

#[tokio::test]
async fn a_grant_that_breaks_a_vdc_rule_is_refused_by_its_name_and_nothing_is_sent() {
    use vta_agent_memory::connect::mediator::InboundSink;
    use vta_agent_memory::connect::owner::VdcOutcome;
    let v = vdc_vectors();
    let mut f = vdc_owner(v["ownerPersonaDid"].as_str().unwrap()).await;
    let case = v["refuse"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["role"] == "grant" && c["reason"] == "wrong-subject")
        .expect("the vectors' grant to another agent");
    let msg = grant_message(&f, &case["credential"], 904).await;
    assert!(matches!(
        f.owner.handle(&msg, f.now).await.unwrap(),
        Handled::Vdc(_, VdcOutcome::Refused(code)) if code == "wrong-subject"
    ));
    assert!(f.owner.take_outgoing().is_empty());
}

#[tokio::test]
async fn a_grant_whose_proof_names_another_did_is_refused_before_anything_is_resolved() {
    use vta_agent_memory::connect::mediator::InboundSink;
    use vta_agent_memory::connect::owner::VdcOutcome;
    let v = vdc_vectors();
    let mut f = vdc_owner(v["ownerPersonaDid"].as_str().unwrap()).await;
    let mut grant = v["grant"].clone();
    grant["proof"]["verificationMethod"] = json!("did:webvh:QmOther:other.example#key-0");
    let msg = grant_message(&f, &grant, 905).await;
    assert!(matches!(
        f.owner.handle(&msg, f.now).await.unwrap(),
        Handled::Vdc(_, VdcOutcome::SignerNotPersona)
    ));
    assert!(f.owner.take_outgoing().is_empty());
    // Control: the vectors' own grant, whose proof names the persona, passes the owner's check and is accepted.
    let msg = grant_message(&f, &v["grant"], 906).await;
    assert!(matches!(
        f.owner.handle(&msg, f.now).await.unwrap(),
        Handled::Vdc(_, VdcOutcome::Accepted)
    ));
}

#[tokio::test]
async fn a_room_offer_from_chat_did_is_recorded_and_one_of_another_tier_is_not() {
    use vta_agent_memory::connect::room_offer::{OfferOutcome, OfferRefusal, offered};
    let v = vdc_vectors();
    let f = vdc_owner(v["ownerPersonaDid"].as_str().unwrap()).await;
    let mut owner = f.owner;
    let send = |tier: &str, n: u32, issued: DateTime<Utc>| {
        let payload = json!({ "roomId": "did:webvh:QmRoom:rooms.example", "hostDid": "did:webvh:QmHost:community.example",
                              "tier": tier, "handleToMention": "notes-helper-qvi7", "contexts": [] })
        .as_object()
        .unwrap()
        .clone();
        let chat = f.chat.clone();
        let agent = f.agent_did.clone();
        async move {
            let doc = sign(
                &chat,
                types::ROOM_OFFER,
                &format!("urn:uuid:00000000-0000-4000-8000-{n:012}"),
                &agent,
                issued,
                payload,
            )
            .await
            .unwrap();
            json!({ "id": doc["id"], "type": doc["type"], "body": doc }).to_string()
        }
    };
    let config = f._dir.path().join("config.json");
    // Another tier first: refused, and nothing recorded.
    let msg = send("attributed", 910, f.now - Duration::seconds(20)).await;
    assert!(matches!(
        owner.handle(&msg, f.now).await.unwrap(),
        Handled::RoomOffer(_, Err(OfferRefusal::TierNotOffered(t))) if t == "attributed"
    ));
    assert!(offered(&config).is_empty());
    // Control: an open offer, issued later, is recorded.
    let msg = send("open", 911, f.now - Duration::seconds(10)).await;
    assert!(matches!(
        owner.handle(&msg, f.now).await.unwrap(),
        Handled::RoomOffer(_, Ok(OfferOutcome::Added { .. }))
    ));
    assert_eq!(offered(&config).len(), 1);
}

#[tokio::test]
async fn a_kept_room_offer_whose_registry_write_failed_is_recorded_when_the_owner_opens_again() {
    use vta_agent_memory::connect::room_offer::{offered, registry_path};
    let v = vdc_vectors();
    let f = vdc_owner(v["ownerPersonaDid"].as_str().unwrap()).await;
    let config = f._dir.path().join("config.json");
    let agent_did = f.agent_did.clone();
    let vta = intro()["valid"][0]["receiver"]["vtaDid"]
        .as_str()
        .unwrap()
        .to_string();
    let mut owner = f.owner;
    let payload = json!({ "roomId": "did:webvh:QmRoom:rooms.example", "hostDid": "did:webvh:QmHost:community.example",
                          "tier": "open", "contexts": [] })
    .as_object()
    .unwrap()
    .clone();
    let doc = sign(
        &f.chat,
        types::ROOM_OFFER,
        "urn:uuid:00000000-0000-4000-8000-000000000920",
        &agent_did,
        f.now - Duration::seconds(10),
        payload,
    )
    .await
    .unwrap();
    let msg = json!({ "id": doc["id"], "type": doc["type"], "body": doc }).to_string();
    // The registry cannot be written: a folder stands where it would be renamed to.
    std::fs::create_dir(registry_path(&config)).unwrap();
    assert!(matches!(
        owner.handle(&msg, f.now).await.unwrap(),
        Handled::RoomOfferNotRecorded(..)
    ));
    assert!(offered(&config).is_empty());
    // Once it can be written, the next start records the offer from the kept line.
    std::fs::remove_dir(registry_path(&config)).unwrap();
    drop(owner);
    let reopened = Owner::open(&config, &agent_did, &vta, DateTime::UNIX_EPOCH).unwrap();
    assert_eq!(offered(&config).len(), 1, "recorded at the next start");
    // Control: opening again changes nothing, as the recorded offer is not newer than itself.
    drop(reopened);
    Owner::open(&config, &agent_did, &vta, DateTime::UNIX_EPOCH).unwrap();
    assert_eq!(offered(&config).len(), 1);
}

/// A room offer from `chat` to `agent_did`, as Keyring's carrier sends it.
async fn room_offer_message(
    chat: &HolderKey,
    agent_did: &str,
    room: &str,
    n: u32,
    issued: DateTime<Utc>,
    contexts: Value,
) -> String {
    let payload = json!({ "roomId": room, "hostDid": "did:webvh:QmHost:community.example", "tier": "open", "contexts": contexts })
        .as_object()
        .unwrap()
        .clone();
    let doc = sign(
        chat,
        types::ROOM_OFFER,
        &format!("urn:uuid:00000000-0000-4000-8000-{n:012}"),
        agent_did,
        issued,
        payload,
    )
    .await
    .unwrap();
    json!({ "id": doc["id"], "type": doc["type"], "body": doc }).to_string()
}

#[tokio::test]
async fn the_room_registry_belongs_to_the_current_pairing() {
    use vta_agent_memory::connect::introduction::Introduction;
    use vta_agent_memory::connect::room_offer::{apply, offered, with_offered};
    let v = vdc_vectors();
    let f = vdc_owner(v["ownerPersonaDid"].as_str().unwrap()).await;
    let config = f._dir.path().join("config.json");
    let agent_did = f.agent_did.clone();
    let vta = intro()["valid"][0]["receiver"]["vtaDid"]
        .as_str()
        .unwrap()
        .to_string();
    let room_x = "did:webvh:QmRoom:x.example";
    let mut owner = f.owner;
    // Pairing A offers room X. Control: under pairing A, recall reads X.
    let msg = room_offer_message(
        &f.chat,
        &agent_did,
        room_x,
        930,
        f.now - Duration::seconds(10),
        json!([]),
    )
    .await;
    assert!(matches!(
        owner.handle(&msg, f.now).await.unwrap(),
        Handled::RoomOffer(_, Ok(_))
    ));
    assert!(
        with_offered(Vec::new(), &config)
            .iter()
            .any(|r| r.room_id == room_x)
    );
    drop(owner);
    // Re-pair, then pairing B is introduced.
    start_after_pairing(&config, f.now, Some("did:key:zGranterB")).unwrap();
    // Between the re-pair and the next introduction there is no current pairing, so no offered room is read, even
    // one the registry holds.
    let between = json!({ "roomId": "did:webvh:QmRoom:between.example", "hostDid": "did:webvh:QmHost:community.example", "tier": "open" });
    apply(
        &config,
        between.as_object().unwrap(),
        f.chat.holder_did(),
        f.now,
        "urn:uuid:00000000-0000-4000-8000-000000000934",
        None,
    )
    .unwrap()
    .unwrap();
    assert_eq!(offered(&config).len(), 1);
    assert!(
        with_offered(Vec::new(), &config).is_empty(),
        "no introduction, no offered room"
    );
    std::fs::remove_file(vta_agent_memory::connect::room_offer::registry_path(
        &config,
    ))
    .unwrap();
    let (chat_b, _) = common::did_key();
    let b = Introduction {
        id: "urn:uuid:00000000-0000-4000-8000-000000000931".into(),
        issued_at: f.now,
        chat_did: chat_b.clone(),
        owner_persona_did: v["ownerPersonaDid"].as_str().unwrap().into(),
        mediator_did: "did:webvh:QmMediator:mailbox.example.org".into(),
        vta_did: vta.clone(),
    };
    std::fs::write(
        introduction_path(&config),
        serde_json::to_string(&b).unwrap(),
    )
    .unwrap();
    // The owner opens under B: A's kept offer is not applied again, and recall does not read X.
    let reopened = Owner::open(&config, &agent_did, &vta, DateTime::UNIX_EPOCH).unwrap();
    assert!(
        offered(&config).is_empty(),
        "A's room is not restored from its inbox line"
    );
    assert!(
        !with_offered(Vec::new(), &config)
            .iter()
            .any(|r| r.room_id == room_x)
    );
    // Even a registry entry A wrote is not read while B is the pairing.
    let payload = json!({ "roomId": room_x, "hostDid": "did:webvh:QmHost:community.example", "tier": "open" });
    apply(
        &config,
        payload.as_object().unwrap(),
        f.chat.holder_did(),
        f.now,
        "urn:uuid:00000000-0000-4000-8000-000000000932",
        None,
    )
    .unwrap()
    .unwrap();
    assert_eq!(offered(&config).len(), 1);
    assert!(
        with_offered(Vec::new(), &config).is_empty(),
        "an entry from another pairing is not read"
    );
    // Control: B's own offer of the same room is read.
    apply(
        &config,
        payload.as_object().unwrap(),
        &chat_b,
        f.now + Duration::seconds(1),
        "urn:uuid:00000000-0000-4000-8000-000000000933",
        None,
    )
    .unwrap()
    .unwrap();
    assert!(
        with_offered(Vec::new(), &config)
            .iter()
            .any(|r| r.room_id == room_x)
    );
    drop(reopened);
}

#[tokio::test]
async fn an_owner_whose_configuration_cannot_be_read_marks_no_offer_as_differing() {
    use vta_agent_memory::connect::room_offer::offered;
    let v = vdc_vectors();
    let f = vdc_owner(v["ownerPersonaDid"].as_str().unwrap()).await;
    let config = f._dir.path().join("config.json");
    assert!(!config.exists(), "this fixture writes no configuration");
    let agent_did = f.agent_did.clone();
    let mut owner = f.owner;
    let others = json!(["keyring-memory-zzzzz99999"]);
    let msg = room_offer_message(
        &f.chat,
        &agent_did,
        "did:webvh:QmRoom:a.example",
        940,
        f.now - Duration::seconds(20),
        others.clone(),
    )
    .await;
    owner.handle(&msg, f.now).await.unwrap();
    assert!(
        !offered(&config)[0].contexts_differ,
        "nothing to compare with"
    );
    // Control: once the configuration names this agent's memories, an offer naming others differs.
    vta_agent_memory::config::Config {
        version: vta_agent_memory::config::CONFIG_VERSION,
        context_id: "keyring-memory-abcde12345".into(),
        identity: vta_agent_memory::config::Identity {
            service_name: "vta-agent-memory-test".into(),
            session_key: "connect:test".into(),
            sessions_dir: f._dir.path().join("sessions"),
            vta_did: "did:webvh:QmVta:vta.example.org".into(),
            operator_login: false,
        },
        recall_limit: 8,
        purpose: None,
        rooms: Vec::new(),
        bound_contexts: vec!["keyring-memory-abcde12345".into()],
    }
    .save(&config)
    .unwrap();
    let msg = room_offer_message(
        &f.chat,
        &agent_did,
        "did:webvh:QmRoom:b.example",
        941,
        f.now - Duration::seconds(10),
        others,
    )
    .await;
    owner.handle(&msg, f.now).await.unwrap();
    let b = offered(&config)
        .into_iter()
        .find(|r| r.room_id == "did:webvh:QmRoom:b.example")
        .unwrap();
    assert!(b.contexts_differ);
}

#[tokio::test]
async fn a_re_pair_to_the_same_chat_did_brings_its_rooms_back() {
    use vta_agent_memory::connect::introduction::Introduction;
    use vta_agent_memory::connect::room_offer::{offered, with_offered};
    let v = vdc_vectors();
    let f = vdc_owner(v["ownerPersonaDid"].as_str().unwrap()).await;
    let config = f._dir.path().join("config.json");
    let agent_did = f.agent_did.clone();
    let vta = intro()["valid"][0]["receiver"]["vtaDid"]
        .as_str()
        .unwrap()
        .to_string();
    let room_x = "did:webvh:QmRoom:x.example";
    let mut owner = f.owner;
    let msg = room_offer_message(
        &f.chat,
        &agent_did,
        room_x,
        950,
        f.now - Duration::seconds(10),
        json!([]),
    )
    .await;
    assert!(matches!(
        owner.handle(&msg, f.now).await.unwrap(),
        Handled::RoomOffer(_, Ok(_))
    ));
    drop(owner);
    start_after_pairing(&config, f.now, Some("did:key:zGranterA")).unwrap();
    assert!(
        offered(&config).is_empty(),
        "the re-pair removed the registry"
    );
    // The same chat identity is introduced again: one chatDid is one connection.
    let again = Introduction {
        id: "urn:uuid:00000000-0000-4000-8000-000000000951".into(),
        issued_at: f.now,
        chat_did: f.chat.holder_did().into(),
        owner_persona_did: v["ownerPersonaDid"].as_str().unwrap().into(),
        mediator_did: "did:webvh:QmMediator:mailbox.example.org".into(),
        vta_did: vta.clone(),
    };
    std::fs::write(
        introduction_path(&config),
        serde_json::to_string(&again).unwrap(),
    )
    .unwrap();
    Owner::open(&config, &agent_did, &vta, DateTime::UNIX_EPOCH).unwrap();
    assert_eq!(
        offered(&config).len(),
        1,
        "its kept offer is applied again at open"
    );
    assert!(
        with_offered(Vec::new(), &config)
            .iter()
            .any(|r| r.room_id == room_x)
    );
}

// --- the send queue across a restart -------------------------------------------------------------------------------

/// An owner of `vdc.json`'s agent with one VDC acceptance queued for its chat identity, and what it needs to reopen.
async fn owner_with_a_queued_acceptance() -> (VdcFixture, std::path::PathBuf, String) {
    use vta_agent_memory::connect::owner::VdcOutcome;
    let v = vdc_vectors();
    let mut f = vdc_owner(v["ownerPersonaDid"].as_str().unwrap()).await;
    let msg = grant_message(&f, &v["grant"], 960).await;
    assert!(matches!(
        f.owner.handle(&msg, f.now).await.unwrap(),
        Handled::Vdc(_, VdcOutcome::Accepted)
    ));
    let config = f._dir.path().join("config.json");
    let vta = intro()["valid"][0]["receiver"]["vtaDid"]
        .as_str()
        .unwrap()
        .to_string();
    (f, config, vta)
}

fn reopen(config: &std::path::Path, agent_did: &str, vta: &str) -> Owner {
    Owner::open(config, agent_did, vta, DateTime::UNIX_EPOCH).unwrap()
}

#[tokio::test]
async fn a_queued_acceptance_survives_a_restart_until_it_is_reported_sent() {
    use vta_agent_memory::connect::mediator::InboundSink;
    let (f, config, vta) = owner_with_a_queued_acceptance().await;
    let agent_did = f.agent_did.clone();
    let chat_did = f.chat.holder_did().to_string();
    // serve stops before the queue is sent.
    drop(f.owner);
    let mut owner = reopen(&config, &agent_did, &vta);
    let queued = owner.take_outgoing();
    assert_eq!(queued.len(), 1, "kept across the restart");
    assert_eq!(queued[0].recipient, chat_did);
    // Taken for sending, then the process stops before the send is reported: it is still kept (at least once).
    drop(owner);
    let mut owner = reopen(&config, &agent_did, &vta);
    let again = owner.take_outgoing();
    assert_eq!(again, queued, "an unreported send is kept");
    // Control: once reported sent, a restart no longer has it.
    owner.sent(&again[0]);
    drop(owner);
    let mut owner = reopen(&config, &agent_did, &vta);
    assert!(owner.take_outgoing().is_empty());
}

#[tokio::test]
async fn a_queue_for_another_pairing_is_not_sent_and_a_re_pair_drops_the_queue() {
    use vta_agent_memory::connect::mediator::{InboundSink, Outgoing};
    use vta_agent_memory::connect::owner::outgoing_path;
    let (f, config, vta) = owner_with_a_queued_acceptance().await;
    let agent_did = f.agent_did.clone();
    drop(f.owner);
    // A message kept for another chat identity is not sent to this pairing's.
    let kept: Vec<Outgoing> =
        serde_json::from_str(&std::fs::read_to_string(outgoing_path(&config)).unwrap()).unwrap();
    let mut mixed = kept.clone();
    mixed.push(Outgoing {
        recipient: "did:key:z6MkiCYBdNEg4Mi2tLFFt2RXjDZbechGkR4UbYu1ZL7JqFYh".into(),
        msg_type: types::VDC_ACCEPTANCE.into(),
        body: json!({}),
    });
    std::fs::write(
        outgoing_path(&config),
        serde_json::to_string(&mixed).unwrap(),
    )
    .unwrap();
    let mut owner = reopen(&config, &agent_did, &vta);
    assert_eq!(
        owner.take_outgoing(),
        kept,
        "only the current pairing's message"
    );
    drop(owner);
    // A re-pair removes the queue.
    start_after_pairing(&config, f.now, Some("did:key:zGranterB")).unwrap();
    assert!(!outgoing_path(&config).exists());
}

#[tokio::test]
async fn a_new_chat_identity_drops_what_was_queued_for_the_old_one() {
    use vta_agent_memory::connect::mediator::{InboundSink, Outgoing};
    use vta_agent_memory::connect::owner::outgoing_path;
    let (mut f, config, vta) = owner_with_a_queued_acceptance().await;
    let old_chat = f.chat.holder_did().to_string();
    let kept = |config: &std::path::Path| -> Vec<Outgoing> {
        serde_json::from_str(&std::fs::read_to_string(outgoing_path(config)).unwrap()).unwrap()
    };
    assert_eq!(kept(&config).len(), 1);
    // Control: introduced again to the SAME chat identity, the queue stays.
    let same = introduction_doc(
        &f.granter,
        &f.agent_did,
        &vta,
        &old_chat,
        &f.persona,
        "urn:uuid:00000000-0000-4000-8000-000000000902",
        "2026-11-20T11:00:40Z",
    )
    .await;
    assert!(matches!(
        f.owner.handle(&wrap(&same), f.now).await.unwrap(),
        Handled::Introduced(_)
    ));
    assert_eq!(
        kept(&config).len(),
        1,
        "the same chat identity keeps its queue"
    );
    // A new chat identity in the same process: nothing more goes to the old one, in memory or on disk.
    let (new_chat, _) = common::did_key();
    let new = introduction_doc(
        &f.granter,
        &f.agent_did,
        &vta,
        &new_chat,
        &f.persona,
        "urn:uuid:00000000-0000-4000-8000-000000000903",
        "2026-11-20T11:00:50Z",
    )
    .await;
    assert!(matches!(
        f.owner.handle(&wrap(&new), f.now).await.unwrap(),
        Handled::Introduced(_)
    ));
    assert!(
        f.owner.take_outgoing().is_empty(),
        "nothing is sent to the old chat identity"
    );
    assert!(kept(&config).is_empty(), "nor kept for it");
    drop(f.owner);
    let mut owner = reopen(&config, &f.agent_did, &vta);
    assert!(owner.take_outgoing().is_empty());
}

#[tokio::test]
async fn a_serve_still_running_through_a_re_pair_does_not_write_its_old_queue_back() {
    use vta_agent_memory::connect::mediator::InboundSink;
    use vta_agent_memory::connect::owner::outgoing_path;
    // Control: with no re-pair, reporting the send rewrites the file, now empty.
    let (mut f, config, _vta) = owner_with_a_queued_acceptance().await;
    let taken = f.owner.take_outgoing();
    f.owner.sent(&taken[0]);
    assert_eq!(
        std::fs::read_to_string(outgoing_path(&config))
            .unwrap()
            .trim(),
        "[]"
    );
    // `pair` runs in another process while this one serves: the queue and the introduction are removed.
    let (mut f, config, _vta) = owner_with_a_queued_acceptance().await;
    let taken = f.owner.take_outgoing();
    f.owner.hand_back(taken);
    let taken = f.owner.take_outgoing();
    start_after_pairing(&config, f.now, Some("did:key:zGranterB")).unwrap();
    assert!(!outgoing_path(&config).exists());
    // This process still holds the old queue in memory: handed back, it is not sent again to the old chat identity,
    // and reporting the earlier send writes nothing back.
    let old = taken[0].clone();
    f.owner.hand_back(taken);
    assert!(
        f.owner.take_outgoing().is_empty(),
        "nothing more goes to the old chat identity"
    );
    f.owner.sent(&old);
    assert!(
        !outgoing_path(&config).exists(),
        "the old queue is not written back"
    );
}

#[test]
fn the_send_queue_file_is_owner_only() {
    // A helper-free check on the file itself, written the way the owner writes it.
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (_f, config, _vta) = rt.block_on(owner_with_a_queued_acceptance());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use vta_agent_memory::connect::owner::outgoing_path;
        let mode = std::fs::metadata(outgoing_path(&config))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "{mode:o}");
    }
}

#[tokio::test]
async fn an_unreadable_queue_file_is_moved_aside_never_written_over() {
    use vta_agent_memory::connect::mediator::InboundSink;
    use vta_agent_memory::connect::owner::outgoing_path;
    let (f, config, vta) = owner_with_a_queued_acceptance().await;
    let agent_did = f.agent_did.clone();
    drop(f.owner);
    std::fs::write(outgoing_path(&config), "{ not json").unwrap();
    let mut owner = reopen(&config, &agent_did, &vta);
    assert!(owner.take_outgoing().is_empty());
    let aside: Vec<_> = std::fs::read_dir(config.parent().unwrap())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("connect-outgoing.json.unreadable-")
        })
        .collect();
    assert_eq!(aside.len(), 1, "moved aside");
    assert_eq!(
        std::fs::read_to_string(aside[0].path()).unwrap(),
        "{ not json"
    );
    // Control: a readable file is taken as it is, and nothing is moved aside.
    drop(owner);
    std::fs::remove_file(aside[0].path()).unwrap();
    let (f2, config2, vta2) = owner_with_a_queued_acceptance().await;
    let agent2 = f2.agent_did.clone();
    drop(f2.owner);
    let mut owner2 = reopen(&config2, &agent2, &vta2);
    assert_eq!(owner2.take_outgoing().len(), 1);
    assert!(
        !std::fs::read_dir(config2.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().contains("unreadable"))
    );
}

#[tokio::test]
async fn an_introduction_that_cannot_be_read_keeps_the_queue_and_only_a_re_pair_drops_it() {
    use vta_agent_memory::connect::mediator::InboundSink;
    // An introduction file that is there and is not an introduction says nothing about a re-pair: the queue is sent.
    let (mut f, config, _vta) = owner_with_a_queued_acceptance().await;
    std::fs::write(introduction_path(&config), "{ not an introduction").unwrap();
    assert_eq!(f.owner.take_outgoing().len(), 1, "kept and sent");
    // Control: removed, as `pair` removes it, the queue is dropped.
    let (mut f, config, _vta) = owner_with_a_queued_acceptance().await;
    std::fs::remove_file(introduction_path(&config)).unwrap();
    assert!(f.owner.take_outgoing().is_empty());
}

#[tokio::test]
async fn an_introduction_naming_another_id_drops_the_queue_and_the_same_id_keeps_it() {
    use vta_agent_memory::connect::introduction::Introduction;
    use vta_agent_memory::connect::mediator::InboundSink;
    // A re-pair whose new introduction is already on disk: another id, so the old queue is not sent.
    let (mut f, config, _vta) = owner_with_a_queued_acceptance().await;
    let mut on_disk: Introduction =
        serde_json::from_str(&std::fs::read_to_string(introduction_path(&config)).unwrap())
            .unwrap();
    on_disk.id = "urn:uuid:00000000-0000-4000-8000-000000000999".into();
    std::fs::write(
        introduction_path(&config),
        serde_json::to_string(&on_disk).unwrap(),
    )
    .unwrap();
    assert!(
        f.owner.take_outgoing().is_empty(),
        "another pairing's introduction"
    );
    // Control: the same introduction, untouched, keeps the queue.
    let (mut f, _config, _vta) = owner_with_a_queued_acceptance().await;
    assert_eq!(f.owner.take_outgoing().len(), 1);
}

#[tokio::test]
async fn a_queued_mention_report_of_this_pairing_is_signed_and_sent_and_an_earlier_pairings_is_not()
{
    use vta_agent_memory::connect::mediator::InboundSink;
    use vta_agent_memory::connect::others::report::{MENTION_REPORT, build};
    use vta_agent_memory::connect::others::windows::{pending_reports, queue_report};
    let (mut f, config, _vta) = owner_with_a_queued_acceptance().await;
    let chat = f.chat.holder_did().to_string();
    let payload = build("Ana", "Book club", 3, true).unwrap();
    queue_report(&config, "did:key:z6MkEarlierChat", payload.clone()).unwrap();
    queue_report(&config, &chat, payload).unwrap();
    f.owner.refill().await;
    let out = f.owner.take_outgoing();
    let reports: Vec<_> = out
        .iter()
        .filter(|o| o.msg_type == MENTION_REPORT)
        .collect();
    assert_eq!(reports.len(), 1, "only this pairing's");
    assert_eq!(reports[0].recipient, chat);
    assert_eq!(reports[0].body["type"], MENTION_REPORT);
    assert_eq!(reports[0].body["payload"]["member"], "Ana");
    assert_eq!(reports[0].body["payload"]["count"], 3);
    assert!(reports[0].body.get("proof").is_some(), "signed");
    assert!(
        pending_reports(&config).unwrap().is_empty(),
        "both passed by the cursor"
    );
    // Control: refilled again, nothing more is queued.
    f.owner.hand_back(out);
    let _ = f.owner.take_outgoing();
    f.owner.refill().await;
    assert!(
        f.owner
            .take_outgoing()
            .iter()
            .all(|o| o.msg_type != MENTION_REPORT)
    );
}

#[test]
fn a_re_pair_drops_the_mention_reports_and_their_windows() {
    use vta_agent_memory::connect::others::windows::{
        reports_cursor_path, reports_path, windows_path,
    };
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    for p in [
        windows_path(&config),
        reports_path(&config),
        reports_cursor_path(&config),
    ] {
        std::fs::write(&p, "x").unwrap();
    }
    start_after_pairing(&config, at("2026-11-29T12:00:00Z"), None).unwrap();
    for p in [
        windows_path(&config),
        reports_path(&config),
        reports_cursor_path(&config),
    ] {
        assert!(!p.exists(), "{}", p.display());
    }
}

#[test]
fn a_mention_reports_envelope_id_is_fixed_by_its_pairing_and_sequence() {
    use vta_agent_memory::connect::envelope::is_urn_uuid;
    use vta_agent_memory::connect::owner::report_envelope_id;
    let a = report_envelope_id("did:key:z6MkChat", 7);
    assert!(is_urn_uuid(&a), "{a}");
    assert_eq!(
        a,
        report_envelope_id("did:key:z6MkChat", 7),
        "a resend is the same document"
    );
    // Control: another report, or another pairing, is another id.
    assert_ne!(a, report_envelope_id("did:key:z6MkChat", 8));
    assert_ne!(a, report_envelope_id("did:key:z6MkOther", 7));
}

#[tokio::test]
async fn a_report_queued_again_after_a_stop_is_sent_under_the_same_id() {
    use vta_agent_memory::connect::mediator::InboundSink;
    use vta_agent_memory::connect::others::report::{MENTION_REPORT, build};
    use vta_agent_memory::connect::others::windows::{queue_report, reports_cursor_path};
    let (mut f, config, _vta) = owner_with_a_queued_acceptance().await;
    let chat = f.chat.holder_did().to_string();
    queue_report(&config, &chat, build("Ana", "Book club", 1, false).unwrap()).unwrap();
    f.owner.refill().await;
    let first: Vec<_> = f
        .owner
        .take_outgoing()
        .into_iter()
        .filter(|o| o.msg_type == MENTION_REPORT)
        .collect();
    // A stop before the cursor was kept: the next refill queues it again.
    std::fs::remove_file(reports_cursor_path(&config)).unwrap();
    f.owner.refill().await;
    let again: Vec<_> = f
        .owner
        .take_outgoing()
        .into_iter()
        .filter(|o| o.msg_type == MENTION_REPORT)
        .collect();
    assert_eq!(first.len(), 1);
    assert_eq!(again.len(), 1);
    assert_eq!(
        first[0].body["id"], again[0].body["id"],
        "Keyring drops the repeat by its id"
    );
}

#[test]
fn a_re_pair_resets_the_connect_settings_and_a_first_pair_leaves_none() {
    use vta_agent_memory::connect::settings::{Settings, path_beside};
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let settings_path = path_beside(&config);
    let shown = at("2026-11-28T10:00:00Z");
    // A first pair: no settings file is made, and the defaults read.
    start_after_pairing(&config, shown, None).unwrap();
    assert!(!settings_path.exists());
    assert_eq!(Settings::load(&settings_path), Settings::default());
    // The last agent's settings.
    Settings {
        answers_others: true,
        locale: "fr".into(),
        handle: Some("old-agent".into()),
        default_memory: None,
        memories: None,
    }
    .save(&settings_path)
    .unwrap();
    assert!(Settings::load(&settings_path).answers_others);
    // A re-pair resets them to the defaults.
    start_after_pairing(&config, shown + Duration::hours(1), None).unwrap();
    assert!(!settings_path.exists());
    assert_eq!(Settings::load(&settings_path), Settings::default());
}

/// A `room-withdraw` for `room`, signed by `signer`, as Keyring's carrier would send it.
async fn room_withdraw_message(
    signer: &HolderKey,
    agent_did: &str,
    room: &str,
    n: u32,
    issued: DateTime<Utc>,
) -> String {
    let payload = json!({ "roomId": room }).as_object().unwrap().clone();
    let doc = sign(
        signer,
        types::ROOM_WITHDRAW,
        &format!("urn:uuid:00000000-0000-4000-8000-{n:012}"),
        agent_did,
        issued,
        payload,
    )
    .await
    .unwrap();
    json!({ "id": doc["id"], "type": doc["type"], "body": doc }).to_string()
}

#[tokio::test]
async fn a_room_withdrawal_from_chat_did_removes_the_room_and_nobody_elses_does() {
    use vta_agent_memory::connect::room_offer::{WithdrawOutcome, offered};
    let v = vdc_vectors();
    let f = vdc_owner(v["ownerPersonaDid"].as_str().unwrap()).await;
    let config = f._dir.path().join("config.json");
    let agent_did = f.agent_did.clone();
    let room = "did:webvh:QmRoom:w.example";
    let mut owner = f.owner;
    let offer = room_offer_message(
        &f.chat,
        &agent_did,
        room,
        940,
        f.now - Duration::seconds(30),
        json!([]),
    )
    .await;
    assert!(matches!(
        owner.handle(&offer, f.now).await.unwrap(),
        Handled::RoomOffer(_, Ok(_))
    ));
    // A room member (any key but chatDid's) cannot withdraw it: the proof is not chatDid's.
    let (other_did, other_private) = common::did_key();
    let other = HolderKey::from_did_key(&other_did, &other_private).unwrap();
    let forged =
        room_withdraw_message(&other, &agent_did, room, 941, f.now - Duration::seconds(20)).await;
    assert!(matches!(
        owner.handle(&forged, f.now).await.unwrap(),
        Handled::Dropped(_)
    ));
    assert_eq!(
        offered(&config).len(),
        1,
        "a stranger's withdrawal changed nothing"
    );
    // chatDid's does.
    let msg = room_withdraw_message(
        &f.chat,
        &agent_did,
        room,
        942,
        f.now - Duration::seconds(10),
    )
    .await;
    assert!(matches!(
        owner.handle(&msg, f.now).await.unwrap(),
        Handled::RoomWithdraw(_, Ok(WithdrawOutcome::Removed { .. }))
    ));
    assert!(offered(&config).is_empty());
    // Idempotent: a second withdrawal (a new message) is a no-op.
    let again =
        room_withdraw_message(&f.chat, &agent_did, room, 943, f.now - Duration::seconds(5)).await;
    assert!(matches!(
        owner.handle(&again, f.now).await.unwrap(),
        Handled::RoomWithdraw(_, Ok(WithdrawOutcome::Unknown { .. }))
    ));
    // A restart applies the kept offer again, older than the withdrawal: the room stays out.
    let vta = intro()["valid"][0]["receiver"]["vtaDid"]
        .as_str()
        .unwrap()
        .to_string();
    drop(owner);
    Owner::open(&config, &agent_did, &vta, DateTime::UNIX_EPOCH).unwrap();
    assert!(
        offered(&config).is_empty(),
        "the old offer did not bring it back"
    );
    // A later offer is the explicit way back.
    let mut owner = Owner::open(&config, &agent_did, &vta, DateTime::UNIX_EPOCH).unwrap();
    let later = room_offer_message(&f.chat, &agent_did, room, 944, f.now, json!([])).await;
    assert!(matches!(
        owner
            .handle(&later, f.now + Duration::seconds(1))
            .await
            .unwrap(),
        Handled::RoomOffer(_, Ok(_))
    ));
    assert_eq!(offered(&config).len(), 1);
}

// --- the heartbeat (Keyring 283.18+ sends nothing until it has heard from the agent) ------------------------------

use vta_agent_memory::connect::mediator::InboundSink;
use vta_agent_memory::connect::owner::{HEARTBEAT_EVERY, HEARTBEAT_MIN_GAP, HeartbeatReason};

struct HbFixture {
    _dir: tempfile::TempDir,
    owner: Owner,
    chat_did: String,
    agent_did: String,
    /// The introduction, wrapped as Keyring's carrier sends it.
    intro: String,
    intro_issued_at: DateTime<Utc>,
    now: DateTime<Utc>,
}

/// A paired agent that holds its key and runs the session (`with_heartbeat`), not yet introduced; `intro` introduces it
/// to a chat identity this test holds.
async fn hb_fixture() -> HbFixture {
    let v = vdc_vectors();
    let agent = vdc_agent_key(&v);
    let agent_did = v["agentDid"].as_str().unwrap().to_string();
    let (granter_did, granter_private) = common::did_key();
    let granter = HolderKey::from_did_key(&granter_did, &granter_private).unwrap();
    let (chat_did, _) = common::did_key();
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    SeenIds::open(
        vta_agent_memory::connect::seen::path_beside(&config),
        DateTime::UNIX_EPOCH,
    )
    .unwrap();
    save_granter(
        &config,
        &Granter {
            did: granter_did,
            source: GranterSource::DeclaredByHand,
        },
    )
    .unwrap();
    let vta = intro()["valid"][0]["receiver"]["vtaDid"]
        .as_str()
        .unwrap()
        .to_string();
    let doc = introduction_doc(
        &granter,
        &agent_did,
        &vta,
        &chat_did,
        v["ownerPersonaDid"].as_str().unwrap(),
        "urn:uuid:00000000-0000-4000-8000-000000000a01",
        "2026-11-20T11:00:30Z",
    )
    .await;
    let owner = Owner::open(&config, &agent_did, &vta, DateTime::UNIX_EPOCH)
        .unwrap()
        .with_agent_key(agent)
        .with_heartbeat();
    HbFixture {
        _dir: dir,
        owner,
        chat_did,
        agent_did,
        intro: wrap(&doc),
        intro_issued_at: at("2026-11-20T11:00:30Z"),
        now: at("2026-11-20T11:01:00Z"),
    }
}

async fn introduced_hb_fixture() -> HbFixture {
    let mut f = hb_fixture().await;
    assert!(matches!(
        f.owner.handle(&f.intro.clone(), f.now).await.unwrap(),
        Handled::Introduced(_)
    ));
    f
}

fn heartbeats(out: &[vta_agent_memory::connect::mediator::Outgoing]) -> usize {
    out.iter()
        .filter(|o| o.msg_type == types::HEARTBEAT)
        .count()
}

#[tokio::test]
async fn no_heartbeat_before_an_introduction_and_one_at_once_after_it() {
    let mut f = hb_fixture().await;
    f.owner.session_up();
    assert_eq!(f.owner.heartbeat_due(f.now), None, "not introduced: none");
    assert_eq!(f.owner.queue_heartbeat_if_due(f.now).await.unwrap(), None);
    f.owner.refill().await;
    assert!(f.owner.take_outgoing().is_empty(), "nothing queued");
    // The introduction arrives: the heartbeat follows at once.
    assert!(matches!(
        f.owner.handle(&f.intro.clone(), f.now).await.unwrap(),
        Handled::Introduced(_)
    ));
    assert_eq!(
        f.owner.queue_heartbeat_if_due(f.now).await.unwrap(),
        Some(HeartbeatReason::Introduced)
    );
    let out = f.owner.take_outgoing();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].msg_type, types::HEARTBEAT);
    assert_eq!(
        out[0].recipient, f.chat_did,
        "to the introduced chatDid only"
    );
}

#[tokio::test]
async fn the_heartbeat_is_the_document_keyring_reads() {
    use vta_agent_memory::connect::envelope::{Expect, verify};
    let mut f = introduced_hb_fixture().await;
    f.owner.queue_heartbeat_if_due(f.now).await.unwrap();
    let out = f.owner.take_outgoing();
    let doc = &out[0].body;
    // Keyring's side: an envelope from the agent (`issuer` = agentDid) to its chat identity, every rule on.
    let dir = tempfile::tempdir().unwrap();
    let mut seen = SeenIds::open(dir.path().join("seen.json"), DateTime::UNIX_EPOCH).unwrap();
    let accepted = verify(
        doc,
        &Expect {
            receiver: &f.chat_did,
            issuer: &f.agent_did,
            now: f.now,
        },
        &mut seen,
    )
    .await
    .unwrap()
    .expect("Keyring's rules pass");
    assert_eq!(accepted.kind, "keyring/agent/heartbeat/1.0");
    assert_eq!(doc["type"], "keyring/agent/heartbeat/1.0");
    assert_eq!(doc["id"], json!(accepted.id));
    assert!(accepted.id.starts_with("urn:uuid:"));
    // The payload Keyring needs (`at`) and its version; `at` is the issuedAt, in whole seconds.
    assert_eq!(doc["payload"]["version"], "1.0");
    assert_eq!(doc["payload"]["at"], doc["issuedAt"]);
    let issued = doc["issuedAt"].as_str().unwrap();
    assert!(issued.ends_with('Z') && !issued.contains('.'), "{issued}");
    // Not before the introduction's issuedAt plus a second (Keyring compares with when it first sent it).
    assert!(accepted.issued_at >= f.intro_issued_at + Duration::seconds(1));
    assert!(accepted.issued_at <= f.now + Duration::seconds(60));
    // The same members as Keyring's own heartbeat vector (`vectors/control-messages.json`, "heartbeat").
    let mut members: Vec<&str> = doc
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    members.sort_unstable();
    assert_eq!(
        members,
        [
            "id",
            "issuedAt",
            "issuer",
            "payload",
            "proof",
            "recipient",
            "type"
        ]
    );
    let mut payload: Vec<&str> = doc["payload"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    payload.sort_unstable();
    assert_eq!(payload, ["at", "version"]);
    assert_eq!(doc["proof"]["proofPurpose"], "assertionMethod");
    assert_eq!(doc["proof"]["cryptosuite"], "eddsa-jcs-2022");
}

#[tokio::test]
async fn a_heartbeat_issued_in_the_introductions_second_is_moved_a_second_on() {
    use vta_agent_memory::connect::owner::heartbeat_issued_at;
    let f = introduced_hb_fixture().await;
    let i = f.owner.introduced().unwrap().clone();
    assert_eq!(
        heartbeat_issued_at(&i, i.issued_at),
        i.issued_at + Duration::seconds(1)
    );
    assert_eq!(heartbeat_issued_at(&i, f.now), f.now, "later: now");
    // A phone clock far ahead: never more than 60 s ahead of the agent's now.
    let early = i.issued_at - Duration::minutes(10);
    assert_eq!(
        heartbeat_issued_at(&i, early),
        early + Duration::seconds(60)
    );
}

#[tokio::test]
async fn an_introduction_sent_again_asks_for_a_heartbeat_held_by_the_gap() {
    let mut f = introduced_hb_fixture().await;
    f.owner.queue_heartbeat_if_due(f.now).await.unwrap();
    let first = f.owner.take_outgoing();
    f.owner.sent(&first[0]);
    // Keyring sends the same introduction again (it has not heard from the agent).
    let t = f.now + Duration::seconds(30);
    assert!(matches!(
        f.owner.handle(&f.intro.clone(), t).await.unwrap(),
        Handled::IntroductionRefused(why) if why == "repeated"
    ));
    assert_eq!(
        f.owner.queue_heartbeat_if_due(t).await.unwrap(),
        None,
        "within the gap"
    );
    assert!(f.owner.take_outgoing().is_empty());
    let later = f.now + HEARTBEAT_MIN_GAP;
    assert_eq!(
        f.owner.queue_heartbeat_if_due(later).await.unwrap(),
        Some(HeartbeatReason::IntroductionRepeated)
    );
    assert_eq!(heartbeats(&f.owner.take_outgoing()), 1);
}

#[tokio::test]
async fn a_session_that_comes_up_asks_for_one_and_the_beat_repeats_every_ten_minutes() {
    let mut f = introduced_hb_fixture().await;
    f.owner.queue_heartbeat_if_due(f.now).await.unwrap();
    f.owner.take_outgoing();
    assert_eq!(f.owner.heartbeat_due(f.now + Duration::seconds(59)), None);
    // The session drops and comes up again, several times in a minute: one heartbeat.
    for s in [5, 15, 25] {
        f.owner.session_up();
        assert_eq!(
            f.owner
                .queue_heartbeat_if_due(f.now + Duration::seconds(s))
                .await
                .unwrap(),
            None
        );
    }
    let t1 = f.now + HEARTBEAT_MIN_GAP;
    assert_eq!(
        f.owner.queue_heartbeat_if_due(t1).await.unwrap(),
        Some(HeartbeatReason::SessionUp)
    );
    assert_eq!(heartbeats(&f.owner.take_outgoing()), 1);
    // Then nothing until ten minutes have passed, and then the beat.
    for m in [1, 5, 9] {
        let t = t1 + Duration::minutes(m);
        assert_eq!(
            f.owner.queue_heartbeat_if_due(t).await.unwrap(),
            None,
            "{m} min"
        );
    }
    assert_eq!(
        f.owner
            .queue_heartbeat_if_due(t1 + HEARTBEAT_EVERY)
            .await
            .unwrap(),
        Some(HeartbeatReason::Periodic)
    );
    assert_eq!(heartbeats(&f.owner.take_outgoing()), 1);
    // A clock that went back does not stop the beat.
    assert_eq!(
        f.owner.heartbeat_due(t1 - Duration::hours(1)),
        Some(HeartbeatReason::Periodic)
    );
}

#[tokio::test]
async fn at_most_one_heartbeat_is_queued_and_it_is_kept_across_a_restart_until_sent() {
    let mut f = introduced_hb_fixture().await;
    f.owner.queue_heartbeat_if_due(f.now).await.unwrap();
    // Not sent (the mediator holds the agent's sends, say): the next one replaces it.
    let t = f.now + HEARTBEAT_EVERY;
    f.owner.queue_heartbeat_if_due(t).await.unwrap();
    let t = t + HEARTBEAT_EVERY;
    f.owner.queue_heartbeat_if_due(t).await.unwrap();
    let config = f._dir.path().join("config.json");
    let vta = intro()["valid"][0]["receiver"]["vtaDid"]
        .as_str()
        .unwrap()
        .to_string();
    let out = f.owner.take_outgoing();
    assert_eq!(out.len(), 1, "one, the newest");
    assert_eq!(
        out[0].body["issuedAt"],
        json!(vta_agent_memory::connect::envelope::wire_timestamp(t))
    );
    // Kept on disk like the acceptance, until the session reports it sent.
    let agent_did = f.agent_did.clone();
    drop(f.owner);
    let mut again = Owner::open(&config, &agent_did, &vta, DateTime::UNIX_EPOCH).unwrap();
    let kept = again.take_outgoing();
    assert_eq!(kept, out);
    again.sent(&kept[0]);
    drop(again);
    let mut third = Owner::open(&config, &agent_did, &vta, DateTime::UNIX_EPOCH).unwrap();
    assert!(third.take_outgoing().is_empty());
}

#[tokio::test]
async fn an_owner_that_does_not_run_the_session_sends_no_heartbeat() {
    let v = vdc_vectors();
    let mut f = vdc_owner(v["ownerPersonaDid"].as_str().unwrap()).await;
    f.owner.session_up();
    assert_eq!(f.owner.heartbeat_due(f.now), None);
    assert_eq!(
        f.owner
            .queue_heartbeat_if_due(f.now + Duration::hours(1))
            .await
            .unwrap(),
        None
    );
    f.owner.refill().await;
    assert!(f.owner.take_outgoing().is_empty());
}

// The owner's loop with a fake session: the heartbeat goes out through the session, once per session that comes up,
// and its log line says so without the document.

/// A shared buffer the log is written to.
#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);
impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

thread_local! {
    static CAPTURE: std::cell::RefCell<Option<LogBuf>> = const { std::cell::RefCell::new(None) };
}

/// Where the log goes: this thread's capture, if it has one, else nowhere.
struct ToCapture;
impl std::io::Write for ToCapture {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        CAPTURE.with(|c| {
            if let Some(buf) = c.borrow_mut().as_mut() {
                buf.write(b)
            } else {
                Ok(b.len())
            }
        })
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Capture this thread's log from here on. One global subscriber for the whole test binary (a per-thread default
/// meets callsites other tests' threads have already cached as uninterested), writing to the thread's own buffer.
fn capture_log() -> LogBuf {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let subscriber = tracing_subscriber::fmt()
            .with_writer(|| ToCapture)
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
    });
    let buf = LogBuf::default();
    CAPTURE.with(|c| *c.borrow_mut() = Some(buf.clone()));
    buf
}

struct HbPort {
    receives: std::cell::RefCell<usize>,
    sent: Arc<Mutex<Vec<(String, String, Value)>>>,
}
impl vta_agent_memory::connect::mediator::MediatorPort for HbPort {
    async fn receive(&self, _: u64) -> Result<Option<String>, vta_sdk::error::VtaError> {
        let mut n = self.receives.borrow_mut();
        *n += 1;
        // Two quiet polls, then the session drops.
        if *n <= 2 {
            Ok(None)
        } else {
            Err(vta_sdk::error::VtaError::DidcommTransport(
                "socket closed".into(),
            ))
        }
    }
    async fn send(
        &self,
        to: &str,
        kind: &str,
        body: Value,
    ) -> Result<(), vta_sdk::error::VtaError> {
        self.sent
            .lock()
            .unwrap()
            .push((to.into(), kind.into(), body));
        Ok(())
    }
}

struct HbSource {
    connects: usize,
    sent: Arc<Mutex<Vec<(String, String, Value)>>>,
}
impl vta_agent_memory::connect::owner::SessionSource for HbSource {
    type Port = HbPort;
    async fn connect(&mut self) -> anyhow::Result<(HbPort, String)> {
        self.connects += 1;
        // The second connect fails: no session comes up, so it asks for nothing.
        if self.connects == 2 {
            anyhow::bail!("the VTA did not answer");
        }
        Ok((
            HbPort {
                receives: std::cell::RefCell::new(0),
                sent: self.sent.clone(),
            },
            "did:webvh:QmMediator:mailbox.example.org".into(),
        ))
    }
    async fn reset(&mut self) {}
    async fn sleep(&mut self, _: std::time::Duration) {}
    fn now(&self) -> std::time::Instant {
        std::time::Instant::now()
    }
}

#[tokio::test]
async fn the_owner_loop_sends_a_heartbeat_through_the_session_and_logs_it_without_the_document() {
    use vta_agent_memory::connect::owner::run_reconnecting;
    let log = capture_log();

    let mut f = introduced_hb_fixture().await;
    let sent = Arc::new(Mutex::new(Vec::new()));
    let mut source = HbSource {
        connects: 0,
        sent: sent.clone(),
    };
    let mut refusals = Refusals(Arc::new(Mutex::new(Outbox::new())));
    let counter = Arc::new(Mutex::new(0usize));
    let c = counter.clone();
    // `stop` is asked once before each connect and once before each receive: 4 for a session (three receives), 1
    // for a failed connect. The 10th ask is the one before a fourth connect.
    let stop = move || {
        let mut n = c.lock().unwrap();
        *n += 1;
        *n >= 10
    };
    run_reconnecting(&mut source, &mut f.owner, &mut refusals, stop).await;
    let sent = sent.lock().unwrap();
    // Session 1: the heartbeat after the introduction (the session-up within its gap is the same one). Session 3
    // comes up within the minute too, so the gap holds it: one heartbeat in all, to chatDid only.
    assert_eq!(source.connects, 3);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].0, f.chat_did);
    assert_eq!(sent[0].1, types::HEARTBEAT);
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("heartbeat sent to the owner"))
        .collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert!(lines[0].contains("INFO"), "{}", lines[0]);
    let body = &sent[0].2;
    // No secrets and no document in the log: not the proof, not the payload, not the chat identity.
    for secret in [
        body["proof"]["proofValue"].as_str().unwrap(),
        "\"payload\"",
        "proofValue",
    ] {
        assert!(!text.contains(secret), "the log carries {secret}");
    }
    assert!(!lines[0].contains(&f.chat_did), "{}", lines[0]);
    // Nothing of the queue is left: reported sent.
    assert!(f.owner.take_outgoing().is_empty());
}

/// `serve`'s reconnect loop tells the sink of each session that comes up, and of no failed connect.
#[tokio::test]
async fn the_reconnect_loop_tells_the_owner_of_each_session_that_comes_up() {
    #[derive(Default)]
    struct Ups(usize);
    impl InboundSink for Ups {
        async fn accept(&mut self, _: &str) {}
        fn session_up(&mut self) {
            self.0 += 1;
        }
    }
    use vta_agent_memory::connect::owner::run_reconnecting;
    let mut source = HbSource {
        connects: 0,
        sent: Arc::new(Mutex::new(Vec::new())),
    };
    let mut ups = Ups::default();
    let mut refusals = Refusals(Arc::new(Mutex::new(Outbox::new())));
    let counter = Arc::new(Mutex::new(0usize));
    let c = counter.clone();
    run_reconnecting(&mut source, &mut ups, &mut refusals, move || {
        let mut n = c.lock().unwrap();
        *n += 1;
        *n >= 10
    })
    .await;
    assert_eq!(source.connects, 3);
    assert_eq!(ups.0, 2, "connects 1 and 3 came up; 2 failed");
}
