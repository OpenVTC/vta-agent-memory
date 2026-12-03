//! The agent's own name record in its rooms, with its delegation where the room's profile lists it (RM6; plan step
//! 7.15, §3.16): written at the first offer and again when the VDC is re-issued, only where the profile lists
//! `delegation`, and otherwise byte-identical to a plain name record. Against a fake VTA, whose profile listing each
//! test sets, and a fake host signing as its own `did:key`. The pair is `vdc.json`'s, published by its own agent.

mod common;

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use vta_agent_memory::connect::profile::{
    self, Delegation, Settled, delegation_path, keep, kept, profile_body, record_key, state_path,
    write_pending,
};
use vta_agent_memory::connect::room_write::{HostPort, PUT, RoomVta};
use vta_sdk::error::VtaError;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vta_sdk::trust_task_sign::{HolderKey, build_signed_with};

const ROOM: &str = "did:webvh:QmRoom:rooms.example";
/// The base the host DID advertises; the plugin posts to it with `/trust-tasks` appended.
const BASE: &str = "https://host.example/v1";
/// The generator's pinned seed for `vdc.json`'s `agentDid`, as `tests/connect_vdc.rs` has it.
const AGENT_SEED_HEX: &str = "2e300a2408279dc78cb144e112d487702331be147d7967296288bb49ecd02491";

fn fixture(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/agent-connect")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn at(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

/// Inside the vectors pair's window (2026-11-20T11:00Z to 11-27T11:00Z).
fn now() -> DateTime<Utc> {
    at("2026-11-21T12:00:00Z")
}

fn agent_key() -> HolderKey {
    let v = fixture("vdc.json");
    let seed: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&AGENT_SEED_HEX[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let private = multibase::encode(multibase::Base::Base58Btc, &seed);
    HolderKey::from_did_key(v["agentDid"].as_str().unwrap(), &private).unwrap()
}

fn party() -> HolderKey {
    let (did, private) = common::did_key();
    HolderKey::from_did_key(&did, &private).unwrap()
}

fn introduce(config: &Path, chat_did: &str) {
    let introduction = vta_agent_memory::connect::introduction::Introduction {
        id: "urn:uuid:00000000-0000-4000-8000-000000000601".into(),
        issued_at: Utc::now(),
        chat_did: chat_did.into(),
        owner_persona_did: fixture("vdc.json")["ownerPersonaDid"]
            .as_str()
            .unwrap()
            .into(),
        mediator_did: "did:webvh:QmMediator:mailbox.example.org".into(),
        vta_did: "did:webvh:QmVta:vta.example.org".into(),
    };
    std::fs::write(
        vta_agent_memory::connect::owner::introduction_path(config),
        serde_json::to_string(&introduction).unwrap(),
    )
    .unwrap();
}

fn offer(config: &Path, chat_did: &str, host_did: &str, handle: Option<&str>, n: u32) {
    let mut offer =
        json!({ "version": "1.0", "roomId": ROOM, "hostDid": host_did, "tier": "open" });
    if let Some(h) = handle {
        offer["handleToMention"] = json!(h);
    }
    vta_agent_memory::connect::room_offer::apply(
        config,
        offer.as_object().unwrap(),
        chat_did,
        now() + chrono::Duration::seconds(n as i64),
        &format!("urn:uuid:00000000-0000-4000-8000-{n:012}"),
        Some(&[] as &[String]),
    )
    .unwrap()
    .unwrap();
}

struct Setup {
    _dir: tempfile::TempDir,
    config: PathBuf,
    chat: String,
    agent: HolderKey,
    host: FakeHost,
}

/// `ROOM` offered by a chat identity with the vectors' handle, and the vectors' pair kept from it.
fn setup() -> Setup {
    setup_for(agent_key())
}

/// [`setup`], publishing as `agent`.
fn setup_for(agent: HolderKey) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let chat = party().holder_did().to_string();
    introduce(&config, &chat);
    let host = party();
    let handle = fixture("profile-record.json")["handleToMention"]
        .as_str()
        .unwrap()
        .to_string();
    offer(&config, &chat, host.holder_did(), Some(&handle), 1);
    let v = fixture("vdc.json");
    assert!(keep(&config, &chat, &v["grant"], &v["acceptance"]).unwrap());
    let host = FakeHost::new(host, agent.holder_did());
    Setup {
        _dir: dir,
        config,
        chat,
        agent,
        host,
    }
}

struct FakeVta {
    listed: RefCell<Result<Option<Vec<String>>, ()>>,
    asked: RefCell<usize>,
}

impl FakeVta {
    fn listing(members: &[&str]) -> Self {
        Self {
            listed: RefCell::new(Ok(Some(members.iter().map(|m| m.to_string()).collect()))),
            asked: RefCell::new(0),
        }
    }
}

impl RoomVta for FakeVta {
    async fn present_write(&self, room_id: &str) -> Result<Value, VtaError> {
        Ok(json!({ "presentation": { "room": room_id, "leaf": "w" } }))
    }
    async fn check_members(&self, _: &str, _: &str, _: &Value) -> Result<(), VtaError> {
        Ok(())
    }
    async fn record_members(&self, _: &str, _: &str) -> Result<Option<Vec<String>>, VtaError> {
        *self.asked.borrow_mut() += 1;
        self.listed
            .borrow()
            .clone()
            .map_err(|()| VtaError::Validation("the profile could not be read".into()))
    }
}

/// A VTA port that does not answer `record_members`: the trait's default.
struct DefaultVta;

impl RoomVta for DefaultVta {
    async fn present_write(&self, _: &str) -> Result<Value, VtaError> {
        Ok(json!({}))
    }
    async fn check_members(&self, _: &str, _: &str, _: &Value) -> Result<(), VtaError> {
        Ok(())
    }
}

struct FakeHost {
    document: Value,
    signer: HolderKey,
    answer_to: String,
    unreachable: RefCell<bool>,
    refuse: RefCell<Option<String>>,
    posts: RefCell<Vec<Value>>,
    resolver: TrustTaskVmResolver,
}

impl FakeHost {
    fn new(signer: HolderKey, agent_did: &str) -> Self {
        Self {
            document: json!({ "id": signer.holder_did(), "service": [
                { "id": "#tt", "type": "TrustTaskHTTPS", "serviceEndpoint": BASE } ] }),
            signer,
            answer_to: agent_did.into(),
            unreachable: RefCell::new(false),
            refuse: RefCell::new(None),
            posts: RefCell::new(Vec::new()),
            resolver: TrustTaskVmResolver::did_key_only(),
        }
    }

    /// Each posted record's cleartext, as the host received it.
    fn cleartexts(&self) -> Vec<Value> {
        self.posts
            .borrow()
            .iter()
            .map(|p| p["payload"]["cleartext"].clone())
            .collect()
    }
}

impl HostPort for FakeHost {
    async fn host_document(&self, _: &str) -> Result<Value, String> {
        Ok(self.document.clone())
    }
    async fn post(&self, _: &str, body: String) -> Result<String, String> {
        if *self.unreachable.borrow() {
            return Err("connection refused".into());
        }
        let request: Value = serde_json::from_str(&body).unwrap();
        self.posts.borrow_mut().push(request.clone());
        let payload = match self.refuse.borrow().as_deref() {
            Some(code) => json!({ "error": { "code": code } }),
            None => json!({ "key": request["payload"]["key"], "version": 1 }),
        };
        build_signed_with(PUT, payload, &self.signer, &self.answer_to)
            .await
            .map_err(|e| e.to_string())
    }
    fn resolver(&self) -> &TrustTaskVmResolver {
        &self.resolver
    }
}

fn pair() -> Delegation {
    let v = fixture("vdc.json");
    Delegation {
        chat_did: "did:key:z6MkChat".into(),
        grant: v["grant"].clone(),
        acceptance: v["acceptance"].clone(),
    }
}

// --- the shared vector -------------------------------------------------------------------------------------------

#[test]
fn the_builder_makes_the_vectors_records_byte_for_byte() {
    let p = fixture("profile-record.json");
    let v = fixture("vdc.json");
    assert_eq!(p["agentDid"], v["agentDid"]);
    let title = profile::title_from_handle(p["handleToMention"].as_str().unwrap()).unwrap();
    let listed = profile_body(&title, Some(&pair()));
    let plain = profile_body(&title, None);
    assert_eq!(Value::Object(listed.clone()), p["listed"]["body"]);
    assert_eq!(Value::Object(plain.clone()), p["notListed"]["body"]);
    // Byte for byte, as the writer serializes a body.
    assert_eq!(
        serde_json::to_string(&listed).unwrap(),
        serde_json::to_string(&p["listed"]["body"]).unwrap()
    );
    assert_eq!(
        serde_json::to_string(&plain).unwrap(),
        serde_json::to_string(&p["notListed"]["body"]).unwrap()
    );
}

#[tokio::test]
async fn the_published_pair_checks_as_keyring_reads_it() {
    // Keyring's reader takes the grant's issuer as the owner and the record's author as the agent (§3.16): the pair
    // the record carries checks that way with this crate's own verifier.
    let body = fixture("profile-record.json")["listed"]["body"].clone();
    let (grant, acceptance) = (
        &body["delegation"]["grant"],
        &body["delegation"]["acceptance"],
    );
    let owner = grant["issuer"].as_str().unwrap();
    let author = agent_key().holder_did().to_string();
    let resolver = TrustTaskVmResolver::did_key_only();
    vta_agent_memory::connect::vdc::check_grant(grant, owner, &author, &resolver)
        .await
        .unwrap();
    vta_agent_memory::connect::vdc::check_acceptance(acceptance, grant, owner, &author, &resolver)
        .await
        .unwrap()
        .unwrap();
}

// --- where it is written, and with what ---------------------------------------------------------------------------

#[tokio::test]
async fn a_room_that_lists_delegation_gets_the_name_record_with_the_pair() {
    let s = setup();
    let vta = FakeVta::listing(&["kind", "memberProfile", "delegation"]);
    let pass = write_pending(&s.config, &vta, &s.host, &s.agent, now())
        .await
        .unwrap();
    assert_eq!(
        pass.settled,
        vec![(
            ROOM.to_string(),
            Settled::Written {
                with_delegation: true
            }
        )]
    );
    let posts = s.host.posts.borrow();
    assert_eq!(posts.len(), 1);
    assert_eq!(
        posts[0]["payload"]["key"],
        json!(record_key(s.agent.holder_did()))
    );
    assert_eq!(posts[0]["payload"]["roomId"], json!(ROOM));
    assert_eq!(
        posts[0]["payload"]["cleartext"],
        fixture("profile-record.json")["listed"]["body"]
    );
}

#[tokio::test]
async fn a_room_that_does_not_list_delegation_gets_a_plain_name_record_byte_for_byte() {
    let s = setup();
    let vta = FakeVta::listing(&["kind", "memberProfile"]);
    let pass = write_pending(&s.config, &vta, &s.host, &s.agent, now())
        .await
        .unwrap();
    assert_eq!(
        pass.settled,
        vec![(
            ROOM.to_string(),
            Settled::Written {
                with_delegation: false
            }
        )]
    );
    let posts = s.host.posts.borrow();
    let sent = serde_json::to_string(&posts[0]["payload"]["cleartext"]).unwrap();
    let plain = serde_json::to_string(&profile_body("notes-helper", None)).unwrap();
    assert_eq!(sent, plain);
    assert_eq!(
        posts[0]["payload"]["cleartext"],
        fixture("profile-record.json")["notListed"]["body"]
    );
}

#[tokio::test]
async fn a_room_whose_profile_lists_no_name_record_is_written_nothing_and_not_asked_again() {
    let s = setup();
    for listed in [vec!["kind"], vec!["memberProfile", "delegation"], vec![]] {
        let s2 = setup();
        let vta = FakeVta::listing(&listed);
        let pass = write_pending(&s2.config, &vta, &s2.host, &s2.agent, now())
            .await
            .unwrap();
        assert_eq!(
            pass.settled,
            vec![(ROOM.to_string(), Settled::NotListed)],
            "{listed:?}"
        );
        assert!(s2.host.posts.borrow().is_empty(), "{listed:?}");
        // Settled for this offer and pair: the next pass asks nothing.
        let again = write_pending(&s2.config, &vta, &s2.host, &s2.agent, now())
            .await
            .unwrap();
        assert_eq!(again, profile::Pass::default());
        assert_eq!(*vta.asked.borrow(), 1);
    }
    // A VTA port that does not answer the listing lists nothing.
    let pass = write_pending(&s.config, &DefaultVta, &s.host, &s.agent, now())
        .await
        .unwrap();
    assert_eq!(pass.settled, vec![(ROOM.to_string(), Settled::NotListed)]);
    assert!(s.host.posts.borrow().is_empty());
}

#[tokio::test]
async fn a_room_offered_without_a_handle_gets_no_name_record() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let chat = party().holder_did().to_string();
    introduce(&config, &chat);
    let host = party();
    offer(&config, &chat, host.holder_did(), None, 1);
    let agent = agent_key();
    let host = FakeHost::new(host, agent.holder_did());
    let vta = FakeVta::listing(&["kind", "memberProfile", "delegation"]);
    let pass = write_pending(&config, &vta, &host, &agent, now())
        .await
        .unwrap();
    assert_eq!(pass.settled, vec![(ROOM.to_string(), Settled::NoName)]);
    assert!(host.posts.borrow().is_empty());
    assert_eq!(*vta.asked.borrow(), 0, "nothing asked of the VTA");
}

// --- when: the first offer, and each re-issue ---------------------------------------------------------------------

#[tokio::test]
async fn it_is_written_once_per_offer_and_again_when_the_vdc_is_reissued() {
    let s = setup();
    let vta = FakeVta::listing(&["kind", "memberProfile", "delegation"]);
    write_pending(&s.config, &vta, &s.host, &s.agent, now())
        .await
        .unwrap();
    // Control: nothing changed, nothing written.
    let again = write_pending(&s.config, &vta, &s.host, &s.agent, now())
        .await
        .unwrap();
    assert!(again.settled.is_empty());
    assert_eq!(s.host.posts.borrow().len(), 1);
    // A re-issued grant (a later validFrom; its proof is not this module's to check) is written again, with it.
    let mut reissued = fixture("vdc.json")["grant"].clone();
    reissued["validFrom"] = json!("2026-11-21T11:00:00Z");
    let acceptance = fixture("vdc.json")["acceptance"].clone();
    assert!(keep(&s.config, &s.chat, &reissued, &acceptance).unwrap());
    let pass = write_pending(&s.config, &vta, &s.host, &s.agent, now())
        .await
        .unwrap();
    assert_eq!(pass.settled.len(), 1);
    let posts = s.host.cleartexts();
    assert_eq!(posts.len(), 2);
    assert_eq!(posts[1]["delegation"]["grant"], reissued);
    assert_eq!(
        s.host.posts.borrow()[1]["payload"]["key"],
        json!(record_key(s.agent.holder_did())),
        "the same record, replaced"
    );
    // A newer offer for the room is written again too.
    offer(
        &s.config,
        &s.chat,
        s.host.signer.holder_did(),
        Some("notes-helper-6qsb"),
        2,
    );
    write_pending(&s.config, &vta, &s.host, &s.agent, now())
        .await
        .unwrap();
    assert_eq!(s.host.posts.borrow().len(), 3);
}

#[test]
fn an_earlier_issue_does_not_replace_a_later_one() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let v = fixture("vdc.json");
    let mut later = v["grant"].clone();
    later["validFrom"] = json!("2026-11-22T11:00:00Z");
    assert!(keep(&config, "did:key:z6MkChat", &later, &v["acceptance"]).unwrap());
    assert!(!keep(&config, "did:key:z6MkChat", &v["grant"], &v["acceptance"]).unwrap());
    assert_eq!(kept(&config).unwrap().grant, later);
    // Control: another pairing's grant replaces it, whatever its date.
    assert!(keep(&config, "did:key:z6MkOther", &v["grant"], &v["acceptance"]).unwrap());
    assert_eq!(kept(&config).unwrap().chat_did, "did:key:z6MkOther");
}

// --- which pair --------------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_pair_from_another_pairing_for_another_agent_or_lapsed_is_left_out() {
    let vta = || FakeVta::listing(&["kind", "memberProfile", "delegation"]);
    // Another pairing's.
    let s = setup();
    let v = fixture("vdc.json");
    keep(
        &s.config,
        "did:key:z6MkEarlierChat",
        &v["grant"],
        &v["acceptance"],
    )
    .unwrap();
    write_pending(&s.config, &vta(), &s.host, &s.agent, now())
        .await
        .unwrap();
    assert!(s.host.cleartexts()[0].get("delegation").is_none());
    // Another agent's: published by a key the pair was not issued to.
    let s = setup_for(party());
    write_pending(&s.config, &vta(), &s.host, &s.agent, now())
        .await
        .unwrap();
    assert_eq!(s.host.cleartexts().len(), 1);
    assert!(s.host.cleartexts()[0].get("delegation").is_none());
    // Lapsed: at the grant's validUntil.
    let s = setup();
    write_pending(
        &s.config,
        &vta(),
        &s.host,
        &s.agent,
        at("2026-11-27T11:00:00Z"),
    )
    .await
    .unwrap();
    assert!(s.host.cleartexts()[0].get("delegation").is_none());
    // Control: the same pair, inside its window, from this pairing, by its agent, is carried.
    let s = setup();
    write_pending(&s.config, &vta(), &s.host, &s.agent, now())
        .await
        .unwrap();
    assert!(s.host.cleartexts()[0].get("delegation").is_some());
}

#[tokio::test]
async fn once_the_pair_lapses_the_record_is_rewritten_without_it() {
    let s = setup();
    let vta = FakeVta::listing(&["kind", "memberProfile", "delegation"]);
    write_pending(&s.config, &vta, &s.host, &s.agent, now())
        .await
        .unwrap();
    write_pending(
        &s.config,
        &vta,
        &s.host,
        &s.agent,
        at("2026-11-28T00:00:00Z"),
    )
    .await
    .unwrap();
    let posts = s.host.cleartexts();
    assert_eq!(posts.len(), 2);
    assert!(posts[0].get("delegation").is_some());
    assert!(posts[1].get("delegation").is_none());
}

// --- failures ----------------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_failure_that_may_pass_is_tried_again_and_a_host_refusal_is_not() {
    let s = setup();
    let vta = FakeVta::listing(&["kind", "memberProfile", "delegation"]);
    *s.host.unreachable.borrow_mut() = true;
    let pass = write_pending(&s.config, &vta, &s.host, &s.agent, now())
        .await
        .unwrap();
    assert_eq!(
        pass.failed,
        vec![(ROOM.to_string(), "host-unreachable".to_string())]
    );
    *vta.listed.borrow_mut() = Err(());
    // After the first wait (30 s).
    let pass = write_pending(
        &s.config,
        &vta,
        &s.host,
        &s.agent,
        now() + chrono::Duration::seconds(30),
    )
    .await
    .unwrap();
    assert!(pass.failed[0].1.starts_with("profile-unreadable"));
    *vta.listed.borrow_mut() = Ok(Some(vec![
        "kind".into(),
        "memberProfile".into(),
        "delegation".into(),
    ]));
    *s.host.unreachable.borrow_mut() = false;
    *s.host.refuse.borrow_mut() = Some("rooms/records/put:invalidRecord".into());
    // After the second wait (60 s more).
    let pass = write_pending(
        &s.config,
        &vta,
        &s.host,
        &s.agent,
        now() + chrono::Duration::seconds(90),
    )
    .await
    .unwrap();
    assert_eq!(
        pass.settled,
        vec![(
            ROOM.to_string(),
            Settled::Refused {
                code: "rooms/records/put:invalidRecord".into()
            }
        )]
    );
    // Refused: not sent again until the next offer or re-issue.
    let pass = write_pending(
        &s.config,
        &vta,
        &s.host,
        &s.agent,
        now() + chrono::Duration::seconds(91),
    )
    .await
    .unwrap();
    assert_eq!(pass, profile::Pass::default());
    assert_eq!(s.host.posts.borrow().len(), 1);
}

#[test]
fn the_wait_after_a_failed_name_write_doubles_from_30_seconds_to_10_minutes() {
    let secs = |n| profile::retry_delay(n).num_seconds();
    assert_eq!(
        [secs(1), secs(2), secs(3), secs(4), secs(5), secs(6)],
        [30, 60, 120, 240, 480, 600]
    );
    assert_eq!(secs(7), 600);
    assert_eq!(secs(1000), 600, "no overflow, never past 10 minutes");
    assert_eq!(secs(0), 30);
}

#[tokio::test]
async fn a_failing_name_write_backs_off_instead_of_being_tried_every_pass() {
    let s = setup();
    let vta = FakeVta::listing(&["kind", "memberProfile", "delegation"]);
    *s.host.unreachable.borrow_mut() = true;
    let mut tried = Vec::new();
    // A pass every 5 s for 20 minutes.
    for step in 0..240i64 {
        let at = now() + chrono::Duration::seconds(step * 5);
        let before = *vta.asked.borrow();
        write_pending(&s.config, &vta, &s.host, &s.agent, at)
            .await
            .unwrap();
        if *vta.asked.borrow() > before {
            tried.push(step * 5);
        }
    }
    // 0, +30, +60, +120, +240, +480, then every 600 s: 0, 30, 90, 210, 450, 930, then 1530 is past 1200.
    assert_eq!(tried, vec![0, 30, 90, 210, 450, 930]);
    assert!(
        s.host.posts.borrow().is_empty(),
        "the host was unreachable throughout"
    );
    // A new offer is a new try at once, whatever the wait.
    let chat = s.chat.clone();
    let host = s.host.signer.holder_did().to_string();
    let handle = fixture("profile-record.json")["handleToMention"]
        .as_str()
        .unwrap()
        .to_string();
    offer(&s.config, &chat, &host, Some(&handle), 2);
    let before = *vta.asked.borrow();
    write_pending(
        &s.config,
        &vta,
        &s.host,
        &s.agent,
        now() + chrono::Duration::seconds(1195),
    )
    .await
    .unwrap();
    assert!(*vta.asked.borrow() > before);
    // Control: once the host answers, the room settles and the wait is forgotten.
    *s.host.unreachable.borrow_mut() = false;
    let pass = write_pending(
        &s.config,
        &vta,
        &s.host,
        &s.agent,
        now() + chrono::Duration::seconds(5000),
    )
    .await
    .unwrap();
    assert_eq!(pass.settled.len(), 1);
}

#[tokio::test]
async fn only_the_current_pairings_rooms_are_written() {
    let s = setup();
    // A new introduction: the room was offered by the earlier chat identity.
    introduce(&s.config, party().holder_did());
    let vta = FakeVta::listing(&["kind", "memberProfile", "delegation"]);
    let pass = write_pending(&s.config, &vta, &s.host, &s.agent, now())
        .await
        .unwrap();
    assert_eq!(pass, profile::Pass::default());
    assert!(s.host.posts.borrow().is_empty());
}

// --- files -------------------------------------------------------------------------------------------------------

#[tokio::test]
async fn the_files_are_owner_only_and_a_new_pairing_removes_them() {
    let s = setup();
    let vta = FakeVta::listing(&["kind", "memberProfile"]);
    write_pending(&s.config, &vta, &s.host, &s.agent, now())
        .await
        .unwrap();
    for path in [delegation_path(&s.config), state_path(&s.config)] {
        assert!(path.exists(), "{}", path.display());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
    vta_agent_memory::connect::owner::start_after_pairing(&s.config, now(), None).unwrap();
    assert!(!delegation_path(&s.config).exists());
    assert!(!state_path(&s.config).exists());
}
