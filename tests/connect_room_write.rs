//! The agent's own room records (RM2), held to D52's six bounds, each with a control, against a fake VTA and a fake
//! host whose answers are signed by the host's own `did:key`.

mod common;

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};
use vta_agent_memory::connect::room_write::{
    HostPort, PUT, RoomVta, WriteRefusal, build_request, check_answer, endpoint_allowed,
    host_did_allowed, intents, intents_path, post_outcome, trust_task_endpoint, write,
};
use vta_agent_memory::connect::vdc::signed_by;
use vta_sdk::error::VtaError;
use vta_sdk::trust_task_proof::{TrustTaskVmResolver, verify_trust_task_proof_value};
use vta_sdk::trust_task_sign::{HolderKey, build_signed_with};

/// The chat identity of the pairing the tests' rooms are offered under.
const CHAT: &str = "did:key:z6MkmYfXi4nM8PKsWHzYSta1cwf4pXwXwFWjc8SpqEoRC8XA";

/// Introduce `chat_did` beside `config`: the pairing whose offered rooms are read.
fn introduce(config: &std::path::Path, chat_did: &str) {
    let introduction = vta_agent_memory::connect::introduction::Introduction {
        id: "urn:uuid:00000000-0000-4000-8000-000000000301".into(),
        issued_at: chrono::Utc::now(),
        chat_did: chat_did.into(),
        owner_persona_did: "did:key:z6MkmPWFdqsD1P8hwxfqenM967xtrcCvBh59yAybUV4qJqHC".into(),
        mediator_did: "did:webvh:QmMediator:mailbox.example.org".into(),
        vta_did: "did:webvh:QmVta:vta.example.org".into(),
    };
    std::fs::write(
        vta_agent_memory::connect::owner::introduction_path(config),
        serde_json::to_string(&introduction).unwrap(),
    )
    .unwrap();
}

/// `room_offer::apply` from [`CHAT`], the current pairing, introduced first.
fn apply(
    config: &std::path::Path,
    payload: &serde_json::Map<String, serde_json::Value>,
    issued_at: chrono::DateTime<chrono::Utc>,
    offer_id: &str,
    bound: Option<&[String]>,
) -> anyhow::Result<
    Result<
        vta_agent_memory::connect::room_offer::OfferOutcome,
        vta_agent_memory::connect::room_offer::OfferRefusal,
    >,
> {
    if !vta_agent_memory::connect::owner::introduction_path(config).exists() {
        introduce(config, CHAT);
    }
    vta_agent_memory::connect::room_offer::apply(config, payload, CHAT, issued_at, offer_id, bound)
}

const ROOM: &str = "did:webvh:QmRoom:rooms.example";
/// The base the host DID advertises; the plugin posts to it with `/trust-tasks` appended.
const BASE: &str = "https://host.example/v1";
/// Where the plugin posts.
const ENDPOINT: &str = "https://host.example/v1/trust-tasks";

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

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-29T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

/// A configuration folder whose registry holds `ROOM`, hosted by `host_did`.
fn offered_room(host_did: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let offer = json!({ "version": "1.0", "roomId": ROOM, "hostDid": host_did, "tier": "open" });
    apply(
        &config,
        offer.as_object().unwrap(),
        now(),
        "urn:uuid:00000000-0000-4000-8000-000000000001",
        Some(&[] as &[String]),
    )
    .unwrap()
    .unwrap();
    (dir, config)
}

#[derive(Default)]
struct FakeVta {
    no_leaf: bool,
    refused_members: Vec<String>,
    calls: RefCell<usize>,
}

impl RoomVta for FakeVta {
    async fn present_write(&self, room_id: &str) -> Result<Value, VtaError> {
        *self.calls.borrow_mut() += 1;
        if self.no_leaf {
            return Err(VtaError::Validation(
                "no room-present grant for this room".into(),
            ));
        }
        Ok(
            json!({ "presentation": { "room": room_id, "leaf": "w" }, "expiresAt": "2026-11-29T12:05:00Z" }),
        )
    }
    async fn check_members(&self, room_id: &str, _: &str, _: &Value) -> Result<(), VtaError> {
        *self.calls.borrow_mut() += 1;
        if self.refused_members.is_empty() {
            Ok(())
        } else {
            Err(VtaError::RecordMembersNotPermitted {
                room_id: room_id.into(),
                refused: self.refused_members.clone(),
                listed: Vec::new(),
                unresolved: None,
            })
        }
    }
}

/// A host: its DID document, the POSTs it saw, and an answer signed by `signer` addressed to `answer_to`.
struct FakeHost {
    document: Value,
    signer: Party,
    answer_to: String,
    answer_payload: Value,
    posts: RefCell<Vec<(String, String)>>,
    /// Whether the intent log held a line when the POST arrived.
    intent_seen_at_post: RefCell<Option<bool>>,
    config: PathBuf,
    resolver: TrustTaskVmResolver,
    unreachable: bool,
    /// The DIDs whose document was asked for.
    asked: RefCell<Vec<String>>,
}

impl FakeHost {
    fn new(host: Party, agent_did: &str, config: &Path) -> Self {
        Self {
            document: json!({ "id": host.did, "service": [
                { "id": "#tt", "type": "TrustTaskHTTPS", "serviceEndpoint": BASE } ] }),
            signer: host,
            answer_to: agent_did.to_string(),
            answer_payload: json!({ "key": "k1", "version": 1 }),
            posts: RefCell::new(Vec::new()),
            intent_seen_at_post: RefCell::new(None),
            config: config.to_path_buf(),
            resolver: TrustTaskVmResolver::did_key_only(),
            unreachable: false,
            asked: RefCell::new(Vec::new()),
        }
    }
}

impl HostPort for FakeHost {
    async fn host_document(&self, host_did: &str) -> Result<Value, String> {
        self.asked.borrow_mut().push(host_did.to_string());
        Ok(self.document.clone())
    }
    async fn post(&self, url: &str, body: String) -> Result<String, String> {
        *self.intent_seen_at_post.borrow_mut() = Some(!intents(&self.config).is_empty());
        self.posts.borrow_mut().push((url.to_string(), body));
        if self.unreachable {
            return Err("connection refused".into());
        }
        build_signed_with(
            PUT,
            self.answer_payload.clone(),
            &self.signer.key,
            &self.answer_to,
        )
        .await
        .map_err(|e| e.to_string())
    }
    fn resolver(&self) -> &TrustTaskVmResolver {
        &self.resolver
    }
}

fn body(text: &str) -> Map<String, Value> {
    json!({ "kind": "message", "text": text })
        .as_object()
        .unwrap()
        .clone()
}

// --- bound 1: only the hosts of rooms in the registry ------------------------------------------------------------

#[tokio::test]
async fn a_room_keyring_did_not_offer_is_refused_before_anything_is_asked() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let vta = FakeVta::default();
    let h = FakeHost::new(host, &agent.did, &config);
    let other = "did:webvh:QmOther:rooms.example";
    assert_eq!(
        write(
            &config,
            &vta,
            &h,
            &agent.key,
            other,
            "k1",
            body("hi"),
            now()
        )
        .await
        .unwrap(),
        Err(WriteRefusal::RoomNotOffered(other.into()))
    );
    assert_eq!(*vta.calls.borrow(), 0, "the VTA was not asked");
    assert!(h.posts.borrow().is_empty(), "no host was contacted");
    // Control: the offered room is written.
    assert!(
        write(&config, &vta, &h, &agent.key, ROOM, "k1", body("hi"), now())
            .await
            .unwrap()
            .is_ok()
    );
    assert_eq!(h.posts.borrow().len(), 1);
}

// --- bound 2: the endpoint is the one the host DID's document names ----------------------------------------------

#[tokio::test]
async fn the_request_goes_to_the_endpoint_the_host_document_names_and_nowhere_else() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let vta = FakeVta::default();
    let h = FakeHost::new(host, &agent.did, &config);
    write(&config, &vta, &h, &agent.key, ROOM, "k1", body("hi"), now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(h.posts.borrow()[0].0, ENDPOINT);
    // A document naming no such service, or two, gives no endpoint, and nothing is sent.
    for services in [
        json!([]),
        json!([{ "type": "DIDCommMessaging", "serviceEndpoint": "https://x.example" }]),
        json!([{ "type": "TrustTaskHTTPS", "serviceEndpoint": "https://a.example/tt" },
                            { "type": "TrustTaskHTTPS", "serviceEndpoint": "https://b.example/tt" }]),
    ] {
        let doc = json!({ "service": services });
        assert_eq!(trust_task_endpoint(&doc), None, "{doc}");
        let (agent, host) = (party(), party());
        let (_dir, config) = offered_room(&host.did);
        let mut h = FakeHost::new(host, &agent.did, &config);
        h.document = doc;
        assert!(matches!(
            write(&config, &vta, &h, &agent.key, ROOM, "k1", body("hi"), now())
                .await
                .unwrap(),
            Err(WriteRefusal::NoReachableEndpoint(_))
        ));
        assert!(h.posts.borrow().is_empty());
    }
    // Control: one service, as a string or as an object with a `uri`, is the endpoint.
    assert_eq!(
        trust_task_endpoint(
            &json!({ "service": [{ "type": ["TrustTaskHTTPS"], "serviceEndpoint": { "uri": BASE } }] })
        ),
        Some(ENDPOINT.into())
    );
}

// --- the URL a Trust Task is posted to, and what a non-2xx status says -------------------------------------------

fn endpoint_of(base: &str) -> Option<String> {
    trust_task_endpoint(
        &json!({ "service": [{ "type": "TrustTaskHTTPS", "serviceEndpoint": base }] }),
    )
}

#[test]
fn the_base_gets_trust_tasks_appended_and_a_full_path_is_left_alone() {
    // Binding 0.3 section 6.1: the advertised endpoint is a base; the request URL is the base plus `/trust-tasks`.
    assert_eq!(
        endpoint_of("https://h.example"),
        Some("https://h.example/trust-tasks".into())
    );
    assert_eq!(
        endpoint_of("https://h.example/v1"),
        Some("https://h.example/v1/trust-tasks".into())
    );
    // A trailing slash is ignored, however many.
    assert_eq!(
        endpoint_of("https://h.example/v1/"),
        Some("https://h.example/v1/trust-tasks".into())
    );
    assert_eq!(
        endpoint_of("https://h.example//"),
        Some("https://h.example/trust-tasks".into())
    );
    // A base that already ends in `/trust-tasks` is not doubled, with or without a trailing slash.
    assert_eq!(
        endpoint_of("https://h.example/v1/trust-tasks"),
        Some("https://h.example/v1/trust-tasks".into())
    );
    assert_eq!(
        endpoint_of("https://h.example/v1/trust-tasks/"),
        Some("https://h.example/v1/trust-tasks".into())
    );
}

#[tokio::test]
async fn a_write_posts_to_the_base_with_trust_tasks_appended() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let h = FakeHost::new(host, &agent.did, &config);
    // The fixture advertises the bare base `https://host.example/v1`.
    assert_eq!(h.document["service"][0]["serviceEndpoint"], BASE);
    write(
        &config,
        &FakeVta::default(),
        &h,
        &agent.key,
        ROOM,
        "k1",
        body("hi"),
        now(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(h.posts.borrow()[0].0, ENDPOINT);
}

#[test]
fn a_non_success_status_with_no_task_answer_is_an_error_naming_the_status() {
    let url = "https://host.example/v1/trust-tasks";
    // The 405 an endpoint without `/trust-tasks` gives, with an empty body.
    let err = post_outcome(url, 405, String::new()).unwrap_err();
    assert!(err.contains("405") && err.contains(url), "{err}");
    // A proxy's HTML 502 and a JSON value that is not an object are no Trust Task answer either.
    assert!(
        post_outcome(url, 502, "<html>bad gateway</html>".into())
            .unwrap_err()
            .contains("502")
    );
    assert!(
        post_outcome(url, 500, "[]".into())
            .unwrap_err()
            .contains("500")
    );
    // The error never carries the body.
    assert!(
        !post_outcome(url, 502, "SECRET-BODY".into())
            .unwrap_err()
            .contains("SECRET-BODY")
    );
    // A 2xx body goes through as it is.
    assert_eq!(post_outcome(url, 200, "{}".into()), Ok("{}".into()));
    assert_eq!(
        post_outcome(url, 200, "not json".into()),
        Ok("not json".into())
    );
}

#[tokio::test]
async fn a_signed_error_on_a_400_keeps_the_hosts_code() {
    let (agent, host) = (party(), party());
    let signed = build_signed_with(
        PUT,
        json!({ "error": { "code": "malformedRequest" } }),
        &host.key,
        &agent.did,
    )
    .await
    .unwrap();
    let text = post_outcome("https://host.example/v1/trust-tasks", 400, signed).unwrap();
    let r = TrustTaskVmResolver::did_key_only();
    assert_eq!(
        check_answer(&text, &host.did, &agent.did, &r).await,
        Err(WriteRefusal::HostRefused("malformedRequest".into()))
    );
}

// --- bound 3: signed as K_a, with recipient the host DID ---------------------------------------------------------

#[tokio::test]
async fn the_request_is_signed_as_the_agent_and_addressed_to_the_host() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let vta = FakeVta::default();
    let host_did = host.did.clone();
    let h = FakeHost::new(host, &agent.did, &config);
    write(&config, &vta, &h, &agent.key, ROOM, "k1", body("hi"), now())
        .await
        .unwrap()
        .unwrap();
    let sent: Value = serde_json::from_str(&h.posts.borrow()[0].1).unwrap();
    assert_eq!(sent["type"], PUT);
    assert_eq!(sent["recipient"], host_did);
    assert_eq!(sent["issuer"], agent.did);
    assert_eq!(sent["payload"]["roomId"], ROOM);
    assert_eq!(sent["payload"]["key"], "k1");
    assert_eq!(sent["payload"]["cleartext"]["text"], "hi");
    assert!(sent["payload"]["presentation"].is_object());
    assert!(signed_by(&sent, &agent.did));
    assert_eq!(
        verify_trust_task_proof_value(&sent, &TrustTaskVmResolver::did_key_only())
            .await
            .unwrap(),
        agent.did
    );
    // Control: the same request built by another key does not verify as the agent.
    let other = party();
    let forged: Value = serde_json::from_str(
        &build_request(&other.key, ROOM, &host_did, "k1", &json!({}), &body("hi"))
            .await
            .unwrap(),
    )
    .unwrap();
    assert_ne!(
        verify_trust_task_proof_value(&forged, &TrustTaskVmResolver::did_key_only())
            .await
            .unwrap(),
        agent.did
    );
}

// --- bound 4: the answer is verified as the host DID -------------------------------------------------------------

#[tokio::test]
async fn an_answer_not_signed_by_the_host_or_not_to_this_agent_is_refused() {
    let (agent, host, stranger) = (party(), party(), party());
    let r = TrustTaskVmResolver::did_key_only();
    let payload = json!({ "key": "k1" });
    let by_host = build_signed_with(PUT, payload.clone(), &host.key, &agent.did)
        .await
        .unwrap();
    // Control: the host's own answer to this agent is taken.
    assert_eq!(
        check_answer(&by_host, &host.did, &agent.did, &r).await,
        Ok(payload.clone())
    );
    // Signed by someone else.
    let by_stranger = build_signed_with(PUT, payload.clone(), &stranger.key, &agent.did)
        .await
        .unwrap();
    assert!(matches!(
        check_answer(&by_stranger, &host.did, &agent.did, &r).await,
        Err(WriteRefusal::AnswerNotFromHost(_))
    ));
    // Its proof naming another DID's method is refused before anything is verified.
    let mut renamed: Value = serde_json::from_str(&by_host).unwrap();
    renamed["proof"]["verificationMethod"] = json!("did:webvh:QmOther:other.example#key-0");
    match check_answer(&renamed.to_string(), &host.did, &agent.did, &r).await {
        Err(WriteRefusal::AnswerNotFromHost(why)) => assert!(why.contains("own DID"), "{why}"),
        other => panic!("{other:?}"),
    }
    // Addressed to another agent.
    let to_other = build_signed_with(PUT, payload.clone(), &host.key, &stranger.did)
        .await
        .unwrap();
    assert!(matches!(
        check_answer(&to_other, &host.did, &agent.did, &r).await,
        Err(WriteRefusal::AnswerNotFromHost(_))
    ));
    // A refusal answer from the host gives its code.
    let refused = build_signed_with(
        PUT,
        json!({ "error": { "code": "rooms/records/put:recordTooLarge" } }),
        &host.key,
        &agent.did,
    )
    .await
    .unwrap();
    assert_eq!(
        check_answer(&refused, &host.did, &agent.did, &r).await,
        Err(WriteRefusal::HostRefused(
            "rooms/records/put:recordTooLarge".into()
        ))
    );
    // Through the writer: a host whose answer is signed by another key does not count as written.
    let (_dir, config) = offered_room(&host.did);
    let h = FakeHost {
        signer: stranger,
        ..FakeHost::new(party(), &agent.did, &config)
    };
    assert!(matches!(
        write(
            &config,
            &FakeVta::default(),
            &h,
            &agent.key,
            ROOM,
            "k1",
            body("hi"),
            now()
        )
        .await
        .unwrap(),
        Err(WriteRefusal::AnswerNotFromHost(_))
    ));
}

// --- bound 5: nothing is fetched by reference from a record ------------------------------------------------------

#[tokio::test]
async fn links_in_a_record_are_sent_as_text_and_never_followed() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let h = FakeHost::new(host, &agent.did, &config);
    let mut with_links = body("see https://evil.example/payload");
    with_links.insert(
        "file".into(),
        json!({ "url": "https://evil.example/f", "name": "f" }),
    );
    write(
        &config,
        &FakeVta::default(),
        &h,
        &agent.key,
        ROOM,
        "k1",
        with_links,
        now(),
    )
    .await
    .unwrap()
    .unwrap();
    let posts = h.posts.borrow().clone();
    assert_eq!(posts.len(), 1, "one request, and only to the host");
    assert_eq!(posts[0].0, ENDPOINT);
    let sent: Value = serde_json::from_str(&posts[0].1).unwrap();
    assert_eq!(
        sent["payload"]["cleartext"]["file"]["url"], "https://evil.example/f",
        "sent as text"
    );
    // Control: a record with no link makes the same one request.
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let h = FakeHost::new(host, &agent.did, &config);
    write(
        &config,
        &FakeVta::default(),
        &h,
        &agent.key,
        ROOM,
        "k1",
        body("hi"),
        now(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(h.posts.borrow().len(), 1);
}

// --- bound 6: IP literals and private hosts are refused ----------------------------------------------------------

#[tokio::test]
async fn an_endpoint_on_an_ip_literal_or_a_private_host_is_refused_and_nothing_is_sent() {
    for url in [
        "https://127.0.0.1/trust-tasks",
        "https://10.0.0.7/trust-tasks",
        "https://93.184.216.34/trust-tasks",
        "https://[::1]/trust-tasks",
        "https://localhost/trust-tasks",
        "https://host.local/trust-tasks",
        "https://host/trust-tasks",
        "http://host.example/trust-tasks",
        "https://user@host.example/trust-tasks",
    ] {
        assert!(endpoint_allowed(url).is_err(), "{url}");
        let (agent, host) = (party(), party());
        let (_dir, config) = offered_room(&host.did);
        let mut h = FakeHost::new(host, &agent.did, &config);
        h.document = json!({ "service": [{ "type": "TrustTaskHTTPS", "serviceEndpoint": url }] });
        assert!(
            matches!(
                write(
                    &config,
                    &FakeVta::default(),
                    &h,
                    &agent.key,
                    ROOM,
                    "k1",
                    body("hi"),
                    now()
                )
                .await
                .unwrap(),
                Err(WriteRefusal::NoReachableEndpoint(_))
            ),
            "{url}"
        );
        assert!(h.posts.borrow().is_empty(), "{url}: nothing sent");
    }
    // Control: a public host name over https.
    assert!(endpoint_allowed(ENDPOINT).is_ok());
}

// --- around the bounds ------------------------------------------------------------------------------------------

#[tokio::test]
async fn no_write_leaf_means_no_write_and_its_own_refusal() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let h = FakeHost::new(host, &agent.did, &config);
    let vta = FakeVta {
        no_leaf: true,
        ..FakeVta::default()
    };
    assert!(matches!(
        write(&config, &vta, &h, &agent.key, ROOM, "k1", body("hi"), now())
            .await
            .unwrap(),
        Err(WriteRefusal::NoWriteLeaf(_))
    ));
    assert!(h.posts.borrow().is_empty());
}

#[tokio::test]
async fn members_the_profile_does_not_list_are_dropped_and_reported() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let h = FakeHost::new(host, &agent.did, &config);
    let vta = FakeVta {
        refused_members: vec!["kind".into()],
        ..FakeVta::default()
    };
    let written = write(&config, &vta, &h, &agent.key, ROOM, "k1", body("hi"), now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(written.dropped_members, vec!["kind".to_string()]);
    let sent: Value = serde_json::from_str(&h.posts.borrow()[0].1).unwrap();
    assert!(sent["payload"]["cleartext"].get("kind").is_none());
    assert_eq!(sent["payload"]["cleartext"]["text"], "hi");
}

#[tokio::test]
async fn the_intent_is_recorded_before_the_send_and_kept_when_the_host_is_unreachable() {
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let mut h = FakeHost::new(host, &agent.did, &config);
    h.unreachable = true;
    assert!(matches!(
        write(
            &config,
            &FakeVta::default(),
            &h,
            &agent.key,
            ROOM,
            "k1",
            body("hi"),
            now()
        )
        .await
        .unwrap(),
        Err(WriteRefusal::HostUnreachable(_))
    ));
    assert_eq!(
        *h.intent_seen_at_post.borrow(),
        Some(true),
        "recorded before the send"
    );
    let recorded = intents(&config);
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        (recorded[0].key.as_str(), recorded[0].room_id.as_str()),
        ("k1", ROOM)
    );
    assert_eq!(recorded[0].kind.as_deref(), Some("message"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(intents_path(&config))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "{mode:o}");
    }
}

// --- the host lookup's own checks ---------------------------------------------------------------------------------

#[tokio::test]
async fn the_document_asked_for_is_the_registered_host_s_never_the_room_s() {
    let (agent, host) = (party(), party());
    let host_did = host.did.clone();
    let (_dir, config) = offered_room(&host_did);
    let h = FakeHost::new(host, &agent.did, &config);
    write(
        &config,
        &FakeVta::default(),
        &h,
        &agent.key,
        ROOM,
        "k1",
        body("hi"),
        now(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(*h.asked.borrow(), vec![host_did], "the host's DID, once");
    assert!(!h.asked.borrow().iter().any(|d| d == ROOM));
}

#[test]
fn the_real_lookup_takes_only_a_did_webvh_on_a_public_host_name() {
    for did in [
        "did:scid:vh:1:QmHost?src=localhost%3A8080",
        "did:scid:vh:1:QmHost?src=evil.example",
        "did:web:127.0.0.1",
        "did:web:host.example",
        "did:webs:host.example",
        "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        "did:peer:2.Ez6LS",
        "did:webvh:QmHost:127.0.0.1",
        "did:webvh:QmHost:10.0.0.7%3A8443",
        "did:webvh:QmHost:localhost%3A8443",
        "did:webvh:QmHost:host.local",
        "did:webvh:QmHost:host",
    ] {
        assert!(host_did_allowed(did).is_err(), "{did}");
    }
    // Control: a did:webvh on a public host name, with or without a port and a path.
    for did in [
        "did:webvh:QmHost:community.example",
        "did:webvh:QmHost:community.example%3A8443",
        "did:webvh:QmHost:community.example:rooms:host",
    ] {
        assert!(host_did_allowed(did).is_ok(), "{did}");
    }
}

#[tokio::test]
async fn a_profile_that_cannot_be_read_refuses_the_write_and_nothing_is_sent() {
    struct Unreadable;
    impl RoomVta for Unreadable {
        async fn present_write(&self, _: &str) -> Result<Value, VtaError> {
            Ok(json!({ "presentation": {} }))
        }
        async fn check_members(&self, _: &str, _: &str, _: &Value) -> Result<(), VtaError> {
            Err(VtaError::Other("the room profile could not be read".into()))
        }
    }
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let h = FakeHost::new(host, &agent.did, &config);
    assert!(matches!(
        write(
            &config,
            &Unreadable,
            &h,
            &agent.key,
            ROOM,
            "k1",
            body("hi"),
            now()
        )
        .await
        .unwrap(),
        Err(WriteRefusal::ProfileUnreadable(_))
    ));
    assert!(h.posts.borrow().is_empty());
    assert!(
        h.asked.borrow().is_empty(),
        "not even the host's document was asked for"
    );
}

#[tokio::test]
async fn a_room_recorded_by_another_pairing_is_not_written_and_nothing_is_asked() {
    let (agent, host) = (party(), party());
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    introduce(&config, CHAT);
    // The room, recorded as offered by another chat identity than the current pairing's.
    let offer = json!({ "version": "1.0", "roomId": ROOM, "hostDid": host.did, "tier": "open" });
    vta_agent_memory::connect::room_offer::apply(
        &config,
        offer.as_object().unwrap(),
        "did:key:z6MkiCYBdNEg4Mi2tLFFt2RXjDZbechGkR4UbYu1ZL7JqFYh",
        now(),
        "urn:uuid:00000000-0000-4000-8000-000000000001",
        Some(&[] as &[String]),
    )
    .unwrap()
    .unwrap();
    let vta = FakeVta::default();
    let h = FakeHost::new(host, &agent.did, &config);
    assert_eq!(
        write(&config, &vta, &h, &agent.key, ROOM, "k1", body("hi"), now())
            .await
            .unwrap(),
        Err(WriteRefusal::RoomNotOffered(ROOM.into()))
    );
    assert_eq!(*vta.calls.borrow(), 0, "the VTA was not asked");
    assert!(
        h.asked.borrow().is_empty(),
        "no host document was asked for"
    );
    assert!(h.posts.borrow().is_empty(), "nothing was sent");
    // Control: the same room recorded by the current pairing's chat identity is written.
    let (agent, host) = (party(), party());
    let (_dir, config) = offered_room(&host.did);
    let h = FakeHost::new(host, &agent.did, &config);
    assert!(
        write(
            &config,
            &FakeVta::default(),
            &h,
            &agent.key,
            ROOM,
            "k1",
            body("hi"),
            now()
        )
        .await
        .unwrap()
        .is_ok()
    );
}
