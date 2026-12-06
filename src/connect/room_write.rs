//! The agent's own records in a room (track 4's RM2; plan §3.6 and D52).
//!
//! A delegate is refused `rooms/keys/act`, so the VTA does not write for the agent. The agent mints a `write` leaf
//! with `rooms/keys/present` and sends `rooms/records/put/0.5` to the room's host itself. **D52's bounds, each held
//! here and each tested:**
//!
//! 1. **Only the hosts of rooms in the agent's room registry** (`connect-rooms.json`, the rooms Keyring offered it
//!    under the current pairing, [`super::room_offer::current`]):
//!    a room not there is refused before anything is asked of anyone ([`WriteRefusal::RoomNotOffered`]).
//! 2. **The endpoint is the one the host DID's document names**: its `TrustTaskHTTPS` service
//!    ([`trust_task_endpoint`]), never a URL from anywhere else.
//! 3. **The request is signed as `K_a`, with `recipient` the host DID** ([`build_request`]).
//! 4. **The answer is verified as the host DID**: its proof must name the host's own DID before it is verified
//!    ([`super::vdc::signed_by`]), so verifying resolves no other DID, and then it must verify as the host
//!    ([`check_answer`]).
//! 5. **Nothing is fetched by reference from a record**: the writer sends the body as given and dereferences nothing
//!    in it, and the only request it makes beyond the VTA is the one POST to the host's endpoint.
//! 6. **IP literals and private hosts are refused**: the endpoint must be `https` with a host that is a domain name,
//!    and pass the SDK's public-only guard ([`endpoint_allowed`]); the POST goes through the SDK's hardened
//!    foreign-fetch client, whose resolver refuses a name that answers with a private address.
//!
//! **The host lookup is held to D52's bounds by its own checks**, not by anything the environment sets: the real
//! port ([`NetworkHost`]) takes only a `did:webvh` on a public host name ([`host_did_allowed`]) before anything
//! resolves it, and will not start in a process that allows private DID hosts.
//!
//! Before the send, the writer records its intent in `connect-room-writes.jsonl` (owner-only, one JSON line per
//! write), so a restart can tell a write never sent from one sent whose answer was lost, by reading the room for the
//! record's `key`.

use std::future::Future;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use vta_sdk::error::VtaError;
use vta_sdk::trust_task_proof::{TrustTaskVmResolver, verify_trust_task_proof_value};
use vta_sdk::trust_task_sign::{HolderKey, build_signed_with};

use super::room_offer::OfferedRoom;

/// The host request that writes a record, at the version an open room's message, reply or reaction needs.
pub const PUT: &str = "https://trusttasks.org/spec/rooms/records/put/0.5";
/// The service a room host's DID document publishes for Trust Tasks over HTTPS.
pub const HOST_SERVICE: &str = "TrustTaskHTTPS";

pub fn intents_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-room-writes.jsonl")
}

/// What the writer needs of the agent's VTA: a `write` leaf, and the room profile's rule for the body's members.
pub trait RoomVta {
    fn present_write(&self, room_id: &str) -> impl Future<Output = Result<Value, VtaError>>;
    fn check_members(
        &self,
        room_id: &str,
        host_did: &str,
        body: &Value,
    ) -> impl Future<Output = Result<(), VtaError>>;
    /// The room profile's `recordMembers` as listed (`None`: no profile, or none listed), for a writer that must know
    /// whether a member the SDK's rule does not govern is listed (RM6's `delegation`, [`super::profile`]). By
    /// default `None`, which lists nothing, so a port that does not answer it is never written a name record.
    fn record_members(
        &self,
        _room_id: &str,
        _host_did: &str,
    ) -> impl Future<Output = Result<Option<Vec<String>>, VtaError>> {
        async { Ok(None) }
    }
}

impl RoomVta for vta_sdk::client::VtaClient {
    fn present_write(&self, room_id: &str) -> impl Future<Output = Result<Value, VtaError>> {
        self.room_present(room_id, "write")
    }
    fn check_members(
        &self,
        room_id: &str,
        host_did: &str,
        body: &Value,
    ) -> impl Future<Output = Result<(), VtaError>> {
        self.room_check_record_members(room_id, host_did, None, body)
    }
    fn record_members(
        &self,
        room_id: &str,
        host_did: &str,
    ) -> impl Future<Output = Result<Option<Vec<String>>, VtaError>> {
        self.room_record_members(room_id, host_did, None)
    }
}

/// What the writer needs of the network beyond the VTA: the host DID's document, a POST to the endpoint it names, and
/// a resolver to verify the host's answer with. [`NetworkHost`] is the real one.
pub trait HostPort {
    /// The host DID's resolved document, as JSON.
    fn host_document(&self, host_did: &str) -> impl Future<Output = Result<Value, String>>;
    /// POST `body` to `url`; the answer's body.
    fn post(&self, url: &str, body: String) -> impl Future<Output = Result<String, String>>;
    fn resolver(&self) -> &TrustTaskVmResolver;
}

/// How long a host's DID document is kept before it is resolved again. Hosts rarely move their endpoint; if one does, the
/// first failed POST drops the kept documents ([`DocCache::clear`]), so the wait is a bound, not a delay.
pub const HOST_DOCUMENT_TTL: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// Resolved host DID documents kept for [`HOST_DOCUMENT_TTL`], so a pass (and each write) does not resolve the same
/// host again. The clock is passed in so the expiry is testable.
#[derive(Default)]
pub struct DocCache {
    kept: std::sync::Mutex<std::collections::HashMap<String, (std::time::Instant, Value)>>,
}

impl DocCache {
    /// The document kept for `host_did`, if it was kept less than `ttl` before `now`.
    pub fn get(
        &self,
        host_did: &str,
        now: std::time::Instant,
        ttl: std::time::Duration,
    ) -> Option<Value> {
        let kept = self.kept.lock().ok()?;
        let (at, doc) = kept.get(host_did)?;
        (now.saturating_duration_since(*at) < ttl).then(|| doc.clone())
    }
    pub fn put(&self, host_did: &str, now: std::time::Instant, doc: Value) {
        if let Ok(mut kept) = self.kept.lock() {
            kept.insert(host_did.to_string(), (now, doc));
        }
    }
    /// Forget every kept document: a request to a host failed, so what was kept may name a moved endpoint.
    pub fn clear(&self) {
        if let Ok(mut kept) = self.kept.lock() {
            kept.clear();
        }
    }
}

/// The real host port: the SDK's shared DID resolver in local mode (never a resolver service named by the
/// environment), and its hardened foreign-fetch client.
pub struct NetworkHost {
    resolver: TrustTaskVmResolver,
    /// The DID client built when the port started, under the host policy of that moment, and the only one its
    /// document lookups use.
    did: affinidi_did_resolver_cache_sdk::DIDCacheClient,
    /// Host documents kept for [`HOST_DOCUMENT_TTL`], dropped when a request to a host fails.
    documents: DocCache,
}

impl NetworkHost {
    /// The real port. Refused in a process that allows private DID hosts (`VTA_ALLOW_PRIVATE_ENDPOINTS`, or the
    /// SDK's process-wide opt-in): the host lookup's bounds are D52's and do not widen with the environment.
    pub async fn new() -> anyhow::Result<Self> {
        anyhow::ensure!(
            !vta_sdk::resolver::allow_private_did_hosts(),
            "this process allows private DID hosts, so the agent does not write to room hosts from it"
        );
        let did = vta_sdk::resolver::shared_did_resolver(None)
            .await
            .map_err(|e| anyhow::anyhow!("the DID resolver did not start: {e}"))?;
        Ok(Self {
            resolver: TrustTaskVmResolver::new(did.clone()),
            did,
            documents: DocCache::default(),
        })
    }
}

impl NetworkHost {
    /// The lookup itself: the allowlist, then the document from the client kept from start-up. [`HostPort::host_document`]
    /// checks the setting first; this does not, so a test can show the kept client holds on its own.
    async fn lookup(&self, host_did: &str) -> Result<Value, String> {
        host_did_allowed(host_did)?;
        let resolved = self
            .did
            .resolve(host_did)
            .await
            .map_err(|e| format!("the room host's DID did not resolve: {e}"))?;
        serde_json::to_value(&resolved.doc).map_err(|e| e.to_string())
    }
}

impl HostPort for NetworkHost {
    async fn host_document(&self, host_did: &str) -> Result<Value, String> {
        // Each lookup checks the setting again, and resolves with the client kept from start-up: a setting changed
        // since then does not widen it.
        if vta_sdk::resolver::allow_private_did_hosts() {
            return Err(
                "this process now allows private DID hosts, so the room host is not looked up"
                    .into(),
            );
        }
        let now = std::time::Instant::now();
        if let Some(doc) = self.documents.get(host_did, now, HOST_DOCUMENT_TTL) {
            return Ok(doc);
        }
        let doc = self.lookup(host_did).await?;
        self.documents.put(host_did, now, doc.clone());
        Ok(doc)
    }
    async fn post(&self, url: &str, body: String) -> Result<String, String> {
        let posted = self.post_once(url, body).await;
        if posted.is_err() {
            // The endpoint a kept document names may have moved: resolve afresh on the next try.
            self.documents.clear();
        }
        posted
    }
    fn resolver(&self) -> &TrustTaskVmResolver {
        &self.resolver
    }
}

impl NetworkHost {
    async fn post_once(&self, url: &str, body: String) -> Result<String, String> {
        let answer = vta_sdk::http::foreign_fetch_client()
            .post(url)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| format!("the room host did not answer: {e}"))?;
        let status = answer.status().as_u16();
        let text = answer.text().await.map_err(|e| {
            format!("the room host's answer could not be read (HTTP {status}): {e}")
        })?;
        post_outcome(url, status, text)
    }
}

/// What a write did.
#[derive(Debug, Clone, PartialEq)]
pub struct Written {
    /// The record's key in the room.
    pub key: String,
    /// The host's answer payload.
    pub answer: Value,
    /// Members the room's profile does not list, dropped from the body before it was sent.
    pub dropped_members: Vec<String>,
}

/// Why a record was not written, each in its own words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteRefusal {
    /// The room is not one Keyring offered this agent (D52's first bound). Nothing was asked of anyone.
    RoomNotOffered(String),
    /// The VTA gave no `write` leaf: without one the agent does not write (plan §3.13).
    NoWriteLeaf(String),
    /// The room profile's rule for the body's members could not be read, so nothing was sent.
    ProfileUnreadable(String),
    /// The host's DID document names no `TrustTaskHTTPS` endpoint, or one this writer may not reach.
    NoReachableEndpoint(String),
    /// The host could not be reached, or its answer read.
    HostUnreachable(String),
    /// The answer is not signed by the host's own DID, or does not verify as it.
    AnswerNotFromHost(String),
    /// The host refused the write, with its code.
    HostRefused(String),
}

impl WriteRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::RoomNotOffered(_) => "room-not-offered",
            Self::NoWriteLeaf(_) => "no-write-leaf",
            Self::ProfileUnreadable(_) => "profile-unreadable",
            Self::NoReachableEndpoint(_) => "no-reachable-endpoint",
            Self::HostUnreachable(_) => "host-unreachable",
            Self::AnswerNotFromHost(_) => "answer-not-from-host",
            Self::HostRefused(_) => "host-refused",
        }
    }
}

/// What a POST's HTTP status and body come to. A 2xx body is the answer. A non-2xx response whose body is a JSON object
/// still goes on as the answer, because the host's own refusals are signed Trust Task error documents (HTTPS binding
/// section 4, for example a 400) and `check_answer` verifies them and names their code. Any other non-2xx response (a 405
/// with no body, a proxy's 502, a bare 401) has no document to verify: it is an error naming the status. The status is
/// logged, never a body or a payload.
pub fn post_outcome(url: &str, status: u16, text: String) -> Result<String, String> {
    if (200..300).contains(&status) {
        tracing::debug!(status, "the room host answered");
        return Ok(text);
    }
    tracing::warn!(status, "the room host answered with a non-success status");
    let is_document = serde_json::from_str::<Value>(&text).is_ok_and(|v| v.is_object());
    if is_document {
        Ok(text)
    } else {
        Err(format!(
            "the room host refused the request: HTTP {status} from {url}, with no Trust Task answer"
        ))
    }
}

/// D52's second bound: the URL a Trust Task is POSTed to for the `TrustTaskHTTPS` service the host DID's document names;
/// `None` when it names none, or more than one. The advertised `serviceEndpoint` is the Trust-Task base (HTTPS binding
/// 0.3 section 6.1: `<serviceEndpoint>` + `/trust-tasks`, a trailing `/` ignored), so the URL is the base with
/// `/trust-tasks` appended, unless the base already ends in `/trust-tasks`, which is tolerated rather than doubled.
pub fn trust_task_endpoint(document: &Value) -> Option<String> {
    let services = document.get("service")?.as_array()?;
    let named: Vec<String> = services
        .iter()
        .filter(|s| {
            let t = s.get("type");
            t.and_then(Value::as_str) == Some(HOST_SERVICE)
                || t.and_then(Value::as_array)
                    .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(HOST_SERVICE)))
        })
        .filter_map(|s| match s.get("serviceEndpoint") {
            Some(Value::String(u)) => Some(u.clone()),
            Some(Value::Object(o)) => o.get("uri").and_then(Value::as_str).map(str::to_string),
            _ => None,
        })
        .collect();
    match named.as_slice() {
        [one] => Some(compose_trust_task_url(one)),
        _ => None,
    }
}

/// The Trust-Task base with `/trust-tasks` appended (binding 0.3 section 6.1): a trailing `/` on the base is dropped
/// first, and a base that already ends in `/trust-tasks` is left as it is.
pub fn compose_trust_task_url(base: &str) -> String {
    let base = base.trim_end_matches('/');
    if base.ends_with("/trust-tasks") {
        base.to_string()
    } else {
        format!("{base}/trust-tasks")
    }
}

/// The room host DIDs the real lookup takes: a `did:webvh` whose host is a public host name, by the same rule as an
/// endpoint ([`endpoint_allowed`]). Any other method is refused before anything resolves it: a `did:scid` may name
/// another host to fetch from, and a `did:web` or `did:webs` may sit on an IP literal.
pub fn host_did_allowed(did: &str) -> Result<(), String> {
    let Some(host) = super::persona::webvh_host(did) else {
        return Err(format!("{did} is not a did:webvh, so it is not looked up"));
    };
    endpoint_allowed(&format!("https://{host}/"))
        .map_err(|why| format!("{did} is not on a public host name: {why}"))
}

/// D52's sixth bound: `https`, a host that is a domain name (never an IP literal), and the SDK's public-only guard.
pub fn endpoint_allowed(url: &str) -> Result<(), String> {
    let parsed = url::Url::parse(url).map_err(|e| format!("not a URL: {e}"))?;
    if parsed.scheme() != "https" {
        return Err(format!("{url} is not https"));
    }
    match parsed.host() {
        Some(url::Host::Domain(name)) if name.contains('.') => {}
        Some(url::Host::Domain(name)) => return Err(format!("{name} is not a public host name")),
        Some(_) => return Err(format!("{url} names an IP address, not a host name")),
        None => return Err(format!("{url} names no host")),
    }
    vta_sdk::http::guard_public_url(url).map_err(|e| e.to_string())
}

/// D52's third bound: the `rooms/records/put/0.5` request for `body` under `key`, signed as `key_a` (the agent's
/// `K_a`) with `recipient` the host DID.
pub async fn build_request(
    key_a: &HolderKey,
    room_id: &str,
    host_did: &str,
    record_key: &str,
    presentation: &Value,
    body: &Map<String, Value>,
) -> anyhow::Result<String> {
    let payload = json!({
        "roomId": room_id,
        "key": record_key,
        "presentation": presentation,
        "cleartext": body,
    });
    build_signed_with(PUT, payload, key_a, host_did)
        .await
        .map_err(|e| anyhow::anyhow!("the write request could not be signed: {e}"))
}

/// D52's fourth bound: the host's answer is signed by the host DID's own method (checked before anything is
/// resolved), verifies as the host DID, and is addressed to this agent. A refusal answer gives the host's code.
pub async fn check_answer(
    raw: &str,
    host_did: &str,
    agent_did: &str,
    resolver: &TrustTaskVmResolver,
) -> Result<Value, WriteRefusal> {
    let answer: Value = serde_json::from_str(raw)
        .map_err(|e| WriteRefusal::AnswerNotFromHost(format!("the answer is not JSON: {e}")))?;
    if !super::vdc::signed_by(&answer, host_did) {
        return Err(WriteRefusal::AnswerNotFromHost(
            "the answer's proof does not name the host's own DID".into(),
        ));
    }
    match verify_trust_task_proof_value(&answer, resolver).await {
        Ok(signer) if signer == host_did => {}
        Ok(signer) => {
            return Err(WriteRefusal::AnswerNotFromHost(format!(
                "the answer verifies as {signer}, not the host"
            )));
        }
        Err(e) => return Err(WriteRefusal::AnswerNotFromHost(e.to_string())),
    }
    if answer.get("recipient").and_then(Value::as_str) != Some(agent_did) {
        return Err(WriteRefusal::AnswerNotFromHost(
            "the answer is not addressed to this agent".into(),
        ));
    }
    if let Some(code) = answer
        .pointer("/payload/error/code")
        .or_else(|| answer.pointer("/error/code"))
        .and_then(Value::as_str)
    {
        return Err(WriteRefusal::HostRefused(code.to_string()));
    }
    Ok(answer.get("payload").cloned().unwrap_or(Value::Null))
}

/// One line of the intent log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Intent {
    pub key: String,
    pub room_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    pub at: DateTime<Utc>,
}

fn record_intent(config_path: &Path, intent: &Intent) -> anyhow::Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let path = intents_path(config_path);
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&path)?;
    writeln!(file, "{}", serde_json::to_string(intent)?)?;
    file.sync_all()?;
    Ok(())
}

/// The intents recorded beside `config_path`, oldest first.
pub fn intents(config_path: &Path) -> Vec<Intent> {
    std::fs::read_to_string(intents_path(config_path))
        .map(|raw| {
            raw.lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect()
        })
        .unwrap_or_default()
}

/// Write `body` to `room_id` as the agent, within D52's bounds, under `record_key`.
#[allow(clippy::too_many_arguments)]
pub async fn write(
    config_path: &Path,
    vta: &impl RoomVta,
    host: &impl HostPort,
    key_a: &HolderKey,
    room_id: &str,
    record_key: &str,
    body: Map<String, Value>,
    now: DateTime<Utc>,
) -> anyhow::Result<Result<Written, WriteRefusal>> {
    // 1. Only a room Keyring offered this agent, before anything is asked of anyone.
    let Some(room): Option<OfferedRoom> = super::room_offer::current(config_path)
        .into_iter()
        .find(|r| r.room_id == room_id)
    else {
        return Ok(Err(WriteRefusal::RoomNotOffered(room_id.to_string())));
    };
    // The room profile's members: one it does not list is dropped from the body, never sent.
    let mut body = body;
    let mut dropped_members = Vec::new();
    match vta
        .check_members(room_id, &room.host_did, &Value::Object(body.clone()))
        .await
    {
        Ok(()) => {}
        Err(VtaError::RecordMembersNotPermitted { refused, .. }) => {
            for member in &refused {
                body.remove(member);
            }
            dropped_members = refused;
        }
        Err(e) => return Ok(Err(WriteRefusal::ProfileUnreadable(e.to_string()))),
    }
    let presentation = match vta.present_write(room_id).await {
        Ok(reply) => reply.get("presentation").cloned().unwrap_or(reply),
        Err(e) => return Ok(Err(WriteRefusal::NoWriteLeaf(e.to_string()))),
    };
    // 2 and 6. The endpoint the host DID's document names, and only a public host name over https.
    let document = match host.host_document(&room.host_did).await {
        Ok(d) => d,
        Err(e) => return Ok(Err(WriteRefusal::NoReachableEndpoint(e))),
    };
    let Some(endpoint) = trust_task_endpoint(&document) else {
        return Ok(Err(WriteRefusal::NoReachableEndpoint(format!(
            "the host's DID document names no single {HOST_SERVICE} service"
        ))));
    };
    if let Err(why) = endpoint_allowed(&endpoint) {
        return Ok(Err(WriteRefusal::NoReachableEndpoint(why)));
    }
    // 3. Signed as K_a, to the host.
    let request = build_request(
        key_a,
        room_id,
        &room.host_did,
        record_key,
        &presentation,
        &body,
    )
    .await?;
    record_intent(
        config_path,
        &Intent {
            key: record_key.to_string(),
            room_id: room_id.to_string(),
            kind: body.get("kind").and_then(Value::as_str).map(str::to_string),
            at: now,
        },
    )?;
    let raw = match host.post(&endpoint, request).await {
        Ok(r) => r,
        Err(e) => return Ok(Err(WriteRefusal::HostUnreachable(e))),
    };
    // 4. The answer is the host's.
    Ok(
        match check_answer(&raw, &room.host_did, key_a.holder_did(), host.resolver()).await {
            Ok(answer) => Ok(Written {
                key: record_key.to_string(),
                answer,
                dropped_members,
            }),
            Err(refusal) => Err(refusal),
        },
    )
}

/// The lock every unit test takes while it changes the SDK's process-wide private-hosts opt-in, or relies on it being
/// off: the opt-in is shared by the whole unit-test binary, so two such tests must not overlap. A test that changes it
/// sets it back before releasing this lock.
#[cfg(test)]
pub(crate) static PRIVATE_HOSTS_OPT_IN: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The kept client on its own, with the setting's re-check bypassed: a private-hosts setting turned on after start-up
/// does not widen it. A unit test, because [`NetworkHost::lookup`] is not public. It turns the process-wide opt-in on
/// for a moment, under [`PRIVATE_HOSTS_OPT_IN`], so no other unit test shares that window.
#[cfg(test)]
mod kept_client {
    use std::net::{TcpListener, ToSocketAddrs};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::NetworkHost;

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

    #[test]
    fn the_kept_client_refuses_a_private_answer_after_the_setting_is_turned_on() {
        let _guard = super::PRIVATE_HOSTS_OPT_IN
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(kept_client_refuses());
    }

    async fn kept_client_refuses() {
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
        // Control: a resolver built now does reach the local host.
        let widened = vta_sdk::resolver::shared_did_resolver(None).await.unwrap();
        let _ = widened.resolve(&did).await;
        for _ in 0..50 {
            if hits.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let before = hits.load(Ordering::SeqCst);
        // The kept client, asked directly, does not.
        let kept = port.lookup(&did).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let after = hits.load(Ordering::SeqCst);
        vta_sdk::http::set_allow_private_endpoints(false);
        assert!(before > 0, "the widened resolver reached the local host");
        assert!(
            kept.is_err(),
            "the kept client looked up a private answer: {kept:?}"
        );
        assert_eq!(after, before, "no connection from the kept client");
    }
}
