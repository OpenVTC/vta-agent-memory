//! A fake VTA built from VTI's own demo transcript (A9, `tests/fixtures/hcp/vta-a9/`), a port of the TS client's
//! `test/vta-a9.ts`. Every document it answers is a copy of the transcript's document for that step, with only the
//! placeholders filled in (`<agent>`, `<vta>`, `<time>`, the ids, the token), then signed by the fake's own
//! `did:key`. So the agent is checked against the shapes the VTA really sends.
//!
//! What it does, as the VTA does (VTI main, vta-hcp; the demo contract §2):
//! - a reply's `threadId` is the request's `threadId` when it has one, else its `id` (VTI #2906);
//! - a request must carry an `authentication` proof that verifies as its issuer's, or it is answered with an
//!   unsigned `proofInvalid` (a pipeline error);
//! - `hcp/grants/request`: held with `trust-task-next-step` (the transcript's `retryAfter` 5, or [`FakeVta::set_hint`])
//!   until the person decides; once approved, each resubmission on the thread gets the same grant and a newly
//!   minted token, earlier tokens staying valid until the grant ends; a decline, or a hold that lapsed
//!   ([`HOLD_SECONDS`]), answers `permissionDenied` and no grant;
//! - `hcp/entries/query`, checked in the VTA's order (VTI #2939, trust-tasks #1427): an unknown token is
//!   `hcp:invalidToken` whoever sends it; any token of another VID's grant, live, revoked or expired, is
//!   `permissionDenied` (§6); only the owner hears `hcp:invalidToken` for a revoked or expired one (§13); then a
//!   purpose the grant does not cover is `permissionDenied` (§7); entries are capped at the lesser of `maxEntries`
//!   (default 5) and 20, never padded, each with `useUntil` = min(now + 1 h, the grant's `expiresAt`) (§5).
//!
//! - HCP V1's `hcp/grants/read-own` and `hcp/grants/relinquish`, which no VTI build serves yet: answered in the
//!   registry bundles' shapes (`tests/fixtures/hcp/bundles/`), with the transcript's own refusals, in the query's
//!   order (unknown token, another VID's, then the owner's dead token). read-own answers the grant as issued, its
//!   current status, and the directives; relinquish checks `grantId` is the token's grant (`permissionDenied`
//!   otherwise), ends the grant, records a `grant.revoked` audit event naming the client, and sends no notice.
//!   Each shape the fake assumes is listed in `tests/hcp_v1_shapes.rs`.
//!
//! - `hcp/grants/revoked` (the push engine, TS `sendNotice`): [`FakeVta::send_notice`] pushes one attempt of a
//!   grant's notice, the transcript's §11 as a fresh document with `threadId` = the grant's `noticeId` (minted
//!   once), to the VID the grant was issued to. It is delivered only by an acknowledgement: a `#response` on the
//!   notice's thread, from that VID, to the VTA. On delivery the fake records §17's `revocation.notified` event.
//!
//! - The person's directives (A7, VTI #2956: `hcp/directives/set` 0.1, vta-hcp `directives.rs`): set with
//!   [`FakeVta::set_directive`] as Keyring's governance `directives/set` would be (modelled as a method, not served
//!   on the wire: the agent never sends it), each held with a minted `urn:uuid:` `directiveId`, `setBy`
//!   `"context-subject"` and `createdAt` the clock in seconds, absent `categories`/`operators` left absent. Every
//!   `entries/query` answer carries the ones that apply to the client ([`FakeVta::directives_for`]): `operators`
//!   absent, or one matching the client's operator (VTI's `operator_matches`: a DNS domain matches the operator's
//!   host and its subdomains, anything else exactly); `categories` absent, or one of the categories disclosed in
//!   that answer; oldest first by (`createdAt`, `directiveId`). The client's operator is the agent's own VID, as on
//!   a VTA with no `[hcp] client_operator` (the transcript's), or [`FakeVta::set_client_operator`]'s. A client with
//!   no registration gets only the directives naming no operators; every client that holds a token is registered
//!   (at approval), so only [`FakeVta::directives_for`] with `None` shows that case. read-own (V1, unconfirmed)
//!   applies the same rule with every category counted as disclosed. [`FakeVta::set_directives`] replaces the held
//!   list as given, for shapes the VTA would not mint.
//!
//! Test modes, beyond the transcript:
//! - [`FakeVta::set_token_seconds`]: tokens that expire before their grant (`tokenExpiresAt` = the lesser of now +
//!   that and the grant's end); the fake then answers an expired token `hcp:invalidToken`.
//! - [`FakeVta::inject`]: for each of the next requests, documents sent on its thread before the real answer (a
//!   replay of the thread's last answer, an unsigned pipeline error claiming to be the VTA), or the answer dropped.
//! - [`FakeVta::disconnect`]: the transport to an agent goes away.
//!
//! Another agent reaches the same fake over its own pair ([`FakeVta::connect`], or [`FakeVta::connect_for`] to
//! push to a VID before it has sent anything).
//!
//! It runs on the other end of a [`MemTransport`] pair, in a spawned task, and reads the same [`ManualClock`] as
//! the agent under test.

#![allow(dead_code)]

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use std::time::Instant;

use serde_json::{Value, json};
use vta_agent_memory::hcp::clock::{Clock, ManualClock};
use vta_agent_memory::hcp::document::{self, timestamp};
use vta_agent_memory::hcp::transport::{HcpTransport, MemTransport};
use vta_agent_memory::hcp::uris;
use vta_agent_memory::hcp::wire::TrustTaskDoc;
use vta_sdk::did_key::generate_did_key;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vta_sdk::trust_task_sign::HolderKey;

/// The VTA's hold lifetime before the person decides (the consent request's `expiresAt`).
pub const HOLD_SECONDS: i64 = 300;
/// A grant's lifetime.
pub const GRANT_SECONDS: i64 = 4 * 3600;

/// The fake's own end for a persistent grant (the wire says null): later than any test's clock.
pub const PERSISTENT_END: &str = "9999-12-31T23:59:59Z";
/// How long a disclosed copy may be used.
pub const USE_SECONDS: i64 = 3600;
/// A query's default and greatest number of entries.
pub const DEFAULT_MAX: usize = 5;
pub const CAP: usize = 20;
/// The purpose the transcript's grant covers, and one it does not.
pub const PURPOSE: &str = "https://registry.trustoverip.org/dtg/purpose/task-execution/1";
pub const OTHER_PURPOSE: &str = "https://registry.trustoverip.org/dtg/purpose/personalisation/1";

/// One document of the transcript.
#[derive(Debug, Clone)]
pub struct A9Document {
    pub section: u32,
    pub from: String,
    pub to: String,
    pub carrier: String,
    pub type_uri: String,
    pub doc: Value,
}

pub fn golden_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/hcp/vta-a9/hcp_demo.transcript.golden.txt")
}

/// The transcript's documents, in order, each with its section and direction.
pub fn read_a9() -> Vec<A9Document> {
    let text = std::fs::read_to_string(golden_path()).expect("the vendored A9 transcript");
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut section = 0;
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        if let Some(rest) = line.strip_prefix("=== ") {
            section = rest
                .split('.')
                .next()
                .and_then(|n| n.parse().ok())
                .unwrap_or(section);
        }
        if let Some(arrow) = line.strip_prefix("--> ") {
            // "<from> -> <to> (<carrier>) <type>"
            let (parties, rest) = arrow.split_once(" (").expect("an arrow line");
            let (from, to) = parties.split_once(" -> ").expect("from -> to");
            let (carrier, type_uri) = rest.split_once(") ").expect("(carrier) type");
            let mut j = i + 1;
            while lines[j] != "}" {
                j += 1;
            }
            let doc: Value = serde_json::from_str(&lines[i + 1..=j].join("\n")).expect("JSON");
            out.push(A9Document {
                section,
                from: from.to_string(),
                to: to.to_string(),
                carrier: carrier.to_string(),
                type_uri: type_uri.to_string(),
                doc,
            });
            i = j;
        }
        i += 1;
    }
    out
}

/// The grant request the transcript's agent sends (§1): its payload.
pub fn a9_ask() -> Value {
    read_a9()
        .into_iter()
        .find(|d| d.section == 1 && d.from == "Agent client")
        .expect("§1's grant request")
        .doc["payload"]
        .clone()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldState {
    Pending,
    Approved,
    Declined,
}

#[derive(Debug, Clone)]
struct Hold {
    state: HoldState,
    held_at: chrono::DateTime<chrono::Utc>,
    grant_id: Option<String>,
}

/// What the fake does around one request's answer ([`FakeVta::inject`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inject {
    /// Before the answer, re-send the last answer sent on the request's thread, byte for byte (a mediator
    /// re-delivering it, or a replay).
    ReplayLast,
    /// Before the answer, send an unsigned `trust-task-error` `proofInvalid` on the thread, claiming the VTA as its
    /// issuer: anyone could send it.
    UnsignedError,
    /// Before the answer, send a forgery of it: the answer under a new id with its payload changed, the VTA's proof
    /// left as it was (so it no longer verifies). It carries whatever the answer carries, a token included.
    Forged,
    /// Do not send the answer (it is still computed: an approved grant still mints its token).
    Drop,
}

/// A grant as the fake keeps it.
#[derive(Debug, Clone)]
pub struct FakeGrant {
    pub grant_id: String,
    pub client: String,
    pub thread_id: String,
    pub expires_at: String,
    pub purposes: Vec<String>,
    pub categories: Vec<String>,
    pub revoked: bool,
    /// Whether the agent gave it up (hcp/grants/relinquish); `revoked` is then true too.
    pub relinquished: bool,
    /// The grant as the fake issued it (the grant answer's `grant`), for hcp/grants/read-own.
    pub issued: Value,
    /// Every token minted under the grant, oldest first.
    pub tokens: Vec<String>,
    /// Each token's `tokenExpiresAt`, in the same order.
    pub token_expires: Vec<String>,
}

/// One request the fake answered.
#[derive(Debug, Clone)]
pub struct Exchange {
    /// The request as received: its text and parsed envelope.
    pub request_text: String,
    pub request: TrustTaskDoc,
    pub reply_thread_id: Option<String>,
    pub reply_type: String,
    /// The answer as sent.
    pub reply_text: String,
}

#[derive(Default)]
struct State {
    holds: HashMap<String, Hold>,
    grants: Vec<FakeGrant>,
    received: Vec<Exchange>,
    /// The `hcp/*` tasks discovery lists; every one the fake serves when unset.
    served: Option<Vec<String>>,
    /// While set, discovery answers `permissionDenied`, as a VTA older than VTI #2962 does.
    discovery_denied: bool,
    /// While set, hcp/grants/relinquish answers `unavailable` (retryable) and ends nothing.
    relinquish_unavailable: bool,
    /// The discovery requests received (they are not in `received`, nor do they use up an injection).
    discoveries: Vec<TrustTaskDoc>,
    hint: Option<Value>,
    tokens_minted: u32,
    /// The person's entries: text and category, newest first.
    entries: Vec<(String, String)>,
    /// The VTA's end of each agent's pair, by the agent's VID (the latest pair it used).
    ends: HashMap<String, Arc<MemTransport>>,
    /// Each grant's notice, by grant id.
    notices: HashMap<String, FakeNotice>,
    /// Every document an agent sent that answered something of the fake's (acks, errors), in order.
    answers: Vec<TrustTaskDoc>,
    /// The latest `useUntil` disclosed under each grant.
    last_use_until: HashMap<String, String>,
    /// §17's audit events the fake recorded.
    audit: Vec<Value>,
    /// While set, the next query's answer is computed at once but sent only when this is notified.
    hold_next_query: Option<Arc<tokio::sync::Notify>>,
    /// How long a token lasts, when shorter than its grant.
    token_seconds: Option<i64>,
    /// What to do around each of the next requests' answers, in order.
    inject: VecDeque<Vec<Inject>>,
    /// The last answer sent on each thread, as sent.
    last_reply: HashMap<String, String>,
    /// The person's directives as held, in the order set; each answer filters and sorts them.
    directives: Vec<Value>,
    /// The VTA's `[hcp] client_operator`: every client's operator id when set; the client's own VID when not.
    client_operator: Option<String>,
    /// While set, grants issued from now on are persistent: `grantType` `persistent`, `expiresAt` null.
    persistent: bool,
    /// While set, hcp/grants/read-own answers a live grant with this `status` instead of `active`.
    read_own_status: Option<String>,
}

/// One revocation notice of the push engine: minted once per grant, attempted until acknowledged.
#[derive(Debug, Clone, Default)]
pub struct FakeNotice {
    pub notice_id: String,
    pub attempts: Vec<NoticeAttempt>,
    pub delivered: bool,
    lose_ack: bool,
}

/// One delivery attempt: the notice sent, and the acknowledgement that came back (none when lost).
#[derive(Debug, Clone)]
pub struct NoticeAttempt {
    pub notice: TrustTaskDoc,
    /// The notice as sent.
    pub text: String,
    pub ack: Option<TrustTaskDoc>,
    /// Whatever the agent answered, kept even when the acknowledgement was "lost".
    pub answer: Option<TrustTaskDoc>,
}

/// The fake VTA. See the module docs.
#[derive(Clone)]
pub struct FakeVta {
    pub vid: String,
    key: HolderKey,
    pub clock: ManualClock,
    golden: Arc<Vec<A9Document>>,
    state: Arc<Mutex<State>>,
}

impl FakeVta {
    /// Starts the fake on one end of a new pair, reading `clock`; returns it and the agent's end.
    pub fn start(clock: ManualClock) -> (FakeVta, MemTransport) {
        let (did, private_key, _) = generate_did_key().expect("a did:key");
        let key = HolderKey::from_did_key(&did, private_key).expect("its key");
        let fake = FakeVta {
            vid: did,
            key,
            clock,
            golden: Arc::new(read_a9()),
            state: Arc::default(),
        };
        fake.set_entries(&[("Prefers a window seat", "preferences")]);
        let agent_end = fake.connect();
        (fake, agent_end)
    }

    /// Another pair to the same fake, for another agent: returns that agent's end.
    pub fn connect(&self) -> MemTransport {
        self.pair(None)
    }

    /// Another pair to the same fake for the agent `vid`, which the fake pushes to from now on: a reconnect.
    pub fn connect_for(&self, vid: &str) -> MemTransport {
        self.pair(Some(vid))
    }

    fn pair(&self, vid: Option<&str>) -> MemTransport {
        let (agent_end, vta_end) = MemTransport::pair();
        let vta_end = Arc::new(vta_end);
        if let Some(vid) = vid {
            self.lock().ends.insert(vid.to_string(), vta_end.clone());
        }
        let serving = self.clone();
        tokio::spawn(async move { serving.serve(vta_end).await });
        agent_end
    }

    /// The person's entries, newest first (the transcript's §5 entry by default).
    pub fn set_entries(&self, entries: &[(&str, &str)]) {
        self.lock().entries = entries
            .iter()
            .map(|(t, c)| (t.to_string(), c.to_string()))
            .collect();
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    // ---- The person, and what the test reads ---------------------------------------------------------------------

    /// Replaces the held directives with `directives` as given (no id, `setBy` or `createdAt` filled in), for shapes
    /// the VTA would not mint. Each answer still filters and sorts them as [`FakeVta::directives_for`] does.
    pub fn set_directives(&self, directives: Vec<Value>) {
        self.lock().directives = directives;
    }

    /// `hcp/directives/set` 0.1 as the VTA handles Keyring's governance request (VTI #2956), modelled as a method:
    /// `body` is the request payload. A body carrying an `accessToken` is refused (`permissionDenied`: a Context
    /// Client's token on a governance task), as is an empty `operators` or `categories` (the schema's `minItems`);
    /// nothing is held then. Otherwise the directive is held with a minted `directiveId`, `setBy`
    /// `"context-subject"` and `createdAt` now (seconds), absent members left absent, and the answer payload
    /// `{ directive }` is returned.
    pub fn set_directive(&self, body: Value) -> Result<Value, String> {
        if body.get("accessToken").is_some() {
            return Err("permissionDenied".into());
        }
        for key in ["operators", "categories"] {
            if body
                .get(key)
                .and_then(Value::as_array)
                .is_some_and(Vec::is_empty)
            {
                return Err(format!("invalid payload: an empty `{key}`"));
            }
        }
        let mut directive = json!({
            "directiveId": document::new_id().expect("an id"),
            "action": body["action"],
            "effect": body["effect"],
            "text": body["text"],
        });
        for key in ["categories", "operators"] {
            if let Some(v) = body.get(key) {
                directive[key] = v.clone();
            }
        }
        directive["setBy"] = json!("context-subject");
        directive["createdAt"] = json!(timestamp(self.clock.now()));
        self.lock().directives.push(directive.clone());
        Ok(json!({ "directive": directive }))
    }

    /// Sets the VTA's `[hcp] client_operator` (`None`: not configured, so each client's operator is its own VID).
    pub fn set_client_operator(&self, id: Option<&str>) {
        self.lock().client_operator = id.map(str::to_string);
    }

    /// The operator id the VTA records for `client` at registration.
    fn operator_of(&self, client: &str) -> String {
        self.lock()
            .client_operator
            .clone()
            .unwrap_or_else(|| client.to_string())
    }

    /// The held directives that apply to a client of `operator_id` (`None`: a client with no registration) given
    /// the categories `disclosed` (`None`: every category), oldest first by (`createdAt`, `directiveId`); VTI
    /// vta-hcp `directives::for_client` and `store::all_directives`.
    pub fn directives_for(
        &self,
        operator_id: Option<&str>,
        disclosed: Option<&[String]>,
    ) -> Vec<Value> {
        let mut out: Vec<Value> = self
            .lock()
            .directives
            .iter()
            .filter(|d| {
                let operators = match d.get("operators").and_then(Value::as_array) {
                    None => true,
                    Some(ops) => operator_id.is_some_and(|id| {
                        ops.iter()
                            .filter_map(Value::as_str)
                            .any(|o| operator_matches(o, id))
                    }),
                };
                let categories = match (d.get("categories").and_then(Value::as_array), disclosed) {
                    (None, _) | (Some(_), None) => true,
                    (Some(cats), Some(disclosed)) => cats
                        .iter()
                        .filter_map(Value::as_str)
                        .any(|c| disclosed.iter().any(|x| x == c)),
                };
                operators && categories
            })
            .cloned()
            .collect();
        let key = |d: &Value, k: &str| d[k].as_str().unwrap_or_default().to_string();
        out.sort_by(|a, b| {
            key(a, "createdAt")
                .cmp(&key(b, "createdAt"))
                .then_with(|| key(a, "directiveId").cmp(&key(b, "directiveId")))
        });
        out
    }

    pub fn approve(&self, thread_id: &str) {
        self.decide(thread_id, HoldState::Approved);
    }

    pub fn decline(&self, thread_id: &str) {
        self.decide(thread_id, HoldState::Declined);
    }

    fn decide(&self, thread_id: &str, state: HoldState) {
        let now = self.clock.now();
        let mut s = self.lock();
        if let Some(hold) = s.holds.get_mut(thread_id)
            && hold.state == HoldState::Pending
            && !lapsed(hold, now)
        {
            hold.state = state;
        }
    }

    /// Replaces the next step's hint (the transcript's is `{"retryAfter": 5}`).
    pub fn set_hint(&self, hint: Value) {
        self.lock().hint = Some(hint);
    }

    /// Tokens minted from now on expire `seconds` after minting (or at the grant's end, if sooner).
    pub fn set_token_seconds(&self, seconds: i64) {
        self.lock().token_seconds = Some(seconds);
    }

    /// Grants issued from now on are persistent (`grantType` `persistent`, `expiresAt` null), as if the person had
    /// elected persistence (D42 allows it as a separate act; the agent never asks for it). The fake keeps them live
    /// until revoked; their tokens last 24 hours unless [`FakeVta::set_token_seconds`] says otherwise.
    pub fn set_persistent(&self) {
        self.lock().persistent = true;
    }

    /// Around each of the next requests' answers (one list per request, in order), does what the list says.
    pub fn inject(&self, per_request: &[&[Inject]]) {
        self.lock()
            .inject
            .extend(per_request.iter().map(|i| i.to_vec()));
    }

    /// Closes the fake's end of the pair to the agent `vid`: its transport is gone.
    pub fn disconnect(&self, vid: &str) {
        let end = self
            .lock()
            .ends
            .get(vid)
            .cloned()
            .expect("a pair to that VID");
        end.close();
    }

    /// From now on, hcp/grants/read-own answers a live grant with `status` (a provider that answers an ended grant
    /// rather than refusing its token).
    pub fn set_read_own_status(&self, status: &str) {
        self.lock().read_own_status = Some(status.to_string());
    }

    /// Keyring's revoke: every token under the grant stops working.
    pub fn revoke(&self, grant_id: &str) {
        for g in self
            .lock()
            .grants
            .iter_mut()
            .filter(|g| g.grant_id == grant_id)
        {
            g.revoked = true;
        }
    }

    /// Whether `token` would be accepted now from `client`.
    pub fn token_works(&self, token: &str, client: &str) -> bool {
        let now = timestamp(self.clock.now());
        self.lock().grants.iter().any(|g| {
            g.tokens.iter().any(|t| t == token)
                && !g.revoked
                && g.client == client
                && g.expires_at > now
        })
    }

    pub fn grants(&self) -> Vec<FakeGrant> {
        self.lock().grants.clone()
    }

    pub fn discovery_requests(&self) -> Vec<TrustTaskDoc> {
        self.lock().discoveries.clone()
    }

    /// Discovery lists only these tasks (type URIs without a version fragment).
    pub fn serve_only(&self, tasks: &[&str]) {
        self.lock().served = Some(tasks.iter().map(|t| t.to_string()).collect());
    }

    /// Relinquishments are answered `unavailable` (retryable, VTI's throttle) from now on, or normally again.
    pub fn set_relinquish_unavailable(&self, on: bool) {
        self.lock().relinquish_unavailable = on;
    }

    /// Discovery answers `permissionDenied` from now on.
    pub fn deny_discovery(&self) {
        self.lock().discovery_denied = true;
    }

    pub fn received(&self) -> Vec<Exchange> {
        self.lock().received.clone()
    }

    /// The grant's notice, once one was attempted.
    pub fn notice(&self, grant_id: &str) -> Option<FakeNotice> {
        self.lock().notices.get(grant_id).cloned()
    }

    /// Every answer an agent sent to something of the fake's, in order.
    pub fn answers(&self) -> Vec<TrustTaskDoc> {
        self.lock().answers.clone()
    }

    /// The audit events recorded (§17's `revocation.notified`).
    pub fn audit(&self) -> Vec<Value> {
        self.lock().audit.clone()
    }

    /// Holds back the next query's answer (computed when it arrives) until the returned handle is notified.
    pub fn hold_next_query(&self) -> Arc<tokio::sync::Notify> {
        let gate = Arc::new(tokio::sync::Notify::new());
        self.lock().hold_next_query = Some(gate.clone());
        gate
    }

    /// Pushes `text` as is to the agent `vid` (a forged or malformed notice), waiting at most a second for an
    /// answer; returns it.
    pub async fn push_raw(&self, vid: &str, text: &str) -> Option<TrustTaskDoc> {
        let end = self
            .lock()
            .ends
            .get(vid)
            .cloned()
            .expect("a pair to that VID");
        let before = self.lock().answers.len();
        end.send(text.as_bytes())
            .await
            .expect("the agent's end is open");
        self.wait_for(
            |s| (s.answers.len() > before).then(|| s.answers[before].clone()),
            Duration::from_secs(1),
        )
        .await
    }

    /// One attempt of `grant_id`'s revocation notice (TS `sendNotice`), see the module docs. With `lose_ack`, the
    /// acknowledgement is dropped on its way back: the notice stays undelivered. Waits (in real time, at most 5 s)
    /// for the agent's answer.
    pub async fn send_notice(&self, grant_id: &str, lose_ack: bool) -> NoticeAttempt {
        let (grant, notice_id, end) = {
            let mut s = self.lock();
            let grant = s
                .grants
                .iter()
                .find(|g| g.grant_id == grant_id)
                .cloned()
                .expect("a grant");
            let end = s
                .ends
                .get(&grant.client)
                .cloned()
                .expect("a pair to the grant's client");
            let record = s
                .notices
                .entry(grant_id.to_string())
                .or_insert_with(|| FakeNotice {
                    notice_id: document::new_id().expect("an id"),
                    ..Default::default()
                });
            record.lose_ack = lose_ack;
            (grant, record.notice_id.clone(), end)
        };
        let template = self.template_at(11, uris::GRANTS_REVOKED, None);
        let filled = self.fill(&template, &grant.client);
        let payload = json!({
            "grantId": grant_id,
            "noticeId": notice_id,
            "revokedAt": timestamp(self.clock.now()),
        });
        let doc = document::unsigned(
            filled["type"].as_str().expect("a type"),
            payload,
            &self.vid,
            &grant.client,
            Some(&notice_id),
            self.clock.now(),
        )
        .expect("a notice");
        let signed = document::sign(doc, &self.key)
            .await
            .expect("the fake signs");
        let at = {
            let mut s = self.lock();
            let record = s.notices.get_mut(grant_id).expect("the record");
            record.attempts.push(NoticeAttempt {
                notice: signed.doc.clone(),
                text: signed.text.clone(),
                ack: None,
                answer: None,
            });
            record.attempts.len() - 1
        };
        end.send(signed.text.as_bytes())
            .await
            .expect("the agent's end is open");
        let grant_id = grant_id.to_string();
        self.wait_for(
            |s| {
                let a = &s.notices[&grant_id].attempts[at];
                a.answer.as_ref().map(|_| a.clone())
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap_or_else(|| self.lock().notices[&grant_id].attempts[at].clone())
    }

    async fn wait_for<R>(
        &self,
        mut ready: impl FnMut(&State) -> Option<R>,
        limit: Duration,
    ) -> Option<R> {
        let start = Instant::now();
        loop {
            if let Some(r) = ready(&self.lock()) {
                return Some(r);
            }
            if start.elapsed() > limit {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// An agent's answer to something of the fake's: kept, and, on a notice's thread, attached to its latest
    /// attempt. A `#response` from the notice's recipient to the fake on that thread delivers the notice.
    fn on_answer(&self, doc: TrustTaskDoc) {
        let mut s = self.lock();
        s.answers.push(doc.clone());
        let vta = self.vid.clone();
        let Some((grant_id, record)) = s
            .notices
            .iter_mut()
            .find(|(_, n)| doc.thread_id.as_deref() == Some(n.notice_id.as_str()))
        else {
            return;
        };
        let grant_id = grant_id.clone();
        let Some(attempt) = record.attempts.last_mut() else {
            return;
        };
        attempt.answer = Some(doc.clone());
        if record.lose_ack {
            return;
        }
        attempt.ack = Some(doc.clone());
        let is_ack = doc.type_uri == uris::GRANTS_REVOKED_RESPONSE
            && doc.issuer == attempt.notice.recipient
            && doc.recipient.as_deref() == Some(vta.as_str());
        if !is_ack || record.delivered {
            return;
        }
        record.delivered = true;
        let (notice_id, attempts) = (record.notice_id.clone(), record.attempts.len());
        let last_use_until = s.last_use_until.get(&grant_id).cloned().or_else(|| {
            s.grants
                .iter()
                .find(|g| g.grant_id == grant_id)
                .map(|g| g.expires_at.clone())
        });
        s.audit.push(json!({
            "eventType": "revocation.notified",
            "grantId": grant_id,
            "data": {
                "attempts": attempts,
                "lastUseUntil": last_use_until,
                "noticeId": notice_id,
                "outcome": "delivered",
            },
        }));
    }

    // ---- Serving -------------------------------------------------------------------------------------------------

    async fn serve(self, end: Arc<MemTransport>) {
        loop {
            match end.next(Duration::from_millis(20)).await {
                Ok(None) => {}
                Ok(Some(text)) => {
                    let doc = TrustTaskDoc::from_json(&text).expect("a Trust Task document");
                    if uris::is_response(&doc.type_uri) || doc.type_uri == uris::TRUST_TASK_ERROR {
                        self.on_answer(doc);
                        continue;
                    }
                    if let Some(issuer) = &doc.issuer {
                        self.lock().ends.insert(issuer.clone(), end.clone());
                    }
                    let reply = self.answer(&text).await;
                    let thread = doc.thread_id.clone().unwrap_or_else(|| doc.id.clone());
                    let (injected, last) = {
                        let mut s = self.lock();
                        let injected = if uris::base(&doc.type_uri) == uris::TRUST_TASK_DISCOVERY {
                            Vec::new()
                        } else {
                            s.inject.pop_front().unwrap_or_default()
                        };
                        let last = s.last_reply.insert(thread.clone(), reply.clone());
                        (injected, last)
                    };
                    for i in &injected {
                        let extra = match i {
                            Inject::ReplayLast => last.clone(),
                            Inject::UnsignedError => Some(
                                serde_json::to_string(&self.envelope(
                                    &doc,
                                    uris::TRUST_TASK_ERROR,
                                    json!({ "code": "proofInvalid", "retryable": false, "message": "forged" }),
                                ))
                                .expect("JSON"),
                            ),
                            Inject::Forged => {
                                let mut forged: Value =
                                    serde_json::from_str(&reply).expect("JSON");
                                forged["id"] = json!(document::new_id().expect("an id"));
                                forged["payload"]["forged"] = json!(true);
                                Some(serde_json::to_string(&forged).expect("JSON"))
                            }
                            Inject::Drop => None,
                        };
                        if let Some(extra) = extra
                            && end.send(extra.as_bytes()).await.is_err()
                        {
                            return;
                        }
                    }
                    if injected.contains(&Inject::Drop) {
                        continue;
                    }
                    let gate = if uris::base(&doc.type_uri) == uris::ENTRIES_QUERY {
                        self.lock().hold_next_query.take()
                    } else {
                        None
                    };
                    if let Some(gate) = gate {
                        let end = end.clone();
                        tokio::spawn(async move {
                            gate.notified().await;
                            let _ = end.send(reply.as_bytes()).await;
                        });
                        continue;
                    }
                    if end.send(reply.as_bytes()).await.is_err() {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    }

    async fn answer(&self, text: &str) -> String {
        let request = TrustTaskDoc::from_json(text).expect("a Trust Task document");
        let verified = document::verify(text, &TrustTaskVmResolver::did_key_only()).await;
        let purpose = request
            .proof
            .as_ref()
            .and_then(|p| p.get("proofPurpose"))
            .and_then(Value::as_str);
        let (reply_text, reply_type, reply_thread) =
            if verified.is_err() || purpose != Some("authentication") {
                let doc = self.envelope(
                &request,
                uris::TRUST_TASK_ERROR,
                json!({ "code": "proofInvalid", "retryable": false, "message": "proof invalid" }),
            );
                let text = serde_json::to_string(&doc).expect("JSON");
                (text, doc.type_uri, doc.thread_id)
            } else {
                let unsigned = self.respond(&request);
                let signed = document::sign(unsigned, &self.key)
                    .await
                    .expect("the fake signs");
                (signed.text, signed.doc.type_uri, signed.doc.thread_id)
            };
        if uris::base(&request.type_uri) == uris::TRUST_TASK_DISCOVERY {
            return reply_text;
        }
        self.lock().received.push(Exchange {
            request_text: text.to_string(),
            request,
            reply_thread_id: reply_thread,
            reply_type,
            reply_text: reply_text.clone(),
        });
        reply_text
    }

    fn respond(&self, request: &TrustTaskDoc) -> TrustTaskDoc {
        match uris::base(&request.type_uri) {
            uris::GRANTS_REQUEST => self.grant_request(request),
            uris::ENTRIES_QUERY => self.query(request),
            uris::GRANTS_READ_OWN => self.read_own(request),
            uris::GRANTS_RELINQUISH => self.relinquish(request),
            uris::TRUST_TASK_DISCOVERY => self.discovery(request),
            other => panic!("the fake VTA does not serve {other}"),
        }
    }

    /// The answer to trust-task-discovery 0.4: the `hcp/*` tasks served (VTI #2962 answers an agent with no ACL
    /// entry with these), or `permissionDenied` as a VTA before that does.
    fn discovery(&self, request: &TrustTaskDoc) -> TrustTaskDoc {
        let (served, denied) = {
            let mut s = self.lock();
            s.discoveries.push(request.clone());
            let all = [
                uris::GRANTS_REQUEST,
                uris::ENTRIES_QUERY,
                uris::GRANTS_READ_OWN,
                uris::GRANTS_RELINQUISH,
            ];
            (
                s.served
                    .clone()
                    .unwrap_or_else(|| all.iter().map(|t| t.to_string()).collect()),
                s.discovery_denied,
            )
        };
        if denied {
            return self.envelope(
                request,
                uris::TRUST_TASK_ERROR,
                json!({ "code": "permissionDenied", "retryable": false, "message": "not allowed" }),
            );
        }
        self.envelope(
            request,
            uris::TRUST_TASK_DISCOVERY_RESPONSE,
            json!({ "supportedTypes": served, "frameworkVersion": "0.6.0" }),
        )
    }

    fn grant_request(&self, request: &TrustTaskDoc) -> TrustTaskDoc {
        let now = self.clock.now();
        let thread = request
            .thread_id
            .clone()
            .unwrap_or_else(|| request.id.clone());
        let mut s = self.lock();
        let hold = s
            .holds
            .entry(thread.clone())
            .or_insert(Hold {
                state: HoldState::Pending,
                held_at: now,
                grant_id: None,
            })
            .clone();
        if hold.state == HoldState::Pending && !lapsed(&hold, now) {
            let mut step = self.template(1, uris::TRUST_TASK_NEXT_STEP, 0);
            if let Some(hint) = s.hint.clone() {
                step["payload"]["expects"][0]["hint"] = hint;
            }
            drop(s);
            return self.reply(request, step);
        }
        if hold.state != HoldState::Approved {
            // VTI A9 §14 (declined) and §15 (lapsed): permissionDenied, no grant.
            let section = if hold.state == HoldState::Declined {
                14
            } else {
                15
            };
            drop(s);
            return self.refuse(request, section, None);
        }
        let issue_persistent = s.persistent;
        let grant_id = match hold.grant_id.clone() {
            Some(id) => id,
            None => {
                let id = document::new_id().expect("an id");
                if let Some(h) = s.holds.get_mut(&thread) {
                    h.grant_id = Some(id.clone());
                }
                s.grants.push(FakeGrant {
                    grant_id: id.clone(),
                    client: request.issuer.clone().unwrap_or_default(),
                    thread_id: thread.clone(),
                    expires_at: if issue_persistent {
                        PERSISTENT_END.to_string()
                    } else {
                        timestamp(now + chrono::Duration::seconds(GRANT_SECONDS))
                    },
                    purposes: access_list(&request.payload, "purposes")
                        .filter_map(|p| p["code"].as_str().map(str::to_string))
                        .collect(),
                    categories: access_list(&request.payload, "categories")
                        .filter_map(|c| c.as_str().map(str::to_string))
                        .collect(),
                    revoked: false,
                    relinquished: false,
                    issued: Value::Null,
                    tokens: Vec::new(),
                    token_expires: Vec::new(),
                });
                id
            }
        };
        let grant = s
            .grants
            .iter_mut()
            .find(|g| g.grant_id == grant_id)
            .expect("the grant");
        if grant.revoked {
            // A resubmission on a revoked grant's thread: permissionDenied (§13's second error).
            drop(s);
            return self.refuse(request, 13, Some(1));
        }
        s.tokens_minted += 1;
        let token = format!("hcp_at_fake_{}", s.tokens_minted);
        let token_seconds = s.token_seconds;
        let persistent = s.persistent;
        let grant = s
            .grants
            .iter_mut()
            .find(|g| g.grant_id == grant_id)
            .expect("the grant");
        let expires_at = grant.expires_at.clone();
        let token_expires_at = match token_seconds {
            Some(secs) => timestamp(now + chrono::Duration::seconds(secs)).min(expires_at.clone()),
            None if persistent => timestamp(now + chrono::Duration::hours(24)),
            None => expires_at.clone(),
        };
        grant.tokens.push(token.clone());
        grant.token_expires.push(token_expires_at.clone());
        drop(s);
        let mut response = self.template(4, uris::GRANTS_REQUEST_RESPONSE, 0);
        let p = &mut response["payload"];
        p["accessToken"] = json!(token);
        p["tokenExpiresAt"] = json!(token_expires_at);
        p["grant"]["grantId"] = json!(grant_id);
        if persistent {
            p["grant"]["grantType"] = json!("persistent");
            p["grant"]["expiresAt"] = Value::Null;
        } else {
            p["grant"]["expiresAt"] = json!(expires_at);
        }
        p["grant"]["access"] = request.payload["access"].clone();
        let answer = self.reply(request, response);
        if let Some(g) = self
            .lock()
            .grants
            .iter_mut()
            .find(|g| g.grant_id == grant_id)
        {
            g.issued = answer.payload["grant"].clone();
        }
        answer
    }

    /// The grant a V1 request's token is under, checked in the query's order: an unknown token is
    /// `hcp:invalidToken` whoever sends it; another VID's is `permissionDenied`; the owner's revoked or expired
    /// one is `hcp:invalidToken`. The refusal is the answer to send.
    fn token_grant(&self, request: &TrustTaskDoc) -> Result<FakeGrant, Box<TrustTaskDoc>> {
        let token = request.payload["accessToken"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let now = timestamp(self.clock.now());
        let grant = self
            .lock()
            .grants
            .iter()
            .find(|g| g.tokens.contains(&token))
            .cloned();
        let Some(grant) = grant else {
            return Err(Box::new(self.refuse(request, 13, Some(0))));
        };
        if request.issuer.as_deref() != Some(grant.client.as_str()) {
            return Err(Box::new(self.refuse(request, 6, None)));
        }
        let token_expired = grant
            .tokens
            .iter()
            .zip(&grant.token_expires)
            .any(|(t, e)| *t == token && *e <= now);
        if grant.revoked || grant.expires_at <= now || token_expired {
            return Err(Box::new(self.refuse(request, 13, Some(0))));
        }
        Ok(grant)
    }

    /// hcp/grants/read-own 0.1 (HCP V1): the grant under which the token was issued, as issued, with the person's
    /// directives that apply to the client. Assumed shape: the registry bundle's response, `{ grant, directives }`;
    /// assumed rule (unconfirmed until VTI serves V1): the query's filter by operator, with every category counted.
    fn read_own(&self, request: &TrustTaskDoc) -> TrustTaskDoc {
        let grant = match self.token_grant(request) {
            Ok(g) => g,
            Err(refusal) => return *refusal,
        };
        let status = self.lock().read_own_status.clone();
        let directives = self.directives_for(Some(&self.operator_of(&grant.client)), None);
        let mut issued = grant.issued.clone();
        issued["status"] = json!(status.unwrap_or_else(|| "active".to_string()));
        self.envelope(
            request,
            uris::GRANTS_READ_OWN_RESPONSE,
            json!({ "grant": issued, "directives": directives }),
        )
    }

    /// hcp/grants/relinquish 0.1 (HCP V1): `grantId` must be the token's grant (else `permissionDenied`, the
    /// transcript's §6 refusal); the grant ends at once, a `grant.revoked` audit event names the client as
    /// initiator, and no notice is sent (HCP 5.2.7). Assumed answer: the empty object.
    fn relinquish(&self, request: &TrustTaskDoc) -> TrustTaskDoc {
        let grant = match self.token_grant(request) {
            Ok(g) => g,
            Err(refusal) => return *refusal,
        };
        if request.payload["grantId"].as_str() != Some(grant.grant_id.as_str()) {
            return self.refuse(request, 6, None);
        }
        if self.lock().relinquish_unavailable {
            return self.envelope(
                request,
                uris::TRUST_TASK_ERROR,
                json!({ "code": "unavailable", "retryable": true, "message": "try again shortly" }),
            );
        }
        let now = timestamp(self.clock.now());
        {
            let mut s = self.lock();
            if let Some(g) = s.grants.iter_mut().find(|g| g.grant_id == grant.grant_id) {
                g.revoked = true;
                g.relinquished = true;
            }
            s.audit.push(json!({
                "type": "grant.revoked",
                "grantId": grant.grant_id,
                "initiator": grant.client,
                "at": now,
            }));
        }
        self.envelope(request, uris::GRANTS_RELINQUISH_RESPONSE, json!({}))
    }

    fn query(&self, request: &TrustTaskDoc) -> TrustTaskDoc {
        let p = &request.payload;
        let token = p["accessToken"].as_str().unwrap_or_default();
        let now = self.clock.now();
        let s = self.lock();
        let Some(grant) = s
            .grants
            .iter()
            .find(|g| g.tokens.iter().any(|t| t == token))
            .cloned()
        else {
            drop(s);
            return self.refuse(request, 13, Some(0)); // an unknown token: hcp:invalidToken, whoever sends it
        };
        let entries = s.entries.clone();
        drop(s);
        // The VTA's order since VTI #2939: token, grant, binding, then tombstone and expiry, then scope. The
        // binding comes before the token's status, so another VID learns nothing about a token's state.
        if request.issuer.as_deref() != Some(grant.client.as_str()) {
            return self.refuse(request, 6, None);
        }
        let token_expired = grant
            .tokens
            .iter()
            .zip(&grant.token_expires)
            .any(|(t, e)| t == token && *e <= timestamp(now));
        if grant.revoked || grant.expires_at <= timestamp(now) || token_expired {
            return self.refuse(request, 13, Some(0)); // the owner's dead token
        }
        if !grant
            .purposes
            .iter()
            .any(|x| Some(x.as_str()) == p["purpose"].as_str())
        {
            return self.refuse(request, 7, None);
        }
        let mut response = self.template(5, uris::ENTRIES_QUERY_RESPONSE, 0);
        let shape = response["payload"]["entries"][0].clone();
        let use_until = timestamp(
            (now + chrono::Duration::seconds(USE_SECONDS)).min(
                chrono::DateTime::parse_from_rfc3339(&grant.expires_at)
                    .unwrap()
                    .with_timezone(&chrono::Utc),
            ),
        );
        let asked: Vec<String> = match p["categories"].as_array() {
            Some(a) => a
                .iter()
                .filter_map(|c| c.as_str().map(str::to_string))
                .collect(),
            None => grant.categories.clone(),
        };
        let cap = p["maxEntries"]
            .as_u64()
            .map_or(DEFAULT_MAX, |m| m as usize)
            .min(CAP);
        let list: Vec<Value> = entries
            .iter()
            .filter(|(_, c)| asked.contains(c))
            .take(cap)
            .enumerate()
            .map(|(i, (text, category))| {
                let mut e = shape.clone();
                e["ref"] = json!(format!("hcp-ref-{}", i + 1));
                e["content"]["value"] = json!(text);
                e["classification"] = json!({ "categories": [category] });
                e["useUntil"] = json!(use_until);
                e
            })
            .collect();
        if !list.is_empty() {
            self.lock()
                .last_use_until
                .insert(grant.grant_id.clone(), use_until.clone());
        }
        let disclosed: Vec<String> = list
            .iter()
            .flat_map(|e| {
                e["classification"]["categories"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
            })
            .filter_map(|c| c.as_str().map(str::to_string))
            .collect();
        let payload = &mut response["payload"];
        payload["entries"] = json!(list);
        payload["directives"] =
            json!(self.directives_for(Some(&self.operator_of(&grant.client)), Some(&disclosed)));
        payload["categoriesSearched"] = json!(asked);
        response["payload"]["retrievalId"] = json!(document::new_id().expect("an id"));
        response["payload"]["respondedAt"] = json!(timestamp(now));
        self.reply(request, response)
    }

    /// The transcript's VTA document of `type_uri` in `section` (the `n`-th; the last when `None`).
    fn template_at(&self, section: u32, type_uri: &str, n: Option<usize>) -> Value {
        let all: Vec<&A9Document> = self
            .golden
            .iter()
            .filter(|d| d.section == section && d.from == "VTA" && d.type_uri == type_uri)
            .collect();
        let found = match n {
            Some(n) => all.get(n),
            None => all.last(),
        };
        found
            .unwrap_or_else(|| panic!("A9 has no VTA {type_uri} in section {section}"))
            .doc
            .clone()
    }

    fn template(&self, section: u32, type_uri: &str, n: usize) -> Value {
        self.template_at(section, type_uri, Some(n))
    }

    /// A refusal copied from the transcript's error in `section`, answering `request`.
    fn refuse(&self, request: &TrustTaskDoc, section: u32, n: Option<usize>) -> TrustTaskDoc {
        let error = self.template_at(section, uris::TRUST_TASK_ERROR, n);
        self.reply(request, error)
    }

    /// A transcript document filled in as the VTA's answer to `request`, unsigned.
    fn reply(&self, request: &TrustTaskDoc, mut template: Value) -> TrustTaskDoc {
        if template["payload"].get("inResponseTo").is_some() {
            template["payload"]["inResponseTo"] =
                json!({ "id": request.id, "typeUri": uris::base(&request.type_uri) });
        }
        let filled = self.fill(&template, request.issuer.as_deref().unwrap_or_default());
        self.envelope(
            request,
            filled["type"].as_str().expect("a type"),
            filled["payload"].clone(),
        )
    }

    /// The VTA's envelope on a reply to `request`: a fresh id, now, from the VTA to the request's issuer, on the
    /// request's thread (its `threadId`, else its `id`).
    fn envelope(&self, request: &TrustTaskDoc, type_uri: &str, payload: Value) -> TrustTaskDoc {
        let thread = request
            .thread_id
            .clone()
            .unwrap_or_else(|| request.id.clone());
        document::unsigned(
            type_uri,
            payload,
            &self.vid,
            request.issuer.as_deref().unwrap_or_default(),
            Some(&thread),
            self.clock.now(),
        )
        .expect("an envelope")
    }

    /// Fills the transcript's placeholders: `<agent>`, `<vta>`, `<time>`, `<hex-N>` and its `urn:uuid:id-N` ids.
    fn fill(&self, value: &Value, agent: &str) -> Value {
        match value {
            Value::String(s) if s.starts_with("urn:uuid:id-") => {
                json!(document::new_id().expect("an id"))
            }
            Value::String(s) => {
                let mut out = s
                    .replace("<agent>", agent)
                    .replace("<vta>", &self.vid)
                    .replace("<time>", &timestamp(self.clock.now()));
                while let Some(at) = out.find("<hex-") {
                    let end = out[at..].find('>').map_or(out.len(), |e| at + e + 1);
                    out.replace_range(at..end, "00112233445566778899aabbccddeeff");
                }
                json!(out)
            }
            Value::Array(a) => Value::Array(a.iter().map(|v| self.fill(v, agent)).collect()),
            Value::Object(o) => Value::Object(
                o.iter()
                    .map(|(k, v)| (k.clone(), self.fill(v, agent)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }
}

/// The members `key` of every access request in a grant request's payload, flattened.
fn access_list<'a>(payload: &'a Value, key: &'a str) -> impl Iterator<Item = &'a Value> + 'a {
    payload["access"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(move |a| a[key].as_array().into_iter().flatten())
}

/// The host a Client Operator id names (a `did:web` or `did:webvh` domain, an `http(s)` URL's host); VTI vta-hcp
/// `directives::operator_host`.
fn operator_host(id: &str) -> Option<String> {
    let host = if let Some(rest) = id.strip_prefix("did:web:") {
        rest.split(':').next()?.to_owned()
    } else if let Some(rest) = id.strip_prefix("did:webvh:") {
        rest.split(':').nth(1)?.to_owned()
    } else {
        let rest = id
            .strip_prefix("https://")
            .or_else(|| id.strip_prefix("http://"))?;
        let authority = rest.split(['/', '?', '#']).next()?;
        let authority = authority.rsplit('@').next()?;
        authority.split(':').next()?.to_owned()
    };
    let host = host
        .split("%3A")
        .next()
        .unwrap_or(&host)
        .to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// Whether `value` is written as a DNS domain (dotted labels, no colon); VTI `directives::is_dns_domain`.
fn is_dns_domain(value: &str) -> bool {
    value.contains('.')
        && !value.contains(':')
        && value.split('.').all(|label| {
            !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

/// Whether one `operators` value matches the operator id; VTI `directives::operator_matches`.
pub fn operator_matches(value: &str, operator_id: &str) -> bool {
    if is_dns_domain(value) {
        let domain = value.to_ascii_lowercase();
        return operator_host(operator_id)
            .is_some_and(|h| h == domain || h.ends_with(&format!(".{domain}")));
    }
    value == operator_id
}

fn lapsed(hold: &Hold, now: chrono::DateTime<chrono::Utc>) -> bool {
    hold.state == HoldState::Pending && now - hold.held_at > chrono::Duration::seconds(HOLD_SECONDS)
}
