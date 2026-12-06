//! Reading the rooms the agent was offered (track 4's RM3; plan §3.6 and D53).
//!
//! A delegate is refused `rooms/keys/watch`, and `rooms/keys/read` and `rooms/keys/browse` need `roomOpen` (VTI's
//! task table, `docs/02-vta/data-rooms.md:2506-2507,2514-2515` at `0a749f27f`). So the agent mints a `read` leaf with
//! `rooms/keys/present` and lists the room's records from its host itself, polling each room at a fixed, modest
//! interval ([`POLL_INTERVAL`]) with a per-room watermark. **D52's six bounds hold for reads as for writes**, through
//! the writer's own checks:
//!
//! 1. only a room in the current pairing's registry ([`super::room_offer::current`]), refused before anything is
//!    asked of anyone ([`ReadRefusal::RoomNotOffered`]);
//! 2. the endpoint is the `TrustTaskHTTPS` service the host DID's document names ([`super::room_write::trust_task_endpoint`]);
//! 3. each request is signed as `K_a`, with `recipient` the host DID;
//! 4. each answer is signed by the host's own DID, verifies as it, and is addressed to this agent
//!    ([`super::room_write::check_answer`]);
//! 5. nothing is fetched by reference: the reader asks for the room's listing and each listed record's body, and
//!    follows nothing a record names (its blobs included);
//! 6. the endpoint is `https` on a public host name ([`super::room_write::endpoint_allowed`]), and the real host port
//!    resolves only a `did:webvh` on one ([`super::room_write::NetworkHost`]).
//!
//! **The watermark.** `rooms/records/list/0.8` takes `sinceVersion`, "the watermark that makes incremental sync
//! possible", and a record's `version` is "server-assigned, monotonic per room". The reader asks for `oldestFirst`,
//! "ascending `version`" (the bundle's own words, at VTI `0a749f27f`; the host scans its by-version index upward,
//! `list_records_bounded`, `vti-rooms/src/storage.rs:1311`, its oldest-first arm at `:1332`), and refuses a listing that is not strictly ascending and above the watermark. So
//! what a poll has read is always every record changed from the watermark up to the highest version it listed, and a
//! record written while the listing is paged has a higher version than everything listed before it: nothing is passed
//! over. The watermark moves to the highest version listed.
//!
//! **A listing longer than a poll reads** ([`MAX_PAGES`] pages) is read in parts: what was read is delivered, and
//! the next poll continues from it.
//!
//! **The first poll of a room is a baseline.** It records the room's highest version and delivers nothing, so the
//! agent does not answer a room's history. A baseline lasts until a listing is read to its end.
//!
//! **At least once.** [`poll`] reads; [`commit`] moves the watermark, and the caller commits after it has handled
//! what the poll returned. A process that stops in between reads the same records again, so **a caller drops repeats
//! by `(key, version)`** (the inbox keeps one line per record version, [`super::inbox::keep_room_mention`]).
//!
//! The watermarks are kept in `connect-room-reads.json`, owner-only, per room with the `chatDid` that offered it: a
//! room offered again under another pairing starts from a new baseline.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vta_sdk::error::VtaError;
use vta_sdk::trust_task_sign::{HolderKey, build_signed_with};

use super::room_events::RoomRecord;
use super::room_write::{
    HostPort, WriteRefusal, check_answer, endpoint_allowed, trust_task_endpoint,
};

/// The host's listing. 0.6 and 0.7 are drafts "superseded by rooms/records/list/0.8" at VTI `0a749f27f`, and the pinned
/// host serves all three (`vti-rooms-host/src/files.rs:214,228,250`). 0.8 states the order (`order`, `oldestFirst` by
/// default: ascending `version`), which the watermark rests on; its exclusive `beforeVersion` is not used.
pub const LIST: &str = "https://trusttasks.org/spec/rooms/records/list/0.8";
/// The listing order asked for: ascending `version`.
pub const ORDER: &str = "oldestFirst";
/// One record with its body.
pub const GET: &str = "https://trusttasks.org/spec/rooms/records/get/0.3";
/// How often each room is polled while nothing is going on.
pub const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);
/// How often each room is polled while a conversation is live (see [`LIVE_WINDOW`]).
pub const LIVE_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);
/// How long after a mention was read or a reply was written the poll stays at [`LIVE_POLL_INTERVAL`]. Each new mention
/// or reply starts the window again.
pub const LIVE_WINDOW: std::time::Duration = std::time::Duration::from_secs(3 * 60);
/// Records asked for per page.
pub const PAGE_LIMIT: u64 = 100;
/// Pages read in one poll before the room is taken as a new baseline.
pub const MAX_PAGES: usize = 20;

pub fn state_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-room-reads.json")
}

/// What the reader needs of the agent's VTA: a `read` leaf.
pub trait ReadVta {
    fn present_read(&self, room_id: &str) -> impl Future<Output = Result<Value, VtaError>>;
}

impl ReadVta for vta_sdk::client::VtaClient {
    fn present_read(&self, room_id: &str) -> impl Future<Output = Result<Value, VtaError>> {
        self.room_present(room_id, "read")
    }
}

/// Why a room was not read, each in its own words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadRefusal {
    /// Not a room Keyring offered this agent under the current pairing. Nothing was asked of anyone.
    RoomNotOffered(String),
    /// The VTA gave no `read` leaf.
    NoReadLeaf(String),
    /// The host's DID document names no single `TrustTaskHTTPS` endpoint, or one this reader may not reach.
    NoReachableEndpoint(String),
    /// The host could not be reached, or its answer read.
    HostUnreachable(String),
    /// An answer is not signed by the host's own DID, does not verify as it, or is not addressed to this agent.
    AnswerNotFromHost(String),
    /// The host refused the listing, with its code.
    HostRefused(String),
    /// The host's answer is not a listing.
    Malformed(String),
}

impl ReadRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::RoomNotOffered(_) => "room-not-offered",
            Self::NoReadLeaf(_) => "no-read-leaf",
            Self::NoReachableEndpoint(_) => "no-reachable-endpoint",
            Self::HostUnreachable(_) => "host-unreachable",
            Self::AnswerNotFromHost(_) => "answer-not-from-host",
            Self::HostRefused(_) => "host-refused",
            Self::Malformed(_) => "malformed",
        }
    }
}

fn from_answer(refusal: WriteRefusal) -> ReadRefusal {
    match refusal {
        WriteRefusal::HostRefused(code) => ReadRefusal::HostRefused(code),
        WriteRefusal::AnswerNotFromHost(why) => ReadRefusal::AnswerNotFromHost(why),
        other => ReadRefusal::Malformed(other.code().to_string()),
    }
}

/// One room's place, as kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoomPlace {
    /// The `chatDid` that offered the room when this place was taken.
    pub offered_by: String,
    /// The highest version read.
    pub watermark: u64,
    /// Still taking a baseline: nothing is delivered until a listing is read to its end.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub baselining: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Places {
    version: u8,
    rooms: BTreeMap<String, RoomPlace>,
}

/// The places kept beside `config_path`. A file that is there and cannot be read is moved aside
/// (`connect-room-reads.json.unreadable-<when>`) and logged, and every room starts a new baseline, which delivers
/// nothing.
fn load_places(config_path: &Path) -> Places {
    let path = state_path(config_path);
    let read = match std::fs::read_to_string(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Places::default(),
        read => read.map_err(anyhow::Error::from),
    };
    match read.and_then(|raw| serde_json::from_str(&raw).map_err(anyhow::Error::from)) {
        Ok(places) => places,
        Err(e) => {
            let aside = crate::config::aside_path(&path, chrono::Utc::now());
            let moved = std::fs::rename(&path, &aside);
            tracing::warn!(error = %e, aside = %aside.display(), moved = moved.is_ok(), "the rooms' read places could not be read, so each room starts a new baseline");
            Places::default()
        }
    }
}

/// The place kept for `room_id`, if any.
pub fn place(config_path: &Path, room_id: &str) -> Option<RoomPlace> {
    load_places(config_path).rooms.remove(room_id)
}

/// Forget `room_id`'s place, so the room, if offered again, starts a new baseline (which delivers nothing).
pub fn forget(config_path: &Path, room_id: &str) -> anyhow::Result<()> {
    let mut places = load_places(config_path);
    if places.rooms.remove(room_id).is_none() {
        return Ok(());
    }
    let path = state_path(config_path);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    crate::config::write_owner_only(&tmp, &serde_json::to_string_pretty(&places)?)?;
    std::fs::rename(&tmp, &path).inspect_err(|_| {
        std::fs::remove_file(&tmp).ok();
    })?;
    crate::config::sync_folder_of(&path)?;
    Ok(())
}

/// What one poll read.
#[derive(Debug, Clone, PartialEq)]
pub struct Polled {
    pub room_id: String,
    /// The `chatDid` that offered the room.
    pub offered_by: String,
    /// The records changed since the watermark, with their bodies, to classify ([`super::room_events::on_record`]).
    /// Empty on a baseline. The agent's own records and tombstones are left out of the bodies asked for: an own
    /// record is not here, and a tombstone is here without a body.
    pub records: Vec<RoomRecord>,
    /// The highest version listed: the watermark [`commit`] sets.
    pub through: u64,
    /// This poll is (part of) a room's first baseline, and delivered nothing.
    pub baseline: bool,
    /// The listing was read to its end.
    pub complete: bool,
    /// Listed records whose body the host would not give, with its code. Passed over.
    pub unread: Vec<(String, String)>,
    /// The keys of the agent's own live records in the listing, of a baseline too, for [`super::room_own`]: a reply
    /// to one is addressed to the agent.
    pub own_keys: Vec<String>,
}

/// Move `polled.room_id`'s watermark to `polled.through`, once the caller has handled what it read.
pub fn commit(config_path: &Path, polled: &Polled) -> anyhow::Result<()> {
    let mut places = load_places(config_path);
    places.version = 1;
    places.rooms.insert(
        polled.room_id.clone(),
        RoomPlace {
            offered_by: polled.offered_by.clone(),
            watermark: polled.through,
            // A baseline lasts until a listing is read to its end; a long incremental listing is only read in parts.
            baselining: polled.baseline && !polled.complete,
        },
    );
    let path = state_path(config_path);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    crate::config::write_owner_only(&tmp, &serde_json::to_string_pretty(&places)?)?;
    std::fs::rename(&tmp, &path).inspect_err(|_| {
        std::fs::remove_file(&tmp).ok();
    })?;
    crate::config::sync_folder_of(&path)?;
    Ok(())
}

/// One signed request to the host, and its checked answer's payload.
async fn ask(
    host: &impl HostPort,
    endpoint: &str,
    key_a: &HolderKey,
    agent_did: &str,
    host_did: &str,
    task: &str,
    payload: Value,
) -> anyhow::Result<Result<Value, ReadRefusal>> {
    let request = build_signed_with(task, payload, key_a, host_did)
        .await
        .map_err(|e| anyhow::anyhow!("the read request could not be signed: {e}"))?;
    let raw = match host.post(endpoint, request).await {
        Ok(r) => r,
        Err(e) => return Ok(Err(ReadRefusal::HostUnreachable(e))),
    };
    Ok(check_answer(&raw, host_did, agent_did, host.resolver())
        .await
        .map_err(from_answer))
}

fn text(v: &Value, member: &str) -> Option<String> {
    v.get(member).and_then(Value::as_str).map(str::to_string)
}

/// What reading an offered room starts from, once D52's first bounds held: the room as offered, the host's endpoint,
/// and a `read` leaf.
struct Reach {
    room: super::room_offer::OfferedRoom,
    endpoint: String,
    presentation: Value,
}

/// D52's bounds 1, 2 and 6, then a `read` leaf: only a room the current pairing offered, before anything is asked of
/// anyone; the endpoint the host DID's document names, `https` on a public host name; and the leaf, minted only for a
/// host that passed those checks. Shared by [`poll`] and the recall reads ([`read_records`], [`read_record`]).
async fn reach(
    config_path: &Path,
    vta: &impl ReadVta,
    host: &impl HostPort,
    room_id: &str,
) -> Result<Reach, ReadRefusal> {
    // 1. Only a room the current pairing offered, before anything is asked of anyone.
    let Some(room) = super::room_offer::current(config_path)
        .into_iter()
        .find(|r| r.room_id == room_id)
    else {
        return Err(ReadRefusal::RoomNotOffered(room_id.to_string()));
    };
    // 2 and 6. The endpoint the host DID's document names, and only a public host name over https.
    let document = host
        .host_document(&room.host_did)
        .await
        .map_err(ReadRefusal::NoReachableEndpoint)?;
    let Some(endpoint) = trust_task_endpoint(&document) else {
        return Err(ReadRefusal::NoReachableEndpoint(format!(
            "the host's DID document names no single {} service",
            super::room_write::HOST_SERVICE
        )));
    };
    endpoint_allowed(&endpoint).map_err(ReadRefusal::NoReachableEndpoint)?;
    // The leaf is minted only for a host that passed the checks above.
    let presentation = match vta.present_read(room_id).await {
        Ok(reply) => reply.get("presentation").cloned().unwrap_or(reply),
        Err(e) => return Err(ReadRefusal::NoReadLeaf(e.to_string())),
    };
    Ok(Reach {
        room,
        endpoint,
        presentation,
    })
}

/// Read `room_id` once, within D52's bounds: everything changed since its watermark, with each live record's body.
pub async fn poll(
    config_path: &Path,
    vta: &impl ReadVta,
    host: &impl HostPort,
    key_a: &HolderKey,
    agent_did: &str,
    room_id: &str,
) -> anyhow::Result<Result<Polled, ReadRefusal>> {
    let Reach {
        room,
        endpoint,
        presentation,
    } = match reach(config_path, vta, host, room_id).await {
        Ok(r) => r,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let kept = place(config_path, room_id).filter(|p| p.offered_by == room.offered_by);
    let since = kept.as_ref().map(|p| p.watermark);
    let baseline = kept.as_ref().is_none_or(|p| p.baselining);
    // 3 and 4. The listing, page by page, each request signed as K_a and each answer checked as the host's.
    let mut listed: Vec<Value> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut complete = false;
    for _ in 0..MAX_PAGES {
        let mut payload = json!({ "roomId": room_id, "presentation": presentation, "limit": PAGE_LIMIT, "order": ORDER });
        if let Some(v) = since {
            payload["sinceVersion"] = json!(v);
        }
        if let Some(c) = &cursor {
            payload["cursor"] = json!(c);
        }
        let answer = match ask(
            host,
            &endpoint,
            key_a,
            agent_did,
            &room.host_did,
            LIST,
            payload,
        )
        .await?
        {
            Ok(a) => a,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let Some(records) = answer.get("records").and_then(Value::as_array) else {
            return Ok(Err(ReadRefusal::Malformed(
                "the listing has no records".into(),
            )));
        };
        if records.len() > PAGE_LIMIT as usize {
            return Ok(Err(ReadRefusal::Malformed(format!(
                "the host listed {} records on a page of {PAGE_LIMIT}",
                records.len()
            ))));
        }
        listed.extend(records.iter().cloned());
        match text(&answer, "nextCursor") {
            Some(next) => cursor = Some(next),
            None => {
                complete = true;
                break;
            }
        }
    }
    let mut through = since.unwrap_or(0);
    let mut last: Option<u64> = None;
    for record in &listed {
        let Some(version) = record.get("version").and_then(Value::as_u64) else {
            return Ok(Err(ReadRefusal::Malformed(
                "a listed record has no version".into(),
            )));
        };
        if text(record, "key").is_none() {
            return Ok(Err(ReadRefusal::Malformed(
                "a listed record has no key".into(),
            )));
        }
        // The order the watermark rests on: strictly ascending, and above the watermark.
        if last.is_some_and(|l| version <= l) || since.is_some_and(|s| version <= s) {
            return Ok(Err(ReadRefusal::Malformed(format!(
                "the host did not list in ascending version above the watermark (version {version})"
            ))));
        }
        last = Some(version);
        through = through.max(version);
    }
    // Members' names, for the owner's report (it names a member as the room does), from every listing that passed its
    // checks, a baseline's included: each `memberProfile` row's current body is read from the host like any record,
    // under the same bounds; a tombstone (which carries no `kind`) or a record that is no longer one is dropped by its
    // key.
    for meta in &listed {
        let key = text(meta, "key").unwrap_or_default();
        let kind = text(meta, "kind");
        let retracted = text(meta, "status").as_deref() == Some("retracted");
        let profile = super::others::names::KIND;
        let drop_key = |config_path: &Path| {
            if super::others::names::holds(config_path, room_id, &key)
                && let Err(e) = super::others::names::forget(config_path, room_id, &key)
            {
                tracing::warn!(room = %room_id, error = %e, "a member's name could not be dropped");
            }
        };
        // A record that is no longer a member's name, whether retracted, of another kind, or rewritten to a body with
        // no `kind` at all (which an open room's listing leaves `kind` off), names no one from now on.
        if retracted || kind.as_deref() != Some(profile) {
            drop_key(config_path);
            continue;
        }
        let payload = json!({ "roomId": room_id, "key": key, "presentation": presentation });
        let got = match ask(
            host,
            &endpoint,
            key_a,
            agent_did,
            &room.host_did,
            GET,
            payload,
        )
        .await?
        {
            Ok(g) => g,
            Err(ReadRefusal::HostRefused(_)) => continue,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if text(&got, "key").as_deref() != Some(key.as_str()) {
            return Ok(Err(ReadRefusal::Malformed(format!(
                "the host answered for another record than {key}"
            ))));
        }
        // The current version's author, as the host recorded it; a row with none is passed over.
        let Some(author) = text(&got, "author") else {
            continue;
        };
        let cleartext = got
            .get("cleartext")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        // Edited into another kind between the listing and the get: it is no longer a member's name.
        if cleartext.get("kind").and_then(Value::as_str) != Some(profile) {
            drop_key(config_path);
            continue;
        }
        let stored = text(&got, "bodyStoredAt").or_else(|| text(&got, "updatedAt"));
        if let Err(e) = super::others::names::offer(
            config_path,
            room_id,
            &key,
            &author,
            &cleartext,
            stored.as_deref(),
            got.get("version").and_then(Value::as_u64),
        ) {
            tracing::warn!(room = %room_id, error = %e, "a member's name could not be kept");
        }
    }
    let mut polled = Polled {
        room_id: room_id.to_string(),
        offered_by: room.offered_by.clone(),
        records: Vec::new(),
        through,
        baseline,
        complete,
        unread: Vec::new(),
        own_keys: listed
            .iter()
            .filter(|m| {
                text(m, "createdBy").as_deref() == Some(agent_did)
                    && text(m, "status").as_deref() != Some("retracted")
            })
            .filter_map(|m| text(m, "key"))
            .collect(),
    };
    if !complete {
        tracing::info!(room = %room_id, pages = MAX_PAGES, through, "the room changed by more than a poll reads; what was read is delivered and the next poll continues from it");
    }
    if polled.baseline {
        return Ok(Ok(polled));
    }
    // Each live record's body, from the host, checked as the host's. An own record is not asked for.
    for meta in listed {
        let key = text(&meta, "key").unwrap_or_default();
        let version = meta.get("version").and_then(Value::as_u64).unwrap_or(0);
        let created_by = text(&meta, "createdBy");
        if created_by.as_deref() == Some(agent_did) {
            continue;
        }
        let status = text(&meta, "status");
        if status.as_deref() == Some("retracted") {
            polled.records.push(RoomRecord {
                key,
                version,
                status,
                created_by,
                author: text(&meta, "author"),
                cleartext: None,
            });
            continue;
        }
        let payload = json!({ "roomId": room_id, "key": key, "presentation": presentation });
        let got = match ask(
            host,
            &endpoint,
            key_a,
            agent_did,
            &room.host_did,
            GET,
            payload,
        )
        .await?
        {
            Ok(g) => g,
            Err(ReadRefusal::HostRefused(code)) => {
                polled.unread.push((key, code));
                continue;
            }
            Err(refusal) => return Ok(Err(refusal)),
        };
        if text(&got, "key").as_deref() != Some(key.as_str()) {
            return Ok(Err(ReadRefusal::Malformed(format!(
                "the host answered for another record than {key}"
            ))));
        }
        polled.records.push(RoomRecord {
            key,
            version: got
                .get("version")
                .and_then(Value::as_u64)
                .unwrap_or(version),
            status: text(&got, "status"),
            created_by: text(&got, "createdBy").or(created_by),
            author: text(&got, "author").or_else(|| text(&meta, "author")),
            cleartext: got.get("cleartext").and_then(Value::as_object).cloned(),
        });
    }
    Ok(Ok(polled))
}

/// Every live record of an offered room, from its host and within D52's bounds, as [`poll`] reads it but with no
/// watermark, no baseline and nothing kept: what recall reads of a room Keyring offered this agent. An agent holds
/// `room-present` and never `room-open` (plan §3.6), so the member's path, `rooms/keys/browse` and `rooms/keys/read`
/// through the VTA, is refused to it; this is D53's path instead.
///
/// The answers are the host's `rooms/records/get/0.3` payloads, newest first and at most `max`. Left out: a retracted
/// record, a member's name record ([`super::others::names::KIND`]) and the agent's own. A record whose body the host
/// would not give is passed over. The listing is read oldest first, at most [`MAX_PAGES`] pages, so in a room with more
/// records than that the newest ones past it are not read.
#[allow(clippy::too_many_arguments)]
pub async fn read_records(
    config_path: &Path,
    vta: &impl ReadVta,
    host: &impl HostPort,
    key_a: &HolderKey,
    agent_did: &str,
    room_id: &str,
    max: usize,
) -> anyhow::Result<Result<Vec<Value>, ReadRefusal>> {
    let Reach {
        room,
        endpoint,
        presentation,
    } = match reach(config_path, vta, host, room_id).await {
        Ok(r) => r,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let mut listed: Vec<Value> = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let mut payload = json!({ "roomId": room_id, "presentation": presentation, "limit": PAGE_LIMIT, "order": ORDER });
        if let Some(c) = &cursor {
            payload["cursor"] = json!(c);
        }
        let answer = match ask(
            host,
            &endpoint,
            key_a,
            agent_did,
            &room.host_did,
            LIST,
            payload,
        )
        .await?
        {
            Ok(a) => a,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let Some(records) = answer.get("records").and_then(Value::as_array) else {
            return Ok(Err(ReadRefusal::Malformed(
                "the listing has no records".into(),
            )));
        };
        listed.extend(records.iter().cloned());
        match text(&answer, "nextCursor") {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    let mut rows: Vec<(String, u64)> = listed
        .iter()
        .filter(|m| text(m, "status").as_deref() != Some("retracted"))
        .filter(|m| text(m, "kind").as_deref() != Some(super::others::names::KIND))
        .filter(|m| text(m, "createdBy").as_deref() != Some(agent_did))
        .filter_map(|m| Some((text(m, "key")?, m.get("version").and_then(Value::as_u64)?)))
        .collect();
    rows.sort_by_key(|(_, v)| std::cmp::Reverse(*v));
    rows.truncate(max);
    let mut out = Vec::new();
    for (key, _) in rows {
        let payload = json!({ "roomId": room_id, "key": key, "presentation": presentation });
        let got = match ask(
            host,
            &endpoint,
            key_a,
            agent_did,
            &room.host_did,
            GET,
            payload,
        )
        .await?
        {
            Ok(g) => g,
            Err(ReadRefusal::HostRefused(_)) => continue,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if text(&got, "key").as_deref() != Some(key.as_str()) {
            return Ok(Err(ReadRefusal::Malformed(format!(
                "the host answered for another record than {key}"
            ))));
        }
        out.push(got);
    }
    Ok(Ok(out))
}

/// One record of an offered room by `key`, from its host, as [`read_records`] reads each: for `memory_get`. `None` when
/// the host has no such record or will not give it.
#[allow(clippy::too_many_arguments)]
pub async fn read_record(
    config_path: &Path,
    vta: &impl ReadVta,
    host: &impl HostPort,
    key_a: &HolderKey,
    agent_did: &str,
    room_id: &str,
    key: &str,
) -> anyhow::Result<Result<Option<Value>, ReadRefusal>> {
    let Reach {
        room,
        endpoint,
        presentation,
    } = match reach(config_path, vta, host, room_id).await {
        Ok(r) => r,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let payload = json!({ "roomId": room_id, "key": key, "presentation": presentation });
    let got = match ask(
        host,
        &endpoint,
        key_a,
        agent_did,
        &room.host_did,
        GET,
        payload,
    )
    .await?
    {
        Ok(g) => g,
        Err(ReadRefusal::HostRefused(_)) => return Ok(Ok(None)),
        Err(refusal) => return Ok(Err(refusal)),
    };
    if text(&got, "key").as_deref() != Some(key) {
        return Ok(Err(ReadRefusal::Malformed(format!(
            "the host answered for another record than {key}"
        ))));
    }
    Ok(Ok(Some(got)))
}

/// A paired agent's offered rooms for recall, read from their hosts ([`read_records`], [`read_record`]): any other room
/// is `None`, and so is read as a member.
pub struct FromHosts<'a, V, H> {
    pub config_path: &'a Path,
    pub vta: &'a V,
    pub host: &'a H,
    pub key_a: &'a HolderKey,
    pub agent_did: &'a str,
}

impl<V: ReadVta, H: HostPort> FromHosts<'_, V, H> {
    fn is_offered(&self, room_id: &str) -> bool {
        super::room_offer::current(self.config_path)
            .iter()
            .any(|r| r.room_id == room_id)
    }
}

impl<V: ReadVta, H: HostPort> crate::rooms::OfferedRooms for FromHosts<'_, V, H> {
    async fn read(&self, room_id: &str) -> Option<anyhow::Result<Vec<Value>>> {
        if !self.is_offered(room_id) {
            return None;
        }
        Some(
            match read_records(
                self.config_path,
                self.vta,
                self.host,
                self.key_a,
                self.agent_did,
                room_id,
                crate::rooms::MAX_ROOM_RECORDS,
            )
            .await
            {
                Ok(Ok(answers)) => Ok(answers),
                Ok(Err(refusal)) => Err(anyhow::anyhow!(
                    "the room's host was not read ({}): {refusal:?}",
                    refusal.code()
                )),
                Err(e) => Err(e),
            },
        )
    }

    async fn get(&self, room_id: &str, key: &str) -> Option<anyhow::Result<Option<Value>>> {
        if !self.is_offered(room_id) {
            return None;
        }
        Some(
            match read_record(
                self.config_path,
                self.vta,
                self.host,
                self.key_a,
                self.agent_did,
                room_id,
                key,
            )
            .await
            {
                Ok(Ok(answer)) => Ok(answer),
                Ok(Err(refusal)) => Err(anyhow::anyhow!(
                    "the room's host was not read ({}): {refusal:?}",
                    refusal.code()
                )),
                Err(e) => Err(e),
            },
        )
    }
}
