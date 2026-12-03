//! Keyring's room offers, and the agent's registry of the rooms it was offered (track 4's RM1; plan §3.6).
//!
//! A `keyring/agent/room-offer/1.0` arrives over the chat, from `chatDid`, through the envelope and the inbox:
//! `{ version, roomId, hostDid, tier, handleToMention, contexts }`. [`apply`] records it in `connect-rooms.json`,
//! an owner-only file beside the configuration, and [`with_offered`] adds those rooms to the ones the configuration
//! names, so recall reads them. The registry is read on each call rather than through the cached configuration, so a
//! room offered while `serve` runs is read at once.
//!
//! - **Tier:** only `open` is taken. Keyring offers an agent `open` rooms only (keyring-wallet
//!   `connected-agents/rooms/addToRoom.ts:9-10,190` at `04c917da8`: any other tier is `tierNotSupported`), so any
//!   other tier is refused as [`OfferRefusal::TierNotOffered`] and nothing is recorded.
//! - **Order:** an offer replaces the one recorded for its room only when it was issued later; an older one is
//!   [`OfferOutcome::Ignored`]. The envelope's state rule already refuses a room offer not newer than the last one
//!   applied, across rooms, and Keyring stamps each offer after the last it sent; this is the per-room record of it.
//! - **The registry belongs to the current pairing.** Each room records the `chatDid` that offered it, and only
//!   rooms offered by the current introduction's `chatDid` are read ([`current`]); a re-pair also removes the file.
//!   So a room offered under an earlier pairing is neither read by recall nor written to.
//!   A re-pair to the **same** `chatDid` is the same connection, so its rooms come back: the inbox's offers from that
//!   `chatDid` are applied again at the next open.
//! - **Withdrawing a room** ([`withdraw`]): a `keyring/agent/room-withdraw/1.0 { roomId }` from the current pairing's
//!   `chatDid` (the inbox has already checked its proof as `chatDid`'s, the same gate every control message passes;
//!   never a room member's word) takes the room out of the registry, so the agent neither reads nor answers there.
//!   It is **ordered like an offer**: it removes the room only if it was issued after the offer recorded for it, and
//!   leaves a marker (`withdrawn`, the message's `issuedAt`) so an older offer applied again at the next start does not
//!   bring the room back. **A later offer for the room is the explicit way back**: it is newer than the marker, which
//!   it clears. Idempotent; a room not recorded is a no-op.
//! - **`contexts`:** informational. The agent's memories are its ACL entry's; an offer naming others grants nothing,
//!   and the difference is recorded on the room (`contextsDiffer`) and logged.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::rooms::RoomSource;

/// The only tier an agent is offered.
pub const OFFERED_TIER: &str = "open";

const REGISTRY_VERSION: u8 = 1;

pub fn registry_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-rooms.json")
}

/// One room the agent was offered, as recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfferedRoom {
    pub room_id: String,
    pub host_did: String,
    pub tier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle_to_mention: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contexts: Vec<String>,
    /// The offer's own `issuedAt`: the per-room order is measured from it.
    pub issued_at: DateTime<Utc>,
    /// The offer's envelope id.
    pub offer_id: String,
    /// The `chatDid` that offered it: the pairing the room belongs to. Absent on entries written before it was kept,
    /// which therefore belong to no pairing and are not read.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub offered_by: String,
    /// The offer named memories other than the agent's own set; nothing was granted on them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub contexts_differ: bool,
    /// The room's name as the room shows it (`roomName`, from room offer 1.1 on), for the owner's report of others'
    /// mentions. Absent from a 1.0 offer, and absent when the offer's is not a name Keyring would draw; then no report
    /// names the room, and none is sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_name: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Registry {
    version: u8,
    rooms: BTreeMap<String, OfferedRoom>,
    /// Rooms withdrawn, by the `issuedAt` of the withdrawal: an offer not newer than it is not taken.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    withdrawn: BTreeMap<String, DateTime<Utc>>,
}

/// What an offer did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfferOutcome {
    /// A room not offered before.
    Added { room_id: String },
    /// A newer offer for a room already recorded.
    Updated { room_id: String },
    /// An offer not newer than the one recorded for its room: nothing changed.
    Ignored { room_id: String },
}

/// Why an offer was not taken. Nothing is recorded for any of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfferRefusal {
    /// A tier other than `open`, which is the only one offered to an agent.
    TierNotOffered(String),
    /// A member an offer needs is missing or not a string.
    Missing(&'static str),
}

impl OfferRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::TierNotOffered(_) => "tier-not-offered",
            Self::Missing(_) => "missing",
        }
    }
}

fn load(path: &Path) -> Registry {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Registry>(&raw).ok())
        .filter(|r| r.version == REGISTRY_VERSION)
        .unwrap_or(Registry {
            version: REGISTRY_VERSION,
            rooms: BTreeMap::new(),
            withdrawn: BTreeMap::new(),
        })
}

fn text<'a>(
    payload: &'a Map<String, Value>,
    member: &'static str,
) -> Result<&'a str, OfferRefusal> {
    payload
        .get(member)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(OfferRefusal::Missing(member))
}

/// Record the offer `payload` (an accepted envelope's) from `offered_by` (the `chatDid` it came from), issued at
/// `issued_at` with envelope id `offer_id`, for an agent bound to `bound_contexts`; `None` when the agent's memories could not be read, and then no difference is
/// judged. A refusal records nothing.
pub fn apply(
    config_path: &Path,
    payload: &Map<String, Value>,
    offered_by: &str,
    issued_at: DateTime<Utc>,
    offer_id: &str,
    bound_contexts: Option<&[String]>,
) -> anyhow::Result<Result<OfferOutcome, OfferRefusal>> {
    let room_id = match text(payload, "roomId") {
        Ok(r) => r.to_string(),
        Err(e) => return Ok(Err(e)),
    };
    let host_did = match text(payload, "hostDid") {
        Ok(h) => h.to_string(),
        Err(e) => return Ok(Err(e)),
    };
    let tier = match text(payload, "tier") {
        Ok(t) => t.to_string(),
        Err(e) => return Ok(Err(e)),
    };
    if tier != OFFERED_TIER {
        return Ok(Err(OfferRefusal::TierNotOffered(tier)));
    }
    let mut contexts: Vec<String> = payload
        .get("contexts")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    contexts.sort();
    contexts.dedup();
    let bound: Option<Vec<String>> = bound_contexts.map(|b| {
        let mut b = b.to_vec();
        b.sort();
        b.dedup();
        b
    });
    let path = registry_path(config_path);
    let mut registry = load(&path);
    // An offer not newer than the room's withdrawal is the older one, applied again.
    if registry
        .withdrawn
        .get(&room_id)
        .is_some_and(|w| issued_at <= *w)
    {
        return Ok(Ok(OfferOutcome::Ignored { room_id }));
    }
    registry.withdrawn.remove(&room_id);
    let outcome = match registry.rooms.get(&room_id) {
        Some(recorded) if issued_at <= recorded.issued_at => {
            return Ok(Ok(OfferOutcome::Ignored { room_id }));
        }
        Some(_) => OfferOutcome::Updated {
            room_id: room_id.clone(),
        },
        None => OfferOutcome::Added {
            room_id: room_id.clone(),
        },
    };
    let contexts_differ = match &bound {
        Some(bound) => !contexts.is_empty() && contexts != *bound,
        None => {
            tracing::warn!(room = %room_id, "this agent's memories could not be read, so a room offer's contexts are not compared");
            false
        }
    };
    if contexts_differ {
        tracing::warn!(room = %room_id, ?contexts, ?bound, "a room offer names memories other than this agent's; nothing was granted on them");
    }
    registry.rooms.insert(
        room_id.clone(),
        OfferedRoom {
            room_id,
            host_did,
            tier,
            handle_to_mention: payload
                .get("handleToMention")
                .and_then(Value::as_str)
                .map(str::to_string),
            contexts,
            issued_at,
            offer_id: offer_id.to_string(),
            offered_by: offered_by.to_string(),
            contexts_differ,
            room_name: payload
                .get("roomName")
                .filter(|n| super::others::report::name_ok(n))
                .and_then(Value::as_str)
                .map(str::to_string),
        },
    );
    write_replacing(&path, &serde_json::to_string_pretty(&registry)?)?;
    Ok(Ok(outcome))
}

/// What a withdrawal did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WithdrawOutcome {
    /// The room is out of the registry.
    Removed { room_id: String },
    /// No such room is recorded (never offered, or already withdrawn): nothing changed.
    Unknown { room_id: String },
    /// The room was offered after this withdrawal was issued (or by another pairing): nothing changed.
    Ignored { room_id: String },
}

/// Take the room `payload` names out of the registry, as an accepted `room-withdraw` envelope from `from` (the `chatDid`
/// it came from) issued at `issued_at`. Only a room that `from` offered is touched. A refusal records nothing.
pub fn withdraw(
    config_path: &Path,
    payload: &Map<String, Value>,
    from: &str,
    issued_at: DateTime<Utc>,
) -> anyhow::Result<Result<WithdrawOutcome, OfferRefusal>> {
    let room_id = match text(payload, "roomId") {
        Ok(r) => r.to_string(),
        Err(e) => return Ok(Err(e)),
    };
    let path = registry_path(config_path);
    let mut registry = load(&path);
    let outcome = match registry.rooms.get(&room_id) {
        None => return Ok(Ok(WithdrawOutcome::Unknown { room_id })),
        Some(r) if r.offered_by != from || issued_at <= r.issued_at => {
            return Ok(Ok(WithdrawOutcome::Ignored { room_id }));
        }
        Some(_) => WithdrawOutcome::Removed {
            room_id: room_id.clone(),
        },
    };
    registry.rooms.remove(&room_id);
    registry.withdrawn.insert(room_id.clone(), issued_at);
    write_replacing(&path, &serde_json::to_string_pretty(&registry)?)?;
    // What was kept for the room as read goes with it, so an offer that brings it back starts from a new baseline
    // rather than answering what was said while it was withdrawn.
    if let Err(e) = super::room_read::forget(config_path, &room_id) {
        tracing::warn!(error = %e, "a withdrawn room's read place could not be dropped");
    }
    super::room_breaker::forget(config_path, &room_id).ok();
    if let Err(e) = super::room_own::forget(config_path, &room_id) {
        tracing::warn!(error = %e, "a withdrawn room's own record keys could not be dropped");
    }
    Ok(Ok(outcome))
}

/// A room id as logged: a short hash, never the id itself.
pub fn room_tag(room_id: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(room_id.as_bytes())[..4]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Write the registry through a temporary file beside it, renamed over it, so a crash mid-write leaves the old
/// registry or the new one, never a cut one.
fn write_replacing(path: &Path, contents: &str) -> anyhow::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    crate::config::write_owner_only(&tmp, contents)?;
    if let Err(e) = std::fs::rename(&tmp, path) {
        std::fs::remove_file(&tmp).ok();
        return Err(e.into());
    }
    Ok(())
}

/// Every room recorded beside `config_path`, from any pairing.
pub fn offered(config_path: &Path) -> Vec<OfferedRoom> {
    load(&registry_path(config_path))
        .rooms
        .into_values()
        .collect()
}

/// The `chatDid` of the current pairing's introduction, if there is one.
fn current_chat_did(config_path: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(super::owner::introduction_path(config_path)).ok()?;
    let introduced: super::introduction::Introduction = serde_json::from_str(&raw).ok()?;
    Some(introduced.chat_did)
}

/// The rooms the current pairing offered: those whose `offered_by` is the current introduction's `chatDid`. None
/// before an introduction, and none from an earlier pairing.
pub fn current(config_path: &Path) -> Vec<OfferedRoom> {
    let Some(chat_did) = current_chat_did(config_path) else {
        return Vec::new();
    };
    offered(config_path)
        .into_iter()
        .filter(|r| r.offered_by == chat_did)
        .collect()
}

/// `configured` with every offered room the configuration does not already name, so recall reads both.
pub fn with_offered(mut configured: Vec<RoomSource>, config_path: &Path) -> Vec<RoomSource> {
    for room in current(config_path) {
        if configured.iter().any(|r| r.room_id == room.room_id) {
            continue;
        }
        configured.push(RoomSource {
            room_id: room.room_id,
            host: room.host_did,
            member: None,
            label: None,
        });
    }
    configured
}
