//! One pass over every room the agent was offered (track 4's RM3; plan §3.6, D53 and D54): read each room
//! ([`super::room_read::poll`]), classify each record ([`super::room_events::on_record`]), keep the owner's mentions in
//! the inbox, and hand everyone else's back for the fixed reply (RM4).
//!
//! - **The owner** is the current introduction's `ownerPersonaDid`; **the handle** is the one Keyring last sent in its
//!   `settings` ([`super::settings::Settings::handle`]). Before an introduction nothing is read.
//! - **An owner mention** becomes a line of the **room inbox** ([`super::inbox::keep_room_mention`],
//!   `connect-room-inbox.jsonl`), fenced as a room message, and never a line of the chat's. A line already kept for the
//!   same record and version is not kept again, so reading a record twice delivers it once.
//! - **Another member's mention** is returned, and never reaches the inbox, so it never reaches the model.
//! - **Everything else** (not for this agent, or dropped before matching) is logged by its reason and goes nowhere.
//! - **A room's watermark moves** ([`super::room_read::commit`]) only once every owner mention it read is kept. A room
//!   whose mention could not be kept is read again on the next pass.
//!
//! One room's refusal (no leaf, an unreachable host, an answer not the host's), or a failure of this machine's in
//! reading it or writing its watermark, is logged and the pass goes on to the next room.

use std::path::Path;

use chrono::{DateTime, Utc};
use vta_sdk::trust_task_sign::HolderKey;

use super::inbox::{Paths, keep_room_mention};
use super::room_events::{Reader, RoomEvent, on_record};
use super::room_read::{ReadRefusal, ReadVta, commit, poll};
use super::room_write::HostPort;

/// Another member's mention of this agent, for the fixed reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtherMention {
    pub room_id: String,
    pub author: String,
    pub key: String,
    pub version: u64,
}

/// What one pass did.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Pass {
    /// Owner mentions kept as new inbox lines, by their `seq`.
    pub kept: Vec<u64>,
    /// Other members' mentions, for RM4.
    pub others: Vec<OtherMention>,
    /// Rooms not read, with the refusal's code.
    pub refused: Vec<(String, &'static str)>,
    /// Rooms whose watermark did not move, because a mention in it could not be kept or the watermark not written.
    pub held: Vec<String>,
    /// Rooms whose read failed for a reason of this machine's (a request that could not be signed, a file that could
    /// not be read), with the error's words. The pass goes on to the next room.
    pub failed: Vec<(String, String)>,
}

/// Read every room the current pairing offered, once.
pub async fn poll_rooms_once(
    config_path: &Path,
    vta: &impl ReadVta,
    host: &impl HostPort,
    key_a: &HolderKey,
    agent_did: &str,
    now: DateTime<Utc>,
) -> anyhow::Result<Pass> {
    let mut pass = Pass::default();
    let introduction: Option<super::introduction::Introduction> =
        std::fs::read_to_string(super::owner::introduction_path(config_path))
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok());
    let Some(introduction) = introduction else {
        return Ok(pass);
    };
    let paths = Paths::beside(config_path);
    let settings = super::settings::Settings::load(&paths.settings);
    let reader = Reader {
        agent_did,
        owner_persona_did: &introduction.owner_persona_did,
        handle: settings.handle.as_deref(),
    };
    for room in super::room_offer::current(config_path) {
        // Each room on its own: neither a refusal nor a failure in one stops the pass.
        let polled = match poll(config_path, vta, host, key_a, agent_did, &room.room_id).await {
            Ok(Ok(p)) => p,
            Ok(Err(refusal)) => {
                log_refusal(&room.room_id, &refusal);
                pass.refused.push((room.room_id.clone(), refusal.code()));
                continue;
            }
            Err(e) => {
                tracing::warn!(room = %room.room_id, error = %e, "a room could not be read; the pass goes on");
                pass.failed.push((room.room_id.clone(), e.to_string()));
                continue;
            }
        };
        let mut all_kept = true;
        for record in &polled.records {
            match on_record(record, &reader) {
                RoomEvent::OwnerMention {
                    key, version, text, ..
                } => {
                    match keep_room_mention(
                        config_path,
                        &room.room_id,
                        &key,
                        version,
                        &introduction.owner_persona_did,
                        &text,
                        now,
                    ) {
                        Ok(Some(line)) => pass.kept.push(line.seq),
                        Ok(None) => {}
                        Err(e) => {
                            tracing::warn!(room = %room.room_id, %key, error = %e, "an owner's mention could not be kept; the room is read again next time");
                            all_kept = false;
                        }
                    }
                }
                RoomEvent::OtherMention {
                    author,
                    key,
                    version,
                    ..
                } => {
                    pass.others.push(OtherMention {
                        room_id: room.room_id.clone(),
                        author,
                        key,
                        version,
                    });
                }
                RoomEvent::NotForMe => {}
                RoomEvent::Dropped(reason) => {
                    tracing::debug!(room = %room.room_id, key = %record.key, reason = reason.code(), "a room record was dropped before matching");
                }
            }
        }
        if !all_kept {
            pass.held.push(room.room_id.clone());
        } else if let Err(e) = commit(config_path, &polled) {
            tracing::warn!(room = %room.room_id, error = %e, "a room's watermark could not be written; it is read again next time");
            pass.held.push(room.room_id.clone());
        }
    }
    Ok(pass)
}

fn log_refusal(room_id: &str, refusal: &ReadRefusal) {
    tracing::warn!(room = %room_id, refused = refusal.code(), ?refusal, "a room was not read");
}
