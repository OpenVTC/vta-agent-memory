//! The keys of the agent's own records in each room, so a reply to one can be told from any other record.
//!
//! Keyring's reply writes `inReplyTo { key, version }` where the room's profile lists `inReplyTo` in `recordMembers`
//! (a room whose profile lacks it carries no reply link, and no reply can trigger the agent there). The record a reply
//! names is older than the reader's watermark, so the reader keeps what it has already listed: every record the host
//! lists as created by the agent, which the reader never asks a body for, only notes the key of. No new request is made
//! for it, and no more of the room is opened than a poll already reads.
//!
//! Kept in `connect-room-own-records.json`, owner-only beside the configuration, newest [`MAX_PER_ROOM`] keys per room.
//! A room's keys are forgotten when the room is withdrawn.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The most keys kept for one room; the oldest are dropped past it.
pub const MAX_PER_ROOM: usize = 500;

pub fn path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-room-own-records.json")
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Own {
    #[serde(default)]
    rooms: BTreeMap<String, Vec<String>>,
}

fn load(config_path: &Path) -> Own {
    std::fs::read_to_string(path(config_path))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save(config_path: &Path, own: &Own) -> anyhow::Result<()> {
    let target = path(config_path);
    let mut tmp = target.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    crate::config::write_owner_only(&tmp, &serde_json::to_string_pretty(own)?)?;
    std::fs::rename(&tmp, &target).inspect_err(|_| {
        std::fs::remove_file(&tmp).ok();
    })?;
    Ok(())
}

/// The agent's own record keys kept for `room_id`.
pub fn keys(config_path: &Path, room_id: &str) -> BTreeSet<String> {
    load(config_path)
        .rooms
        .remove(room_id)
        .unwrap_or_default()
        .into_iter()
        .collect()
}

/// Keep `new` among `room_id`'s own record keys. Writes only when something is new.
pub fn remember(config_path: &Path, room_id: &str, new: &[String]) -> anyhow::Result<()> {
    if new.is_empty() {
        return Ok(());
    }
    let mut own = load(config_path);
    let kept = own.rooms.entry(room_id.to_string()).or_default();
    let before = kept.len();
    for key in new {
        if !kept.contains(key) {
            kept.push(key.clone());
        }
    }
    if kept.len() == before {
        return Ok(());
    }
    if kept.len() > MAX_PER_ROOM {
        let extra = kept.len() - MAX_PER_ROOM;
        kept.drain(..extra);
    }
    save(config_path, &own)
}

/// Forget everything kept for `room_id`.
pub fn forget(config_path: &Path, room_id: &str) -> anyhow::Result<()> {
    let mut own = load(config_path);
    if own.rooms.remove(room_id).is_some() {
        save(config_path, &own)?;
    }
    Ok(())
}
