//! The fixed reply's limits (plan §3.13), so the agent is not a spam amplifier: **the same author in the same room at
//! most once per 60 minutes**, and **at most 20 an hour across all rooms**. Kept owner-only in
//! `connect-others-limits.json`, so a restart does not reset them.

use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

/// Replies to one author in one room, at most one per this long.
pub const PER_AUTHOR_ROOM: Duration = Duration::minutes(60);
/// Replies across all rooms, at most this many per hour.
pub const PER_HOUR: usize = 20;

pub fn limits_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-others-limits.json")
}

/// Why a reply was held back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    /// This author was answered in this room within the last 60 minutes.
    AuthorInRoom,
    /// 20 replies were sent in the last hour.
    Hourly,
    /// The limits file is there and cannot be read, so no reply goes until it can: a restart never resets the limits.
    Unreadable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Sent {
    author: String,
    room: String,
    at: DateTime<Utc>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Limits {
    sent: Vec<Sent>,
}

/// The limits kept, or `None` for a file that is there and cannot be read or parsed (logged). A missing file is no
/// reply sent yet.
fn load(config_path: &Path) -> Option<Limits> {
    let path = limits_path(config_path);
    match std::fs::read_to_string(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(Limits::default()),
        Err(e) => {
            tracing::warn!(error = %e, "the fixed reply's limits cannot be read, so no fixed reply goes until they can");
            None
        }
        Ok(raw) => serde_json::from_str(&raw)
            .inspect_err(|e| {
                tracing::warn!(error = %e, "the fixed reply's limits cannot be parsed, so no fixed reply goes until they can")
            })
            .ok(),
    }
}

/// Whether a fixed reply to `author` in `room` may go at `now`. Nothing is recorded: [`record`] does that once a reply
/// has been written, so a write that fails does not use up the author's hour.
pub fn check(
    config_path: &Path,
    author: &str,
    room: &str,
    now: DateTime<Utc>,
) -> Result<(), Limit> {
    let Some(limits) = load(config_path) else {
        return Err(Limit::Unreadable);
    };
    let recent: Vec<Sent> = limits
        .sent
        .into_iter()
        .filter(|s| now - s.at < Duration::hours(1))
        .collect();
    if recent
        .iter()
        .any(|s| s.author == author && s.room == room && now - s.at < PER_AUTHOR_ROOM)
    {
        return Err(Limit::AuthorInRoom);
    }
    if recent.len() >= PER_HOUR {
        return Err(Limit::Hourly);
    }
    Ok(())
}

/// Record that a fixed reply to `author` in `room` was written at `now`.
pub fn record(
    config_path: &Path,
    author: &str,
    room: &str,
    now: DateTime<Utc>,
) -> anyhow::Result<()> {
    let Some(mut limits) = load(config_path) else {
        anyhow::bail!("the fixed reply's limits cannot be read, so they are not written over");
    };
    limits.sent.retain(|s| now - s.at < Duration::hours(1));
    limits.sent.push(Sent {
        author: author.to_string(),
        room: room.to_string(),
        at: now,
    });
    let path = limits_path(config_path);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    crate::config::write_owner_only(&tmp, &serde_json::to_string_pretty(&limits)?)?;
    std::fs::rename(&tmp, &path).inspect_err(|_| {
        std::fs::remove_file(&tmp).ok();
    })?;
    crate::config::sync_folder_of(&path)?;
    Ok(())
}
