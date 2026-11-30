//! The owner's report of mentions by someone else, one line per author per room per hour (plan §3.13; backlog 3
//! ruling B, option (ii)): a mention opens a window for its author and room, or counts in the one open, and the window
//! closes 60 minutes after it opened, with every mention in it counted, answered or not, and whether the fixed reply
//! was sent to that author for them. Kept owner-only in `connect-others-windows.json`.
//!
//! **The hand-off.** A closed window's report goes to `connect-reports.jsonl` ([`queue_report`]), owner-only and
//! appended under the file's lock, with the `chatDid` of the pairing whose room it is. The owner's session takes each
//! new line into its send queue ([`super::super::owner`]), signs it as a `mention-report`, and moves
//! `connect-reports.cursor` past it, so a report rides the owner's queue and its delivery to the mediator, and one
//! from an earlier pairing is not sent.

use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// A window stays open this long after its first mention.
pub const WINDOW: Duration = Duration::minutes(60);

pub fn windows_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-others-windows.json")
}

pub fn reports_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-reports.jsonl")
}

pub fn reports_cursor_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-reports.cursor")
}

/// One author's mentions in one room within an hour.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Window {
    pub author: String,
    pub room_id: String,
    /// The `chatDid` of the pairing whose room it is.
    pub offered_by: String,
    pub opened_at: DateTime<Utc>,
    pub count: u64,
    pub replied: bool,
    /// The mentions counted, by their room line id (`room`, `key`, `version`): a room held for another pass reads the
    /// same records again, and each is counted once.
    #[serde(default)]
    pub counted: Vec<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Windows {
    open: Vec<Window>,
}

fn load(config_path: &Path) -> Windows {
    std::fs::read_to_string(windows_path(config_path))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save(config_path: &Path, windows: &Windows) -> anyhow::Result<()> {
    let path = windows_path(config_path);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    crate::config::write_owner_only(&tmp, &serde_json::to_string_pretty(windows)?)?;
    std::fs::rename(&tmp, &path).inspect_err(|_| {
        std::fs::remove_file(&tmp).ok();
    })?;
    crate::config::sync_folder_of(&path)?;
    Ok(())
}

/// Count the mention `mention` (its room line id) by `author` in `room_id` at `now`, and whether the fixed reply went
/// for it: once per window, however many passes read it. A new version of the same record is a new mention, since
/// the line id names the version: an author who edits their message to mention the agent again is counted again.
pub fn count(
    config_path: &Path,
    room_id: &str,
    offered_by: &str,
    author: &str,
    mention: &str,
    replied: bool,
    now: DateTime<Utc>,
) -> anyhow::Result<()> {
    let mut windows = load(config_path);
    match windows
        .open
        .iter_mut()
        .find(|w| w.author == author && w.room_id == room_id && now - w.opened_at < WINDOW)
    {
        Some(w) if w.counted.iter().any(|m| m == mention) => return Ok(()),
        Some(w) => {
            w.count += 1;
            w.replied |= replied;
            w.counted.push(mention.to_string());
        }
        None => windows.open.push(Window {
            author: author.to_string(),
            room_id: room_id.to_string(),
            offered_by: offered_by.to_string(),
            opened_at: now,
            count: 1,
            replied,
            counted: vec![mention.to_string()],
        }),
    }
    save(config_path, &windows)
}

/// The windows that have closed by `now`, removed from those kept, oldest first.
pub fn close_due(config_path: &Path, now: DateTime<Utc>) -> anyhow::Result<Vec<Window>> {
    let mut windows = load(config_path);
    let (closed, open): (Vec<Window>, Vec<Window>) = windows
        .open
        .drain(..)
        .partition(|w| now - w.opened_at >= WINDOW);
    if closed.is_empty() {
        return Ok(closed);
    }
    windows.open = open;
    save(config_path, &windows)?;
    Ok(closed)
}

/// One report waiting for the owner's session to send it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueuedReport {
    pub seq: u64,
    pub offered_by: String,
    pub payload: Map<String, Value>,
}

/// Queue `payload` (a built `mention-report`) for the owner's session to send to `offered_by`'s pairing.
pub fn queue_report(
    config_path: &Path,
    offered_by: &str,
    payload: Map<String, Value>,
) -> anyhow::Result<u64> {
    let kept = super::super::inbox::append_locked(
        &reports_path(config_path),
        |r: &QueuedReport| r.seq,
        |seq, _| {
            Some(QueuedReport {
                seq,
                offered_by: offered_by.to_string(),
                payload,
            })
        },
    )?;
    Ok(kept.map(|r| r.seq).unwrap_or(0))
}

/// The reports after the owner's cursor.
pub fn pending_reports(config_path: &Path) -> anyhow::Result<Vec<QueuedReport>> {
    let done: u64 = std::fs::read_to_string(reports_cursor_path(config_path))
        .ok()
        .and_then(|raw| raw.trim().parse().ok())
        .unwrap_or(0);
    match std::fs::read_to_string(reports_path(config_path)) {
        Ok(raw) => Ok(raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(serde_json::from_str::<QueuedReport>)
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter(|r| r.seq > done)
            .collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// Move the owner's cursor past report `seq`.
pub fn reports_done(config_path: &Path, seq: u64) -> anyhow::Result<()> {
    crate::config::write_owner_only(&reports_cursor_path(config_path), &seq.to_string())
}
