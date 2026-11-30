//! Members' names in the rooms the agent reads, as the room shows them, for the owner's report (plan §3.13; backlog 3
//! ruling A). Upstream's reader rule, exactly (`vti-rooms/src/member_profile.rs` at VTI `0a749f27f`: `check`,
//! `name_of` and `Names::offer`; `docs/02-vta/data-rooms.md:1789-1794`):
//!
//! - a name comes only from a record whose current version passes the member-profile check: `kind: memberProfile`,
//!   the name in `title` (one line, no control character, at most 64 code points as written and after NFC), an empty
//!   `body`, and no other member of an open room's cleartext ([`member_profile_name`]); a `title` that is empty or only
//!   white space withdraws the name;
//! - **every** record whose current version is by an author is weighed for that author, whatever its key, by when the
//!   host stored that version (`bodyStoredAt`, else `updatedAt`) and then its `version`; the heaviest gives the name,
//!   or none where it withdraws it or is not a name. The answer does not depend on the order records were read in;
//! - a version another member rewrote is weighed for that member, never for the record's first author.
//!
//! So the reader keeps every current `memberProfile` record **by its key** ([`offer`]), with its current author,
//! weight and name, and drops a record that is retracted or no longer a `memberProfile` ([`forget`]): a tombstone
//! carries no `kind`, so it is dropped by its key. The author's name is computed from those ([`name_of`]). Kept
//! owner-only in `connect-room-names.json`, per room.
//!
//! **A known limit: a name can be stale, never wrong.** The room reader passes over a `memberProfile` row whose body
//! the host refuses to give, or whose current version carries no author, and the room's watermark moves past it
//! like any other row. What was kept for that key stays (an older name, or none), and the newer version is learned
//! only when that record changes again. Holding the watermark until the host gives it was weighed and refused: a host
//! that kept refusing one record would hand the room's same mentions back on every pass, so their fixed replies and
//! the owner's reports would repeat once each hour's limit lapsed, with several times the host traffic, and a record
//! refused long enough would stop new mentions being read at all. A stale name only changes how the owner's report
//! names a member; who wrote a post is always the host-recorded author.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The record kind that carries a member's name.
pub const KIND: &str = "memberProfile";
/// The most code points a name may hold, as written and after NFC.
pub const MAX_NAME_CODE_POINTS: usize = 64;
/// The members an open room's member-profile cleartext may carry.
const CLEARTEXT_MEMBERS: [&str; 5] = ["kind", "title", "body", "writtenAt", "editedAt"];

pub fn names_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-room-names.json")
}

/// The name an open room's member-profile `cleartext` gives its author, by upstream's check: `None` for one that
/// fails it, and for a withdrawal (a `title` that is empty or only white space).
pub fn member_profile_name(cleartext: &Map<String, Value>) -> Option<String> {
    use unicode_normalization::UnicodeNormalization as _;
    if cleartext.get("kind").and_then(Value::as_str) != Some(KIND) {
        return None;
    }
    let title = cleartext.get("title")?.as_str()?;
    if title
        .chars()
        .any(|c| matches!(c, '\u{0000}'..='\u{001F}' | '\u{007F}'..='\u{009F}' | '\u{2028}' | '\u{2029}'))
    {
        return None;
    }
    if title.chars().count().max(title.nfc().count()) > MAX_NAME_CODE_POINTS {
        return None;
    }
    if cleartext
        .keys()
        .any(|k| !CLEARTEXT_MEMBERS.contains(&k.as_str()))
    {
        return None;
    }
    if cleartext.get("body").and_then(Value::as_str) != Some("") {
        return None;
    }
    (!title.chars().all(char::is_whitespace)).then(|| title.to_string())
}

/// When the host stored a version, then its `version`: the order versions are weighed in. A version with no stored
/// time sorts before every one with a time.
type Weight = (Option<DateTime<Utc>>, Option<u64>);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    /// The current version's author, as the host recorded it.
    author: String,
    stored_at: Option<DateTime<Utc>>,
    version: Option<u64>,
    /// `None`: the current version withdraws the name or is not a name.
    name: Option<String>,
}

impl Record {
    fn weight(&self) -> Weight {
        (self.stored_at, self.version)
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Names {
    /// Per room, every current `memberProfile` record by its key.
    rooms: BTreeMap<String, BTreeMap<String, Record>>,
}

fn load(config_path: &Path) -> Names {
    std::fs::read_to_string(names_path(config_path))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save(config_path: &Path, names: &Names) -> anyhow::Result<()> {
    let path = names_path(config_path);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    crate::config::write_owner_only(&tmp, &serde_json::to_string_pretty(names)?)?;
    std::fs::rename(&tmp, &path).inspect_err(|_| {
        std::fs::remove_file(&tmp).ok();
    })?;
    crate::config::sync_folder_of(&path)?;
    Ok(())
}

/// Offer the current version of `room_id`'s record `key`, a `memberProfile`: `author` the version's author as the
/// host recorded it, `cleartext` its body, `stored_at` its `bodyStoredAt` (else `updatedAt`), `version` its version.
/// It replaces what was kept for that key, so a rewrite by another member moves the record to that member.
pub fn offer(
    config_path: &Path,
    room_id: &str,
    key: &str,
    author: &str,
    cleartext: &Map<String, Value>,
    stored_at: Option<&str>,
    version: Option<u64>,
) -> anyhow::Result<()> {
    let record = Record {
        author: author.to_string(),
        stored_at: stored_at
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&Utc)),
        version,
        name: member_profile_name(cleartext),
    };
    let mut names = load(config_path);
    let room = names.rooms.entry(room_id.to_string()).or_default();
    if room.get(key) == Some(&record) {
        return Ok(());
    }
    room.insert(key.to_string(), record);
    save(config_path, &names)
}

/// Drop `room_id`'s record `key`: retracted, or no longer a `memberProfile`.
pub fn forget(config_path: &Path, room_id: &str, key: &str) -> anyhow::Result<()> {
    let mut names = load(config_path);
    let Some(room) = names.rooms.get_mut(room_id) else {
        return Ok(());
    };
    if room.remove(key).is_none() {
        return Ok(());
    }
    save(config_path, &names)
}

/// Whether `room_id`'s record `key` is kept as a `memberProfile`.
pub fn holds(config_path: &Path, room_id: &str, key: &str) -> bool {
    load(config_path)
        .rooms
        .get(room_id)
        .is_some_and(|r| r.contains_key(key))
}

/// The name `author` gave themselves in `room_id`: the heaviest of their current records gives it, and none where
/// that one withdraws it or is not a name.
pub fn name_of(config_path: &Path, room_id: &str, author: &str) -> Option<String> {
    load(config_path)
        .rooms
        .get(room_id)?
        .values()
        .filter(|r| r.author == author)
        .max_by_key(|r| r.weight())?
        .name
        .clone()
}
