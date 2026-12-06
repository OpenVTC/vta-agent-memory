//! A per-room circuit breaker on triggers by the reply link, the backstop for agents that answer each other.
//!
//! A reply to the agent's own record wakes it, whoever wrote the reply. The fixed reply's key marks it
//! ([`super::room_events::FIXED_REPLY_KEY_PREFIX`]), but another agent's implementation may write none, so two agents
//! could still wake each other through the reply link without end. The breaker bounds that: more than
//! [`MAX_REPLY_ACTIVATIONS`] reply-triggered activations in one room within [`WINDOW`] suspend reply triggering in that
//! room for [`COOL_DOWN`]. Mentions by name never pass through here. A person replying now and then is far below the
//! bound.
//!
//! The short window alone bounds the *rate*, not the *chain*: two agents that each take 20 s or more a turn never put
//! six activations in three minutes, and would answer each other indefinitely. So reply-triggered activations are also
//! counted over an hour, and more than [`MAX_REPLY_ACTIVATIONS_PER_HOUR`] trip the breaker too.
//!
//! Kept in `connect-room-breaker.json` beside the configuration (a restart does not clear it). The log line carries a
//! short hash of the room id, never the id or any content.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Reply-triggered activations one room may cause within [`WINDOW`]; the next one trips the breaker.
pub const MAX_REPLY_ACTIVATIONS: usize = 6;
/// The rolling window the activations are counted in.
pub const WINDOW_SECS: i64 = 3 * 60;
/// The rolling window, as a name for the docs.
pub const WINDOW: std::time::Duration = std::time::Duration::from_secs(WINDOW_SECS as u64);
/// Reply-triggered activations one room may cause within an hour; the next one trips the breaker. The bound on a
/// chain of slow turns, which the short window does not catch.
pub const MAX_REPLY_ACTIVATIONS_PER_HOUR: usize = 30;
const HOUR_SECS: i64 = 60 * 60;
/// How long reply triggering stays suspended in a room once tripped.
pub const COOL_DOWN_SECS: i64 = 10 * 60;
pub const COOL_DOWN: std::time::Duration = std::time::Duration::from_secs(COOL_DOWN_SECS as u64);

pub fn path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-room-breaker.json")
}

/// One room's breaker.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoomBreaker {
    /// Activations in the window: (unix seconds, record key). A key already counted is not counted again, so a room
    /// read twice (a held pass) does not trip it.
    #[serde(default)]
    recent: Vec<(i64, String)>,
    /// Activations in the last hour, counted the same way.
    #[serde(default)]
    hour: Vec<(i64, String)>,
    /// Reply triggering is suspended until this time (unix seconds).
    #[serde(default)]
    until: Option<i64>,
}

/// The verdict on one activation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    /// This activation is the one that tripped the breaker; it is refused.
    Tripped,
    /// Suspended; refused.
    Suspended,
}

impl RoomBreaker {
    /// Judge the reply-triggered activation `key` at `now` (unix seconds).
    pub fn judge(&mut self, key: &str, now: i64) -> Verdict {
        if let Some(until) = self.until {
            if now < until {
                return Verdict::Suspended;
            }
            // Cooled down: a clean start for the short window. The hour keeps counting, so a slow chain that tripped
            // it does not get a fresh hour by waiting out the cool-down.
            self.until = None;
            self.recent.clear();
        }
        self.recent.retain(|(at, _)| now - *at < WINDOW_SECS);
        self.hour.retain(|(at, _)| now - *at < HOUR_SECS);
        if self.hour.iter().any(|(_, k)| k == key) {
            return Verdict::Allowed;
        }
        if self.recent.len() >= MAX_REPLY_ACTIVATIONS
            || self.hour.len() >= MAX_REPLY_ACTIVATIONS_PER_HOUR
        {
            self.until = Some(now + COOL_DOWN_SECS);
            self.recent.clear();
            return Verdict::Tripped;
        }
        self.recent.push((now, key.to_string()));
        self.hour.push((now, key.to_string()));
        Verdict::Allowed
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Rooms {
    #[serde(default)]
    rooms: BTreeMap<String, RoomBreaker>,
}

fn load(config_path: &Path) -> Rooms {
    std::fs::read_to_string(path(config_path))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save(config_path: &Path, rooms: &Rooms) -> anyhow::Result<()> {
    let target = path(config_path);
    let mut tmp = target.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    crate::config::write_owner_only(&tmp, &serde_json::to_string_pretty(rooms)?)?;
    std::fs::rename(&tmp, &target).inspect_err(|_| {
        std::fs::remove_file(&tmp).ok();
    })?;
    Ok(())
}

/// Whether a reply-triggered activation by record `key` in `room_id` may go ahead. Logs once when the breaker trips.
/// If the state cannot be kept the activation is allowed (the breaker is a backstop, never a reason to ignore people).
pub fn admit(config_path: &Path, room_id: &str, key: &str, now: DateTime<Utc>) -> bool {
    let mut all = load(config_path);
    let verdict = all
        .rooms
        .entry(room_id.to_string())
        .or_default()
        .judge(key, now.timestamp());
    if let Err(e) = save(config_path, &all) {
        tracing::warn!(error = %e, "the reply-trigger breaker could not be kept");
    }
    if verdict == Verdict::Tripped {
        tracing::warn!(
            room = %super::room_offer::room_tag(room_id),
            cool_down_s = COOL_DOWN_SECS,
            "reply triggering is suspended in a room: too many in a short time (mentions by name still work)"
        );
    }
    verdict == Verdict::Allowed
}

/// Forget a room's breaker (the room was withdrawn).
pub fn forget(config_path: &Path, room_id: &str) -> anyhow::Result<()> {
    let mut all = load(config_path);
    if all.rooms.remove(room_id).is_some() {
        save(config_path, &all)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_slow_chain_trips_the_hourly_bound() {
        let mut b = RoomBreaker::default();
        // One activation every 40 s: never six in three minutes.
        let mut t = 0;
        for i in 0..MAX_REPLY_ACTIVATIONS_PER_HOUR {
            assert_eq!(
                b.judge(&format!("k{i}"), t),
                Verdict::Allowed,
                "activation {i}"
            );
            t += 40;
        }
        assert_eq!(b.judge("one-more", t), Verdict::Tripped);
        // Waiting out the cool-down does not reset the hour.
        t += COOL_DOWN_SECS;
        assert_eq!(b.judge("after", t), Verdict::Tripped);
        // Control: an hour after the chain, triggering works again.
        assert_eq!(
            b.judge("later", t + HOUR_SECS + COOL_DOWN_SECS),
            Verdict::Allowed
        );
    }
}
