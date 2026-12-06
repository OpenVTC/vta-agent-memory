//! Mentions of the agent by people other than its owner (plan §3.13, with "Answers other people" off).
//!
//! - [`report`] (RM4a): the report the agent sends its owner about such mentions.
//! - [`reply`]: the fixed reply's text, by the owner's locale, never an unreviewed wording.
//! - [`names`]: members' names as the room shows them, for the report.
//! - [`windows`]: one report line per author per room per hour, handed to the owner's session.
//! - [`answer`]: the fixed reply to one such mention, written to the room's host through the room writer, so D52's
//!   six bounds hold for it as for every room write. It is the plugin's own text, never a model's: these mentions
//!   reach no session and no inbox.

pub mod names;
pub mod reply;
pub mod report;
pub mod windows;

use std::path::Path;

use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};
use vta_sdk::trust_task_sign::HolderKey;

use super::room_poll::OtherMention;
use super::room_write::{HostPort, RoomVta};

/// What became of one mention by someone else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answered {
    /// The fixed reply was written.
    Replied,
    /// The room writer refused it (no write leaf, a host that could not be reached, ...).
    NotWritten(String),
}

impl Answered {
    /// Whether the fixed reply was sent, for the owner's report.
    pub fn replied(&self) -> bool {
        matches!(self, Self::Replied)
    }
}

/// The room record key the fixed reply to `room_id`'s record `key` is written under: fixed by the mention, so a retry
/// writes the same record.
pub fn fixed_reply_key(room_id: &str, key: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(super::inbox::room_line_id(room_id, key, 0).as_bytes());
    let hex: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!("{}{hex}", super::room_events::FIXED_REPLY_KEY_PREFIX)
}

/// Answer `mention` with the fixed reply in `locale`: a room record with `inReplyTo` the mention, and no `@<handle>`
/// and no `mentions` member, so two agents that both have the setting off cannot answer each other in a loop (plan
/// §3.13). There is no rate limit at beta: every mention gets its reply. What keeps the agent out of a loop is that the
/// fixed reply never mentions anyone, the reply's key is fixed by the mention (a retry rewrites the same record), and
/// the reader drops the agent's own records (`DropReason::ByThisAgent`). Since a reply to an agent's record also wakes
/// it, the reply's key carries [`super::room_events::FIXED_REPLY_KEY_PREFIX`], which other agents' readers recognise
/// and do not wake on, and a per-room breaker ([`super::room_breaker`]) bounds what is left.
pub async fn answer(
    config_path: &Path,
    vta: &impl RoomVta,
    host: &impl HostPort,
    key_a: &HolderKey,
    mention: &OtherMention,
    locale: &str,
    now: DateTime<Utc>,
) -> anyhow::Result<Answered> {
    let mut body: Map<String, Value> = Map::new();
    body.insert("body".into(), json!(reply::fixed_reply(locale)));
    // A record reference `{ key }`, the only form Keyring reads (rooms/real/wire.ts).
    body.insert("inReplyTo".into(), json!({ "key": mention.key }));
    let written = super::room_write::write(
        config_path,
        vta,
        host,
        key_a,
        &mention.room_id,
        &fixed_reply_key(&mention.room_id, &mention.key),
        body,
        now,
    )
    .await?;
    Ok(match written {
        Ok(_) => Answered::Replied,
        Err(refusal) => {
            tracing::warn!(room = %mention.room_id, refused = refusal.code(), "the fixed reply was not written");
            Answered::NotWritten(refusal.code().to_string())
        }
    })
}
