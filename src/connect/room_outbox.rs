//! The room session's replies, and their writing (plan D56).
//!
//! The room-only session holds no VTA connection and no key: the mediator permits one socket per DID, so a second
//! process connecting as `K_a` would duel the owner's session for it (`crate::lazy`). So the room session's
//! `room_reply` only **queues** a reply here ([`queue_reply`]), in `connect-room-outbox.jsonl`, owner-only beside the
//! configuration; the owner's `serve`, which holds the one connection, **drains** it ([`drain`]) through the room
//! writer ([`super::room_write::write`]), under D52's bounds.
//!
//! - **A reply answers one kept mention**, named by its room-inbox line id ([`super::inbox::room_line_id`]): the
//!   room and the record it answers come from that line, never from the room session's model. The mention is the
//!   owner's, or, with "Answers other people" on (plan §3.13), another member's.
//! - **"Answers other people" off stops a reply to another member's mention** at both ends: [`queue_reply`] refuses
//!   it, and [`drain`] refuses one queued while the setting was still on. The setting is read when the reply would be
//!   written, so turning it off takes effect at once.
//! - **The caps** ([`queue_reply`]): at most one reply per mention; at most [`MAX_WAITING`] replies waiting; text
//!   non-empty and at most [`super::inbox::MAX_TEXT_BYTES`]. So a room model in a loop can queue at most one reply
//!   per owner mention and never flood a host.
//! - **One drain at a time** (`connect-room-outbox.lock`), and a reply's record key is fixed by its mention
//!   ([`reply_key`]), so a reply written before a crash and written again is one record, never two.
//! - **The drain refuses** a reply that names another room or record than its kept mention, one whose mention came
//!   from an earlier pairing (the line's `offeredBy` is not the
//!   current introduction's `chatDid`), or whose room is not in the current pairing's registry. Each refusal is
//!   logged and the reply is not written; a host that cannot be reached leaves the reply waiting for the next drain.

use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use vta_sdk::trust_task_sign::HolderKey;

use super::inbox::{
    Event, MAX_TEXT_BYTES, Paths, ROOM_MENTION, ROOM_MENTION_OTHER, append_locked, read_events,
};
use super::room_write::{HostPort, RoomVta, WriteRefusal};

/// At most this many replies wait to be written.
pub const MAX_WAITING: usize = 20;

pub fn outbox_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-room-outbox.jsonl")
}

/// The last reply the drain has finished with.
pub fn cursor_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-room-outbox.cursor")
}

/// One queued reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QueuedReply {
    pub seq: u64,
    /// The room-inbox line it answers.
    pub mention: String,
    pub room_id: String,
    /// The record it answers (`inReplyTo`).
    pub in_reply_to: String,
    pub text: String,
    pub queued_at: DateTime<Utc>,
}

/// Why a reply was not queued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueueRefusal {
    /// No owner mention is kept under that line id.
    NoSuchMention,
    Empty,
    TooLong(usize),
    /// This mention already has a reply.
    AlreadyReplied,
    /// [`MAX_WAITING`] replies are already waiting.
    TooManyWaiting,
    /// The mention is another member's, and "Answers other people" is off.
    AnswersOthersOff,
    /// The mention is another member's, and the limits that hold the fixed reply hold this one too: that author in
    /// that room within the hour, or 20 replies to other people in the last hour.
    Limited(super::others::limiter::Limit),
}

impl QueueRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NoSuchMention => "no-such-mention",
            Self::Empty => "empty",
            Self::TooLong(_) => "too-long",
            Self::AlreadyReplied => "already-replied",
            Self::TooManyWaiting => "too-many-waiting",
            Self::AnswersOthersOff => "answers-others-off",
            Self::Limited(_) => "limited",
        }
    }
}

fn read_cursor(config_path: &Path) -> u64 {
    std::fs::read_to_string(cursor_path(config_path))
        .ok()
        .and_then(|raw| raw.trim().parse().ok())
        .unwrap_or(0)
}

/// The highest `seq` queued, when it is one the drain has not finished with and is above `attempted` (the highest the
/// caller has already tried to drain): a reply queued since, which the owner's `serve` writes at once rather than at its
/// next pass. A reply that waits on an unreachable host stays at or below `attempted`, so it is not tried every second.
pub fn queued_since(config_path: &Path, attempted: u64) -> Option<u64> {
    let raw = std::fs::read_to_string(outbox_path(config_path)).ok()?;
    let last = raw
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .and_then(|l| serde_json::from_str::<QueuedReply>(l).ok())?
        .seq;
    (last > read_cursor(config_path).max(attempted)).then_some(last)
}

fn write_cursor(config_path: &Path, seq: u64) -> anyhow::Result<()> {
    crate::config::write_owner_only(&cursor_path(config_path), &seq.to_string())
}

/// The kept mention under `line_id`, if any: the owner's, or another member's kept while "Answers other people" was
/// on.
fn mention(config_path: &Path, line_id: &str) -> anyhow::Result<Option<Event>> {
    Ok(read_events(&Paths::room_beside(config_path).inbox)?
        .into_iter()
        .find(|e| e.id == line_id && (e.kind == ROOM_MENTION || e.kind == ROOM_MENTION_OTHER)))
}

/// Whether `line` may be answered now: an owner's mention always, another member's only while "Answers other people"
/// is on (plan §3.13).
fn answerable(config_path: &Path, line: &Event) -> bool {
    super::inbox::room_line_shown(line, &Paths::room_beside(config_path).settings)
}

/// `text` with every `@` replaced by a full-width `＠`, so it addresses nobody: a mention needs the ASCII `@`
/// ([`super::mentions::mentions_handle`]), and this crate writes no `mentions` member.
fn defuse_mentions(text: &str) -> String {
    text.replace('@', "\u{FF20}")
}

/// Queue a reply to the kept owner mention `line_id`, within the caps.
pub fn queue_reply(
    config_path: &Path,
    line_id: &str,
    text: &str,
    now: DateTime<Utc>,
) -> anyhow::Result<Result<QueuedReply, QueueRefusal>> {
    if text.trim().is_empty() {
        return Ok(Err(QueueRefusal::Empty));
    }
    if text.len() > MAX_TEXT_BYTES {
        return Ok(Err(QueueRefusal::TooLong(text.len())));
    }
    let Some(line) = mention(config_path, line_id)? else {
        return Ok(Err(QueueRefusal::NoSuchMention));
    };
    if !answerable(config_path, &line) {
        return Ok(Err(QueueRefusal::AnswersOthersOff));
    }
    let to_other = line.kind == ROOM_MENTION_OTHER;
    let author = line.issuer.clone();
    let payload = line.payload.unwrap_or(Value::Null);
    let (Some(room_id), Some(key)) = (
        payload.get("roomId").and_then(Value::as_str),
        payload.get("key").and_then(Value::as_str),
    ) else {
        return Ok(Err(QueueRefusal::NoSuchMention));
    };
    // A reply to another member is held to the fixed reply's limits and carries no mention, so two agents that both
    // answer other people cannot keep answering each other: each reply would be a fresh mention to the other side.
    let text = if to_other {
        if let Err(limit) = super::others::limiter::check(config_path, &author, room_id, now) {
            return Ok(Err(QueueRefusal::Limited(limit)));
        }
        defuse_mentions(text)
    } else {
        text.to_string()
    };
    let done = read_cursor(config_path);
    let mut refusal = None;
    let queued = append_locked(
        &outbox_path(config_path),
        |r: &QueuedReply| r.seq,
        |seq, kept| {
            if kept.iter().any(|r| r.mention == line_id) {
                refusal = Some(QueueRefusal::AlreadyReplied);
                return None;
            }
            if kept.iter().filter(|r| r.seq > done).count() >= MAX_WAITING {
                refusal = Some(QueueRefusal::TooManyWaiting);
                return None;
            }
            Some(QueuedReply {
                seq,
                mention: line_id.to_string(),
                room_id: room_id.to_string(),
                in_reply_to: key.to_string(),
                text: text.clone(),
                queued_at: now,
            })
        },
    )?;
    if to_other && queued.is_some() {
        // Counted once queued, not once written: a write that fails then uses up the author's hour, which errs on the
        // side of fewer replies.
        super::others::limiter::record(config_path, &author, room_id, now)?;
    }
    Ok(match (queued, refusal) {
        (Some(q), _) => Ok(q),
        (None, Some(r)) => Err(r),
        (None, None) => unreachable!("append_locked keeps nothing only when told to"),
    })
}

/// Why a queued reply was not written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DrainRefusal {
    /// No introduction is kept, so there is no current pairing.
    NotIntroduced,
    /// The mention is no longer kept.
    MentionGone,
    /// The queued reply names another room or record than the kept mention it answers.
    NotTheMention,
    /// The mention came from a room an earlier pairing offered.
    EarlierPairing,
    /// The room is not in the current pairing's registry.
    RoomNotCurrent,
    /// The mention is another member's, and "Answers other people" is off now, whatever it was when the reply was
    /// queued.
    AnswersOthersOff,
    /// The room writer refused it.
    Write(WriteRefusal),
}

impl DrainRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotIntroduced => "not-introduced",
            Self::MentionGone => "mention-gone",
            Self::NotTheMention => "not-the-mention",
            Self::EarlierPairing => "earlier-pairing",
            Self::RoomNotCurrent => "room-not-current",
            Self::AnswersOthersOff => "answers-others-off",
            Self::Write(w) => w.code(),
        }
    }
}

/// What one drain did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Drained {
    /// Replies written, by their seq.
    pub written: Vec<u64>,
    /// Replies not written and not tried again, with why.
    pub refused: Vec<(u64, DrainRefusal)>,
    /// The drain stopped at this reply, which waits for the next one (a host that could not be reached).
    pub waiting: Option<u64>,
    /// Another process was draining, so this drain wrote nothing.
    pub busy: bool,
}

/// The room record key a reply to the kept mention `line_id` is written under: `reply-` and the first 16 bytes of
/// SHA-256 of the line id, in hex. Fixed by the mention, so a retry writes the same record.
pub fn reply_key(line_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(line_id.as_bytes());
    let hex: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!("reply-{hex}")
}

/// Write every waiting reply, oldest first, through the room writer. A drain that finds another under way writes
/// nothing ([`Drained::busy`]).
pub async fn drain(
    config_path: &Path,
    vta: &impl RoomVta,
    host: &impl HostPort,
    key_a: &HolderKey,
    now: DateTime<Utc>,
) -> anyhow::Result<Drained> {
    let mut drained = Drained::default();
    // One drain at a time across processes: two owner sessions draining one outbox would write a reply twice.
    let lock_path = config_path.with_file_name("connect-room-outbox.lock");
    let lock = {
        let mut options = std::fs::OpenOptions::new();
        options.create(true).truncate(false).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(&lock_path)?
    };
    match lock.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            drained.busy = true;
            return Ok(drained);
        }
        Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
    }
    let done = read_cursor(config_path);
    let waiting: Vec<QueuedReply> = match std::fs::read_to_string(outbox_path(config_path)) {
        Ok(raw) => raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).map_err(anyhow::Error::from))
            .collect::<anyhow::Result<Vec<QueuedReply>>>()?
            .into_iter()
            .filter(|r| r.seq > done)
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(drained),
        Err(e) => return Err(e.into()),
    };
    let current_chat: Option<String> =
        std::fs::read_to_string(super::owner::introduction_path(config_path))
            .ok()
            .and_then(|raw| serde_json::from_str::<super::introduction::Introduction>(&raw).ok())
            .map(|i| i.chat_did);
    let current_rooms = super::room_offer::current(config_path);
    for reply in waiting {
        let refused = match (&current_chat, mention(config_path, &reply.mention)?) {
            (None, _) => Some(DrainRefusal::NotIntroduced),
            (_, None) => Some(DrainRefusal::MentionGone),
            (Some(chat), Some(line)) => {
                let field = |name: &str| {
                    line.payload
                        .as_ref()
                        .and_then(|p| p.get(name))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                };
                // The kept mention is the authority on where a reply goes, not the outbox's copy of it.
                if field("roomId").as_deref() != Some(reply.room_id.as_str())
                    || field("key").as_deref() != Some(reply.in_reply_to.as_str())
                {
                    Some(DrainRefusal::NotTheMention)
                } else if field("offeredBy").as_deref() != Some(chat.as_str()) {
                    Some(DrainRefusal::EarlierPairing)
                } else if !current_rooms.iter().any(|r| r.room_id == reply.room_id) {
                    Some(DrainRefusal::RoomNotCurrent)
                } else if !answerable(config_path, &line) {
                    Some(DrainRefusal::AnswersOthersOff)
                } else {
                    None
                }
            }
        };
        if let Some(why) = refused {
            tracing::warn!(seq = reply.seq, room = %reply.room_id, refused = why.code(), "a room reply was not written");
            drained.refused.push((reply.seq, why));
            write_cursor(config_path, reply.seq)?;
            continue;
        }
        let mut body: Map<String, Value> = Map::new();
        body.insert("body".into(), json!(reply.text));
        // Keyring reads `inReplyTo` only as a record reference, `{ key, version? }` (rooms/real/wire.ts); a bare string is dropped.
        body.insert("inReplyTo".into(), json!({ "key": reply.in_reply_to }));
        // The same reply gets the same key on every try, so a write sent before a crash and sent again is one record.
        let record_key = reply_key(&reply.mention);
        match super::room_write::write(
            config_path,
            vta,
            host,
            key_a,
            &reply.room_id,
            &record_key,
            body,
            now,
        )
        .await?
        {
            Ok(_) => drained.written.push(reply.seq),
            Err(WriteRefusal::HostUnreachable(why)) => {
                tracing::warn!(seq = reply.seq, room = %reply.room_id, %why, "a room reply waits: the host could not be reached");
                drained.waiting = Some(reply.seq);
                return Ok(drained);
            }
            Err(refusal) => {
                tracing::warn!(seq = reply.seq, room = %reply.room_id, refused = refusal.code(), "the room writer refused a reply");
                drained
                    .refused
                    .push((reply.seq, DrainRefusal::Write(refusal)));
            }
        }
        write_cursor(config_path, reply.seq)?;
    }
    Ok(drained)
}
