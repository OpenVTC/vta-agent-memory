//! What one room record is to this agent (track 4's RM3; plan §3.6 and §3.13, D54).
//!
//! [`on_record`] classifies a record read from a room the agent was offered. It gates on the record's **author**,
//! never on the room (plan §3.6): the agent acts only on a mention by its owner (`ownerPersonaDid`, from the
//! introduction), and a mention by anyone else, in any room, is [`RoomEvent::OtherMention`].
//!
//! **The author is the one the host records (D54).** An agent is offered only `open` rooms, whose records carry no
//! signature of their own, so the author the agent can see is the host's `createdBy`: "the DID it authenticated for
//! the write on an `open` room", set by the host and kept across every later version (`rooms/records/list/0.6`,
//! `RecordMetadataV3.createdBy`). The host's answer itself is checked as the host's before a record reaches here
//! (D52's fourth bound, held by the reader). That is accepted because open rooms are only the rooms the owner offered
//! the agent, and what the agent does on an owner mention is limited to replying in that same room.
//!
//! **Dropped before any matching**, each with its reason: a retracted record (a tombstone, no body); one with no
//! open body; a reaction (`kind: reaction`); one whose host recorded no author; the agent's own records; a record whose current version names an
//! `author` other than `createdBy` (another member's words under the first author's name); a body whose text is not
//! a string or is longer than the inbox takes from the owner's chat ([`super::inbox::MAX_TEXT_BYTES`]), dropped rather
//! than cut so the agent never acts on part of a message.
//!
//! Pure: no storage, no network. Unmentioned records are [`RoomEvent::NotForMe`] and go nowhere.

use serde_json::{Map, Value};

use super::mentions::{self, MentionMatch};

/// The prefix of the record key an agent's fixed reply to another member's mention is written under (plan §3.13). The
/// key is the marker: unlike a body member, it survives a room profile that lists no extra `recordMembers`, and a
/// person's client cannot choose it. A reply whose own record carries it is an agent's automatic answer, never a
/// person's, so it does not wake an agent by the reply link.
pub const FIXED_REPLY_KEY_PREFIX: &str = "fixed-reply-";

/// A room record as the reader has it: the host's listing (`rooms/records/list`) and, for a live record, its body
/// (`rooms/records/get`).
#[derive(Debug, Clone, PartialEq)]
pub struct RoomRecord {
    pub key: String,
    /// Server-assigned, monotonic per room.
    pub version: u64,
    /// Curation state; `retracted` is a tombstone.
    pub status: Option<String>,
    /// The first version's author, as the host recorded it.
    pub created_by: Option<String>,
    /// The current version's author, where the host serves it.
    pub author: Option<String>,
    /// The open room's body.
    pub cleartext: Option<Map<String, Value>>,
}

/// Who is reading: the agent, its owner, and the handle Keyring sent it.
#[derive(Debug, Clone, Copy)]
pub struct Reader<'a> {
    /// `K_a`'s DID: the agent's own records are never matched.
    pub agent_did: &'a str,
    /// The introduction's `ownerPersonaDid`: the one author whose mentions the agent acts on.
    pub owner_persona_did: &'a str,
    /// The handle from Keyring's `settings`; `None` until Keyring has sent one.
    pub handle: Option<&'a str>,
    /// The keys of the agent's own records in this room ([`super::room_own`]), so a reply to one is a trigger.
    pub own_keys: Option<&'a std::collections::BTreeSet<String>>,
}

/// Why a record was dropped before matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropReason {
    Retracted,
    NoOpenBody,
    NoAuthor,
    ByThisAgent,
    /// The current version's `author` is not the first version's `createdBy`.
    Rewritten {
        author: String,
        created_by: String,
    },
    TextNotAString,
    TextTooLong,
    /// A reply (by the reply link only) to the agent's own record that is itself an agent's fixed reply
    /// ([`FIXED_REPLY_KEY_PREFIX`]): two agents answering each other must not wake each other.
    AgentFixedReply,
    /// A reaction (`kind: reaction`): an emoji on someone's message, never a message to the agent, so it neither
    /// matches a mention nor counts as a reply to the agent's own record.
    Reaction,
}

impl DropReason {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Retracted => "retracted",
            Self::NoOpenBody => "no-open-body",
            Self::NoAuthor => "no-author",
            Self::ByThisAgent => "by-this-agent",
            Self::Rewritten { .. } => "rewritten",
            Self::TextNotAString => "text-not-a-string",
            Self::TextTooLong => "text-too-long",
            Self::AgentFixedReply => "agent-fixed-reply",
            Self::Reaction => "reaction",
        }
    }
}

/// What a record is to this agent.
#[derive(Debug, Clone, PartialEq)]
pub enum RoomEvent {
    /// The owner mentioned the agent: the one event that reaches the model, as the owner's.
    OwnerMention {
        key: String,
        version: u64,
        text: String,
        how: MentionMatch,
    },
    /// Someone else mentioned the agent (§3.13): the fixed reply's case with "Answers other people" off, and a third
    /// party's request for the room session with it on.
    OtherMention {
        author: String,
        key: String,
        version: u64,
        text: String,
        how: MentionMatch,
    },
    /// No mention of this agent.
    NotForMe,
    Dropped(DropReason),
}

/// Classify `record` for `reader`.
pub fn on_record(record: &RoomRecord, reader: &Reader<'_>) -> RoomEvent {
    if record.status.as_deref() == Some("retracted") {
        return RoomEvent::Dropped(DropReason::Retracted);
    }
    let Some(body) = record.cleartext.as_ref() else {
        return RoomEvent::Dropped(DropReason::NoOpenBody);
    };
    if body.get("kind").and_then(Value::as_str) == Some("reaction") {
        return RoomEvent::Dropped(DropReason::Reaction);
    }
    let Some(created_by) = record.created_by.as_deref() else {
        return RoomEvent::Dropped(DropReason::NoAuthor);
    };
    if created_by == reader.agent_did || record.author.as_deref() == Some(reader.agent_did) {
        return RoomEvent::Dropped(DropReason::ByThisAgent);
    }
    if let Some(author) = record.author.as_deref()
        && author != created_by
    {
        return RoomEvent::Dropped(DropReason::Rewritten {
            author: author.to_string(),
            created_by: created_by.to_string(),
        });
    }
    let text = match body.get(mentions::TEXT_MEMBER) {
        None => "",
        Some(Value::String(t)) => t.as_str(),
        Some(_) => return RoomEvent::Dropped(DropReason::TextNotAString),
    };
    if text.len() > super::inbox::MAX_TEXT_BYTES {
        return RoomEvent::Dropped(DropReason::TextTooLong);
    }
    let mut how = mentions::matches(body, reader.handle, reader.agent_did);
    if how == MentionMatch::None && replies_to_own_record(body, reader) {
        // A reply to the agent's own message is addressed to it, whoever in the room wrote it. The agent cannot answer
        // itself: its own records (and so its replies to its own records) were dropped above by DID, before this point.
        if record.key.starts_with(FIXED_REPLY_KEY_PREFIX) {
            return RoomEvent::Dropped(DropReason::AgentFixedReply);
        }
        how = MentionMatch::Reply;
    }
    if how == MentionMatch::None {
        return RoomEvent::NotForMe;
    }
    if created_by == reader.owner_persona_did {
        RoomEvent::OwnerMention {
            key: record.key.clone(),
            version: record.version,
            text: text.to_string(),
            how,
        }
    } else {
        RoomEvent::OtherMention {
            author: created_by.to_string(),
            key: record.key.clone(),
            version: record.version,
            text: text.to_string(),
            how,
        }
    }
}

/// Whether `body`'s `inReplyTo` (a record reference `{ key, version? }`, kept by the host only where the room's profile
/// lists `inReplyTo` in `recordMembers`) names one of the agent's own records. Nothing else is read: a room whose
/// profile lacks `inReplyTo` carries no reply link, and a bare string is not a reference Keyring writes.
fn replies_to_own_record(body: &Map<String, Value>, reader: &Reader<'_>) -> bool {
    let Some(own) = reader.own_keys else {
        return false;
    };
    body.get("inReplyTo")
        .and_then(Value::as_object)
        .and_then(|r| r.get("key"))
        .and_then(Value::as_str)
        .is_some_and(|key| own.contains(key))
}
