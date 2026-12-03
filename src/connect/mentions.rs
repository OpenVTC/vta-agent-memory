//! Whether a room record mentions this agent (track 4's RM3; plan §3.6, "Mentions").
//!
//! Two forms, each matched only for the agent this plugin runs for:
//!
//! - **Structured:** the body's `mentions` member, an array of the DIDs of the agents addressed, names this agent's
//!   DID. A host stores only the members the room's profile lists, so a record that carries `mentions` was written
//!   where the profile lists it (plan §3.6); no profile lists it yet (VTI-Q26), so this form is ready for when one does.
//! - **The handle:** the body text carries `@` and this agent's **whole** handle, case-insensitively, at word
//!   boundaries, never the agent's name alone. The handle is the one Keyring derived and sent in its `settings`
//!   ([`super::settings::Settings::handle`]); the plugin never derives its own, so the two sides cannot disagree on
//!   it. With no handle known, only the structured form can match.
//!
//! **The rule is Keyring's, character for character** (`connected-agents/rooms/mentions.ts`, `mentionedAgents`):
//! the pattern `(^|[^\p{L}\p{M}\p{N}_@-])@<handle>(?![\p{L}\p{M}\p{N}_@-])`, case-insensitive with Unicode simple
//! case folding, as JavaScript's `iu` flags read it and as the `regex` crate's `(?i)` does. So the character before
//! the `@` and the one after the handle are neither a letter, a mark, a digit, `_`, `-` nor `@`. The `regex` crate
//! has no look-ahead, so the character after the handle is checked by hand, against the same class.
//!
//! Pure: no storage, no network.

use regex::Regex;
use serde_json::{Map, Value};

/// The body member that holds a message's words (Keyring's open-room cleartext, `{ body }`).
pub const TEXT_MEMBER: &str = "body";
/// The structured member: the DIDs of the agents a record addresses.
pub const MENTIONS_MEMBER: &str = "mentions";

/// How a record mentions this agent, if it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MentionMatch {
    /// `mentions` names this agent's DID.
    Structured,
    /// The text carries `@` and this agent's whole handle.
    Handle,
    /// A reply to one of the agent's own room records (`inReplyTo`), not a mention in its words: matched by the room
    /// reader ([`super::room_events`]), never by [`matches`].
    Reply,
    /// Neither.
    None,
}

/// The characters that may not stand next to a mention: a letter, a mark, a digit, `_`, `-` or `@`.
const WORD: &str = r"[\p{L}\p{M}\p{N}_@-]";

/// Whether `text` mentions `handle`: `@` and the whole handle, at word boundaries, case-insensitively. An empty handle
/// matches nothing.
pub fn mentions_handle(text: &str, handle: &str) -> bool {
    if handle.is_empty() {
        return false;
    }
    let pattern = format!(
        r"(?i)(?:^|[^\p{{L}}\p{{M}}\p{{N}}_@-])@{}",
        regex::escape(handle)
    );
    let (Ok(found), Ok(word)) = (Regex::new(&pattern), Regex::new(&format!("^{WORD}"))) else {
        return false;
    };
    // `find_iter` does not overlap, and each match takes the character before its `@`. A match refused here ends just
    // before a word character, and a word character can never be the character before a mention, so the search
    // passes over no mention it should have found.
    found
        .find_iter(text)
        .any(|m| !word.is_match(&text[m.end()..]))
}

/// Whether `body` mentions the agent whose DID is `own_did` and whose handle is `own_handle`. The structured form is
/// tried first.
pub fn matches(body: &Map<String, Value>, own_handle: Option<&str>, own_did: &str) -> MentionMatch {
    let structured = body
        .get(MENTIONS_MEMBER)
        .and_then(Value::as_array)
        .is_some_and(|dids| dids.iter().any(|d| d.as_str() == Some(own_did)));
    if structured {
        return MentionMatch::Structured;
    }
    let text = body.get(TEXT_MEMBER).and_then(Value::as_str).unwrap_or("");
    match own_handle {
        Some(handle) if mentions_handle(text, handle) => MentionMatch::Handle,
        _ => MentionMatch::None,
    }
}
