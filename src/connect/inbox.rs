//! The inbox: what the agent's one mediator session hands on, checked before anything reaches the model, and kept in
//! a durable file every other process reads (al-5 finding 6; track 4, P2).
//!
//! **What is taken.** Keyring sends each envelope as the `body` of a DIDComm message whose `id` and `type` are the
//! envelope's (`connected-agents/chat/control.ts`, `carrier.send(…, { id, type, body: signed })`). The inbox unwraps
//! it and holds it to the envelope's rules ([`super::envelope`]), with **`chatDid` as the only issuer**: a document
//! from anyone else is dropped before it reaches the model, whatever the DIDComm `from` says (that header is not
//! authenticated). Until the agent has been introduced to `chatDid` ([`super::introduction`]) nothing is taken.
//!
//! **What is kept.** An accepted chat event or control message is appended as one JSON line to `connect-inbox.jsonl`,
//! owner-only, beside the configuration: `{ seq, receivedAt, id, kind, issuer, text?, payload? }`, `seq` counting from
//! one. Chat text is kept fenced ([`crate::fence`], `Provenance::Chat`), so no delimiter in it can reach a session
//! unneutralised. The line is written **before** the envelope's id is kept as seen-and-done: if the write fails, the
//! id is released and the next copy is taken. `connect-inbox.cursor` (`{ seq }`) is the last line handed to a session;
//! the inbox never moves it, its readers do ([`advance_cursor`]), so a line is never lost between them.
//!
//! **The room inbox is a file of its own** (`connect-room-inbox.jsonl`, with `connect-room-inbox.cursor`;
//! [`Paths::room_beside`]). The room reader keeps the owner's room mentions there ([`keep_room_mention`]), never in
//! `connect-inbox.jsonl`, so the chat's readers (the channel, the `inbox` tool and `inbox` on the command line) never
//! open it, and the room-only session (plan D56) reads it alone, with its own cursor. Each append holds the file's
//! exclusive lock from reading the last `seq` to its write, and the file is created owner-only without truncating,
//! so two writers never give two lines one `seq` and never lose a line.
//!
//! **What is applied, not kept.** `settings` sets the plugin's own settings file ([`super::settings`]) and adds no line.
//!
//! **Caps.** A message over [`MAX_MESSAGE_BYTES`] is dropped unread; chat text over [`MAX_TEXT_BYTES`] is dropped
//! rather than cut, so the agent never acts on part of what the owner wrote.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::envelope::{self, Accepted, Expect, Refusal, types};
use super::seen::SeenIds;
use super::settings::{self, Settings};
use crate::fence::{Fence, Provenance};

/// The largest message the inbox reads at all.
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;
/// The longest chat text it keeps.
pub const MAX_TEXT_BYTES: usize = 16 * 1024;

/// The types the inbox takes from Keyring, by base type. Anything else, even signed by `chatDid`, is dropped. By base
/// type so another version of one of these reaches the envelope's version rule (`version-mismatch`) rather than being
/// dropped as unknown.
pub const TAKEN: [&str; 6] = [
    "keyring/chat",
    "keyring/agent/settings",
    "keyring/agent/room-offer",
    "keyring/agent/room-withdraw",
    "keyring/agent/revoked",
    "keyring/agent/vdc-grant",
];

/// The inbox's files, beside the configuration.
#[derive(Debug, Clone)]
pub struct Paths {
    pub inbox: PathBuf,
    pub cursor: PathBuf,
    pub seen: PathBuf,
    pub settings: PathBuf,
}

impl Paths {
    pub fn beside(config_path: &Path) -> Self {
        Self {
            inbox: config_path.with_file_name("connect-inbox.jsonl"),
            cursor: config_path.with_file_name("connect-inbox.cursor"),
            seen: super::seen::path_beside(config_path),
            settings: settings::path_beside(config_path),
        }
    }

    /// The room inbox's files: the room-only session's lines and its own cursor, apart from the chat's. Its `seen` and
    /// `settings` are the chat's, which nothing here writes through these paths.
    pub fn room_beside(config_path: &Path) -> Self {
        Self {
            inbox: config_path.with_file_name("connect-room-inbox.jsonl"),
            cursor: config_path.with_file_name("connect-room-inbox.cursor"),
            seen: super::seen::path_beside(config_path),
            settings: settings::path_beside(config_path),
        }
    }
}

/// One line of the inbox file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    pub seq: u64,
    pub received_at: String,
    pub id: String,
    pub kind: String,
    pub issuer: String,
    /// The envelope's own `issuedAt`, for a reader that orders by it (a room offer). Absent on lines written before it
    /// was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_at: Option<DateTime<Utc>>,
    /// A chat event's text, fenced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// A control message's payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
}

/// Why a message was not taken. Each says what it was, for the log.
#[derive(Debug, Clone, PartialEq)]
pub enum Dropped {
    /// Over [`MAX_MESSAGE_BYTES`].
    TooLarge(usize),
    /// Not JSON.
    NotJson,
    /// JSON, but no envelope in its `body`, or the message and envelope disagree on the type.
    NotAnEnvelope(String),
    /// A DIDComm problem report that is not from the mediator this session signed in through (the owner takes that
    /// mediator's own reports as refusals before the inbox sees anything). Its code and comment, for the log, and who
    /// it says it is from: not a chat message, and not an envelope that failed a check.
    ProblemReport { from: String, detail: String },
    /// The agent has not been introduced to Keyring's chat identity yet.
    NotIntroduced,
    /// A type the inbox does not take from Keyring.
    KindNotTaken(String),
    /// The envelope's rules refused it.
    Envelope(Refusal),
    /// Chat text over [`MAX_TEXT_BYTES`].
    TextTooLong(usize),
    /// A chat envelope whose payload `type` is `reaction`: an emoji on a message, not a message to the agent. Nothing
    /// is kept and nothing wakes the agent.
    Reaction,
}

/// What happened to a message that was taken.
#[derive(Debug, Clone, PartialEq)]
pub enum Taken {
    /// Kept as this line.
    Kept(Event),
    /// Applied: the plugin's settings are now these.
    Settings(Settings),
}

/// The inbox, holding the seen-id store and the current settings.
pub struct Inbox {
    paths: Paths,
    seen: SeenIds,
    settings: Settings,
}

impl Inbox {
    /// Open the inbox beside `config_path`. The seen-id store is the one pairing started; a missing one is started at
    /// `now` and fails closed on anything older ([`SeenIds::open`]).
    pub fn open(config_path: &Path, now: DateTime<Utc>) -> anyhow::Result<Self> {
        let paths = Paths::beside(config_path);
        let seen = SeenIds::open(&paths.seen, now)?;
        let settings = Settings::load(&paths.settings);
        Ok(Self {
            paths,
            seen,
            settings,
        })
    }

    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    /// The seen-id store, shared with the introduction check so an introduction's id is refused a second time too.
    pub fn seen_mut(&mut self) -> &mut SeenIds {
        &mut self.seen
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Take one message as the mediator session handed it on. `chat_did` is Keyring's chat identity as the
    /// introduction named it, `None` until then; `agent_did` is `K_a`.
    pub async fn accept(
        &mut self,
        raw: &str,
        agent_did: &str,
        chat_did: Option<&str>,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Result<Taken, Dropped>> {
        if raw.len() > MAX_MESSAGE_BYTES {
            return Ok(Err(Dropped::TooLarge(raw.len())));
        }
        let Ok(message) = serde_json::from_str::<Value>(raw) else {
            return Ok(Err(Dropped::NotJson));
        };
        if message.get("type").and_then(Value::as_str) == Some(super::mediator::PROBLEM_REPORT) {
            let from: String = message
                .get("from")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .chars()
                .take(120)
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            return Ok(Err(Dropped::ProblemReport {
                from,
                detail: super::mediator::report_detail(&message),
            }));
        }
        let Some(doc) = message.get("body").filter(|b| b.is_object()) else {
            return Ok(Err(Dropped::NotAnEnvelope(
                "the message has no body".into(),
            )));
        };
        let kind = doc
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if message.get("type").and_then(Value::as_str) != Some(kind.as_str()) {
            // The message's own type goes in the log (cut and cleaned: it is the sender's), so a drop can be told apart.
            let got: String = message
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .chars()
                .take(120)
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            return Ok(Err(Dropped::NotAnEnvelope(format!(
                "the message's type is not its envelope's (message type: {got:?})"
            ))));
        }
        // P1's wire contract: the DIDComm `id` is the envelope's too, as Keyring's carrier sends it.
        if message.get("id").and_then(Value::as_str).is_none() || message.get("id") != doc.get("id")
        {
            return Ok(Err(Dropped::NotAnEnvelope(
                "the message's id is not its envelope's".into(),
            )));
        }
        let Some(chat_did) = chat_did else {
            return Ok(Err(Dropped::NotIntroduced));
        };
        if !TAKEN.contains(&envelope::base_type(&kind)) {
            return Ok(Err(Dropped::KindNotTaken(kind)));
        }
        if is_kind(&kind, types::CHAT) {
            if doc.pointer("/payload/type").and_then(Value::as_str) == Some("reaction") {
                return Ok(Err(Dropped::Reaction));
            }
            let text_len = doc
                .pointer("/payload/content/text")
                .and_then(Value::as_str)
                .map(str::len)
                .unwrap_or(0);
            if text_len > MAX_TEXT_BYTES {
                return Ok(Err(Dropped::TextTooLong(text_len)));
            }
        }

        let expect = Expect {
            receiver: agent_did,
            issuer: chat_did,
            now,
        };
        let paths = self.paths.clone();
        let current = self.settings.clone();
        let outcome = envelope::receive(doc, &expect, &mut self.seen, |accepted| async move {
            take(&paths, accepted, &current, now)
        })
        .await?;
        Ok(match outcome {
            Ok(Taken::Kept(event)) => Ok(Taken::Kept(event)),
            Ok(Taken::Settings(s)) => {
                self.settings = s.clone();
                Ok(Taken::Settings(s))
            }
            Err(refusal) => Err(Dropped::Envelope(refusal)),
        })
    }
}

/// Whether `kind` is `of` at any minor version: the envelope takes every minor of major 1, so a `/1.1` chat must get
/// the chat's text cap and fence, and a `/1.1` settings must be applied, not kept as an event.
fn is_kind(kind: &str, of: &str) -> bool {
    envelope::base_type(kind) == envelope::base_type(of)
}

/// The act on an accepted envelope: apply `settings`, keep everything else as the next line. An error here releases
/// the envelope's id, so the next copy is taken.
fn take(
    paths: &Paths,
    accepted: Accepted,
    current: &Settings,
    now: DateTime<Utc>,
) -> anyhow::Result<Taken> {
    if is_kind(&accepted.kind, types::SETTINGS) {
        let next = current.applied(&accepted.payload);
        next.save(&paths.settings)?;
        return Ok(Taken::Settings(next));
    }
    let chat = is_kind(&accepted.kind, types::CHAT);
    let text = chat.then(|| {
        let said = accepted
            .payload
            .get("content")
            .and_then(|c| c.get("text"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        Fence::new(Provenance::Chat).wrap(said)
    });
    let event = append_next(&paths.inbox, |seq| {
        Some(Event {
            seq,
            received_at: now.to_rfc3339_opts(SecondsFormat::Secs, true),
            id: accepted.id,
            kind: accepted.kind.clone(),
            issuer: accepted.issuer,
            issued_at: Some(accepted.issued_at),
            text,
            payload: (!chat).then_some(Value::Object(accepted.payload)),
        })
    })?
    .expect("a chat or control event is always kept");
    Ok(Taken::Kept(event))
}

/// Append the line `build` makes for the next `seq`, holding the file's exclusive lock from reading the last `seq` to
/// the write, so two writers (the mediator session and the room reader) never give two lines one `seq`. `build` sees
/// the lines already kept, and answers `None` to keep nothing.
fn append_next(
    path: &Path,
    build: impl FnOnce(u64) -> Option<Event>,
) -> anyhow::Result<Option<Event>> {
    append_next_seeing(path, |seq, _| build(seq))
}

fn append_next_seeing(
    path: &Path,
    build: impl FnOnce(u64, &[Event]) -> Option<Event>,
) -> anyhow::Result<Option<Event>> {
    append_locked(path, |e: &Event| e.seq, build)
}

/// Append the line `build` makes for the next `seq` to the JSON-lines file at `path`, holding its exclusive lock from
/// reading the lines already there to the write. The file is created owner-only if missing and never truncated, so two
/// writers never give two lines one `seq` and never lose a line. `build` sees the lines already kept, and answers
/// `None` to keep nothing. Shared by the inboxes and the room outbox.
pub(crate) fn append_locked<T: Serialize + for<'de> Deserialize<'de>>(
    path: &Path,
    seq_of: impl Fn(&T) -> u64,
    build: impl FnOnce(u64, &[T]) -> Option<T>,
) -> anyhow::Result<Option<T>> {
    use std::io::{Read, Seek};
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    // Created owner-only if missing, never truncated: a second writer that finds no file must not empty one the
    // first has just written.
    let mut options = std::fs::OpenOptions::new();
    options.read(true).append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.lock()?;
    let mut raw = String::new();
    file.seek(std::io::SeekFrom::Start(0))?;
    file.read_to_string(&mut raw)?;
    let kept: Vec<T> = raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).map_err(anyhow::Error::from))
        .collect::<anyhow::Result<_>>()?;
    let next = kept.last().map(&seq_of).unwrap_or(0) + 1;
    let Some(item) = build(next, &kept) else {
        return Ok(None);
    };
    let mut line = serde_json::to_string(&item)?;
    line.push('\n');
    file.write_all(line.as_bytes())?;
    file.sync_data()?;
    Ok(Some(item))
}

/// A room line's id: `room:<len>:<roomId>:<len>:<key>:<version>`, each part's length (in bytes) before it, so no two
/// records share one: a room `did:x:a` with key `b` is not a room `did:x` with key `a:b`.
pub fn room_line_id(room_id: &str, key: &str, version: u64) -> String {
    format!(
        "room:{}:{room_id}:{}:{key}:{version}",
        room_id.len(),
        key.len()
    )
}

/// The kind of a line the room reader keeps: the owner mentioned this agent in a room (plan §3.6). Not an envelope
/// type: it is the plugin's own, and nothing arrives under it from Keyring.
pub const ROOM_MENTION: &str = "room-mention";

/// The id of a line kept for another member's mention: `room-other:` and the first 16 bytes of SHA-256 of
/// [`room_line_id`], in hex. A record's key is text its writer chose, and a line's id is shown to the room session
/// outside the fence, so another member's line never carries the key: its id is this digest, and the room and the
/// record it answers are read from the kept line.
pub fn other_room_line_id(room_id: &str, key: &str, version: u64) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(room_line_id(room_id, key, version).as_bytes());
    let hex: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!("{OTHER_ID_PREFIX}{hex}")
}

const OTHER_ID_PREFIX: &str = "room-other:";

/// Whether `id` has the shape [`other_room_line_id`] gives: the prefix and 32 lower-case hex digits, nothing else.
pub fn is_other_room_line_id(id: &str) -> bool {
    id.strip_prefix(OTHER_ID_PREFIX).is_some_and(|hex| {
        hex.len() == 32
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// The kind of a line kept for another member's mention of this agent, while "Answers other people" is on (plan
/// §3.13). A third party's request: the room session is shown it with `senderRole` `other`, and only while the
/// setting is still on ([`room_line_shown`]).
pub const ROOM_MENTION_OTHER: &str = "room-mention-other";

/// Whether a room-inbox line may be shown to the room session now: an owner's mention always, another member's only
/// while "Answers other people" is on in `settings_path`. A setting file that cannot be read is off.
pub fn room_line_shown(event: &Event, settings_path: &Path) -> bool {
    event.kind != ROOM_MENTION_OTHER || Settings::load(settings_path).answers_others
}

/// Keep another member's mention of this agent as the next room-inbox line (plan §3.13, "Answers other people" on),
/// its text fenced as a third party's ([`Provenance::RoomOther`]): `issuer` the author as the host recorded it, and
/// the payload [`keep_room_mention`]'s. That it is a third party's is said by the line's kind alone, which is what
/// the room session's view reads; the payload says nothing of it. The line's id is [`other_room_line_id`], never the
/// record's key. Called only while the setting is on. Answers the line kept, or `None` for one already there.
#[allow(clippy::too_many_arguments)]
pub fn keep_other_room_mention(
    config_path: &Path,
    room_id: &str,
    key: &str,
    version: u64,
    author: &str,
    offered_by: &str,
    text: &str,
    now: DateTime<Utc>,
) -> anyhow::Result<Option<Event>> {
    let id = other_room_line_id(room_id, key, version);
    let paths = Paths::room_beside(config_path);
    append_next_seeing(&paths.inbox, |seq, kept| {
        if kept.iter().any(|e| e.id == id) {
            return None;
        }
        Some(Event {
            seq,
            received_at: now.to_rfc3339_opts(SecondsFormat::Secs, true),
            id: id.clone(),
            kind: ROOM_MENTION_OTHER.to_string(),
            issuer: author.to_string(),
            issued_at: None,
            text: Some(Fence::new(Provenance::RoomOther).wrap(text)),
            payload: Some(
                json!({ "roomId": room_id, "key": key, "version": version, "offeredBy": offered_by }),
            ),
        })
    })
}

/// Keep the owner's mention of this agent in a room as the next line, its text fenced as a room message
/// ([`Provenance::Room`]): `issuer` the record's author as the host recorded it, `payload` the room, the record and the
/// `chatDid` that offered the room (`offeredBy`, so a reply is refused once another pairing is current), as
/// identifiers. It goes to the room inbox beside `config_path` ([`Paths::room_beside`]), never to the chat's.
///
/// The line's id is [`room_line_id`], and a line already kept under it is not kept twice, since the reader reads a
/// record at least once. Answers the line kept, or `None` for one already there.
#[allow(clippy::too_many_arguments)]
pub fn keep_room_mention(
    config_path: &Path,
    room_id: &str,
    key: &str,
    version: u64,
    author: &str,
    offered_by: &str,
    text: &str,
    now: DateTime<Utc>,
) -> anyhow::Result<Option<Event>> {
    let id = room_line_id(room_id, key, version);
    let paths = Paths::room_beside(config_path);
    append_next_seeing(&paths.inbox, |seq, kept| {
        if kept.iter().any(|e| e.id == id) {
            return None;
        }
        Some(Event {
            seq,
            received_at: now.to_rfc3339_opts(SecondsFormat::Secs, true),
            id: id.clone(),
            kind: ROOM_MENTION.to_string(),
            issuer: author.to_string(),
            issued_at: None,
            text: Some(Fence::new(Provenance::Room).wrap(text)),
            payload: Some(
                json!({ "roomId": room_id, "key": key, "version": version, "offeredBy": offered_by }),
            ),
        })
    })
}

/// Every line of the inbox file, in order. A missing file is an empty inbox.
pub fn read_events(path: &Path) -> anyhow::Result<Vec<Event>> {
    match std::fs::read_to_string(path) {
        Ok(raw) => raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).map_err(anyhow::Error::from))
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// The last line handed to a session, 0 before any.
pub fn read_cursor(paths: &Paths) -> u64 {
    std::fs::read_to_string(&paths.cursor)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.get("seq").and_then(Value::as_u64))
        .unwrap_or(0)
}

/// Move the cursor to `seq`, never backwards: a reader calls this after it has handed line `seq` on.
pub fn advance_cursor(paths: &Paths, seq: u64) -> anyhow::Result<()> {
    if seq <= read_cursor(paths) {
        return Ok(());
    }
    crate::config::write_owner_only(&paths.cursor, &json!({ "seq": seq }).to_string())
}

/// The lines after the cursor: what has not been handed to a session yet.
pub fn pending(paths: &Paths) -> anyhow::Result<Vec<Event>> {
    let after = read_cursor(paths);
    Ok(read_events(&paths.inbox)?
        .into_iter()
        .filter(|e| e.seq > after)
        .collect())
}
