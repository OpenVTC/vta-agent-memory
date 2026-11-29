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
pub const TAKEN: [&str; 5] = [
    "keyring/chat",
    "keyring/agent/settings",
    "keyring/agent/room-offer",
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
    /// The agent has not been introduced to Keyring's chat identity yet.
    NotIntroduced,
    /// A type the inbox does not take from Keyring.
    KindNotTaken(String),
    /// The envelope's rules refused it.
    Envelope(Refusal),
    /// Chat text over [`MAX_TEXT_BYTES`].
    TextTooLong(usize),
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
    last_seq: u64,
}

impl Inbox {
    /// Open the inbox beside `config_path`. The seen-id store is the one pairing started; a missing one is started at
    /// `now` and fails closed on anything older ([`SeenIds::open`]).
    pub fn open(config_path: &Path, now: DateTime<Utc>) -> anyhow::Result<Self> {
        let paths = Paths::beside(config_path);
        let seen = SeenIds::open(&paths.seen, now)?;
        let settings = Settings::load(&paths.settings);
        let last_seq = read_events(&paths.inbox)?
            .last()
            .map(|e| e.seq)
            .unwrap_or(0);
        Ok(Self {
            paths,
            seen,
            settings,
            last_seq,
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
            return Ok(Err(Dropped::NotAnEnvelope(
                "the message's type is not its envelope's".into(),
            )));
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
        let next_seq = self.last_seq + 1;
        let current = self.settings.clone();
        let outcome = envelope::receive(doc, &expect, &mut self.seen, |accepted| async move {
            take(&paths, accepted, next_seq, &current, now)
        })
        .await?;
        Ok(match outcome {
            Ok(Taken::Kept(event)) => {
                self.last_seq = event.seq;
                Ok(Taken::Kept(event))
            }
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
    seq: u64,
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
    let event = Event {
        seq,
        received_at: now.to_rfc3339_opts(SecondsFormat::Secs, true),
        id: accepted.id,
        kind: accepted.kind.clone(),
        issuer: accepted.issuer,
        issued_at: Some(accepted.issued_at),
        text,
        payload: (!chat).then_some(Value::Object(accepted.payload)),
    };
    append(&paths.inbox, &event)?;
    Ok(Taken::Kept(event))
}

fn append(path: &Path, event: &Event) -> anyhow::Result<()> {
    if !path.exists() {
        crate::config::write_owner_only(path, "")?;
    }
    let mut file = std::fs::OpenOptions::new().append(true).open(path)?;
    let mut line = serde_json::to_string(event)?;
    line.push('\n');
    file.write_all(line.as_bytes())?;
    file.sync_data()?;
    Ok(())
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
