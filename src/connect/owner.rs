//! The owner of the agent's one mediator session, as `serve` runs it: everything that arrives for `K_a` goes either
//! to the introduction check or to the inbox, and the mediator's refusals of the agent's sends go to the outbox and the
//! log (al-5 finding 6, option (a); [`super::mediator`]).
//!
//! **The introduction first.** Until Keyring's introduction (plan §11 Q7, option 3; [`super::introduction`]) has been
//! accepted, the agent does not know `chatDid`, and the inbox takes nothing. An introduction is accepted only from the
//! entry's **granter**, and the agent has no VTA answer that names it today: `auth/whoami/0.1` carries no `createdBy`
//! and `acl/show/0.3` is for managers only, at vta-service 0.84.0 and at 0.87.2. So the granter comes from
//! `connect-granter.json`, written by `deviceEnrol`'s `redeem` once that path exists, or **declared by hand** (`pair
//! --granter-did`), which a lab run records as a fixture deviation. With no granter, every introduction is refused and
//! said so in the log.
//!
//! **The envelope rules the introduction check does not apply** are applied here, before and after it, as for every
//! other document ([`super::envelope`]): the DIDComm `type` and `id` must be the document's (P1's wire contract), the
//! id a `urn:uuid` (both before the proof, since each only refuses), and, once the proof has verified, the type's and
//! the payload's version major 1. `introduction::check` keeps its own rules and their order (proof first).
//!
//! **Files**, all owner-only and beside the configuration: `connect-granter.json`, `connect-introduction.json` (the
//! introduction last accepted), and the inbox's own ([`super::inbox::Paths`]).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::inbox::{Dropped, Inbox, Taken};
use super::introduction::{self, INTRODUCTION, Introduction, Receiver};
use super::mediator::{InboundSink, Outbox, RefusalSink, SendRefusal};

/// Where the granter came from: what a lab run has to say about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GranterSource {
    /// The VTA said it: `redeem`'s `aclEntry` on `deviceEnrol`.
    Vta,
    /// Typed by the owner (`pair --granter-did`), because no VTA answer names it yet. A fixture deviation.
    DeclaredByHand,
    /// The granter the phone named in a `pair-number` that matched, and the VTA's own `createdBy` confirmed (D63).
    Paired,
}

/// The entry's granter, as far as this agent knows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Granter {
    pub did: String,
    pub source: GranterSource,
}

pub fn granter_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-granter.json")
}

pub fn introduction_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-introduction.json")
}

/// What identifies the pairing `serve` is running on: the config (less its `boundContexts`) and the granter file as
/// their bytes, and the chat identity the introduction names. A new pairing rewrites the first two, and a re-pair to
/// another chat identity changes the third, so a changed value means the running owner is for a pairing that is gone.
/// A file that is not there counts as empty.
///
/// - The config's `boundContexts` is left out: the memories a paired agent reads move with its grant on the same
///   pairing ([`crate::bound`]), and that is not a new pairing.
/// - The introduction counts by its `chatDid` only, not its bytes: the running owner writes that file itself whenever
///   Keyring introduces itself again, and a byte compare made every such re-introduction look like a new pairing,
///   which tore the session down and reset the store under memory calls in flight.
pub fn pairing_fingerprint(config_path: &Path) -> Vec<u8> {
    let mut out = config_without_bound(config_path);
    out.push(0);
    out.extend(std::fs::read(granter_path(config_path)).unwrap_or_default());
    out.push(0);
    let chat_did = std::fs::read(introduction_path(config_path))
        .ok()
        .and_then(|raw| serde_json::from_slice::<serde_json::Value>(&raw).ok())
        .and_then(|v| {
            v.get("chatDid")
                .and_then(|d| d.as_str())
                .map(str::to_string)
        })
        .unwrap_or_default();
    out.extend(chat_did.into_bytes());
    out.push(0);
    out
}

/// The config's bytes with its `boundContexts` taken out; a file that is not a JSON object, as it is.
fn config_without_bound(config_path: &Path) -> Vec<u8> {
    let raw = std::fs::read(config_path).unwrap_or_default();
    match serde_json::from_slice::<Value>(&raw) {
        Ok(Value::Object(mut fields)) => {
            fields.remove("boundContexts");
            serde_json::to_vec(&fields).unwrap_or(raw)
        }
        _ => raw,
    }
}

/// The messages the owner has queued and not yet seen sent, kept so a restart sends them.
///
/// **At least once, up to the mediator.** A message leaves the file only when the session reports it sent
/// ([`InboundSink::sent`]): the mediator took the frame. A refusal the mediator sends later (`limits.queue.*`,
/// `authorization.send*`) is threaded to a message id the SDK does not return, so it is not matched to a message and
/// that message is not sent again. Matching refusals to messages is a later item.
pub fn outgoing_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-outgoing.json")
}

fn load<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
}

fn save<T: Serialize>(path: &Path, value: &T) -> anyhow::Result<()> {
    crate::config::write_owner_only(path, &serde_json::to_string_pretty(value)?)
}

pub fn save_granter(config_path: &Path, granter: &Granter) -> anyhow::Result<()> {
    save(&granter_path(config_path), granter)
}

/// After a D63 pairing: the granter the phone named and the VTA's `createdBy` confirmed, recorded as the pin's
/// granter half. [`start_after_pairing`] runs first (it clears the last pairing's granter), so this only adds.
pub fn record_paired_granter(config_path: &Path, granter_did: &str) -> anyhow::Result<Granter> {
    let granter = Granter {
        did: granter_did.to_string(),
        source: GranterSource::Paired,
    };
    save_granter(config_path, &granter)?;
    Ok(granter)
}

/// The recorded granter, if any (the pin's granter half).
pub fn load_granter(config_path: &Path) -> Option<Granter> {
    load(&granter_path(config_path))
}

/// `pair --granter-did`, checked before anything is minted: `None` when none was given, else a DID.
pub fn parse_granter_did(given: Option<&str>) -> anyhow::Result<Option<String>> {
    match given.map(str::trim).filter(|g| !g.is_empty()) {
        Some(did) => {
            anyhow::ensure!(
                did.starts_with("did:") && !did.chars().any(char::is_whitespace),
                "`{did}` is not a DID, so nothing was started. Pass the granter's DID with --granter-did."
            );
            Ok(Some(did.to_string()))
        }
        None => Ok(None),
    }
}

/// What a new pairing starts the agent's connect state with, the link having been shown at `link_shown_at`:
/// - no granter but the one declared now: the last pairing's is removed **first**, so nothing below can leave it in
///   place, and a value that is not a DID is refused before anything is written;
/// - no introduction yet, and the owner's settings (`connect-settings.json`) back at their defaults;
/// - the seen-id store **kept** ([`super::seen::SeenIds::ensure`]): a re-pair keeps every seen id and every applied
///   state, so it resets neither replay defence, and a `serve` still running holds its store untouched. Only a store
///   that is missing is started, dated before the link was shown less the skew a phone's clock may have
///   ([`super::seen::MAX_AHEAD`]), so Keyring's first documents, all sent after the scan, are not older than it.
///
/// Returns the granter recorded, if any. `pair` checks `--granter-did` with [`parse_granter_did`] before it mints
/// anything; the check here is the same, for any other caller.
pub fn start_after_pairing(
    config_path: &Path,
    link_shown_at: DateTime<Utc>,
    granter_did: Option<&str>,
) -> anyhow::Result<Option<Granter>> {
    std::fs::remove_file(granter_path(config_path)).ok();
    let declared = parse_granter_did(granter_did)?;
    std::fs::remove_file(introduction_path(config_path)).ok();
    // The room registry belongs to the pairing that offered its rooms, and so does the send queue.
    std::fs::remove_file(super::room_offer::registry_path(config_path)).ok();
    std::fs::remove_file(outgoing_path(config_path)).ok();
    // The owner's settings (answersOthers, locale, handle) are the last agent's too: a re-pair starts from the defaults.
    std::fs::remove_file(super::settings::path_beside(config_path)).ok();
    // The owner's report of others' mentions belongs to the pairing too, and so do the agent's name records.
    for path in [
        super::others::windows::windows_path(config_path),
        super::others::windows::reports_path(config_path),
        super::others::windows::reports_cursor_path(config_path),
        // The agent's name records and the pair they carry (RM6).
        super::profile::delegation_path(config_path),
        super::profile::state_path(config_path),
    ] {
        std::fs::remove_file(path).ok();
    }
    super::seen::SeenIds::ensure(
        &super::seen::path_beside(config_path),
        link_shown_at - super::seen::MAX_AHEAD,
    )?;
    match declared {
        Some(did) => {
            let granter = Granter {
                did,
                source: GranterSource::DeclaredByHand,
            };
            save_granter(config_path, &granter)?;
            Ok(Some(granter))
        }
        None => Ok(None),
    }
}

/// The envelope rules an introduction must meet beside `introduction::check`'s own, before its proof: the DIDComm
/// `type` and `id` are the document's, and the id is a `urn:uuid`. `None` when it meets them.
fn introduction_wire_problem(message: &Value) -> Option<&'static str> {
    let doc = &message["body"];
    if message.get("type").and_then(Value::as_str).is_none()
        || message.get("type") != doc.get("type")
    {
        return Some("the message's type is not its introduction's");
    }
    if message.get("id").and_then(Value::as_str).is_none() || message.get("id") != doc.get("id") {
        return Some("the message's id is not its introduction's");
    }
    if !doc
        .get("id")
        .and_then(Value::as_str)
        .is_some_and(super::envelope::is_urn_uuid)
    {
        return Some("the introduction's id is not a urn:uuid");
    }
    None
}

/// Once the proof has verified: the type's version and the payload's are both of major 1.
fn introduction_version_problem(doc: &Value) -> Option<String> {
    let major = |v: Option<&str>| {
        v.and_then(|v| v.split_once('.'))
            .and_then(|(major, minor)| {
                Some((major.parse::<u64>().ok()?, minor.parse::<u64>().ok()?))
            })
            .map(|(major, _)| major)
    };
    let kind = doc.get("type").and_then(Value::as_str).unwrap_or_default();
    let type_major = major(kind.rsplit_once('/').map(|(_, v)| v));
    let payload_major = major(doc.pointer("/payload/version").and_then(Value::as_str));
    match (type_major, payload_major) {
        (Some(1), Some(1)) => None,
        (t, p) => Some(format!(
            "{kind} at payload version major {p:?} (type major {t:?}); this plugin reads major 1"
        )),
    }
}

/// What became of one message.
#[derive(Debug, Clone, PartialEq)]
pub enum Handled {
    Introduced(Introduction),
    IntroductionRefused(String),
    Taken(Taken),
    Dropped(Dropped),
    /// A `vdc-grant` the inbox kept, and what became of the grant.
    Vdc(super::inbox::Event, VdcOutcome),
    /// A `room-offer` the inbox kept, and what became of the offer.
    RoomOffer(
        super::inbox::Event,
        Result<super::room_offer::OfferOutcome, super::room_offer::OfferRefusal>,
    ),
    /// A `room-offer` the inbox kept whose registry write failed: the line is kept, and the offer is applied again
    /// from it when the owner next opens.
    RoomOfferNotRecorded(super::inbox::Event, String),
    /// A `room-withdraw` the inbox kept, and what became of it.
    RoomWithdraw(
        super::inbox::Event,
        Result<super::room_offer::WithdrawOutcome, super::room_offer::OfferRefusal>,
    ),
    /// A `room-withdraw` the inbox kept whose registry write failed: the line is kept, and it is applied again from it
    /// when the owner next opens.
    RoomWithdrawNotRecorded(super::inbox::Event, String),
}

/// What became of a VDC grant the inbox kept (plan §11 Q7(b): the grant and its acceptance travel over the chat).
#[derive(Debug, Clone, PartialEq)]
pub enum VdcOutcome {
    /// It passed `vdc::accept_grant`, and the acceptance is queued for `chatDid` only.
    Accepted,
    /// It failed a VDC rule, by its name.
    Refused(String),
    /// Its proof does not name the persona's own DID, so nothing was resolved or verified.
    SignerNotPersona,
    /// The persona cannot be resolved here (option 1a), in the words logged.
    PersonaNotResolved(String),
    /// This owner was opened without the agent's key, so it signs nothing.
    NoKey,
    /// The grant passed, but its acceptance could not be built or signed: nothing is queued, and the grant's line is
    /// kept. Keyring sends the grant again after each re-issue.
    NotAnswered(String),
}

/// How often the owner tells Keyring it is there: a `keyring/agent/heartbeat/1.0` to the introduced `chatDid`. Keyring
/// counts an agent "not connected right now" after 20 minutes with neither a heartbeat nor a reply, and reads "the
/// plugin beats every 10 min" (`chat/control.ts`, `LIVENESS_WINDOW_MS`).
pub const HEARTBEAT_EVERY: chrono::Duration = chrono::Duration::minutes(10);

/// The least time between two heartbeats, whatever asks for one (a session that comes up again and again, an
/// introduction Keyring sends again): one a minute at most, so nothing floods Keyring's queue at the mediator. A new
/// introduction is the one exception: its heartbeat goes at once.
pub const HEARTBEAT_MIN_GAP: chrono::Duration = chrono::Duration::seconds(60);

/// Why a heartbeat is sent.
///
/// Keyring sends nothing to an agent (chat included: "Not sent") until it has heard a document **from** the
/// agent issued at or after the introduction was first sent (`introduce.ts` `confirmedKey`, `answeredAt`). The agent
/// answers nothing to an introduction itself, so without a heartbeat the owner could never speak first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeartbeatReason {
    /// An introduction was just applied: Keyring is waiting to hear from the agent.
    Introduced,
    /// Keyring sent an introduction the agent already has: it sends one again only while it has not heard from the
    /// agent since, so it is told now.
    IntroductionRepeated,
    /// The agent's mediator session came up (start, or a rebuild after a drop).
    SessionUp,
    /// [`HEARTBEAT_EVERY`] has passed since the last one.
    Periodic,
}

impl HeartbeatReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Introduced => "introduced",
            Self::IntroductionRepeated => "introduction-repeated",
            Self::SessionUp => "session-up",
            Self::Periodic => "periodic",
        }
    }
}

/// The heartbeat's state: only an owner that runs the agent's session (`serve` holding the chat, or `daemon`) has one
/// ([`Owner::with_heartbeat`]).
#[derive(Debug, Default)]
struct Heartbeat {
    /// When the last one was queued; `None` before the first, and after a new introduction.
    last_queued_at: Option<DateTime<Utc>>,
    /// A reason that asked for one and has not yet been served (held by [`HEARTBEAT_MIN_GAP`]).
    wanted: Option<HeartbeatReason>,
}

/// The owner's inbound side.
pub struct Owner {
    config_path: PathBuf,
    inbox: Inbox,
    agent_did: String,
    vta_did: String,
    granter: Option<Granter>,
    introduced: Option<Introduction>,
    /// `K_a`'s key, for the VDC acceptance and its envelope; `None` for an owner that signs nothing.
    agent_key: Option<vta_sdk::trust_task_sign::HolderKey>,
    outgoing: std::collections::VecDeque<super::mediator::Outgoing>,
    /// Every message queued and not yet reported sent, whether still in `outgoing` or taken for sending: what
    /// `connect-outgoing.json` holds.
    unconfirmed: Vec<super::mediator::Outgoing>,
    /// The queue file was there, unreadable, and could not be moved aside: it is left as it is and not written.
    queue_file_unusable: bool,
    /// The heartbeat, for an owner that runs the session ([`Self::with_heartbeat`]); `None` sends none.
    heartbeat: Option<Heartbeat>,
}

impl Owner {
    /// Open the owner's files beside `config_path` for the agent `agent_did` (`K_a`) at its pinned `vta_did`.
    pub fn open(
        config_path: &Path,
        agent_did: impl Into<String>,
        vta_did: impl Into<String>,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Self> {
        let owner = Self {
            config_path: config_path.to_path_buf(),
            inbox: Inbox::open(config_path, now)?,
            agent_did: agent_did.into(),
            vta_did: vta_did.into(),
            granter: load(&granter_path(config_path)),
            introduced: load(&introduction_path(config_path)),
            agent_key: None,
            outgoing: std::collections::VecDeque::new(),
            unconfirmed: Vec::new(),
            queue_file_unusable: false,
            heartbeat: None,
        };
        let mut owner = owner;
        owner.reload_outgoing(now);
        owner.reapply_room_offers();
        Ok(owner)
    }

    /// The queue kept across a restart: messages to the current introduction's `chatDid` only, so one queued for an
    /// earlier pairing is not sent to this one.
    ///
    /// A file that is there and cannot be read is moved aside (`connect-outgoing.json.unreadable-<when>`) and logged,
    /// never written over: the queue starts empty and what it held is kept for a person to look at.
    fn reload_outgoing(&mut self, now: DateTime<Utc>) {
        let Some(chat_did) = self.introduced.as_ref().map(|i| i.chat_did.clone()) else {
            return;
        };
        let path = outgoing_path(&self.config_path);
        let kept: Vec<super::mediator::Outgoing> = match std::fs::read_to_string(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            read => match read
                .map_err(anyhow::Error::from)
                .and_then(|raw| serde_json::from_str(&raw).map_err(anyhow::Error::from))
            {
                Ok(kept) => kept,
                Err(e) => {
                    let aside = crate::config::aside_path(&path, now);
                    let moved = std::fs::rename(&path, &aside);
                    tracing::warn!(
                        error = %e,
                        aside = %aside.display(),
                        moved = moved.is_ok(),
                        "the owner's kept send queue could not be read, so it is moved aside and the queue starts empty"
                    );
                    if moved.is_err() {
                        // Not moved, so not written over either: nothing is kept on disk until it is.
                        self.queue_file_unusable = true;
                    }
                    Vec::new()
                }
            },
        };
        let current: Vec<_> = kept
            .into_iter()
            .filter(|o| o.recipient == chat_did)
            .collect();
        self.outgoing = current.iter().cloned().collect();
        self.unconfirmed = current;
        self.persist_outgoing();
    }

    /// Whether the introduction on disk is still the one this process holds. A `pair` run while this process serves
    /// removes it (and the queue file); a newer introduction replaces it.
    fn pairing_is_current(&self) -> bool {
        let Some(mine) = self.introduced.as_ref() else {
            return false;
        };
        load::<Introduction>(&introduction_path(&self.config_path))
            .is_some_and(|on_disk| on_disk.id == mine.id)
    }

    /// Whether a `pair` has replaced this process's pairing: the introduction on disk is gone, or names another id. A
    /// file that is there and cannot be read or parsed answers no, and is logged: it says nothing about a re-pair.
    fn pairing_replaced(&self) -> bool {
        let Some(mine) = self.introduced.as_ref() else {
            return false;
        };
        match std::fs::read_to_string(introduction_path(&self.config_path)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(e) => {
                tracing::warn!(error = %e, "the introduction could not be read, so the send queue is kept");
                false
            }
            Ok(raw) => match serde_json::from_str::<Introduction>(&raw) {
                Ok(on_disk) => on_disk.id != mine.id,
                Err(e) => {
                    tracing::warn!(error = %e, "the introduction could not be parsed, so the send queue is kept");
                    false
                }
            },
        }
    }

    /// Write [`Self::unconfirmed`] through a temporary file renamed over `connect-outgoing.json`, then sync the folder.
    /// A write that fails is logged: the message is still sent from memory, and only a restart before it goes would
    /// lose it.
    ///
    /// **Only while this process's pairing is current** ([`Self::pairing_is_current`]): a `serve` still running when
    /// `pair` removed the queue does not write its old queue back. The check and the write are not one step, so a
    /// `pair` that lands between them can still meet one last write; the next open reads only the current
    /// introduction's `chatDid` from it ([`Self::reload_outgoing`]).
    fn persist_outgoing(&self) {
        if self.queue_file_unusable {
            return;
        }
        if !self.pairing_is_current() {
            tracing::warn!(
                "this process's pairing is no longer the current one, so its send queue is not written to disk"
            );
            return;
        }
        let path = outgoing_path(&self.config_path);
        let written = serde_json::to_string_pretty(&self.unconfirmed)
            .map_err(anyhow::Error::from)
            .and_then(|raw| {
                let mut tmp = path.as_os_str().to_owned();
                tmp.push(".tmp");
                let tmp = PathBuf::from(tmp);
                crate::config::write_owner_only(&tmp, &raw)?;
                std::fs::rename(&tmp, &path).inspect_err(|_| {
                    std::fs::remove_file(&tmp).ok();
                })?;
                // The rename is durable once the folder is.
                crate::config::sync_folder_of(&path)?;
                Ok(())
            });
        if let Err(e) = written {
            tracing::warn!(error = %e, "the owner's send queue could not be kept on disk");
        }
    }

    /// Apply again every room offer the inbox kept, oldest first: one whose registry write failed is recorded now,
    /// and one already recorded is `Ignored`, since an offer replaces a room's record only when it is newer.
    fn reapply_room_offers(&self) {
        // Only the current pairing's offers: those from the introduction's `chatDid`. Before an introduction there
        // is none, and a line from an earlier pairing is left alone.
        let Some(chat_did) = self.introduced.as_ref().map(|i| i.chat_did.clone()) else {
            return;
        };
        let paths = super::inbox::Paths::beside(&self.config_path);
        let events = match super::inbox::read_events(&paths.inbox) {
            Ok(events) => events,
            Err(e) => {
                tracing::warn!(error = %e, "the inbox could not be read, so kept room offers are not applied again");
                return;
            }
        };
        // Offers and withdrawals together, oldest first: each is ordered against the room's record by its own `issuedAt`,
        // so a withdrawal is not undone by an older offer applied again.
        let mut ordered: Vec<&super::inbox::Event> = events
            .iter()
            .filter(|e| {
                matches!(
                    super::envelope::base_type(&e.kind),
                    "keyring/agent/room-offer" | "keyring/agent/room-withdraw"
                ) && e.issuer == chat_did
            })
            .collect();
        ordered.sort_by_key(|e| e.issued_at);
        for event in ordered {
            if super::envelope::base_type(&event.kind) == "keyring/agent/room-withdraw" {
                if event.issued_at.is_some()
                    && let Err(e) = self.apply_room_withdraw(event)
                {
                    tracing::warn!(seq = event.seq, error = %e, "a kept room withdrawal is still not recorded; it is tried again at the next start");
                }
                continue;
            }
            // A line kept before the inbox kept `issuedAt` cannot be ordered, so it is not applied again.
            if event.issued_at.is_none() {
                tracing::debug!(
                    seq = event.seq,
                    "a kept room offer has no issuedAt, so it is not applied again"
                );
                continue;
            }
            if let Err(e) = self.apply_room_offer(event) {
                tracing::warn!(seq = event.seq, error = %e, "a kept room offer is still not recorded; it is tried again at the next start");
            }
        }
    }

    /// The agent's key `K_a`, so this owner answers a VDC grant with a signed acceptance.
    pub fn with_agent_key(mut self, key: vta_sdk::trust_task_sign::HolderKey) -> Self {
        self.agent_key = Some(key);
        self
    }

    /// Send heartbeats to the introduced `chatDid` ([`HeartbeatReason`]): only the owner that runs the agent's session
    /// (`serve` holding the chat, or `daemon`) is built with this, so no other process speaks for the agent.
    pub fn with_heartbeat(mut self) -> Self {
        self.heartbeat = Some(Heartbeat::default());
        self
    }

    /// Ask for a heartbeat as soon as [`HEARTBEAT_MIN_GAP`] allows; nothing for an owner without one. A new
    /// introduction is not held by the gap: what was sent before it went before Keyring's wait began.
    pub fn want_heartbeat(&mut self, reason: HeartbeatReason) {
        let Some(hb) = self.heartbeat.as_mut() else {
            return;
        };
        if reason == HeartbeatReason::Introduced {
            hb.last_queued_at = None;
        }
        if hb.wanted != Some(HeartbeatReason::Introduced) {
            hb.wanted = Some(reason);
        }
    }

    /// Whether a heartbeat is due at `now`, and why: never before an introduction, nor without the agent's key; at
    /// once after a new introduction; for any other reason not within [`HEARTBEAT_MIN_GAP`] of the last; and every
    /// [`HEARTBEAT_EVERY`]. A clock that went back counts as due, so a jump back does not stop the beat.
    pub fn heartbeat_due(&self, now: DateTime<Utc>) -> Option<HeartbeatReason> {
        let hb = self.heartbeat.as_ref()?;
        self.introduced.as_ref()?;
        self.agent_key.as_ref()?;
        let Some(last) = hb.last_queued_at else {
            return Some(hb.wanted.unwrap_or(HeartbeatReason::Periodic));
        };
        if now < last {
            return Some(hb.wanted.unwrap_or(HeartbeatReason::Periodic));
        }
        let since = now - last;
        match hb.wanted {
            Some(reason) if since >= HEARTBEAT_MIN_GAP => Some(reason),
            _ if since >= HEARTBEAT_EVERY => Some(HeartbeatReason::Periodic),
            _ => None,
        }
    }

    /// Queue a heartbeat to the introduced `chatDid` when one is due ([`Self::heartbeat_due`]), through the same send
    /// queue as the VDC acceptance (kept on disk, sent by the session, forgotten once sent). At most one is ever
    /// queued: an older one not yet sent is replaced, so a held queue does not grow and what goes is fresh. Before an
    /// introduction nothing is queued, and a reason asked for then is dropped.
    pub async fn queue_heartbeat_if_due(
        &mut self,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Option<HeartbeatReason>> {
        if self.introduced.is_none()
            && let Some(hb) = self.heartbeat.as_mut()
        {
            hb.wanted = None;
        }
        let Some(reason) = self.heartbeat_due(now) else {
            return Ok(None);
        };
        let (Some(introduced), Some(key)) = (self.introduced.clone(), self.agent_key.clone())
        else {
            return Ok(None);
        };
        let issued_at = heartbeat_issued_at(&introduced, now);
        let kind = super::envelope::types::HEARTBEAT;
        let mut payload = serde_json::Map::new();
        payload.insert(
            "at".into(),
            Value::String(super::envelope::wire_timestamp(issued_at)),
        );
        let id = super::envelope::new_envelope_id()?;
        let body = super::envelope::sign(&key, kind, &id, &introduced.chat_did, issued_at, payload)
            .await?;
        self.outgoing.retain(|o| o.msg_type != kind);
        self.unconfirmed.retain(|o| o.msg_type != kind);
        let queued = super::mediator::Outgoing {
            recipient: introduced.chat_did,
            msg_type: kind.to_string(),
            body,
        };
        self.outgoing.push_back(queued.clone());
        self.unconfirmed.push(queued);
        self.persist_outgoing();
        if let Some(hb) = self.heartbeat.as_mut() {
            hb.last_queued_at = Some(now);
            hb.wanted = None;
        }
        tracing::debug!(
            reason = reason.as_str(),
            "a heartbeat to the owner is queued"
        );
        Ok(Some(reason))
    }

    /// What an introduction's check asks of the heartbeat: one after it is applied, and one when Keyring sends again
    /// an introduction the agent already has (it does so only while it has not heard from the agent).
    fn heartbeat_after_introduction(&mut self, outcome: &anyhow::Result<Handled>) {
        match outcome {
            Ok(Handled::Introduced(_)) => self.want_heartbeat(HeartbeatReason::Introduced),
            Ok(Handled::IntroductionRefused(why)) if why == "repeated" => {
                self.want_heartbeat(HeartbeatReason::IntroductionRepeated)
            }
            _ => {}
        }
    }

    pub fn introduced(&self) -> Option<&Introduction> {
        self.introduced.as_ref()
    }

    pub fn inbox(&self) -> &Inbox {
        &self.inbox
    }

    /// Handle one message at `now`.
    pub async fn handle(&mut self, raw: &str, now: DateTime<Utc>) -> anyhow::Result<Handled> {
        let message: Option<Value> = serde_json::from_str(raw).ok();
        // By the type without its version, so an introduction of another major is refused here in its own words
        // rather than passed to the inbox.
        let is_introduction = message
            .as_ref()
            .and_then(|m| m.pointer("/body/type"))
            .and_then(Value::as_str)
            .map(super::envelope::base_type)
            == Some(super::envelope::base_type(INTRODUCTION));
        if let (true, Some(message)) = (is_introduction, message) {
            if let Some(problem) = introduction_wire_problem(&message) {
                return Ok(Handled::IntroductionRefused(format!(
                    "malformed: {problem}"
                )));
            }
            let outcome = self.introduce(&message["body"], now).await;
            self.heartbeat_after_introduction(&outcome);
            return outcome;
        }
        let chat_did = self.introduced.as_ref().map(|i| i.chat_did.clone());
        Ok(
            match self
                .inbox
                .accept(raw, &self.agent_did, chat_did.as_deref(), now)
                .await?
            {
                Ok(Taken::Kept(event))
                    if super::envelope::base_type(&event.kind) == "keyring/agent/vdc-grant" =>
                {
                    let outcome = match self.answer_vdc_grant(&event, now).await {
                        Ok(outcome) => outcome,
                        Err(e) => VdcOutcome::NotAnswered(e.to_string()),
                    };
                    Handled::Vdc(event, outcome)
                }
                Ok(Taken::Kept(event))
                    if super::envelope::base_type(&event.kind) == "keyring/agent/room-offer" =>
                {
                    match self.apply_room_offer(&event) {
                        Ok(outcome) => Handled::RoomOffer(event, outcome),
                        Err(e) => Handled::RoomOfferNotRecorded(event, e.to_string()),
                    }
                }
                Ok(Taken::Kept(event))
                    if super::envelope::base_type(&event.kind) == "keyring/agent/room-withdraw" =>
                {
                    match self.apply_room_withdraw(&event) {
                        Ok(outcome) => Handled::RoomWithdraw(event, outcome),
                        Err(e) => Handled::RoomWithdrawNotRecorded(event, e.to_string()),
                    }
                }
                Ok(taken) => Handled::Taken(taken),
                Err(dropped) => Handled::Dropped(dropped),
            },
        )
    }

    /// Take the room a kept `room-withdraw` names out of the registry. The inbox has already proved the message
    /// `chatDid`'s (the pairing's owner side, as for every control message); the registry only touches a room that
    /// same `chatDid` offered.
    fn apply_room_withdraw(
        &self,
        event: &super::inbox::Event,
    ) -> anyhow::Result<Result<super::room_offer::WithdrawOutcome, super::room_offer::OfferRefusal>>
    {
        let payload = event
            .payload
            .as_ref()
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let issued_at = event
            .issued_at
            .ok_or_else(|| anyhow::anyhow!("a room withdrawal kept without its issuedAt"))?;
        super::room_offer::withdraw(&self.config_path, &payload, &event.issuer, issued_at)
    }

    /// Record a kept `room-offer` in the room registry ([`super::room_offer`]), against the memories this agent's
    /// configuration binds.
    fn apply_room_offer(
        &self,
        event: &super::inbox::Event,
    ) -> anyhow::Result<Result<super::room_offer::OfferOutcome, super::room_offer::OfferRefusal>>
    {
        let payload = event
            .payload
            .as_ref()
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let bound = crate::config::Config::load(&self.config_path)
            .map(|c| c.bound_contexts)
            .ok();
        let issued_at = event
            .issued_at
            .ok_or_else(|| anyhow::anyhow!("a room offer kept without its issuedAt"))?;
        super::room_offer::apply(
            &self.config_path,
            &payload,
            &event.issuer,
            issued_at,
            &event.id,
            bound.as_deref(),
        )
    }

    /// Check a kept `vdc-grant` (its payload's `vdc`) against the introduced persona and, when it passes, queue the
    /// acceptance, signed as `K_a`, in a `vdc-acceptance` envelope to `chatDid` only. The persona is resolved by
    /// [`super::persona`]'s rule (option 1a): offline for a `did:key`, at the pinned VTA's own host for a `did:webvh`
    /// there, and not at all otherwise.
    async fn answer_vdc_grant(
        &mut self,
        event: &super::inbox::Event,
        now: DateTime<Utc>,
    ) -> anyhow::Result<VdcOutcome> {
        let Some(key) = self.agent_key.clone() else {
            return Ok(VdcOutcome::NoKey);
        };
        // The inbox takes nothing before the introduction, so it is here.
        let Some(introduced) = self.introduced.clone() else {
            return Ok(VdcOutcome::Refused("not-introduced".into()));
        };
        let grant = event
            .payload
            .as_ref()
            .and_then(|p| p.get("vdc"))
            .cloned()
            .unwrap_or(Value::Null);
        // The persona's own rule first, with no network; then the grant's signer must be the persona before anything
        // is resolved, so a resolver is built only for a grant whose proof names the persona's own DID.
        if let super::persona::PersonaResolution::Refused(words) =
            super::persona::persona_resolution(&introduced.owner_persona_did, &self.vta_did)
        {
            return Ok(VdcOutcome::PersonaNotResolved(words));
        }
        if !super::vdc::signed_by(&grant, &introduced.owner_persona_did) {
            return Ok(VdcOutcome::SignerNotPersona);
        }
        let resolver = match super::persona::resolver_for(
            &introduced.owner_persona_did,
            &self.vta_did,
        )
        .await
        {
            Ok(r) => r,
            Err(words) => return Ok(VdcOutcome::PersonaNotResolved(words)),
        };
        let acceptance = match super::vdc::accept_grant(
            &grant,
            &introduced.owner_persona_did,
            &key,
            &resolver,
            now,
        )
        .await?
        {
            Ok(a) => a,
            Err(problem) => return Ok(VdcOutcome::Refused(problem.code().into())),
        };
        // RM6: the pair the agent's name records carry in its rooms (plan §3.16). Not kept is logged, not fatal: the
        // acceptance still goes to Keyring, and the name records keep the pair they had.
        if let Err(e) =
            super::profile::keep(&self.config_path, &introduced.chat_did, &grant, &acceptance)
        {
            tracing::warn!(error = %e, "the accepted VDC was not kept for the agent's name records");
        }
        let mut payload = serde_json::Map::new();
        payload.insert("vdc".into(), acceptance);
        let id = super::envelope::new_envelope_id()?;
        let kind = super::envelope::types::VDC_ACCEPTANCE;
        let body =
            super::envelope::sign(&key, kind, &id, &introduced.chat_did, now, payload).await?;
        let queued = super::mediator::Outgoing {
            recipient: introduced.chat_did,
            msg_type: kind.to_string(),
            body,
        };
        self.outgoing.push_back(queued.clone());
        self.unconfirmed.push(queued);
        self.persist_outgoing();
        Ok(VdcOutcome::Accepted)
    }

    async fn introduce(&mut self, doc: &Value, now: DateTime<Utc>) -> anyhow::Result<Handled> {
        let Some(granter) = self.granter.clone() else {
            return Ok(Handled::IntroductionRefused(
                "this agent does not know its entry's granter: no VTA answer names it yet, so an introduction cannot \
                 be checked (connect-granter.json)"
                    .into(),
            ));
        };
        let checked = {
            let seen = &*self.inbox.seen_mut();
            let is_seen = |id: &str| seen.is_seen(id, now);
            let receiver = Receiver {
                did: &self.agent_did,
                granter: &granter.did,
                vta_did: &self.vta_did,
                now,
                seen: &is_seen,
                last_introduction: self.introduced.as_ref().map(|i| i.issued_at),
            };
            introduction::check(doc, &receiver).await
        };
        let introduced = match checked {
            Ok(i) => i,
            Err(refusal) => return Ok(Handled::IntroductionRefused(refusal.code().into())),
        };
        if let Some(problem) = introduction_version_problem(doc) {
            return Ok(Handled::IntroductionRefused(format!(
                "version-mismatch: {problem}"
            )));
        }
        if self
            .inbox
            .seen_mut()
            .claim(&introduced.id, introduced.issued_at, now)?
            .is_err()
        {
            return Ok(Handled::IntroductionRefused("repeated".into()));
        }
        if let Err(e) = save(&introduction_path(&self.config_path), &introduced) {
            // Not kept, so not acted on: release the id so the next copy is taken.
            self.inbox.seen_mut().release(&introduced.id)?;
            return Err(e);
        }
        // Nothing more goes to an earlier chat identity: a new `chatDid` drops what was queued for the old one.
        let before = self.unconfirmed.len() + self.outgoing.len();
        self.outgoing.retain(|o| o.recipient == introduced.chat_did);
        self.unconfirmed
            .retain(|o| o.recipient == introduced.chat_did);
        self.introduced = Some(introduced.clone());
        if self.unconfirmed.len() + self.outgoing.len() != before {
            tracing::info!(
                "a new chat identity was introduced, so messages queued for the earlier one are dropped"
            );
        }
        self.persist_outgoing();
        Ok(Handled::Introduced(introduced))
    }
}

/// [`Owner`] as the session's sink: each message handled at the wall clock's now, each outcome logged.
impl InboundSink for Owner {
    fn accept(&mut self, raw: &str) -> impl std::future::Future<Output = ()> {
        let raw = raw.to_string();
        async move {
            match self.handle(&raw, Utc::now()).await {
                Ok(Handled::Introduced(i)) => {
                    tracing::info!(chat = %i.chat_did, "introduced to Keyring's chat identity")
                }
                Ok(Handled::IntroductionRefused(why)) => {
                    tracing::warn!(%why, "an introduction was refused")
                }
                Ok(Handled::Taken(Taken::Kept(e))) => {
                    tracing::info!(seq = e.seq, kind = %e.kind, "inbox: kept")
                }
                Ok(Handled::Taken(Taken::Settings(_))) => tracing::info!("inbox: settings applied"),
                Ok(Handled::Vdc(e, VdcOutcome::Accepted)) => {
                    tracing::info!(
                        seq = e.seq,
                        "inbox: kept a VDC grant, and its acceptance is queued for Keyring"
                    )
                }
                Ok(Handled::RoomOffer(e, Ok(outcome))) => {
                    tracing::info!(seq = e.seq, ?outcome, "inbox: kept a room offer")
                }
                Ok(Handled::RoomOffer(e, Err(refusal))) => {
                    tracing::warn!(
                        seq = e.seq,
                        refused = refusal.code(),
                        ?refusal,
                        "inbox: kept a room offer, and did not take it"
                    )
                }
                Ok(Handled::RoomWithdraw(e, Ok(outcome))) => {
                    tracing::info!(seq = e.seq, "inbox: kept a room withdrawal");
                    log_withdrawal(&outcome)
                }
                Ok(Handled::RoomWithdraw(e, Err(refusal))) => {
                    tracing::warn!(
                        seq = e.seq,
                        refused = refusal.code(),
                        "inbox: kept a room withdrawal, and did not take it"
                    )
                }
                Ok(Handled::RoomWithdrawNotRecorded(e, why)) => {
                    tracing::warn!(seq = e.seq, %why, "inbox: kept a room withdrawal, not yet recorded; it is applied again at the next start")
                }
                Ok(Handled::Vdc(e, outcome)) => {
                    tracing::warn!(
                        seq = e.seq,
                        ?outcome,
                        "inbox: kept a VDC grant, and did not accept it"
                    )
                }
                Ok(Handled::Dropped(Dropped::ProblemReport { from, detail })) => tracing::warn!(
                    %from,
                    %detail,
                    "inbox: a problem report, not from the mediator this session signed in through; not a chat message"
                ),
                // The mediator's answer to a wake request: always `{}`, and said nothing (see `wake`).
                Ok(Handled::Dropped(_)) if super::wake::is_answer(&raw) => {
                    tracing::debug!(
                        stage = "wake-answer",
                        "the mediator answered a wake request"
                    )
                }
                Ok(Handled::Dropped(Dropped::Reaction)) => {
                    tracing::debug!(
                        stage = "reaction",
                        "a reaction was set aside, not shown to the agent"
                    )
                }
                Ok(Handled::Dropped(d)) => tracing::warn!(dropped = ?d, "inbox: dropped"),
                Ok(Handled::RoomOfferNotRecorded(e, why)) => {
                    tracing::warn!(seq = e.seq, %why, "inbox: kept a room offer, not yet recorded; it is applied again at the next start")
                }
                // The inbox did not keep the message, and its id, if any, was released: the mediator's next copy is
                // taken. (A kept room offer or VDC grant whose own step fails is an outcome above, not this.)
                Err(e) => tracing::warn!(error = %e, "inbox: could not keep a message"),
            }
        }
    }
    /// What is queued, unless a `pair` has replaced this process's pairing ([`Self::pairing_replaced`]): a `serve`
    /// still running when `pair` ran sends nothing more from memory to the old chat identity, and forgets its queue.
    /// An introduction that cannot be read keeps the queue.
    /// The reports of others' mentions the rooms reader queued ([`super::others::windows`]): each for the current
    /// pairing is signed as a `mention-report` and joins the send queue, kept on disk; one for an earlier pairing is
    /// passed over. The reports' cursor moves after the queue is kept, so a stop in between sends one report twice
    /// (at least once), never none.
    async fn refill(&mut self) {
        if let Err(e) = self.queue_heartbeat_if_due(Utc::now()).await {
            tracing::warn!(error = %e, "a heartbeat to the owner could not be signed; it is tried again");
        }
        let (Some(introduced), Some(key)) = (self.introduced.clone(), self.agent_key.clone())
        else {
            return;
        };
        let reports = match super::others::windows::pending_reports(&self.config_path) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "the mention reports could not be read");
                return;
            }
        };
        for report in reports {
            if report.offered_by == introduced.chat_did {
                let kind = super::others::report::MENTION_REPORT;
                // The same report has the same id however often it is queued, so a resend is one document to Keyring.
                let id = report_envelope_id(&introduced.chat_did, report.seq);
                let signed = super::envelope::sign(
                    &key,
                    kind,
                    &id,
                    &introduced.chat_did,
                    Utc::now(),
                    report.payload.clone(),
                )
                .await;
                match signed {
                    Ok(body) => {
                        let queued = super::mediator::Outgoing {
                            recipient: introduced.chat_did.clone(),
                            msg_type: kind.to_string(),
                            body,
                        };
                        self.outgoing.push_back(queued.clone());
                        self.unconfirmed.push(queued);
                        self.persist_outgoing();
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "a mention report could not be signed; it is tried again");
                        return;
                    }
                }
            } else {
                tracing::info!(
                    seq = report.seq,
                    "a mention report of an earlier pairing is not sent"
                );
            }
            if let Err(e) = super::others::windows::reports_done(&self.config_path, report.seq) {
                tracing::warn!(error = %e, "the mention reports' place could not be kept");
                return;
            }
        }
    }
    fn take_outgoing(&mut self) -> Vec<super::mediator::Outgoing> {
        if !self.outgoing.is_empty() && self.pairing_replaced() {
            tracing::warn!(
                dropped = self.outgoing.len(),
                "this process's pairing is no longer the current one, so its queued messages are not sent"
            );
            self.outgoing.clear();
            self.unconfirmed.clear();
            return Vec::new();
        }
        self.outgoing.drain(..).collect()
    }
    fn hand_back(&mut self, unsent: Vec<super::mediator::Outgoing>) {
        for o in unsent.into_iter().rev() {
            self.outgoing.push_front(o);
        }
    }
    fn session_up(&mut self) {
        self.want_heartbeat(HeartbeatReason::SessionUp);
    }
    fn sent(&mut self, sent: &super::mediator::Outgoing) {
        if sent.msg_type == super::envelope::types::HEARTBEAT {
            // The id and the time only: the document carries nothing secret, and nothing more is needed to match it to
            // Keyring's report.
            tracing::info!(
                id = %sent.body["id"].as_str().unwrap_or_default(),
                at = %sent.body["issuedAt"].as_str().unwrap_or_default(),
                "heartbeat sent to the owner"
            );
        }
        if let Some(i) = self.unconfirmed.iter().position(|o| o == sent) {
            self.unconfirmed.remove(i);
            self.persist_outgoing();
        }
    }
}

/// A heartbeat's `issuedAt` (and its `at`): now, but at least one second after the introduction's own `issuedAt`.
/// Keyring takes the agent as answered when the heartbeat's `issuedAt` is not before the time it first sent the
/// introduction, and `issuedAt` is in whole seconds: a heartbeat in the same second, or from a clock a little behind
/// the phone's, would read as older. Never more than 60 s ahead of now (Keyring refuses one over 300 s ahead).
pub fn heartbeat_issued_at(introduced: &Introduction, now: DateTime<Utc>) -> DateTime<Utc> {
    let after = introduced.issued_at + chrono::Duration::seconds(1);
    now.max(after).min(now + chrono::Duration::seconds(60))
}

/// A mention report's envelope id, fixed by the pairing (`chat_did`) and the report's sequence number: a `urn:uuid`
/// in RFC 9562's version 8 layout, from SHA-256 of the two.
pub fn report_envelope_id(chat_did: &str, seq: u64) -> String {
    use sha2::{Digest, Sha256};
    let digest =
        Sha256::digest(format!("keyring/agent/mention-report\n{chat_did}\n{seq}").as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0f) | 0x80;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

/// The refusal side: the outbox learns of it, and the owner's terminal log carries the plan's line.
pub struct Refusals(pub Arc<Mutex<Outbox>>);

impl RefusalSink for Refusals {
    fn refused(&mut self, refusal: SendRefusal) {
        eprintln!("{}", refusal.line());
        if let Ok(mut outbox) = self.0.lock() {
            outbox.note(refusal, std::time::Instant::now());
        }
    }
    fn may_send(&self) -> bool {
        self.0
            .lock()
            .is_ok_and(|outbox| outbox.ready(std::time::Instant::now()).is_ok())
    }
}

/// What `serve`'s reconnect loop needs from the outside: a connect of the owner's session, a reset of a dead one, a
/// wait, and a clock. `main.rs` gives the real ones (the lazy store, `tokio::time::sleep`, `Instant::now`); the tests
/// give fakes, so the loop's order is held without a mediator.
pub trait SessionSource {
    /// What the session receives and sends on.
    type Port: super::mediator::MediatorPort;
    /// One connect: the port, and the DID of the mediator it signs in through, whose refusals alone are believed.
    fn connect(
        &mut self,
    ) -> impl std::future::Future<Output = anyhow::Result<(Self::Port, String)>>;
    /// Close and forget the session, so the next connect starts afresh.
    fn reset(&mut self) -> impl std::future::Future<Output = ()>;
    /// Wait `wait` before the next connect.
    fn sleep(&mut self, wait: std::time::Duration) -> impl std::future::Future<Output = ()>;
    fn now(&self) -> std::time::Instant;
}

/// `serve`'s owner loop: connect, run the owner until the session ends, then reset (a session that ran, never a failed
/// connect), wait and connect again, until
/// `stop` says so. A dead session is rebuilt (the SDK reports one with an error, `didcomm_session.rs:905-922`).
///
/// - **After every successful connect the outbox is cleared**, and after no other step: a new session makes the
///   self-grant again (the SDK's `acl-setup`), so what the mediator said about the last one's sends no longer stands,
///   while a connect that failed changed nothing and keeps any refusal held. The outbox is the one `reply` shares.
/// - **The waits** grow by [`super::mediator::next_backoff`]: 10 s first after a quick failure, doubling to 300 s,
///   and 5 s after a session that held for [`super::mediator::RECONNECT_STEADY`].
///
/// This re-opens the socket; it retries no operation.
pub async fn run_reconnecting<S: SessionSource>(
    source: &mut S,
    inbound: &mut impl InboundSink,
    refusals: &mut Refusals,
    mut stop: impl FnMut() -> bool,
) {
    use super::mediator::{RECONNECT_FIRST, Stopped, next_backoff, run_owner};
    let mut wait = RECONNECT_FIRST;
    loop {
        if stop() {
            return;
        }
        let started = source.now();
        let why = match source.connect().await {
            Ok((port, mediator_did)) => {
                tracing::info!(mediator = %mediator_did, "the agent's mediator session is up");
                inbound.session_up();
                if let Ok(mut outbox) = refusals.0.lock() {
                    outbox.clear();
                }
                match run_owner(&port, &mediator_did, inbound, refusals, &mut stop).await {
                    Stopped::Asked => return,
                    Stopped::Session(e) => {
                        // Only a session that ran and died is reset. A connect that failed (the VTA's DID document did
                        // not resolve, say) opened nothing of its own, and the store it would reset is the one the
                        // memory tools share: resetting it would close their working socket under a call in flight.
                        source.reset().await;
                        format!("the session ended: {e}")
                    }
                }
            }
            Err(e) => format!("could not connect: {e}"),
        };
        wait = next_backoff(wait, source.now().saturating_duration_since(started));
        tracing::warn!(%why, wait_secs = wait.as_secs(), "the agent's mediator session is down; reconnecting");
        source.sleep(wait).await;
    }
}

/// What a withdrawal did, for the log: the stage and a short tag of the room, never its id or any content.
fn log_withdrawal(outcome: &super::room_offer::WithdrawOutcome) {
    use super::room_offer::{WithdrawOutcome, room_tag};
    match outcome {
        WithdrawOutcome::Removed { room_id } => {
            tracing::info!(room = %room_tag(room_id), "a room was withdrawn: the agent no longer reads or answers there")
        }
        WithdrawOutcome::Unknown { room_id } => {
            tracing::info!(room = %room_tag(room_id), "a room withdrawal named a room that is not recorded: nothing changed")
        }
        WithdrawOutcome::Ignored { room_id } => {
            tracing::info!(room = %room_tag(room_id), "a room withdrawal is older than the room's offer: nothing changed")
        }
    }
}

#[cfg(test)]
mod pairing_fingerprint_tests {
    use super::*;

    #[test]
    fn changes_with_the_introduction_or_granter_and_not_otherwise() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.json");
        std::fs::write(&cfg, "{}").unwrap();
        let before = pairing_fingerprint(&cfg);
        assert_eq!(
            before,
            pairing_fingerprint(&cfg),
            "stable while nothing changes"
        );
        std::fs::write(introduction_path(&cfg), "{\"chatDid\":\"did:example:a\"}").unwrap();
        let first = pairing_fingerprint(&cfg);
        assert_ne!(before, first, "a new introduction is a new pairing");
        std::fs::write(introduction_path(&cfg), "{\"chatDid\":\"did:example:b\"}").unwrap();
        assert_ne!(
            first,
            pairing_fingerprint(&cfg),
            "a re-pair to another chat identity"
        );
        std::fs::write(granter_path(&cfg), "{}").unwrap();
        assert_ne!(first, pairing_fingerprint(&cfg));
    }

    #[test]
    fn keyring_introducing_itself_again_is_not_a_new_pairing() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.json");
        std::fs::write(&cfg, "{}").unwrap();
        std::fs::write(
            introduction_path(&cfg),
            "{\"chatDid\":\"did:example:a\",\"issuedAt\":\"2026-12-05T00:00:00Z\"}",
        )
        .unwrap();
        let before = pairing_fingerprint(&cfg);
        // The owner rewrites the file for the same chat identity: same pairing.
        std::fs::write(
            introduction_path(&cfg),
            "{\"chatDid\":\"did:example:a\",\"issuedAt\":\"2026-12-06T00:00:00Z\"}",
        )
        .unwrap();
        assert_eq!(before, pairing_fingerprint(&cfg));
    }
}
