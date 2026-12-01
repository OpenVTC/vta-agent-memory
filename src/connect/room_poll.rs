//! One pass over every room the agent was offered (track 4's RM3; plan §3.6, D53 and D54): read each room
//! ([`super::room_read::poll`]), classify each record ([`super::room_events::on_record`]), keep the owner's mentions in
//! the inbox, and hand everyone else's back for the fixed reply (RM4).
//!
//! - **The owner** is the current introduction's `ownerPersonaDid`; **the handle** is the one Keyring last sent in its
//!   `settings` ([`super::settings::Settings::handle`]). Before an introduction nothing is read.
//! - **An owner mention** becomes a line of the **room inbox** ([`super::inbox::keep_room_mention`],
//!   `connect-room-inbox.jsonl`), fenced as a room message, and never a line of the chat's. A line already kept for the
//!   same record and version is not kept again, so reading a record twice delivers it once.
//! - **Another member's mention** is returned, and never reaches the inbox, so it never reaches the model.
//! - **Everything else** (not for this agent, or dropped before matching) is logged by its reason and goes nowhere.
//! - **A room's watermark moves** ([`super::room_read::commit`]) only once every owner mention it read is kept. A room
//!   whose mention could not be kept is read again on the next pass.
//!
//! One room's refusal (no leaf, an unreachable host, an answer not the host's), or a failure of this machine's in
//! reading it or writing its watermark, is logged and the pass goes on to the next room.

use std::path::Path;

use chrono::{DateTime, Utc};
use vta_sdk::trust_task_sign::HolderKey;

use super::inbox::{Paths, keep_room_mention};
use super::room_events::{Reader, RoomEvent, on_record};
use super::room_read::{ReadRefusal, ReadVta, commit, poll};
use super::room_write::HostPort;

/// The right to read the rooms, held by one owner's `serve` at a time (`connect-room-reads.lock`): a second window
/// of the owner's session neither reads nor writes for the room session while the first does.
pub struct PollerLock(#[allow(dead_code)] std::fs::File);

impl PollerLock {
    /// The lock, if no other process holds it.
    pub fn try_acquire(config_path: &Path) -> anyhow::Result<Option<Self>> {
        let mut options = std::fs::OpenOptions::new();
        options.create(true).truncate(false).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(config_path.with_file_name("connect-room-reads.lock"))?;
        match file.try_lock() {
            Ok(()) => Ok(Some(Self(file))),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
        }
    }
}

/// Whether this owner's `serve` reads the rooms now: only while it holds the [`PollerLock`] and the current pairing
/// has offered rooms. With no rooms it connects to nothing, so `serve` stays as lazy as it is without them.
#[derive(Default)]
pub struct ReadGate {
    held: Option<PollerLock>,
}

impl ReadGate {
    pub fn ready(&mut self, config_path: &Path) -> bool {
        if super::room_offer::current(config_path).is_empty() {
            return false;
        }
        if self.held.is_none() {
            self.held = PollerLock::try_acquire(config_path).ok().flatten();
        }
        self.held.is_some()
    }
}

/// Another member's mention of this agent: for the fixed reply, or, with "Answers other people" on, kept for the
/// room session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtherMention {
    pub room_id: String,
    pub author: String,
    pub key: String,
    pub version: u64,
    /// Kept as a room-inbox line for the room session ("Answers other people" was on when it was read), so it gets
    /// no fixed reply.
    pub delivered: bool,
}

/// What one pass did.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Pass {
    /// Owner mentions kept as new inbox lines, by their `seq`.
    pub kept: Vec<u64>,
    /// Other members' mentions, for RM4.
    pub others: Vec<OtherMention>,
    /// Rooms not read, with the refusal's code.
    pub refused: Vec<(String, &'static str)>,
    /// Rooms whose watermark did not move, because a mention in it could not be kept or the watermark not written.
    pub held: Vec<String>,
    /// Rooms whose read failed for a reason of this machine's (a request that could not be signed, a file that could
    /// not be read), with the error's words. The pass goes on to the next room.
    pub failed: Vec<(String, String)>,
}

/// Read every room the current pairing offered, once.
pub async fn poll_rooms_once(
    config_path: &Path,
    vta: &impl ReadVta,
    host: &impl HostPort,
    key_a: &HolderKey,
    agent_did: &str,
    now: DateTime<Utc>,
) -> anyhow::Result<Pass> {
    let mut pass = Pass::default();
    let introduction: Option<super::introduction::Introduction> =
        std::fs::read_to_string(super::owner::introduction_path(config_path))
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok());
    let Some(introduction) = introduction else {
        return Ok(pass);
    };
    let paths = Paths::beside(config_path);
    let settings = super::settings::Settings::load(&paths.settings);
    // Read once per pass, as the settings are: "Answers other people" with, under `hcp`, "Answers on" (B8).
    let answers_others =
        super::settings::answers_others_from(&paths.settings, settings.answers_others);
    let reader = Reader {
        agent_did,
        owner_persona_did: &introduction.owner_persona_did,
        handle: settings.handle.as_deref(),
    };
    for room in super::room_offer::current(config_path) {
        // Each room on its own: neither a refusal nor a failure in one stops the pass.
        let polled = match poll(config_path, vta, host, key_a, agent_did, &room.room_id).await {
            Ok(Ok(p)) => p,
            Ok(Err(refusal)) => {
                log_refusal(&room.room_id, &refusal);
                pass.refused.push((room.room_id.clone(), refusal.code()));
                continue;
            }
            Err(e) => {
                tracing::warn!(room = %room.room_id, error = %e, "a room could not be read; the pass goes on");
                pass.failed.push((room.room_id.clone(), e.to_string()));
                continue;
            }
        };
        let mut all_kept = true;
        for record in &polled.records {
            match on_record(record, &reader) {
                RoomEvent::OwnerMention {
                    key, version, text, ..
                } => {
                    match keep_room_mention(
                        config_path,
                        &room.room_id,
                        &key,
                        version,
                        &introduction.owner_persona_did,
                        &room.offered_by,
                        &text,
                        now,
                    ) {
                        Ok(Some(line)) => pass.kept.push(line.seq),
                        Ok(None) => {}
                        Err(e) => {
                            tracing::warn!(room = %room.room_id, %key, error = %e, "an owner's mention could not be kept; the room is read again next time");
                            all_kept = false;
                        }
                    }
                }
                RoomEvent::OtherMention {
                    author,
                    key,
                    version,
                    text,
                    ..
                } => {
                    // Plan §3.13: with "Answers other people" on, the mention goes to the room session as a third
                    // party's request; off (the default), it reaches no session and gets the fixed reply.
                    let mut delivered = false;
                    if answers_others {
                        if let Err(e) = super::inbox::keep_other_room_mention(
                            config_path,
                            &room.room_id,
                            &key,
                            version,
                            &author,
                            &room.offered_by,
                            &text,
                            now,
                        ) {
                            // Not handed on for the fixed reply either: the room is read again, and the mention
                            // is then kept for the room session, so its author would get both replies.
                            tracing::warn!(room = %room.room_id, %key, error = %e, "another member's mention could not be kept; the room is read again next time");
                            all_kept = false;
                            continue;
                        }
                        delivered = true;
                    }
                    pass.others.push(OtherMention {
                        room_id: room.room_id.clone(),
                        author,
                        key,
                        version,
                        delivered,
                    });
                }
                RoomEvent::NotForMe => {}
                RoomEvent::Dropped(reason) => {
                    tracing::debug!(room = %room.room_id, key = %record.key, reason = reason.code(), "a room record was dropped before matching");
                }
            }
        }
        if !all_kept {
            pass.held.push(room.room_id.clone());
        } else if let Err(e) = commit(config_path, &polled) {
            tracing::warn!(room = %room.room_id, error = %e, "a room's watermark could not be written; it is read again next time");
            pass.held.push(room.room_id.clone());
        }
    }
    Ok(pass)
}

fn log_refusal(room_id: &str, refusal: &ReadRefusal) {
    tracing::warn!(room = %room_id, refused = refusal.code(), ?refusal, "a room was not read");
}

/// What one pass needs once connected: the VTA, the agent's key and its DID.
pub struct Linked<V> {
    pub vta: V,
    pub key: HolderKey,
    pub agent_did: String,
}

/// The connected store as the reader's and writer's VTA.
pub struct StoreVta(pub std::sync::Arc<crate::store::Store>);

impl ReadVta for StoreVta {
    fn present_read(
        &self,
        room_id: &str,
    ) -> impl std::future::Future<Output = Result<serde_json::Value, vta_sdk::error::VtaError>>
    {
        ReadVta::present_read(self.0.client(), room_id)
    }
}

impl super::room_write::RoomVta for StoreVta {
    fn present_write(
        &self,
        room_id: &str,
    ) -> impl std::future::Future<Output = Result<serde_json::Value, vta_sdk::error::VtaError>>
    {
        super::room_write::RoomVta::present_write(self.0.client(), room_id)
    }
    fn check_members(
        &self,
        room_id: &str,
        host_did: &str,
        body: &serde_json::Value,
    ) -> impl std::future::Future<Output = Result<(), vta_sdk::error::VtaError>> {
        super::room_write::RoomVta::check_members(self.0.client(), room_id, host_did, body)
    }
    fn record_members(
        &self,
        room_id: &str,
        host_did: &str,
    ) -> impl std::future::Future<Output = Result<Option<Vec<String>>, vta_sdk::error::VtaError>>
    {
        super::room_write::RoomVta::record_members(self.0.client(), room_id, host_did)
    }
}

/// The owner's `serve` loop for the rooms (plan D53, D56): every `interval`, while [`ReadGate`] says so, `link` connects
/// and one pass reads the rooms ([`poll_rooms_once`]) and writes the room session's replies
/// ([`super::room_outbox::drain`]). With no offered rooms, or another session reading, `link` is never called, so
/// nothing connects. `link` is called on every pass that reads, so what it supplies (the agent's key among it) is
/// current each time. Ends when `stop` is set, looking at it at least once a second.
pub async fn run_rooms<V, H, L, Fut>(
    config_path: &Path,
    host: &H,
    stop: &std::sync::atomic::AtomicBool,
    interval: std::time::Duration,
    mut link: L,
) where
    V: ReadVta + super::room_write::RoomVta,
    H: HostPort,
    L: FnMut() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<Linked<V>>>,
{
    use std::sync::atomic::Ordering;
    let mut gate = ReadGate::default();
    while !stop.load(Ordering::SeqCst) {
        if gate.ready(config_path) {
            match link().await {
                Ok(l) => {
                    match poll_rooms_once(
                        config_path,
                        &l.vta,
                        host,
                        &l.key,
                        &l.agent_did,
                        Utc::now(),
                    )
                    .await
                    {
                        Ok(pass) => {
                            tracing::debug!(
                                kept = pass.kept.len(),
                                others = pass.others.len(),
                                refused = pass.refused.len(),
                                failed = pass.failed.len(),
                                "rooms read"
                            );
                            answer_others(config_path, &l, host, &pass.others).await;
                            report_closed_windows(config_path, Utc::now());
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "the rooms could not be read this time")
                        }
                    }
                    match super::room_outbox::drain(config_path, &l.vta, host, &l.key, Utc::now())
                        .await
                    {
                        Ok(d) => tracing::debug!(
                            written = d.written.len(),
                            refused = d.refused.len(),
                            "room replies written"
                        ),
                        Err(e) => {
                            tracing::warn!(error = %e, "the room replies could not be written this time")
                        }
                    }
                    // RM6: the agent's name record, with its delegation where the room lists it.
                    match super::profile::write_pending(
                        config_path,
                        &l.vta,
                        host,
                        &l.key,
                        Utc::now(),
                    )
                    .await
                    {
                        Ok(p) => tracing::debug!(
                            settled = p.settled.len(),
                            failed = p.failed.len(),
                            "the agent's name records"
                        ),
                        Err(e) => {
                            tracing::warn!(error = %e, "the agent's name records could not be written this time")
                        }
                    }
                }
                Err(e) => {
                    tracing::debug!(error = %e, "not connected, so rooms are not read this time")
                }
            }
        }
        let step = interval.min(std::time::Duration::from_secs(1));
        let mut waited = std::time::Duration::ZERO;
        while waited < interval {
            if stop.load(Ordering::SeqCst) {
                return;
            }
            tokio::time::sleep(step).await;
            waited += step;
        }
    }
}

/// The fixed reply to each mention by someone else that was not kept for the room session (plan §3.13, "Answers other
/// people" off), in the owner's locale. One kept for the room session ([`OtherMention::delivered`]) gets no fixed
/// reply. Every one is counted for the owner's report.
async fn answer_others<V, H>(config_path: &Path, l: &Linked<V>, host: &H, others: &[OtherMention])
where
    V: super::room_write::RoomVta,
    H: HostPort,
{
    if others.is_empty() {
        return;
    }
    let settings = super::settings::Settings::load(&Paths::beside(config_path).settings);
    let rooms = super::room_offer::current(config_path);
    for mention in others {
        let now = Utc::now();
        let replied = if mention.delivered {
            false
        } else {
            match super::others::answer(
                config_path,
                &l.vta,
                host,
                &l.key,
                mention,
                &settings.locale,
                now,
            )
            .await
            {
                Ok(a) => {
                    tracing::debug!(room = %mention.room_id, answered = ?a, "a mention by someone else");
                    a.replied()
                }
                Err(e) => {
                    tracing::warn!(room = %mention.room_id, error = %e, "a mention by someone else could not be answered");
                    false
                }
            }
        };
        // Counted for the owner's report, answered or not.
        let Some(room) = rooms.iter().find(|r| r.room_id == mention.room_id) else {
            continue;
        };
        if let Err(e) = super::others::windows::count(
            config_path,
            &mention.room_id,
            &room.offered_by,
            &mention.author,
            &super::inbox::room_line_id(&mention.room_id, &mention.key, mention.version),
            replied,
            now,
        ) {
            tracing::warn!(room = %mention.room_id, error = %e, "a mention by someone else could not be counted");
        }
    }
}

/// Each report window that has closed by `now` becomes one report line for the owner's session (plan §3.13): the
/// member's name as the room shows it ([`super::others::names`]) and the room's (its offer's `roomName`). Without
/// either, no report is sent, and the log says so.
pub fn report_closed_windows(config_path: &Path, now: DateTime<Utc>) {
    let closed = match super::others::windows::close_due(config_path, now) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "the report windows could not be read");
            return;
        }
    };
    let rooms = super::room_offer::current(config_path);
    for w in closed {
        let room_name = rooms
            .iter()
            .find(|r| r.room_id == w.room_id && r.offered_by == w.offered_by)
            .and_then(|r| r.room_name.clone());
        let member = super::others::names::name_of(config_path, &w.room_id, &w.author);
        let (Some(room_name), Some(member)) = (room_name, member) else {
            tracing::info!(room = %w.room_id, count = w.count, "a mention report is not sent: the room's or the member's name is not known");
            continue;
        };
        match super::others::report::build(&member, &room_name, w.count, w.replied) {
            Ok(payload) => {
                if let Err(e) =
                    super::others::windows::queue_report(config_path, &w.offered_by, payload)
                {
                    tracing::warn!(error = %e, "a mention report could not be queued");
                }
            }
            Err(problem) => {
                tracing::info!(room = %w.room_id, ?problem, "a mention report is not sent: a name is not one Keyring would draw")
            }
        }
    }
}
