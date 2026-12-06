//! The envelope ids a receiver has accepted, and the last applied `issuedAt` of each state type (al-5 finding 4; the
//! vectors' `rules.seenIds` and `rules.state`).
//!
//! An owner-only file beside the inbox cursor, so a restart of the owner process does not forget: a replay after a
//! restart is still refused. An id is **claimed** (recorded) when its envelope is accepted, before anything acts on
//! it, so a crash while acting cannot let one document act twice. If the act then fails with an error, the claim is
//! **released**, so a later copy (a resend keeps its `id`) is acted on; a crash before the release keeps it. That is
//! Keyring's rule too (`connected-agents/chat/envelope.ts`, #1116).
//!
//! An id is kept only while its document could still be accepted: past the 7-day window plus the 5-minute skew it is
//! refused as stale on its own, so it is dropped. **A store that is missing or unreadable fails closed on old
//! documents:** a new one is started, and anything issued before its creation time is refused, because the ids that
//! would have refused a replay of it are gone.
//!
//! **One writer.** The store is read once, at [`SeenIds::open`], and every change writes the whole of it back, so two
//! holders of one file would each write their own copy over the other's: an old copy written back undoes the newer
//! ids and applied state, which fails open. So `open` takes an exclusive lock on a sidecar file
//! (`connect-seen.json.lock`) and holds it for the store's life; a second `open` while it is held is refused, in its
//! own words. The lock is advisory (`File::try_lock`, an `flock` on Unix): it binds this crate's own processes, which
//! are the only writers. A `pair` run beside a running `serve` uses [`SeenIds::ensure`], which never writes a file
//! someone holds. Each write goes to a temporary file beside the store and is renamed over it, so a crash mid-write
//! leaves the old store or the new one, never a cut one.

use std::collections::BTreeMap;
use std::fs::{File, TryLockError};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

/// How far behind the receiver's clock an envelope may be issued: 7 days, the mediator's queue expiry.
pub const MAX_AGE: Duration = Duration::seconds(604_800);
/// How far ahead of it: 5 minutes.
pub const MAX_AHEAD: Duration = Duration::seconds(300);

/// The file, beside the configuration.
pub fn path_beside(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-seen.json")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Stored {
    version: u8,
    /// When this store was started. Anything issued before it is refused: its ids may have been in a store now lost.
    created_at: DateTime<Utc>,
    /// Accepted id → the document's own `issuedAt` (the window is measured from it).
    ids: BTreeMap<String, DateTime<Utc>>,
    /// State type without its version → the `issuedAt` of the last one applied.
    applied: BTreeMap<String, DateTime<Utc>>,
}

const STORE_VERSION: u8 = 1;

/// Why a claim was not made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotClaimed {
    /// The id was already accepted within the window.
    Seen,
    /// Issued before this store was started, so whether it was seen cannot be known.
    BeforeTheStore,
}

/// The store, read from its file and written back on every change.
#[derive(Debug)]
pub struct SeenIds {
    path: Option<PathBuf>,
    stored: Stored,
    /// The exclusive lock on the sidecar file, held for the store's life and released when it is dropped.
    _lock: Option<File>,
}

/// The sidecar file whose lock makes one process the store's only writer.
fn lock_path(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".lock");
    PathBuf::from(p)
}

/// Take the store's lock, or say who cannot: `Ok(None)` when another holder has it.
fn try_lock(path: &Path) -> anyhow::Result<Option<File>> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(lock_path(path))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(e)) => Err(e.into()),
    }
}

fn read_stored(path: &Path) -> Option<Stored> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Stored>(&raw).ok())
        .filter(|s| s.version == STORE_VERSION)
}

/// Write the whole store through a temporary file beside it, renamed over it.
fn write_whole(path: &Path, stored: &Stored) -> anyhow::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    crate::config::write_owner_only(&tmp, &serde_json::to_string_pretty(stored)?)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

impl SeenIds {
    /// Open the store at `path`, as its only writer for as long as the returned store lives. A missing or unreadable
    /// file starts a new store created at `now`, written at once, so its creation time survives a restart and the
    /// fail-closed rule holds from this moment. Refused while another holder has the store open.
    pub fn open(path: impl Into<PathBuf>, now: DateTime<Utc>) -> anyhow::Result<Self> {
        let path = path.into();
        let Some(lock) = try_lock(&path)? else {
            anyhow::bail!(
                "another process already has this agent's seen-id store open ({}), most likely a running `serve`. \
                 Only one may write it, so this one does not start; stop the other first.",
                path.display()
            );
        };
        let opened = match read_stored(&path) {
            Some(stored) => Self {
                path: Some(path),
                stored,
                _lock: Some(lock),
            },
            None => {
                let store = Self {
                    path: Some(path),
                    stored: Stored::new(now),
                    _lock: Some(lock),
                };
                store.save()?;
                store
            }
        };
        Ok(opened)
    }

    /// Make sure a store exists at `path`, keeping the one there: a store missing or unreadable is started at
    /// `created_at`. A store another holder has open is left alone, since that holder is writing it and has it whole
    /// in memory. Never drops a seen id or an applied state, so a re-pair keeps both replay defences.
    pub fn ensure(path: &Path, created_at: DateTime<Utc>) -> anyhow::Result<()> {
        let Some(_lock) = try_lock(path)? else {
            return Ok(());
        };
        if read_stored(path).is_none() {
            write_whole(path, &Stored::new(created_at))?;
        }
        Ok(())
    }

    /// A store held only in memory, created at `now`: for tests and for a receiver with nowhere to write.
    pub fn in_memory(now: DateTime<Utc>) -> Self {
        Self {
            path: None,
            stored: Stored::new(now),
            _lock: None,
        }
    }

    /// When this store was started.
    pub fn created_at(&self) -> DateTime<Utc> {
        self.stored.created_at
    }

    /// Whether `id` was accepted within the window at `now`, without claiming it.
    pub fn is_seen(&self, id: &str, now: DateTime<Utc>) -> bool {
        self.stored
            .ids
            .get(id)
            .is_some_and(|issued| *issued >= now - MAX_AGE - MAX_AHEAD)
    }

    /// Record `id`, issued at `issued_at`, as accepted: before anything acts on it. Written to the file before this
    /// returns, so a crash after it keeps the claim.
    pub fn claim(
        &mut self,
        id: &str,
        issued_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Result<(), NotClaimed>> {
        if issued_at < self.stored.created_at {
            return Ok(Err(NotClaimed::BeforeTheStore));
        }
        if self.is_seen(id, now) {
            return Ok(Err(NotClaimed::Seen));
        }
        self.prune(now);
        self.stored.ids.insert(id.to_string(), issued_at);
        self.save()?;
        Ok(Ok(()))
    }

    /// Release a claim whose act failed with an error, so a later copy is acted on.
    pub fn release(&mut self, id: &str) -> anyhow::Result<()> {
        if self.stored.ids.remove(id).is_some() {
            self.save()?;
        }
        Ok(())
    }

    /// The `issuedAt` of the last `base_type` applied.
    pub fn last_applied(&self, base_type: &str) -> Option<DateTime<Utc>> {
        self.stored.applied.get(base_type).copied()
    }

    /// Record that a `base_type` issued at `issued_at` was applied.
    pub fn mark_applied(
        &mut self,
        base_type: &str,
        issued_at: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        self.stored.applied.insert(base_type.to_string(), issued_at);
        self.save()
    }

    /// Drop ids past the window: their documents are refused as stale on their own.
    pub fn prune(&mut self, now: DateTime<Utc>) {
        let horizon = now - MAX_AGE - MAX_AHEAD;
        self.stored.ids.retain(|_, issued| *issued >= horizon);
    }

    fn save(&self) -> anyhow::Result<()> {
        match &self.path {
            Some(path) => write_whole(path, &self.stored),
            None => Ok(()),
        }
    }
}

impl Stored {
    fn new(now: DateTime<Utc>) -> Self {
        Self {
            version: STORE_VERSION,
            created_at: now,
            ids: BTreeMap::new(),
            applied: BTreeMap::new(),
        }
    }
}
