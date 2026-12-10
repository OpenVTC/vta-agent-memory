//! Which `serve` holds this agent's chat.
//!
//! Installed at user scope, Claude Code starts one `serve` per session, so several run as the same agent. Only one may
//! own the agent's mediator socket and its inbox files (two sessions for one DID fight over the socket, and the seen-id
//! store has one writer: [`crate::connect::seen`]). The first `serve` takes an exclusive lock on a sidecar file
//! (`connect-serve.lock`, beside the configuration) and writes its pid and start time into it. A later `serve` finds
//! the lock held, reads who holds it, and goes to **standby**: it still serves the memory tools (a `serve` that exits
//! before speaking MCP leaves a session with no tools at all), but starts no chat, and says so in plain words.
//!
//! The lock is an `flock` (`File::try_lock`), which the operating system drops when the holder dies, by any means. So
//! a lock left by a dead process is never in the way: the next `serve` takes it and writes its own pid over the old
//! one. The file's text alone never decides anything; it only says who, for the message and for `status`.
//!
//! A standby `serve` does not stay out for good: [`wait_for_chat`] asks again every [`STANDBY_RETRY`], so when the
//! holder's session ends this one takes the chat over without anyone restarting it.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// The lock file, beside the configuration.
pub fn path_beside(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-serve.lock")
}

/// Who holds the lock, as the holder wrote it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Holder {
    pub pid: u32,
    pub started_at: DateTime<Utc>,
}

impl Holder {
    /// The plain refusal a second `serve` gives.
    pub fn message(&self) -> String {
        format!(
            "another serve already holds this agent's chat (started {}, pid {}); this one will not run chat. Memory \
             tools still work here. To avoid this, install the plugin at project scope in one folder (see the README).",
            self.started_at.format("%Y-%m-%d %H:%M:%S UTC"),
            self.pid
        )
    }
}

/// The held lock: dropping it (or the process ending) hands the agent's chat to the next `serve`.
#[derive(Debug)]
pub struct ChatLock {
    _file: File,
}

/// The outcome of asking for the agent's chat.
#[derive(Debug)]
pub enum Claim {
    /// This process holds it.
    Held(ChatLock),
    /// Another live process does. `None` when its note could not be read.
    Taken(Option<Holder>),
}

fn open(path: &Path) -> std::io::Result<File> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)
}

fn read_holder(file: &mut File) -> Option<Holder> {
    let mut raw = String::new();
    file.seek(SeekFrom::Start(0)).ok()?;
    file.read_to_string(&mut raw).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Ask for the agent's chat at `lock_path`, as process `pid` started at `now`. A busy lock is tried a few times over a
/// fraction of a second first, so a `status` probe or a `serve` that is just finishing does not count as a holder.
pub fn claim(lock_path: &Path, pid: u32, now: DateTime<Utc>) -> anyhow::Result<Claim> {
    let mut file = open(lock_path)?;
    for attempt in 0..4 {
        match file.try_lock() {
            Ok(()) => {
                let me = Holder {
                    pid,
                    started_at: now,
                };
                file.set_len(0)?;
                file.seek(SeekFrom::Start(0))?;
                file.write_all(serde_json::to_string(&me)?.as_bytes())?;
                file.flush()?;
                return Ok(Claim::Held(ChatLock { _file: file }));
            }
            Err(TryLockError::WouldBlock) if attempt < 3 => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(TryLockError::WouldBlock) => return Ok(Claim::Taken(read_holder(&mut file))),
            Err(TryLockError::Error(e)) => return Err(e.into()),
        }
    }
    unreachable!("the last attempt returns")
}

/// Who holds the agent's chat right now, from the file and one look at the lock; `None` when nobody does (no file, or
/// a holder that has died). Never takes the lock for good and never writes.
pub fn current(lock_path: &Path) -> Option<Holder> {
    let mut file = File::open(lock_path).ok()?;
    match file.try_lock_shared() {
        // Nobody holds it: whatever the file says is a dead holder's note.
        Ok(()) => None,
        Err(TryLockError::WouldBlock) => read_holder(&mut file),
        Err(TryLockError::Error(_)) => None,
    }
}

/// How often a standby `serve` asks for the agent's chat again.
pub const STANDBY_RETRY: Duration = Duration::from_secs(10);

/// Ask for the agent's chat every `every` until it is free, then hold it. Returns `None` when `stop` is set first or
/// the lock file cannot be used at all (a standby that cannot ask stays standby). The wait never takes the lock for
/// a holder that is alive: only a free lock (its holder ended, by any means) is taken.
pub async fn wait_for_chat(
    lock_path: PathBuf,
    pid: u32,
    every: Duration,
    stop: &std::sync::atomic::AtomicBool,
) -> Option<ChatLock> {
    loop {
        tokio::time::sleep(every).await;
        if stop.load(std::sync::atomic::Ordering::SeqCst) {
            return None;
        }
        let path = lock_path.clone();
        match tokio::task::spawn_blocking(move || claim(&path, pid, Utc::now())).await {
            Ok(Ok(Claim::Held(lock))) => return Some(lock),
            Ok(Ok(Claim::Taken(_))) => {}
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "this standby serve cannot ask for the agent's chat; it stays standby");
                return None;
            }
            Err(_) => return None,
        }
    }
}
