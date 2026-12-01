//! The HCP events file: what the HCP identity's one owner saw, for every other process to read (working assumption
//! A4).
//!
//! **Its own file.** HCP events go to `hcp-events.jsonl` beside the configuration, never to the inbox
//! (`connect-inbox.jsonl`), whose only accepted issuer is the owner's `chatDid`. Same conventions as the inbox: one
//! JSON line per event, `seq` counting from one, created owner-only, appended under the file's exclusive lock, never
//! truncated. Unlike the inbox it tolerates a line it cannot read: skipped and logged, never fatal.
//! `hcp-events.cursor` (`{ seq }`) is the last line a reader handed on, moved only by readers (`hcp follow`).
//!
//! **A line:** `{ seq, at, kind, detail? }`. `detail` names grants, threads and notices by id. It never carries an
//! access token (tokens stay in memory, decision B4) and never the person's context: what a query answered is printed
//! by the process that asked, not kept.
//!
//! **The notice log.** [`FileNoticeLog`] is L1's [`NoticeLog`] over this file: a processed revocation notice is its
//! `revoked` line, so a notice the mediator re-delivers after a restart is acknowledged and not handled again. The
//! file is append-only, so pruning is logical: a notice processed more than 25 h ago ([`NOTICE_RETENTION`], L1's) no
//! longer counts as seen, and its line stays as history.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::hcp::notice::{NoticeLog, NoticeLogError, ProcessedNotice};

#[cfg(doc)]
use crate::hcp::notice::NOTICE_RETENTION;

/// The kinds of line, as written.
pub mod kinds {
    /// The owner connected as the HCP identity (`detail`: `vid`, `vta`, `mediator`).
    pub const CONNECTED: &str = "connected";
    /// A grant request was opened and its link shown (`threadId`, `matchNumber`, `link`).
    pub const LINK_SHOWN: &str = "link-shown";
    /// The VTA held the request while the person decides (`threadId`, `attempt`, `retryAfter`).
    pub const HELD: &str = "held";
    /// The person approved (`threadId`, `grantId`, `expiresAt`, `tokenExpiresAt`).
    pub const GRANTED: &str = "granted";
    /// The VTA refused the request, or the hold limit passed (`threadId`, `code`, `message`).
    pub const REFUSED: &str = "refused";
    /// A revocation notice was processed (`noticeId`, `grantId`, `revokedAt`, `processedAt`). Also the notice log.
    pub const REVOKED: &str = "revoked";
    /// The advisory consent notice arrived (`taskType`, `payloadDigest`).
    pub const CONSENT_GRANTED: &str = "consent-granted";
    /// A query was answered (`grantId`, `outcome`, `entries`): the count only, never the text.
    pub const ASKED: &str = "asked";
    /// The socket was lost and rebuilt (`attempt`).
    pub const RECONNECTED: &str = "reconnected";
    /// The socket could not be rebuilt (`why`).
    pub const OFFLINE: &str = "offline";
    /// The agent gave its grant up (hcp/grants/relinquish, HCP V1) (`grantId`, `outcome`: `relinquished`, or
    /// `already-ended` when the VTA had ended it first).
    pub const RELINQUISHED: &str = "relinquished";
    /// The owner stopped (`why`).
    pub const STOPPED: &str = "stopped";
}

/// One line of the events file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HcpEvent {
    pub seq: u64,
    pub at: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub detail: Value,
}

/// The events file and its cursor, beside the configuration.
#[derive(Debug, Clone)]
pub struct HcpPaths {
    pub events: PathBuf,
    pub cursor: PathBuf,
    /// What `serve` has seen of "Answers on" ([`super::answers`]).
    pub answers: PathBuf,
}

impl HcpPaths {
    pub fn beside(config_path: &Path) -> Self {
        Self {
            events: config_path.with_file_name("hcp-events.jsonl"),
            cursor: config_path.with_file_name("hcp-events.cursor"),
            answers: super::answers::path_beside(config_path),
        }
    }
}

fn stamp(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// The lines of `raw` that parse, in order. A line that does not (cut short by a crash, written by hand) is skipped
/// and logged, so one bad line never breaks the file for good.
fn parse_lines(raw: &str, path: &Path) -> Vec<HcpEvent> {
    raw.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .filter_map(|(i, l)| match serde_json::from_str(l) {
            Ok(e) => Some(e),
            Err(e) => {
                tracing::warn!(line = i + 1, error = %e, path = %path.display(),
                    "HCP: an events line is not readable; skipped");
                None
            }
        })
        .collect()
}

/// Append one line of `kind` at `now`, under the file's exclusive lock (as [`crate::connect::inbox::append_locked`]
/// does for the inbox). `seq` follows the last line that parses; a last line cut short is ended first so the new one
/// starts on its own line. The file is created owner-only, and put back to owner-only if found otherwise. Answers the
/// line kept.
pub fn append(
    paths: &HcpPaths,
    kind: &str,
    detail: Value,
    now: DateTime<Utc>,
) -> anyhow::Result<HcpEvent> {
    use std::io::{Read, Seek, Write};
    let path = &paths.events;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true).append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata()?.permissions().mode() & 0o777;
        if mode != 0o600 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }
    file.lock()?;
    let mut raw = String::new();
    file.seek(std::io::SeekFrom::Start(0))?;
    file.read_to_string(&mut raw)?;
    let seq = parse_lines(&raw, path).last().map_or(0, |e| e.seq) + 1;
    let event = HcpEvent {
        seq,
        at: stamp(now),
        kind: kind.to_string(),
        detail,
    };
    let mut line = String::new();
    if !raw.is_empty() && !raw.ends_with('\n') {
        line.push('\n');
    }
    line.push_str(&serde_json::to_string(&event)?);
    line.push('\n');
    file.write_all(line.as_bytes())?;
    file.sync_data()?;
    Ok(event)
}

/// Every line that parses, in order (see [`append`]). A missing file is no events.
pub fn read_events(path: &Path) -> anyhow::Result<Vec<HcpEvent>> {
    match std::fs::read_to_string(path) {
        Ok(raw) => Ok(parse_lines(&raw, path)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// The last line handed on, 0 before any.
pub fn read_cursor(paths: &HcpPaths) -> u64 {
    std::fs::read_to_string(&paths.cursor)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.get("seq").and_then(Value::as_u64))
        .unwrap_or(0)
}

/// Move the cursor to `seq`, never backwards.
pub fn advance_cursor(paths: &HcpPaths, seq: u64) -> anyhow::Result<()> {
    if seq <= read_cursor(paths) {
        return Ok(());
    }
    crate::config::write_owner_only(&paths.cursor, &json!({ "seq": seq }).to_string())
}

/// The lines after the cursor.
pub fn pending(paths: &HcpPaths) -> anyhow::Result<Vec<HcpEvent>> {
    let after = read_cursor(paths);
    Ok(read_events(&paths.events)?
        .into_iter()
        .filter(|e| e.seq > after)
        .collect())
}

/// L1's notice log over the events file: a processed notice is its `revoked` line.
#[derive(Debug)]
pub struct FileNoticeLog {
    paths: HcpPaths,
    /// Notices processed before this no longer count (the last [`NoticeLog::prune`]).
    floor: Mutex<Option<DateTime<Utc>>>,
}

impl FileNoticeLog {
    pub fn new(paths: HcpPaths) -> Self {
        Self {
            paths,
            floor: Mutex::new(None),
        }
    }

    fn floor(&self) -> Option<DateTime<Utc>> {
        *self.floor.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn remembered(&self) -> Result<Vec<ProcessedNotice>, NoticeLogError> {
        let floor = self.floor();
        let events = read_events(&self.paths.events).map_err(|e| NoticeLogError(e.to_string()))?;
        Ok(events
            .into_iter()
            .filter(|e| e.kind == kinds::REVOKED)
            .filter_map(|e| {
                let d = &e.detail;
                let processed_at = DateTime::parse_from_rfc3339(d["processedAt"].as_str()?)
                    .ok()?
                    .with_timezone(&Utc);
                Some(ProcessedNotice {
                    notice_id: d["noticeId"].as_str()?.to_string(),
                    grant_id: d["grantId"].as_str()?.to_string(),
                    revoked_at: d["revokedAt"].as_str()?.to_string(),
                    processed_at,
                })
            })
            .filter(|n| floor.is_none_or(|f| n.processed_at >= f))
            .collect())
    }
}

impl NoticeLog for FileNoticeLog {
    fn seen(&self, notice_id: &str) -> Result<bool, NoticeLogError> {
        Ok(self.remembered()?.iter().any(|n| n.notice_id == notice_id))
    }

    fn record(&self, notice: &ProcessedNotice) -> Result<(), NoticeLogError> {
        if self.seen(&notice.notice_id)? {
            return Ok(());
        }
        append(
            &self.paths,
            kinds::REVOKED,
            json!({
                "noticeId": notice.notice_id,
                "grantId": notice.grant_id,
                "revokedAt": notice.revoked_at,
                "processedAt": stamp(notice.processed_at),
            }),
            notice.processed_at,
        )
        .map(|_| ())
        .map_err(|e| NoticeLogError(e.to_string()))
    }

    fn prune(&self, before: DateTime<Utc>) -> Result<(), NoticeLogError> {
        let mut floor = self.floor.lock().unwrap_or_else(|p| p.into_inner());
        if floor.is_none_or(|f| before > f) {
            *floor = Some(before);
        }
        Ok(())
    }

    fn processed(&self) -> Result<Vec<ProcessedNotice>, NoticeLogError> {
        self.remembered()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(h: i64) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-11-30T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
            + chrono::Duration::hours(h)
    }

    fn notice(id: &str, h: i64) -> ProcessedNotice {
        ProcessedNotice {
            notice_id: id.into(),
            grant_id: format!("urn:uuid:grant-{id}"),
            revoked_at: "2026-11-30T11:59:00Z".into(),
            processed_at: at(h),
        }
    }

    #[test]
    fn lines_count_from_one_are_owner_only_and_the_cursor_only_moves_forward() {
        let dir = tempfile::tempdir().unwrap();
        let paths = HcpPaths::beside(&dir.path().join("config.json"));
        let a = append(
            &paths,
            kinds::CONNECTED,
            json!({"vid": "did:key:z6Mk"}),
            at(0),
        )
        .unwrap();
        let b = append(&paths, kinds::STOPPED, Value::Null, at(0)).unwrap();
        assert_eq!((a.seq, b.seq), (1, 2));
        let raw = std::fs::read_to_string(&paths.events).unwrap();
        assert!(!raw.lines().nth(1).unwrap().contains("detail"), "{raw}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&paths.events)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(pending(&paths).unwrap().len(), 2);
        advance_cursor(&paths, 2).unwrap();
        advance_cursor(&paths, 1).unwrap();
        assert_eq!(read_cursor(&paths), 2);
        assert!(pending(&paths).unwrap().is_empty());
    }

    #[test]
    fn the_file_notice_log_survives_a_restart_and_forgets_after_its_floor() {
        let dir = tempfile::tempdir().unwrap();
        let paths = HcpPaths::beside(&dir.path().join("config.json"));
        let log = FileNoticeLog::new(paths.clone());
        log.record(&notice("n1", 0)).unwrap();
        log.record(&notice("n1", 0)).unwrap();
        log.record(&notice("n2", 10)).unwrap();
        // A new process reads the same file.
        let again = FileNoticeLog::new(paths.clone());
        assert!(again.seen("n1").unwrap());
        assert!(!again.seen("n3").unwrap());
        assert_eq!(
            again.processed().unwrap(),
            vec![notice("n1", 0), notice("n2", 10)]
        );
        assert_eq!(
            read_events(&paths.events).unwrap().len(),
            2,
            "recorded once"
        );
        again.prune(at(1)).unwrap();
        again.prune(at(-5)).unwrap();
        assert!(
            !again.seen("n1").unwrap(),
            "past the floor, it no longer counts"
        );
        assert!(again.seen("n2").unwrap());
        assert_eq!(read_events(&paths.events).unwrap().len(), 2, "history kept");
    }

    #[test]
    fn a_bad_line_is_skipped_and_never_breaks_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let paths = HcpPaths::beside(&dir.path().join("config.json"));
        append(&paths, kinds::CONNECTED, Value::Null, at(0)).unwrap();
        // A line written by hand, then one cut short by a crash (no newline).
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&paths.events)
            .unwrap();
        f.write_all(b"not json\n{\"seq\":2,\"at\":\"x\",\"ki")
            .unwrap();
        drop(f);
        let next = append(&paths, kinds::STOPPED, Value::Null, at(0)).unwrap();
        assert_eq!(next.seq, 2, "seq follows the last line that parses");
        let all = read_events(&paths.events).unwrap();
        assert_eq!(
            all.iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![1, 2],
            "both good lines read; the bad ones skipped"
        );
        assert_eq!(pending(&paths).unwrap().len(), 2);
        let raw = std::fs::read_to_string(&paths.events).unwrap();
        assert!(raw.ends_with("\n"));
        assert!(raw.lines().last().unwrap().starts_with('{'));
    }

    #[test]
    fn two_appenders_at_once_never_share_a_seq() {
        let dir = tempfile::tempdir().unwrap();
        let paths = HcpPaths::beside(&dir.path().join("config.json"));
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let paths = paths.clone();
                std::thread::spawn(move || {
                    for _ in 0..25 {
                        append(&paths, kinds::ASKED, Value::Null, at(0)).unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let seqs: Vec<u64> = read_events(&paths.events)
            .unwrap()
            .iter()
            .map(|e| e.seq)
            .collect();
        assert_eq!(seqs, (1..=50).collect::<Vec<u64>>());
    }

    #[cfg(unix)]
    #[test]
    fn an_events_file_found_readable_by_others_is_made_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let paths = HcpPaths::beside(&dir.path().join("config.json"));
        std::fs::write(&paths.events, "").unwrap();
        std::fs::set_permissions(&paths.events, std::fs::Permissions::from_mode(0o644)).unwrap();
        append(&paths, kinds::CONNECTED, Value::Null, at(0)).unwrap();
        let mode = std::fs::metadata(&paths.events)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
