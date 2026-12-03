//! Where this crate's logs go: stderr as `RUST_LOG` says (unchanged), and a log file beside the config.
//!
//! The file exists so that who connected as the agent, and what the mediator said about it, can be read after the
//! fact without debug tricks: `serve` is started by Claude Code and the `SessionStart` hook's stderr is not shown, so
//! a contention between them was invisible. It holds connection lifecycle lines (connect, refused, replaced, backoff,
//! the chat lock's holder) at INFO for this crate and WARN for the SDK, never message content, and each line carries
//! the process id, so two processes for one agent are told apart.
//!
//! The file is `vta-agent-memory.log` beside the config, appended to by every process for that config. Its mode is
//! 0600, or when the config directory itself gives its group access, `0660` less the process umask, so another account
//! in that group (a shared machine) can read it; never anything for others. One
//! older generation is kept: past [`MAX_LOG_BYTES`] at open it is renamed to `vta-agent-memory.log.1`.
//! `VTA_AGENT_MEMORY_LOG=off` turns it off. Nothing here can fail a command: a log that cannot be opened is skipped.

use std::path::{Path, PathBuf};

/// Past this size at open the log is rotated to `.1`.
pub const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;

/// The filter the log file uses: this crate's lifecycle lines and the SDK's warnings.
pub const FILE_FILTER: &str = "warn,vta_agent_memory=info";

/// The log file beside the config.
pub fn path_beside(config_path: &Path) -> PathBuf {
    config_path.with_file_name("vta-agent-memory.log")
}

/// The mode of the log: `0600`, unless the directory it is in gives its group read and search access
/// (`g+rx`), when it is `0660` less the process umask (so a umask of 077 still gives `0600`, and 002 gives `0660`).
/// Never any bit for others.
#[cfg(unix)]
pub fn file_mode(dir: Option<&Path>) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    let group_in = dir
        .and_then(|d| std::fs::metadata(d).ok())
        .is_some_and(|m| m.permissions().mode() & 0o050 == 0o050);
    if group_in {
        0o660 & !current_umask()
    } else {
        0o600
    }
}

#[cfg(not(unix))]
pub fn file_mode(_dir: Option<&Path>) -> u32 {
    0o600
}

/// This process's umask, from `/proc/self/status`; `077` (the most private) where it cannot be read.
fn current_umask() -> u32 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("Umask:"))
                .and_then(|v| u32::from_str_radix(v.trim(), 8).ok())
        })
        .unwrap_or(0o077)
}

/// Open the log file for appending, with [`file_mode`], after rotating one that has grown past `max_bytes`. `None` when it is
/// turned off, or its directory does not exist (nothing is created for a config that is not there), or it cannot be
/// opened.
pub fn open_log(path: &Path, max_bytes: u64) -> Option<std::fs::File> {
    if std::env::var("VTA_AGENT_MEMORY_LOG").is_ok_and(|v| v.eq_ignore_ascii_case("off")) {
        return None;
    }
    if !path.parent().is_some_and(Path::is_dir) {
        return None;
    }
    if std::fs::metadata(path).is_ok_and(|m| m.len() > max_bytes) {
        let mut old = path.as_os_str().to_owned();
        old.push(".1");
        let _ = std::fs::rename(path, PathBuf::from(old));
    }
    let want = file_mode(path.parent());
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(want);
    }
    let file = options.open(path).ok()?;
    // A file created by an older build, or by hand, is brought to the same mode: it names DIDs and the lock holder.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(want));
    }
    Some(file)
}

/// The timestamp each line starts with, and the process id after it, so two processes for one agent are told apart.
pub struct TimeAndPid;

impl tracing_subscriber::fmt::time::FormatTime for TimeAndPid {
    fn format_time(&self, w: &mut tracing_subscriber::fmt::format::Writer<'_>) -> std::fmt::Result {
        write!(
            w,
            "{} pid={}",
            chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ"),
            std::process::id()
        )
    }
}

/// Install the subscriber: stderr filtered by `RUST_LOG` (as before), and the log file beside `config_path` at
/// [`FILE_FILTER`] when it can be opened.
pub fn init(config_path: Option<&Path>) {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::{EnvFilter, Layer, fmt};

    let stderr = fmt::layer()
        .with_writer(std::io::stderr)
        .with_filter(EnvFilter::from_default_env());
    let file = config_path
        .and_then(|p| open_log(&path_beside(p), MAX_LOG_BYTES))
        .map(|f| {
            fmt::layer()
                .with_writer(std::sync::Mutex::new(f))
                .with_ansi(false)
                .with_timer(TimeAndPid)
                .with_filter(EnvFilter::new(FILE_FILTER))
        });
    let _ = tracing_subscriber::registry()
        .with(stderr)
        .with(file)
        .try_init();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory only its owner can enter, whatever the umask the temporary one was made under.
    #[cfg(unix)]
    fn private_dir(dir: &Path) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn the_log_is_owner_only_and_appended_to() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        private_dir(dir.path());
        let path = path_beside(&dir.path().join("config.json"));
        assert_eq!(path.file_name().unwrap(), "vta-agent-memory.log");
        use std::io::Write;
        writeln!(open_log(&path, MAX_LOG_BYTES).unwrap(), "one").unwrap();
        writeln!(open_log(&path, MAX_LOG_BYTES).unwrap(), "two").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "one\ntwo\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{mode:o}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_that_gives_its_group_access_gives_the_log_the_group_too() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let set = |mode| {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
        };
        set(0o700);
        assert_eq!(file_mode(Some(dir.path())), 0o600, "private directory");
        set(0o770);
        let umask = current_umask();
        assert_eq!(file_mode(Some(dir.path())), 0o660 & !umask);
        assert_eq!(file_mode(Some(dir.path())) & 0o007, 0, "never for others");
        // A missing directory is private.
        assert_eq!(file_mode(Some(&dir.path().join("absent"))), 0o600);
        // The file is created with it.
        let path = dir.path().join("vta-agent-memory.log");
        open_log(&path, MAX_LOG_BYTES).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660 & !umask, "{mode:o}");
        // A private log in a shared directory is opened up to it, and a world-readable one is closed.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        open_log(&path, MAX_LOG_BYTES).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660 & !umask, "{mode:o}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        open_log(&path, MAX_LOG_BYTES).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode & 0o007, 0, "{mode:o}");
    }

    #[cfg(unix)]
    #[test]
    fn a_looser_log_is_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        private_dir(dir.path());
        let path = dir.path().join("vta-agent-memory.log");
        std::fs::write(&path, "").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        open_log(&path, MAX_LOG_BYTES).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{mode:o}");
    }

    #[test]
    fn a_large_log_is_rotated_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vta-agent-memory.log");
        std::fs::write(&path, "0123456789").unwrap();
        use std::io::Write;
        writeln!(open_log(&path, 5).unwrap(), "new").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new\n");
        assert_eq!(
            std::fs::read_to_string(dir.path().join("vta-agent-memory.log.1")).unwrap(),
            "0123456789"
        );
    }

    #[test]
    fn nothing_is_created_for_a_config_directory_that_is_not_there() {
        let dir = tempfile::tempdir().unwrap();
        let path = path_beside(&dir.path().join("absent").join("config.json"));
        assert!(open_log(&path, MAX_LOG_BYTES).is_none());
        assert!(!dir.path().join("absent").exists());
    }
}
