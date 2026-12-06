//! The memory tools for a daemon turn (`daemon --provider claude`), with no second owner of the agent's mediator
//! session.
//!
//! The mediator permits one socket per agent DID, and the daemon holds it. A turn that started the plugin's own
//! `serve` (or its `SessionStart` hook) would open a second one and take the first over, so no reply would go out.
//! Instead the daemon serves the memory tools itself, on a unix socket only its owner can open, over the same
//! [`LazyStore`] it already holds ([`serve_socket`]). The turn's Claude Code is given a strict MCP configuration
//! ([`mcp_config`]) naming one server, `memory-bridge` ([`bridge`]), which copies bytes between its stdio and that
//! socket and opens no connection to the VTA or the mediator. `--strict-mcp-config` keeps the plugin's own server
//! out, and [`TURN_ROLE`] in the turn's environment keeps the plugin's `SessionStart` recall from connecting.
//!
//! The server is the same [`MemoryMcp`](crate::server::MemoryMcp) the plugin's own `serve` runs, so it offers the
//! same tools, `reply` and `inbox` included. A client that connects and leaves before `initialize` (Codex probes
//! each stdio server once and drops it) is normal and logged at debug.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};

use crate::lazy::LazyStore;

/// The memory server's name in the turn's MCP configuration: the plugin's own, so the tools keep their
/// `mcp__vta-memory__*` names.
pub const SERVER: &str = "vta-memory";
/// The environment value (under [`crate::room_server::ROLE_ENV`]) that tells the plugin's hooks they run in a daemon
/// turn: `recall` prints nothing, as the daemon's own session already holds the connection.
pub const TURN_ROLE: &str = "daemon-turn";

/// Whether this process runs inside a daemon turn.
pub fn is_turn_role() -> bool {
    std::env::var(crate::room_server::ROLE_ENV).is_ok_and(|v| v == TURN_ROLE)
}

/// The turn's own folder, beside the configuration: its MCP configuration and the memory socket.
pub fn dir(config_path: &Path) -> PathBuf {
    config_path.with_file_name("daemon-turn")
}

/// Where the daemon serves the memory tools.
pub fn socket_path(config_path: &Path) -> PathBuf {
    dir(config_path).join("memory.sock")
}

/// The turn's MCP configuration: the bridge alone, run by `exe` against `config_path`'s daemon.
pub fn mcp_config(exe: &str, config_path: &Path) -> Value {
    json!({
        "mcpServers": {
            SERVER: {
                "command": exe,
                "args": ["memory-bridge", "--config", config_path.display().to_string()],
                "env": { crate::room_server::ROLE_ENV: TURN_ROLE },
            }
        }
    })
}

/// What a provider adapter needs to give a turn the memory tools: the written MCP configuration for a CLI that reads
/// a file, and the bridge's own command for one that takes its servers in line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnMemory {
    /// The program that runs the bridge (this binary).
    pub exe: PathBuf,
    /// The agent's configuration file the bridge is run against.
    pub config_path: PathBuf,
    /// The MCP configuration written by [`write_mcp_config`].
    pub mcp_json: PathBuf,
}

impl TurnMemory {
    /// The turn's folder written for `exe` against `config_path`.
    pub fn write(exe: &Path, config_path: &Path) -> anyhow::Result<Self> {
        Ok(Self {
            exe: exe.to_path_buf(),
            config_path: config_path.to_path_buf(),
            mcp_json: write_mcp_config(exe, config_path)?,
        })
    }

    /// The memory server as `-c key=value` overrides (TOML values), the same server [`mcp_config`] names: the bridge
    /// alone, in the turn role, its tools approved ahead (a headless turn has no one to approve a call).
    pub fn inline_overrides(&self) -> Vec<String> {
        // A JSON string is a valid TOML basic string.
        let q = |s: &str| serde_json::to_string(s).expect("a string serializes");
        let key = format!("mcp_servers.{SERVER}");
        let args = [
            "memory-bridge".to_string(),
            "--config".to_string(),
            self.config_path.display().to_string(),
        ];
        let args = args.iter().map(|a| q(a)).collect::<Vec<_>>().join(",");
        let mut out = Vec::new();
        for (field, value) in [
            ("command", q(&self.exe.display().to_string())),
            ("args", format!("[{args}]")),
            (
                "env",
                format!("{{{}={}}}", crate::room_server::ROLE_ENV, q(TURN_ROLE)),
            ),
            ("default_tools_approval_mode", q("approve")),
        ] {
            out.push("-c".to_string());
            out.push(format!("{key}.{field}={value}"));
        }
        out
    }
}

/// Write the turn's MCP configuration (owner only) and return its path.
pub fn write_mcp_config(exe: &Path, config_path: &Path) -> anyhow::Result<PathBuf> {
    let d = dir(config_path);
    std::fs::create_dir_all(&d)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))?;
    }
    let path = d.join("mcp.json");
    crate::config::write_owner_only(
        &path,
        &serde_json::to_string_pretty(&mcp_config(&exe.display().to_string(), config_path))?,
    )?;
    Ok(path)
}

/// Bind the memory socket (a stale one from an earlier run is replaced), readable by its owner alone.
#[cfg(unix)]
pub fn bind(config_path: &Path) -> anyhow::Result<tokio::net::UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    let d = dir(config_path);
    std::fs::create_dir_all(&d)?;
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))?;
    let path = socket_path(config_path);
    let _ = std::fs::remove_file(&path);
    let listener = tokio::net::UnixListener::bind(&path).map_err(|e| {
        anyhow::anyhow!(
            "the memory socket {} could not be bound: {e}",
            path.display()
        )
    })?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Serve the memory tools on `listener`, each connection its own MCP session over the one `lazy` store, until the
/// task is aborted.
#[cfg(unix)]
pub async fn serve_socket(listener: tokio::net::UnixListener, lazy: Arc<LazyStore>) {
    use rmcp::ServiceExt;
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                // A lasting error (out of file descriptors) would otherwise spin a core: wait a moment first.
                tracing::warn!(error = %e, "the turn memory socket could not accept a connection");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let lazy = lazy.clone();
        tokio::spawn(async move {
            let (r, w) = stream.into_split();
            match crate::server::MemoryMcp::new(lazy).serve((r, w)).await {
                Ok(service) => {
                    let _ = service.waiting().await;
                }
                // A client that connects and closes before `initialize` (a discovery probe it then drops) is normal.
                Err(rmcp::service::ServerInitializeError::ConnectionClosed(why)) => {
                    tracing::debug!(%why, "a turn's memory connection closed before initialize");
                }
                Err(e) => tracing::warn!(error = %e, "a turn's memory session did not start"),
            }
        });
    }
}

/// `memory-bridge`: copy this process's stdin to the daemon's memory socket and the socket to stdout. It reads no
/// configuration and opens no other connection.
#[cfg(unix)]
pub async fn bridge(config_path: &Path) -> anyhow::Result<()> {
    let path = socket_path(config_path);
    let stream = tokio::net::UnixStream::connect(&path).await.map_err(|e| {
        anyhow::anyhow!(
            "the daemon's memory socket {} is not there ({e}): is `vta-agent-memory daemon` running?",
            path.display()
        )
    })?;
    let (mut r, mut w) = stream.into_split();
    let up = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut tokio::io::stdin(), &mut w).await;
        // Stdin closed: the host is done; closing the socket ends the session.
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut w).await;
    });
    let _ = tokio::io::copy(&mut r, &mut tokio::io::stdout()).await;
    up.abort();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_config_names_the_bridge_alone_and_never_serve() {
        let c = mcp_config("/bin/vam", Path::new("/c/config.json"));
        let servers = c["mcpServers"].as_object().unwrap();
        assert_eq!(servers.len(), 1);
        let s = &servers[SERVER];
        assert_eq!(s["command"], "/bin/vam");
        let args: Vec<&str> = s["args"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(args, ["memory-bridge", "--config", "/c/config.json"]);
        assert!(!args.contains(&"serve"));
        assert_eq!(s["env"][crate::room_server::ROLE_ENV], TURN_ROLE);
    }

    #[test]
    fn the_inline_overrides_name_the_same_bridge_as_the_config_file() {
        let m = TurnMemory {
            exe: "/bin/vam".into(),
            config_path: "/c/config.json".into(),
            mcp_json: "/c/daemon-turn/mcp.json".into(),
        };
        assert_eq!(
            m.inline_overrides(),
            [
                "-c",
                "mcp_servers.vta-memory.command=\"/bin/vam\"",
                "-c",
                "mcp_servers.vta-memory.args=[\"memory-bridge\",\"--config\",\"/c/config.json\"]",
                "-c",
                "mcp_servers.vta-memory.env={VTA_AGENT_MEMORY_ROLE=\"daemon-turn\"}",
                "-c",
                "mcp_servers.vta-memory.default_tools_approval_mode=\"approve\"",
            ]
        );
        // A path with a quote or a backslash is escaped, not broken.
        let odd = TurnMemory {
            exe: "/b\"in/v\\am".into(),
            ..m
        };
        assert!(odd.inline_overrides()[1].ends_with("=\"/b\\\"in/v\\\\am\""));
    }

    #[test]
    fn the_socket_and_config_live_in_the_turns_own_folder() {
        let p = Path::new("/c/config.json");
        assert_eq!(socket_path(p), Path::new("/c/daemon-turn/memory.sock"));
    }

    #[cfg(unix)]
    #[test]
    fn the_config_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let cfg = d.path().join("config.json");
        let p = write_mcp_config(Path::new("/bin/vam"), &cfg).unwrap();
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert!(v["mcpServers"][SERVER].is_object());
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o077,
            0
        );
    }

    #[derive(Clone, Default)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Captured {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
        type Writer = Captured;
        fn make_writer(&'a self) -> Captured {
            self.clone()
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_probe_that_closes_before_initialize_is_not_a_warning() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let log = Captured::default();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::DEBUG)
                .with_ansi(false)
                .with_writer(log.clone())
                .finish(),
        );
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("m.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let lazy = Arc::new(LazyStore::new("/nonexistent/config.toml"));
        let task = tokio::spawn(serve_socket(listener, lazy));

        // The probe: connect, send nothing, close.
        drop(tokio::net::UnixStream::connect(&sock).await.unwrap());

        // A later session still initializes.
        let mut c = tokio::net::UnixStream::connect(&sock).await.unwrap();
        let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#;
        c.write_all(format!("{init}\n").as_bytes()).await.unwrap();
        let mut line = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tokio::io::BufReader::new(&mut c).read_line(&mut line),
        )
        .await
        .expect("the later session answers")
        .unwrap();
        assert!(line.contains("\"result\""), "unexpected reply: {line}");

        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        task.abort();
        let out = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        assert!(!out.contains("WARN"), "a warning was logged: {out}");
    }
}
