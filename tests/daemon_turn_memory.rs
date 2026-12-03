//! The memory tools of a daemon turn: served by the daemon over a unix socket, reached through `memory-bridge`,
//! which opens no connection of its own (no VTA, no mediator).
#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;

use vta_agent_memory::lazy::LazyStore;
use vta_agent_memory::turn_memory;

const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#;
const INITIALIZED: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
const LIST: &str = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_bridge_reaches_the_daemons_memory_tools_and_opens_no_session_of_its_own() {
    let dir = tempfile::tempdir().unwrap();
    // No config file exists: the bridge has nothing to connect with, so what it serves comes from the daemon side.
    let config = dir.path().join("config.json");
    let listener = turn_memory::bind(&config).unwrap();
    let server = tokio::spawn(turn_memory::serve_socket(
        listener,
        Arc::new(LazyStore::new(&config)),
    ));

    let (config2,) = (config.clone(),);
    let names = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(env!("CARGO_BIN_EXE_vta-agent-memory"))
            .arg("memory-bridge")
            .arg("--config")
            .arg(&config2)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        {
            let stdin = child.stdin.as_mut().unwrap();
            for r in [INITIALIZE, INITIALIZED, LIST] {
                writeln!(stdin, "{r}").unwrap();
            }
            stdin.flush().unwrap();
        }
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut names: Vec<String> = Vec::new();
        let mut line = String::new();
        while out.read_line(&mut line).unwrap() > 0 {
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            if v["id"] == 2 {
                names = v["result"]["tools"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|t| t["name"].as_str().unwrap().to_string())
                    .collect();
                break;
            }
            line.clear();
        }
        drop(child.stdin.take());
        let _ = child.wait();
        names
    })
    .await
    .unwrap();
    server.abort();

    for t in ["memory_recall", "memory_save", "memory_get", "memory_list"] {
        assert!(names.iter().any(|n| n == t), "missing {t}: {names:?}");
    }
}

#[test]
fn the_bridge_says_so_when_no_daemon_is_listening() {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_vta-agent-memory"))
        .arg("memory-bridge")
        .arg("--config")
        .arg(dir.path().join("config.json"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("is `vta-agent-memory daemon` running?"));
}
