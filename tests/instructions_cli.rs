//! `vta-agent-memory instructions` prints the text the MCP server gives its host, for a host that ignores server
//! instructions. It connects to nothing: the configuration it is pointed at does not exist.

use std::process::Command;

use vta_agent_memory::server::{Delivery, instructions_text};

fn run(args: &[&str]) -> String {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_vta-agent-memory"))
        .arg("--config")
        .arg(dir.path().join("none.json"))
        .arg("instructions")
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn it_prints_the_servers_own_text_for_each_delivery() {
    assert_eq!(run(&[]), format!("{}\n", instructions_text(None)));
    assert_eq!(
        run(&["--inbox"]),
        format!("{}\n", instructions_text(Some(Delivery::Inbox)))
    );
    assert_eq!(
        run(&["--channel"]),
        format!("{}\n", instructions_text(Some(Delivery::Channel)))
    );
}

#[test]
fn the_text_names_the_memory_tools_and_a_polling_host_is_told_to_call_inbox() {
    let plain = run(&[]);
    assert!(plain.contains("memory_recall") && plain.contains("memory_save"));
    assert!(!plain.contains("`inbox`"));
    assert!(run(&["--inbox"]).contains("`inbox`"));
}

#[test]
fn the_two_deliveries_are_exclusive() {
    let out = Command::new(env!("CARGO_BIN_EXE_vta-agent-memory"))
        .args(["instructions", "--inbox", "--channel"])
        .output()
        .unwrap();
    assert!(!out.status.success());
}
