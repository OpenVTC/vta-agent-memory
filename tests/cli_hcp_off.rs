//! With the `hcp` feature off (the default), the binary has no `hcp` command: nothing of the HCP client is built.

#![cfg(not(feature = "hcp"))]

#[test]
fn the_default_build_has_no_hcp_command() {
    let dir = tempfile::tempdir().unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_vta-agent-memory"))
        .args(["hcp", "status"])
        .env("VTA_AGENT_MEMORY_CONFIG", dir.path().join("config.json"))
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("unrecognized subcommand"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
