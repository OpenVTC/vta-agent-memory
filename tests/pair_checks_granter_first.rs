//! `pair --granter-did` and `--vta-did` are asserts, checked **before** anything is minted: a value that is not a DID
//! stops the run with nothing made, ahead of the mediator sign-in. A notice file stands in for the terminal a test
//! does not have.

use std::process::{Command, Stdio};

/// Run `pair` with one bad assert, in an empty home. Returns stdout, stderr and what was written.
fn pair_with(flag: &str, value: &str) -> (String, String, Vec<std::path::PathBuf>) {
    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("cfg").join("config.json");
    let notice = home.path().join("notice.json");
    let out = Command::new(env!("CARGO_BIN_EXE_vta-agent-memory"))
        .args([
            "--config",
            config.to_str().unwrap(),
            "pair",
            "--d63",
            "--notice-file",
            notice.to_str().unwrap(),
            flag,
            value,
        ])
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .env_remove("VTA_AGENT_MEMORY_CONFIG")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(!out.status.success());
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        walk(home.path()),
    )
}

#[test]
fn an_assert_that_is_not_a_did_stops_pair_before_the_mediator_and_before_anything_is_minted() {
    for flag in ["--granter-did", "--vta-did"] {
        let (stdout, stderr, made) = pair_with(flag, "granter");
        assert!(stderr.contains("is not a DID"), "{flag}: {stderr}");
        assert!(!stdout.contains("link.trustoverip.org"), "{stdout}");
        assert!(made.is_empty(), "files were written: {made:?}");
    }
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(walk(&path));
        } else {
            out.push(path);
        }
    }
    out
}
