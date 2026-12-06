//! `pair --granter-did` is checked beside the VTA's own checks, **before** anything is minted: a value that is not a
//! DID stops the run with nothing made, ahead of the mediator check that comes next. The control, a real DID, passes
//! that check and is stopped by the next one instead (this `did:key` VTA advertises no mediator), so the order is
//! shown, not only the refusal.

use std::io::Write;
use std::process::{Command, Stdio};

/// A `did:key` VTA: it resolves offline and advertises no mediator.
const KEY_VTA: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

/// Run `pair` against [`KEY_VTA`] with `granter`, in an empty home. Returns stdout, stderr and what was written.
fn pair_with(granter: &str) -> (String, String, Vec<std::path::PathBuf>) {
    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("cfg").join("config.json");
    let mut child = Command::new(env!("CARGO_BIN_EXE_vta-agent-memory"))
        .args([
            "--config",
            config.to_str().unwrap(),
            "pair",
            "--vta-did",
            KEY_VTA,
            "--granter-did",
            granter,
        ])
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .env_remove("VTA_AGENT_MEMORY_CONFIG")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{KEY_VTA}").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success());
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        walk(home.path()),
    )
}

#[test]
fn a_granter_that_is_not_a_did_stops_pair_before_the_mediator_check_and_before_anything_is_minted()
{
    let (stdout, stderr, made) = pair_with("granter");
    assert!(stderr.contains("is not a DID"), "{stderr}");
    assert!(
        !stderr.contains("mediator"),
        "the granter is checked first:\n{stderr}"
    );
    assert!(!stdout.contains("link.trustoverip.org"), "{stdout}");
    assert!(made.is_empty(), "files were written: {made:?}");
    // Control: a DID passes the granter check, and the next check, the mediator's, is what stops the run.
    let (stdout, stderr, made) = pair_with("did:key:zGranter");
    assert!(!stderr.contains("is not a DID"), "{stderr}");
    assert!(
        stderr.contains("mediator") || stderr.contains("DIDComm"),
        "{stderr}"
    );
    assert!(!stdout.contains("link.trustoverip.org"), "{stdout}");
    assert!(made.is_empty(), "files were written: {made:?}");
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
