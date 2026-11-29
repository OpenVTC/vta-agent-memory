//! `pair` refuses a VTA it cannot sign in to as a dedicated agent **before** minting anything. A dedicated agent
//! authenticates over DIDComm, so a VTA whose DID document advertises no mediator (an embedded VTA with only a local
//! REST interface, VTI #2854) is refused as `setup` refuses it: no temporary key in the session store, no pairing
//! record, no link shown.

use std::io::Write;
use std::process::{Command, Stdio};

/// A `did:key` VTA: its DID document is derived from the DID itself, so it resolves offline, and it advertises no
/// service at all (no mediator).
const KEY_VTA: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

#[test]
fn a_vta_with_no_mediator_is_refused_before_anything_is_minted() {
    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("cfg").join("config.json");
    let mut child = Command::new(env!("CARGO_BIN_EXE_vta-agent-memory"))
        .args([
            "--config",
            config.to_str().unwrap(),
            "pair",
            "--vta-did",
            KEY_VTA,
        ])
        // The session store and every per-user folder are under this empty home.
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .env_remove("VTA_AGENT_MEMORY_CONFIG")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The confirmation `pair` asks for when no VTA is configured.
    writeln!(child.stdin.take().unwrap(), "{KEY_VTA}").unwrap();
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(
        !out.status.success(),
        "pair succeeded against a VTA with no mediator:\n{stdout}\n{stderr}"
    );
    assert!(
        stderr.contains("mediator") || stderr.contains("DIDComm"),
        "the refusal should say what is missing:\n{stderr}"
    );
    // Nothing was made: no link printed, no pairing record, and nothing anywhere under the empty home.
    assert!(!stdout.contains("link.trustoverip.org"), "{stdout}");
    assert!(!config.with_file_name("pending-pairing.json").exists());
    let made: Vec<_> = walk(home.path());
    assert!(made.is_empty(), "files were written: {made:?}");
}

#[test]
fn control_a_mediator_given_by_hand_passes_the_same_check_without_resolving() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (mediator, url) = rt
        .block_on(vta_agent_memory::setup::discover_didcomm_endpoint(
            KEY_VTA,
            Some("did:webvh:QmMediator:mailbox.example.org".into()),
            None,
        ))
        .unwrap();
    assert_eq!(mediator, "did:webvh:QmMediator:mailbox.example.org");
    assert_eq!(url, None);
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
