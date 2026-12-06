//! `pair --d63` refuses to start without a terminal the person can see, **before** anything is minted: no
//! temporary key in the session store, no pairing record, no link, no mediator contact (bam-4 finding 5 item 7). The
//! VTA is no longer known at the start (the phone names it), so the old "VTA with no mediator" refusal moved to after
//! the number matched; what stays here is the check of a mediator given by hand.

use std::process::{Command, Stdio};

/// A `did:key` VTA: its DID document is derived from the DID itself, so it resolves offline, and it advertises no
/// service at all (no mediator).
const KEY_VTA: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

#[test]
fn without_a_terminal_or_a_notice_file_pair_refuses_before_anything_is_minted() {
    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("cfg").join("config.json");
    let out = Command::new(env!("CARGO_BIN_EXE_vta-agent-memory"))
        .args(["--config", config.to_str().unwrap(), "pair", "--d63"])
        // The session store and every per-user folder are under this empty home.
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .env_remove("VTA_AGENT_MEMORY_CONFIG")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stdout}\n{stderr}");
    assert!(stderr.contains("needs a terminal you can see"), "{stderr}");
    assert!(!stdout.contains("link.trustoverip.org"), "{stdout}");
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
