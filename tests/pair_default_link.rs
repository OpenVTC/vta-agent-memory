//! `pair` makes the `0.1` link by default, the format released apps read, and the `0.2` (D63) link only when asked
//! with `--d63`. The default is the earlier flow: the VTA from the config or typed twice, no number, no mediator in
//! the link.

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

/// A `did:key` VTA: its DID document resolves offline.
const KEY_VTA: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

fn pair_cmd(home: &std::path::Path, extra: &[&str]) -> Command {
    let config = home.join("cfg").join("config.json");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vta-agent-memory"));
    cmd.args(["--config", config.to_str().unwrap(), "pair"])
        .args(extra)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env_remove("VTA_AGENT_MEMORY_CONFIG")
        .env_remove("VTA_AGENT_MEMORY_PAIR_D63")
        // No OS credential store on a test host: the session store is a file under the empty home.
        .env("VTI_SECURE_STORE", "file")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

#[test]
fn by_default_the_printed_link_is_the_0_1_format_with_no_mediator_member() {
    let home = tempfile::tempdir().unwrap();
    // A mediator given by hand, so the run needs no network before it prints the link.
    let mut child = pair_cmd(
        home.path(),
        &[
            "--vta-did",
            KEY_VTA,
            "--mediator-did",
            "did:webvh:QmMediator:mailbox.example.org",
        ],
    )
    .spawn()
    .unwrap();
    writeln!(child.stdin.take().unwrap(), "{KEY_VTA}").unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let link = lines
        .by_ref()
        .map_while(Result::ok)
        .find(|l| l.contains("link.trustoverip.org"))
        .map(|l| l.trim().to_string());
    child.kill().ok();
    let rest = child.wait_with_output().unwrap();
    let link = link.unwrap_or_else(|| {
        panic!(
            "pair printed no link: {}",
            String::from_utf8_lossy(&rest.stderr)
        )
    });
    assert!(link.contains("_type=/vti/flow/agent-connect/0.1"), "{link}");
    assert!(!link.contains("agent-connect/0.2"), "{link}");
    assert!(!link.contains("&_m=") && !link.contains("&_n="), "{link}");
}

#[test]
fn d63_is_opt_in_by_flag_or_environment() {
    // `--d63` selects the D63 flow, which refuses first without a terminal (before it mints or shows any link).
    for (args, env) in [(&["--d63"][..], false), (&[][..], true)] {
        let home = tempfile::tempdir().unwrap();
        let mut cmd = pair_cmd(home.path(), args);
        if env {
            cmd.env("VTA_AGENT_MEMORY_PAIR_D63", "1");
        }
        let out = cmd.output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success());
        assert!(stderr.contains("needs a terminal you can see"), "{stderr}");
    }
}

#[test]
fn the_default_flow_does_not_need_a_terminal_for_a_number() {
    let home = tempfile::tempdir().unwrap();
    let out = pair_cmd(home.path(), &[]).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    // No VTA configured and none typed: the 0.1 flow asks for one, and never talks of a terminal.
    assert!(!out.status.success());
    assert!(stderr.contains("--vta-did"), "{stderr}");
    assert!(!stderr.contains("needs a terminal"), "{stderr}");
}
