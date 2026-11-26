//! The fallback pairing link this crate builds is the one the Keyring wallet's reference rung measured, byte for
//! byte in length and member for member in scope (`tests/fixtures/agent-connect/links-scopes.json`, copied from that
//! repository; see the README beside it). The two encoders cannot drift apart without this failing.

use std::path::Path;

use vta_agent_memory::connect::keys::RequestedScope;
use vta_agent_memory::connect::pairing::{MAX_LINK_BYTES, agent_connect_link};

fn decode(scope: &str) -> RequestedScope {
    let (letters, purposes) = scope.split_once('~').unwrap_or((scope, ""));
    RequestedScope {
        capabilities: letters
            .chars()
            .map(|l| match l {
                'r' => "memory-read",
                'w' => "memory-write",
                'p' => "room-present",
                'o' => "room-open",
                other => panic!("unknown letter {other}"),
            })
            .map(str::to_string)
            .collect(),
        purposes: if purposes.is_empty() {
            vec![]
        } else {
            purposes.split('.').map(str::to_string).collect()
        },
    }
}

#[test]
fn every_measured_row_has_the_same_bytes_and_scope_here() {
    let raw = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/agent-connect/links-scopes.json"),
    )
    .expect("fixture");
    let fixture: serde_json::Value = serde_json::from_str(&raw).expect("json");
    assert_eq!(fixture["limitBytes"].as_u64(), Some(MAX_LINK_BYTES as u64));
    let did_bytes = fixture["didBytes"].as_u64().unwrap() as usize;
    // The rung's inputs: a did:key of `didBytes` bytes, a 22-character id and a 10-digit deadline.
    let did = format!("did:key:{}", "z".repeat(did_bytes - "did:key:".len()));
    let rows = fixture["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 5);
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let scope = row["scope"].as_str();
        let asked = scope.map(decode);
        let link =
            agent_connect_link(&did, &"x".repeat(22), 1_800_000_000, asked.as_ref()).expect(name);
        assert_eq!(
            link.len() as u64,
            row["bytes"].as_u64().unwrap(),
            "{name}: {link}"
        );
        match scope {
            Some(s) => assert!(link.ends_with(&format!("&_scope={s}")), "{name}: {link}"),
            None => assert!(!link.contains("_scope"), "{name}: {link}"),
        }
    }
}
