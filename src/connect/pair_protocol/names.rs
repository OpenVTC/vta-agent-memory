//! Naming a DID on both screens (bam-4 finding 8): its host for a `did:web` or `did:webvh`, else a fingerprint, so a
//! person compares two short strings. The same function is in Keyring, with a shared vector.

use sha2::{Digest, Sha256};

/// The first ten characters of the lowercase base32 (RFC 4648, no padding) of the SHA-256 of the DID's UTF-8 text,
/// in two groups of five joined by a hyphen: `k3f9a-2pq7d`.
pub fn fingerprint(did: &str) -> String {
    let digest = Sha256::digest(did.as_bytes());
    let encoded = multibase::Base::Base32Lower.encode(digest);
    format!("{}-{}", &encoded[..5], &encoded[5..10])
}

/// The host of a `did:web:<host>[:path]` or `did:webvh:<scid>:<host>[:path]`, with a port's `%3A` written as `:`.
fn host_of(did: &str) -> Option<&str> {
    let mut parts = did.split(':');
    if parts.next()? != "did" {
        return None;
    }
    match parts.next()? {
        "web" => parts.next(),
        "webvh" => {
            parts.next()?;
            parts.next()
        }
        _ => None,
    }
    .filter(|h| !h.is_empty())
}

/// What a screen shows for `did`: its full host, or the fingerprint. A long host is returned whole; how a screen
/// shortens it is the screen's choice, not this module's.
pub fn name_of(did: &str) -> String {
    match host_of(did) {
        Some(host) => host.replace("%3A", ":").replace("%3a", ":"),
        None => fingerprint(did),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fingerprint_is_two_groups_of_five_base32_characters() {
        let f = fingerprint("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK");
        assert_eq!(f.len(), 11);
        assert_eq!(f.as_bytes()[5], b'-');
        assert!(
            f.bytes()
                .all(|b| b == b'-' || b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)),
            "{f}"
        );
    }

    #[test]
    fn the_fingerprint_matches_a_known_answer() {
        // SHA-256("did:peer:2.Ez6LSxample") base32-lowercased, computed outside this crate with Python hashlib and base64.
        assert_eq!(fingerprint("did:peer:2.Ez6LSxample"), KNOWN);
    }
    const KNOWN: &str = "dbef3-znmnu";

    #[test]
    fn a_web_did_is_named_by_its_host_and_anything_else_by_fingerprint() {
        assert_eq!(name_of("did:web:vta.example.org"), "vta.example.org");
        assert_eq!(
            name_of("did:web:vta.example.org:users:alice"),
            "vta.example.org"
        );
        assert_eq!(name_of("did:web:localhost%3A8443"), "localhost:8443");
        assert_eq!(
            name_of("did:webvh:QmScid1234:vta.example.org:path"),
            "vta.example.org"
        );
        let key = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        assert_eq!(name_of(key), fingerprint(key));
        assert_eq!(name_of("did:web:"), fingerprint("did:web:"));
        let long = format!("did:web:{}.org", "a".repeat(60));
        assert_eq!(name_of(&long), format!("{}.org", "a".repeat(60)));
    }

    #[test]
    fn every_case_of_the_shared_vector_is_named_as_it_shows() {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/agent-connect/fingerprint.json"
        ))
        .unwrap();
        let cases = v["cases"].as_array().unwrap();
        assert!(!cases.is_empty());
        for c in cases {
            let did = c["did"].as_str().unwrap();
            assert_eq!(name_of(did), c["shown"].as_str().unwrap(), "{did}");
        }
    }
}
