//! Naming a DID on both screens (bam-4 finding 8): its host for a `did:web` or `did:webvh`, else a fingerprint, so a
//! person compares two short strings. The same function is in Keyring, with a shared vector. A long host is shortened
//! on a screen only ([`shorten_host`]); the full host stays in logs and events.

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

/// A host longer than this many characters is shortened on a screen (D63).
pub const HOST_SHOWN_MAX: usize = 40;
/// A shortened host keeps this many characters from its start, then `…`, then [`HOST_TAIL`] from its end.
pub const HOST_HEAD: usize = 12;
pub const HOST_TAIL: usize = 27;

/// A host as a person sees it: up to 40 characters as they are; a longer one as its first 12 characters, `…`, and its
/// last 27 (40 characters in all). Counted in characters, not bytes, so a multi-byte character is never cut.
pub fn shorten_host(host: &str) -> String {
    let count = host.chars().count();
    if count <= HOST_SHOWN_MAX {
        return host.to_string();
    }
    let head: String = host.chars().take(HOST_HEAD).collect();
    let tail: String = host.chars().skip(count - HOST_TAIL).collect();
    format!("{head}…{tail}")
}

/// What a name is for `did`, whole: its full host, or the fingerprint. For logs and events, never for a screen.
pub fn full_name_of(did: &str) -> String {
    match host_of(did) {
        Some(host) => host.replace("%3A", ":").replace("%3a", ":"),
        None => fingerprint(did),
    }
}

/// What a screen shows for `did`: its host (shortened when long, [`shorten_host`]), or the fingerprint. The full host
/// stays in [`full_name_of`], which is what logs and events use.
pub fn name_of(did: &str) -> String {
    match host_of(did) {
        Some(_) => shorten_host(&full_name_of(did)),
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
        assert_eq!(full_name_of(&long), format!("{}.org", "a".repeat(60)));
        assert_eq!(
            name_of(&long),
            format!("{}…{}.org", "a".repeat(12), "a".repeat(23))
        );
    }

    #[test]
    fn a_host_of_forty_characters_or_fewer_is_shown_whole() {
        let forty = format!("{}.org", "b".repeat(36));
        assert_eq!(forty.chars().count(), 40);
        assert_eq!(shorten_host(&forty), forty);
        assert_eq!(name_of(&format!("did:web:{forty}")), forty);
        assert_eq!(shorten_host("vta.example.org"), "vta.example.org");
        assert_eq!(shorten_host(""), "");
    }

    #[test]
    fn a_host_of_forty_one_characters_is_cut_to_forty_with_an_ellipsis() {
        let host: String = ('a'..='z').chain('a'..='o').collect();
        assert_eq!(host.chars().count(), 41);
        let shown = shorten_host(&host);
        assert_eq!(shown.chars().count(), 40);
        assert_eq!(shown, format!("abcdefghijkl…{}", &host[host.len() - 27..]));
        assert_eq!(&shown[..12], &host[..12]);
    }

    #[test]
    fn shortening_counts_characters_so_a_multi_byte_character_is_never_split() {
        // Four-byte, three-byte and two-byte characters at both cut points.
        let host = format!(
            "{}{}{}",
            "😀é".repeat(10),
            "x".repeat(20),
            "日本ü".repeat(8)
        );
        let n = host.chars().count();
        assert!(n > 40 && host.len() > n);
        let shown = shorten_host(&host);
        assert_eq!(shown.chars().count(), 40);
        let first: String = host.chars().take(12).collect();
        let last: String = host.chars().skip(n - 27).collect();
        assert_eq!(shown, format!("{first}…{last}"));
        // A host of exactly 40 characters that is longer than 40 bytes is not cut.
        let wide = "é".repeat(40);
        assert_eq!(shorten_host(&wide), wide);
    }

    #[test]
    fn a_webvh_host_is_shortened_the_same_way_and_the_full_host_is_kept_for_logs() {
        let host = format!("{}.example.org", "c".repeat(40));
        let did = format!("did:webvh:QmScid:{host}:path");
        assert_eq!(full_name_of(&did), host);
        let shown = name_of(&did);
        assert_eq!(shown.chars().count(), 40);
        assert!(shown.starts_with("cccccccccccc…") && shown.ends_with(".example.org"));
        // A fingerprint is never shortened.
        let key = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        assert_eq!(name_of(key), full_name_of(key));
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
