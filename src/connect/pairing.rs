//! The fallback pairing's link: what the agent shows so the owner's phone can grant it (the Keyring wallet's agent
//! connect plan, §3.2 "The P0 fallback").
//!
//! It is VTI's `auth/oob` trigger link with the agent's own throwaway `did:key` in `_from`, under the draft flow type
//! `agent-connect`, and the scope the agent asks for in `_scope`. It is built exactly as that repository's reference
//! rung builds it (`tsp-reference/ref-25-agent-pairing/links.mjs`, held to the same bytes by
//! `tests/fixtures/agent-connect/links-scopes.json`): the same order and members, the same four characters
//! percent-encoded in `_from` and no others, and at most [`MAX_LINK_BYTES`] bytes.
//!
//! The link carries no grant duration: `_exp` is the link's own deadline, at most [`MAX_LINK_LIFETIME_SECS`] ahead.
//! What is granted, and for how long, is the owner's choice on the phone.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::keys::RequestedScope;

/// Where the link points: the trigger host every VTI link uses.
pub const LINK_HOST: &str = "link.trustoverip.org";
/// The draft flow type the fallback link names (path form, resolved against the host by a reader).
pub const AGENT_CONNECT_FLOW: &str = "/vti/flow/agent-connect/0.1";
/// The most bytes a link may have: a version 11 QR code at error correction level M (VTI-LNK-081).
pub const MAX_LINK_BYTES: usize = 251;
/// How far ahead a link's own deadline may be.
pub const MAX_LINK_LIFETIME_SECS: u64 = 300;
/// A request id is 16 random bytes, base64url, so 22 characters.
pub const REQUEST_ID_LENGTH: usize = 22;

/// Why a link could not be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkError {
    /// A capability the link has no letter for.
    UnknownCapability(String),
    /// A purpose that is not a registered name, which the link cannot carry (an IRI, or a name with `.` or `~`).
    PurposeNotCarried(String),
    /// The link would be longer than [`MAX_LINK_BYTES`].
    TooLong(usize),
    /// The deadline is in the past, or further ahead than [`MAX_LINK_LIFETIME_SECS`].
    BadDeadline,
}

impl std::fmt::Display for LinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LinkError::UnknownCapability(c) => write!(f, "no link letter for the capability {c}"),
            LinkError::PurposeNotCarried(p) => write!(f, "a purpose the link cannot carry: {p}"),
            LinkError::TooLong(n) => write!(
                f,
                "the link would be {n} bytes, over the {MAX_LINK_BYTES} a QR code holds"
            ),
            LinkError::BadDeadline => write!(
                f,
                "the link's deadline must be ahead, by at most {MAX_LINK_LIFETIME_SECS} s"
            ),
        }
    }
}

impl std::error::Error for LinkError {}

/// Percent-encodes `&`, `=`, `#` and `%` in a DID, and nothing else: the producer's contract.
pub fn encode_from(did: &str) -> String {
    let mut out = String::with_capacity(did.len());
    for c in did.chars() {
        match c {
            '&' | '=' | '#' | '%' => out.push_str(&format!("%{:02X}", c as u32)),
            _ => out.push(c),
        }
    }
    out
}

/// A purpose as the link can carry it: a registered name, by the specification's own pattern for one
/// (`^[a-z][a-zA-Z0-9]{0,63}$`, `$defs.Purpose`, first form, `specs/acl/_shared/0.3/acl-entry.schema.json`).
fn is_purpose_name(p: &str) -> bool {
    let mut chars = p.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase())
        && p.len() <= 64
        && chars.all(|c| c.is_ascii_alphanumeric())
}

fn capability_letter(capability: &str) -> Option<char> {
    match capability {
        "memory-read" => Some('r'),
        "memory-write" => Some('w'),
        "room-present" => Some('p'),
        "room-open" => Some('o'),
        _ => None,
    }
}

/// The scope in the link's form: one letter per capability, then `~` and the purposes joined by `.`. Empty when
/// nothing is asked.
pub fn encode_scope(scope: &RequestedScope) -> Result<String, LinkError> {
    let mut letters = String::new();
    for c in &scope.capabilities {
        letters.push(capability_letter(c).ok_or_else(|| LinkError::UnknownCapability(c.clone()))?);
    }
    if let Some(bad) = scope.purposes.iter().find(|p| !is_purpose_name(p)) {
        return Err(LinkError::PurposeNotCarried(bad.clone()));
    }
    Ok(if scope.purposes.is_empty() {
        letters
    } else {
        format!("{letters}~{}", scope.purposes.join("."))
    })
}

/// A fresh request id: 16 random bytes, base64url without padding.
pub fn new_request_id() -> anyhow::Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|e| anyhow::anyhow!("no randomness for the link's id: {e}"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// The fallback link for `agent_did`, valid until `deadline` (seconds since the epoch), asking for `scope`. An agent
/// that asks for nothing writes no `_scope` member at all, never an empty one. Refused over [`MAX_LINK_BYTES`].
pub fn agent_connect_link(
    agent_did: &str,
    request_id: &str,
    deadline: u64,
    scope: Option<&RequestedScope>,
) -> Result<String, LinkError> {
    let base = format!(
        "https://{LINK_HOST}/t#_from={}&_id={request_id}&_exp={deadline}&_type={AGENT_CONNECT_FLOW}",
        encode_from(agent_did)
    );
    let asked = match scope {
        Some(s) => encode_scope(s)?,
        None => String::new(),
    };
    let link = if asked.is_empty() {
        base
    } else {
        format!("{base}&_scope={asked}")
    };
    if link.len() > MAX_LINK_BYTES {
        return Err(LinkError::TooLong(link.len()));
    }
    Ok(link)
}

/// The deadline for a link shown at `now`: `lifetime` seconds ahead, refused past [`MAX_LINK_LIFETIME_SECS`].
pub fn link_deadline(now: u64, lifetime: u64) -> Result<u64, LinkError> {
    if lifetime == 0 || lifetime > MAX_LINK_LIFETIME_SECS {
        return Err(LinkError::BadDeadline);
    }
    Ok(now + lifetime)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(caps: &[&str], purposes: &[&str]) -> RequestedScope {
        RequestedScope {
            capabilities: caps.iter().map(|s| s.to_string()).collect(),
            purposes: purposes.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn from_encodes_exactly_four_characters() {
        assert_eq!(
            encode_from("did:key:a&b=c#d%e"),
            "did:key:a%26b%3Dc%23d%25e"
        );
        assert_eq!(
            encode_from("did:webvh:Qm:host.example:path"),
            "did:webvh:Qm:host.example:path"
        );
    }

    #[test]
    fn the_scope_reads_as_letters_then_purposes() {
        assert_eq!(
            encode_scope(&scope(
                &["memory-read", "memory-write"],
                &["personalisation", "taskExecution"]
            ))
            .unwrap(),
            "rw~personalisation.taskExecution"
        );
        assert_eq!(
            encode_scope(&scope(&[], &["personalisation"])).unwrap(),
            "~personalisation"
        );
        assert_eq!(encode_scope(&scope(&[], &[])).unwrap(), "");
    }

    #[test]
    fn a_purpose_the_link_cannot_carry_is_refused_never_written() {
        for bad in [
            "https://example.org/purpose",
            "a.b",
            "a~b",
            "Personalisation",
            "",
        ] {
            assert_eq!(
                encode_scope(&scope(&[], &[bad])),
                Err(LinkError::PurposeNotCarried(bad.into())),
                "{bad}"
            );
        }
        assert_eq!(
            encode_scope(&scope(&["admin"], &[])),
            Err(LinkError::UnknownCapability("admin".into()))
        );
    }

    #[test]
    fn nothing_asked_writes_no_scope_member() {
        let link = agent_connect_link(
            "did:key:z6MkA",
            "x".repeat(22).as_str(),
            1_800_000_000,
            Some(&scope(&[], &[])),
        )
        .unwrap();
        assert!(!link.contains("_scope"), "{link}");
        let none = agent_connect_link(
            "did:key:z6MkA",
            "x".repeat(22).as_str(),
            1_800_000_000,
            None,
        )
        .unwrap();
        assert_eq!(link, none);
    }

    #[test]
    fn a_link_over_the_limit_is_refused() {
        let long_did = format!("did:key:{}", "z".repeat(200));
        assert!(matches!(
            agent_connect_link(&long_did, &"x".repeat(22), 1_800_000_000, None),
            Err(LinkError::TooLong(_))
        ));
    }

    #[test]
    fn request_ids_are_22_characters_and_fresh() {
        let a = new_request_id().unwrap();
        let b = new_request_id().unwrap();
        assert_eq!(a.len(), REQUEST_ID_LENGTH);
        assert_ne!(a, b);
    }

    #[test]
    fn the_deadline_is_ahead_by_at_most_five_minutes() {
        assert_eq!(link_deadline(1_000, 300), Ok(1_300));
        assert_eq!(link_deadline(1_000, 301), Err(LinkError::BadDeadline));
        assert_eq!(link_deadline(1_000, 0), Err(LinkError::BadDeadline));
    }
}
