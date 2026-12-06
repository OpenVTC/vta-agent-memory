//! The `_m` registry and the mediator forms (bam-5 R10, R11).
//!
//! The registry is a shared vector, `connected-agents/vectors/mediators.json` in Keyring's repository, copied
//! unchanged to `tests/fixtures/agent-connect/mediators.json`. Its `mediators` member maps an id to a host. A test holds the table below
//! to that file, so adding an id is a change to the file in both repositories and then to this table.

/// The registry, as the vector has it. 1.0 holds one entry: the wallet mailbox.
pub const MEDIATORS: &[(&str, &str)] = &[("wm", "mediator-v2.asml.berkmancenter.org")];

/// The mediator the plugin writes in the link when nothing else is chosen: the wallet mailbox's host (bam-4 finding 4).
pub const DEFAULT_HOST: &str = "mediator-v2.asml.berkmancenter.org";

/// Why a `_m` value was not turned into a host. The phone claims nothing in either case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediatorError {
    /// A registry id this Keyring does not know: "This code uses a mediator your Keyring doesn't know. Update
    /// Keyring."
    UnknownId(String),
    /// Not a host and not a registry id: "This code can't be read."
    Malformed(String),
}

impl std::fmt::Display for MediatorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownId(id) => write!(f, "the mediator id {id:?} is not in the registry"),
            Self::Malformed(v) => write!(f, "{v:?} is not a mediator host or a registry id"),
        }
    }
}

impl std::error::Error for MediatorError {}

/// Whether `s` is a host as R10 writes it: lowercase letters, digits, hyphens and dots, no port, no path, with a dot,
/// and no empty or hyphen-edged label (a reading of "host" the specification does not spell out).
fn is_host(s: &str) -> bool {
    s.contains('.')
        && s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// A registry id: 1 to 4 lowercase letters or digits.
fn is_registry_id(s: &str) -> bool {
    (1..=4).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// The host a `_m` value names. A value with a dot is a host; one without is a registry id.
pub fn resolve(value: &str) -> Result<String, MediatorError> {
    if value.contains('.') {
        return if is_host(value) {
            Ok(value.to_string())
        } else {
            Err(MediatorError::Malformed(value.to_string()))
        };
    }
    if !is_registry_id(value) {
        return Err(MediatorError::Malformed(value.to_string()));
    }
    MEDIATORS
        .iter()
        .find(|(id, _)| *id == value)
        .map(|(_, host)| host.to_string())
        .ok_or_else(|| MediatorError::UnknownId(value.to_string()))
}

/// The host a claim's `replyMediator` names: a host, `did:web:<host>`, or the mediator's own
/// `did:webvh:<scid>:<host>` (R11; the form the phone writes when its mailbox is addressed by that DID).
pub fn reply_host(reply_mediator: &str) -> Option<&str> {
    let host = if let Some(rest) = reply_mediator.strip_prefix("did:webvh:") {
        match rest.split_once(':') {
            Some((scid, host)) if !scid.is_empty() && !scid.contains(':') => host,
            _ => return None,
        }
    } else {
        reply_mediator
            .strip_prefix("did:web:")
            .unwrap_or(reply_mediator)
    };
    is_host(host).then_some(host)
}

/// Whether `reply_mediator` is the link's `_m` written as a host or as `did:web:<host>`. At 1.0 it must equal it.
pub fn reply_mediator_is(reply_mediator: &str, link_host: &str) -> bool {
    reply_host(reply_mediator) == Some(link_host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_is_the_shared_vector() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/agent-connect/mediators.json"
        ))
        .unwrap();
        let map = vector["mediators"].as_object().expect("an id-to-host map");
        assert_eq!(map.len(), MEDIATORS.len());
        for (id, host) in MEDIATORS {
            assert_eq!(map[*id], *host);
        }
        assert_eq!(MEDIATORS[0].1, DEFAULT_HOST);
    }

    #[test]
    fn every_link_case_of_the_shared_vector_resolves_as_recorded() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/agent-connect/mediators.json"
        ))
        .unwrap();
        let links = vector["links"].as_array().unwrap();
        assert!(!links.is_empty());
        for case in links {
            let m = case["_m"].as_str().unwrap();
            match case["outcome"].as_str().unwrap() {
                "host" => assert_eq!(
                    resolve(m).as_deref(),
                    Ok(case["host"].as_str().unwrap()),
                    "{m}"
                ),
                "unknownId" => assert!(
                    matches!(resolve(m), Err(MediatorError::UnknownId(_))),
                    "{m}"
                ),
                "malformed" => assert!(
                    matches!(resolve(m), Err(MediatorError::Malformed(_))),
                    "{m}"
                ),
                other => panic!("an outcome this test does not know: {other}"),
            }
        }
    }

    #[test]
    fn wm_is_the_wallet_mailbox_and_a_host_stands_for_itself() {
        // R10's test.
        assert_eq!(resolve("wm").unwrap(), "mediator-v2.asml.berkmancenter.org");
        assert_eq!(
            resolve("mediator.example.org").unwrap(),
            "mediator.example.org"
        );
    }

    #[test]
    fn an_unknown_id_and_a_malformed_value_are_told_apart() {
        assert_eq!(resolve("zz"), Err(MediatorError::UnknownId("zz".into())));
        for bad in [
            "",
            "WM",
            "wmwmw",
            "w m",
            "Mediator.example.org",
            "host.example.org:8443",
            "host.example.org/path",
            "did:web:host.example.org",
            ".example.org",
            "host..org",
            "-a.example.org",
            "a b.example.org",
            "w-",
        ] {
            assert!(
                matches!(resolve(bad), Err(MediatorError::Malformed(_))),
                "{bad:?}: {:?}",
                resolve(bad)
            );
        }
    }

    #[test]
    fn a_reply_mediator_is_the_link_host_or_its_did_web_and_nothing_else() {
        let host = "mediator-v2.asml.berkmancenter.org";
        assert!(reply_mediator_is(host, host));
        assert!(reply_mediator_is(&format!("did:web:{host}"), host));
        assert!(!reply_mediator_is("other.example.org", host));
        assert!(!reply_mediator_is("did:web:other.example.org", host));
        assert!(
            !reply_mediator_is("wm", host),
            "a registry id is not a host"
        );
        assert!(!reply_mediator_is(&format!("did:web:{host}:path"), host));
        assert!(!reply_mediator_is(&format!("{host}:443"), host));
    }

    #[test]
    fn a_reply_mediator_may_be_the_mediators_did_webvh_for_the_same_host_only() {
        let host = "mediator-v2.asml.berkmancenter.org";
        assert!(reply_mediator_is(&format!("did:webvh:QmScid:{host}"), host));
        assert!(!reply_mediator_is(
            "did:webvh:QmScid:other.example.org",
            host
        ));
        assert!(!reply_mediator_is(&format!("did:webvh::{host}"), host));
        assert!(!reply_mediator_is(
            &format!("did:webvh:QmScid:{host}:path"),
            host
        ));
        assert!(!reply_mediator_is("did:webvh:QmScid", host));
    }
}
