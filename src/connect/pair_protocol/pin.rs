//! The pin a pairing must agree with, and how a re-pair changes it (bam-4 finding 7).
//!
//! The pin is two things already on disk: the configuration's `identity.vta_did` (written by `pair`, as `init` and
//! `setup` already write it, so a machine configured by hand has an **implicit** pin) and the granter in
//! `connect-granter.json` (source `Paired` after a D63 pairing). `--vta-did` and `--granter-did` stay as optional
//! asserts: they pin before a first pairing and may never contradict what is recorded.
//!
//! `--force` replaces the recorded pin and **never skips the number**: the agent half ([`super::agent`]) checks the
//! number before it looks at the pin at all, so a forced re-pair still needs the owner to type it.

use std::path::Path;

use anyhow::bail;

use super::agent::Pin;
use crate::connect::owner::load_granter;
use crate::connect::pair::configured_vta;

/// The terminal's line for a pin the phone's answer did not match, once the number matched (bam-4 finding 7).
pub const PIN_MISMATCH_LINE: &str = "This machine is set up for another VTA. Nothing was changed.";

/// What `--vta-did` and `--granter-did` asserted, already checked as DIDs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Asserts {
    pub vta_did: Option<String>,
    pub granter_did: Option<String>,
}

/// The pin as recorded on disk. A configuration that cannot be read is an error, never "no pin": a pin that is
/// silently absent would let any VTA through.
pub fn recorded(config_path: &Path) -> anyhow::Result<Pin> {
    Ok(Pin {
        vta_did: configured_vta(config_path)?,
        granter_did: load_granter(config_path).map(|g| g.did),
    })
}

/// What `pair` will hold the phone to, and what it replaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinPlan {
    /// The pin the agent half is built with.
    pub pin: Pin,
    /// With `--force`: the recorded pin being replaced, to print with the new one before the QR is shown.
    pub replacing: Option<Pin>,
}

fn is_empty(p: &Pin) -> bool {
    p.vta_did.is_none() && p.granter_did.is_none()
}

/// Combine the recorded pin and the asserts.
///
/// - Without `force`: the recorded pin holds; an assert that contradicts it is refused, one that fills an unrecorded
///   member pins it (so `--vta-did` pins before a first pairing).
/// - With `force`: only the asserts hold; the recorded pin is ignored and returned in `replacing`.
pub fn resolve(recorded: Pin, asserts: Asserts, force: bool) -> anyhow::Result<PinPlan> {
    if force {
        let replacing = (!is_empty(&recorded)).then_some(recorded);
        return Ok(PinPlan {
            pin: Pin {
                vta_did: asserts.vta_did,
                granter_did: asserts.granter_did,
            },
            replacing,
        });
    }
    let merge = |what: &str, have: Option<String>, given: Option<String>| match (have, given) {
        (Some(h), Some(g)) if h != g => bail!(
            "this machine is set up for the {what} {h}, not {g}. Leave the flag out, or pass --force to re-pair to a \
             different one (a fresh number is still needed)."
        ),
        (Some(h), _) => Ok(Some(h)),
        (None, g) => Ok(g),
    };
    Ok(PinPlan {
        pin: Pin {
            vta_did: merge("VTA", recorded.vta_did, asserts.vta_did)?,
            granter_did: merge("granter", recorded.granter_did, asserts.granter_did)?,
        },
        replacing: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin(v: Option<&str>, g: Option<&str>) -> Pin {
        Pin {
            vta_did: v.map(Into::into),
            granter_did: g.map(Into::into),
        }
    }

    #[test]
    fn a_recorded_pin_holds_and_an_assert_may_fill_a_gap_but_not_contradict() {
        let plan = resolve(pin(Some("did:web:a"), None), Asserts::default(), false).unwrap();
        assert_eq!(plan.pin, pin(Some("did:web:a"), None));
        let plan = resolve(
            pin(Some("did:web:a"), None),
            Asserts {
                vta_did: Some("did:web:a".into()),
                granter_did: Some("did:web:g".into()),
            },
            false,
        )
        .unwrap();
        assert_eq!(plan.pin, pin(Some("did:web:a"), Some("did:web:g")));
        let err = resolve(
            pin(Some("did:web:a"), None),
            Asserts {
                vta_did: Some("did:web:b".into()),
                granter_did: None,
            },
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("--force"), "{err}");
    }

    #[test]
    fn force_replaces_the_pin_and_reports_what_it_replaces() {
        let plan = resolve(
            pin(Some("did:web:a"), Some("did:web:g")),
            Asserts::default(),
            true,
        )
        .unwrap();
        assert_eq!(plan.pin, Pin::default());
        assert_eq!(
            plan.replacing,
            Some(pin(Some("did:web:a"), Some("did:web:g")))
        );
        let first = resolve(Pin::default(), Asserts::default(), true).unwrap();
        assert_eq!(first.replacing, None);
    }
}
