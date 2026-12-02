//! "Answers on" applied in the room hook (agent-connect plan step 7.29, B8; D59: "B8 keeps only the "Answers on"
//! directive applied in the room hook (7.15)"). Behind the `hcp` feature.
//!
//! On an HCP agent, "Answers other people" is an HCP directive Keyring sets (C5): `permit` for On, `deny` for Off,
//! with the action [`ANSWERS_OTHERS_ACTION`]; Off is final for the connection in P1, since `deny` prevails (HCP 6.4)
//! and `directives/remove` is P2 (plan §3.13, "Answers other people" on an HCP agent). The agent learns it only with
//! `entries/query` results (the VTA delivers directives with what the agent reads), so this module keeps what the
//! owner's `serve` last saw in a small owner-only file beside the configuration, [`FILE`], which the room hook's three
//! places read through [`crate::connect::settings::answers_others`] (the room session is another process).
//!
//! How it is applied (decided on 2026-11-30):
//! - **Composition with the base switch:** once an "Answers on" directive has been seen, it decides, and a `deny` is
//!   final; until one has been seen, the base path's `settings` switch (RM5) decides.
//! - **Timing:** a `permit` counts only while the grant it came with is held: until that grant's end
//!   ([`crate::hcp::wallet::ends_at`]), and forgotten at once when the grant is revoked, dropped, or when `serve`
//!   starts again (grants are held in memory only). A `permit` that no longer counts is Off, not the base switch: a
//!   `deny` may have been set since. A `deny` is kept for good, across restarts.
//! - A file that is there and cannot be read is Off.
//!
//! The file holds no directive text and no directive id: only whether a `deny` or a `permit` was seen, and for a
//! `permit` the grant it came with and when that grant ends. Nothing here reaches the model.

use std::path::{Path, PathBuf};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

pub use super::directives::ANSWERS_OTHERS_ACTION;
use crate::hcp::query::QueryOutcome;
use crate::hcp::wire::Directive;

/// The file's name, beside the configuration (and so beside `connect-settings.json`).
pub const FILE: &str = "hcp-answers.json";

/// The file beside `path` (the configuration, or any file beside it such as the settings).
pub fn path_beside(path: &Path) -> PathBuf {
    path.with_file_name(FILE)
}

/// What the owner's `serve` has seen of "Answers on".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Seen {
    /// A `deny` was seen: Off for good (P1).
    #[serde(default)]
    pub denied: bool,
    /// An "Answers on" directive was seen at all: from then on it decides, not the base switch.
    #[serde(default)]
    pub seen: bool,
    /// The `permit` that counts, while its grant is held.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permit: Option<Permit>,
}

/// A `permit` and the grant it came with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Permit {
    pub grant_id: String,
    /// When that grant ends (RFC 3339).
    pub until: String,
}

/// How a query's directives read for "Answers on".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    /// No "Answers on" directive among them.
    None,
    Permit,
    /// A `deny` (it prevails over any `permit` beside it).
    Deny,
    /// Another effect on this action (`ask-first`, or one not known): not a permission (HCP 6.4), and not final.
    NotPermit,
}

/// The "Answers on" reading of `directives`.
pub fn read(directives: &[Directive]) -> Reading {
    let ours: Vec<&str> = directives
        .iter()
        .filter(|d| d.action == ANSWERS_OTHERS_ACTION)
        .map(|d| d.effect.as_str())
        .collect();
    if ours.is_empty() {
        Reading::None
    } else if ours.contains(&"deny") {
        Reading::Deny
    } else if ours.iter().all(|e| *e == "permit") {
        Reading::Permit
    } else {
        Reading::NotPermit
    }
}

/// What is kept: `None` when there is no file, `Err` when one is there and cannot be read.
fn load(path: &Path) -> Result<Option<Seen>, ()> {
    match std::fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str(&raw).map(Some).map_err(|e| {
            tracing::warn!(path = %path.display(), error = %e, "the \"Answers on\" file cannot be read; answering other people is off");
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "the \"Answers on\" file cannot be read; answering other people is off");
            Err(())
        }
    }
}

/// Held across every load-modify-save in this process: `serve`'s notice loop ([`forget_permit`] on a revocation) and
/// its queries ([`record`]) run at the same time, and neither may lose the other's write (a `deny` above all). One
/// owner process writes the file (the HCP identity's owner lock); other processes only read it, and a rename never
/// shows them a torn file.
static WRITING: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn writing() -> std::sync::MutexGuard<'static, ()> {
    WRITING.lock().unwrap_or_else(|p| p.into_inner())
}

/// Written whole, owner-only: a temporary file of its own (this process's id and a counter), created afresh so it
/// never keeps a leftover's wider mode, then renamed over the file.
fn save(path: &Path, seen: &Seen) -> anyhow::Result<()> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("json.{}.{n}.tmp", std::process::id()));
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let written = crate::config::write_owner_only(&tmp, &serde_json::to_string_pretty(seen)?)
        .and_then(|()| std::fs::rename(&tmp, path).map_err(Into::into));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// Whether the agent may answer other people at `now`, with `base` the base path's switch (RM5).
pub fn decide_at(path: &Path, base: bool, now: DateTime<Utc>) -> bool {
    match load(path) {
        Err(()) => false,
        Ok(None) => base,
        Ok(Some(s)) if s.denied => false,
        Ok(Some(s)) if s.seen => s.permit.is_some_and(|p| {
            DateTime::parse_from_rfc3339(&p.until)
                .is_ok_and(|until| now < until.with_timezone(&Utc))
        }),
        Ok(Some(_)) => base,
    }
}

/// Keeps what `directives`, returned with a query under `grant_id` (which ends at `until`), say of "Answers on". A
/// `deny` is never undone here; a `permit` replaces an earlier one; no "Answers on" directive changes nothing.
pub fn record(
    path: &Path,
    directives: &[Directive],
    grant_id: &str,
    until: Option<DateTime<Utc>>,
) -> anyhow::Result<()> {
    let reading = read(directives);
    if reading == Reading::None {
        return Ok(());
    }
    let _writing = writing();
    // A file that cannot be read stays as it is (Off) until a `deny` replaces it: a `deny` it may have held is
    // unknown, so no `permit` is taken over it.
    let mut seen = match load(path) {
        Ok(s) => s.unwrap_or_default(),
        Err(()) if reading == Reading::Deny => Seen::default(),
        Err(()) => return Ok(()),
    };
    let before = seen.clone();
    seen.seen = true;
    match reading {
        Reading::Deny => {
            seen.denied = true;
            seen.permit = None;
        }
        Reading::Permit if !seen.denied => {
            seen.permit = until.map(|u| Permit {
                grant_id: grant_id.to_string(),
                until: u.to_rfc3339_opts(SecondsFormat::Millis, true),
            });
        }
        Reading::NotPermit => seen.permit = None,
        Reading::Permit | Reading::None => {}
    }
    if seen != before || !path.exists() {
        save(path, &seen)?;
    }
    Ok(())
}

/// [`record`] for a query's outcome. Every successful `entries/query` answer ([`QueryOutcome::Entries`]) carries the
/// directives that apply to this client (VTI #2956), including an answer that disclosed no entry: that one carries
/// only the directives naming no categories, which is what "Answers on" is. Refusals, an expired token and no grant
/// carry none, so they change nothing. The order of the directives does not matter here: the VTA sends them oldest
/// first, but ties within a second fall to random ids, and [`read`] lets any `deny` prevail wherever it stands.
pub fn record_outcome(
    path: &Path,
    outcome: &QueryOutcome,
    grant_id: &str,
    until: Option<DateTime<Utc>>,
) {
    if let QueryOutcome::Entries(found) = outcome
        && let Err(e) = record(path, &found.directives, grant_id, until)
    {
        tracing::warn!(error = %e, "the \"Answers on\" directive could not be kept");
    }
}

/// Forgets the `permit` when it came with `grant_id` (revoked or no longer held), or any `permit` for `None` (`serve`
/// starting again: no grant is held). A `deny` stays.
pub fn forget_permit(path: &Path, grant_id: Option<&str>) {
    let _writing = writing();
    let Ok(Some(mut seen)) = load(path) else {
        return;
    };
    let Some(p) = &seen.permit else {
        return;
    };
    if grant_id.is_some_and(|g| g != p.grant_id) {
        return;
    }
    seen.permit = None;
    if let Err(e) = save(path, &seen) {
        tracing::warn!(error = %e, "a lapsed \"Answers on\" permit could not be forgotten; it still ends with its grant");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn directive(action: &str, effect: &str) -> Directive {
        serde_json::from_value(json!({
            "directiveId": "urn:uuid:0d0d0d0d-0000-4000-8000-000000000001", "action": action,
            "effect": effect, "text": "You may answer other people in rooms you've been added to.",
            "setBy": "context-subject",
            "createdAt": "2026-11-30T11:00:00Z"
        }))
        .unwrap()
    }
    fn answers(effect: &str) -> Directive {
        directive(ANSWERS_OTHERS_ACTION, effect)
    }
    fn at(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }
    const NOW: &str = "2026-11-30T12:00:00Z";
    const END: &str = "2026-11-30T16:00:00Z";

    fn file() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = path_beside(&dir.path().join("config.json"));
        (dir, path)
    }

    #[test]
    fn reading_follows_hcp_6_4() {
        assert_eq!(read(&[]), Reading::None);
        assert_eq!(read(&[directive("share", "deny")]), Reading::None);
        assert_eq!(read(&[answers("permit")]), Reading::Permit);
        assert_eq!(read(&[answers("deny")]), Reading::Deny);
        assert_eq!(read(&[answers("permit"), answers("deny")]), Reading::Deny);
        assert_eq!(read(&[answers("ask-first")]), Reading::NotPermit);
        assert_eq!(
            read(&[directive(
                "https://registry.trustoverip.org/dtg/directive-action/answerOthers/2",
                "permit"
            )]),
            Reading::None,
            "another IRI is not ours"
        );
    }

    /// The VTA sends directives oldest first, but within one second the order falls to random ids (VTI #2956), so
    /// the reading must not depend on it.
    #[test]
    fn reading_does_not_depend_on_order() {
        assert_eq!(read(&[answers("deny"), answers("permit")]), Reading::Deny);
        assert_eq!(read(&[answers("permit"), answers("deny")]), Reading::Deny);
        assert_eq!(
            read(&[answers("permit"), answers("permit")]),
            Reading::Permit
        );
        assert_eq!(
            read(&[answers("ask-first"), answers("permit")]),
            read(&[answers("permit"), answers("ask-first")])
        );
        let share = directive("share", "permit");
        assert_eq!(
            read(&[share.clone(), answers("permit")]),
            read(&[answers("permit"), share])
        );
    }

    #[test]
    fn recording_does_not_depend_on_order() {
        for directives in [
            [answers("deny"), answers("permit")],
            [answers("permit"), answers("deny")],
        ] {
            let (_d, path) = file();
            record(&path, &directives, "g1", Some(at(END))).unwrap();
            assert!(
                !decide_at(&path, true, at(NOW)),
                "deny prevails: {directives:?}"
            );
        }
        let (_d, path) = file();
        record(
            &path,
            &[answers("permit"), answers("permit")],
            "g1",
            Some(at(END)),
        )
        .unwrap();
        assert!(decide_at(&path, false, at(NOW)));
    }

    #[test]
    fn with_nothing_seen_the_base_switch_decides() {
        let (_d, path) = file();
        assert!(decide_at(&path, true, at(NOW)));
        assert!(!decide_at(&path, false, at(NOW)));
        record(&path, &[directive("share", "deny")], "g1", Some(at(END))).unwrap();
        assert!(!path.exists(), "no Answers-on directive, nothing kept");
        assert!(decide_at(&path, true, at(NOW)));
    }

    #[test]
    fn a_permit_turns_it_on_whatever_the_base_switch_says() {
        let (_d, path) = file();
        record(&path, &[answers("permit")], "g1", Some(at(END))).unwrap();
        assert!(decide_at(&path, false, at(NOW)));
        assert!(decide_at(&path, true, at(NOW)));
    }

    #[test]
    fn a_deny_turns_it_off_whatever_the_base_switch_says_and_is_final() {
        let (_d, path) = file();
        record(&path, &[answers("permit")], "g1", Some(at(END))).unwrap();
        record(&path, &[answers("deny")], "g1", Some(at(END))).unwrap();
        assert!(!decide_at(&path, true, at(NOW)));
        // A later permit (never sent by Keyring after a deny) does not undo it, under any grant.
        record(&path, &[answers("permit")], "g2", Some(at(END))).unwrap();
        assert!(!decide_at(&path, true, at(NOW)));
        // Nor does serve starting again, or the grant being forgotten.
        forget_permit(&path, None);
        forget_permit(&path, Some("g2"));
        assert!(!decide_at(&path, true, at(NOW)));
        let kept: Seen = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert!(kept.denied);
    }

    #[test]
    fn a_permit_lapses_when_its_grant_ends_and_then_it_is_off() {
        let (_d, path) = file();
        record(&path, &[answers("permit")], "g1", Some(at(END))).unwrap();
        assert!(decide_at(&path, false, at("2026-11-30T15:59:59Z")));
        assert!(!decide_at(&path, false, at(END)));
        assert!(
            !decide_at(&path, true, at(END)),
            "once seen, the base switch no longer decides"
        );
        // A grant with no end it can use counts as ended.
        record(&path, &[answers("permit")], "g2", None).unwrap();
        assert!(!decide_at(&path, true, at(NOW)));
    }

    #[test]
    fn a_permit_is_forgotten_with_its_grant_only() {
        let (_d, path) = file();
        record(&path, &[answers("permit")], "g1", Some(at(END))).unwrap();
        forget_permit(&path, Some("other"));
        assert!(
            decide_at(&path, false, at(NOW)),
            "another grant's revocation"
        );
        forget_permit(&path, Some("g1"));
        assert!(!decide_at(&path, true, at(NOW)));
        // A new permit under a new grant counts again.
        record(&path, &[answers("permit")], "g2", Some(at(END))).unwrap();
        assert!(decide_at(&path, false, at(NOW)));
        forget_permit(&path, None);
        assert!(!decide_at(&path, true, at(NOW)), "serve starting again");
    }

    #[test]
    fn another_effect_is_not_a_permission_but_not_final() {
        let (_d, path) = file();
        record(&path, &[answers("permit")], "g1", Some(at(END))).unwrap();
        record(&path, &[answers("ask-first")], "g1", Some(at(END))).unwrap();
        assert!(!decide_at(&path, true, at(NOW)));
        record(&path, &[answers("permit")], "g1", Some(at(END))).unwrap();
        assert!(decide_at(&path, false, at(NOW)));
    }

    #[test]
    fn an_unreadable_file_is_off_and_a_deny_replaces_it() {
        let (_d, path) = file();
        std::fs::write(&path, "{ not json").unwrap();
        assert!(!decide_at(&path, true, at(NOW)));
        record(&path, &[answers("permit")], "g1", Some(at(END))).unwrap();
        assert!(
            !decide_at(&path, true, at(NOW)),
            "a permit does not overwrite an unreadable file: it may have held a deny"
        );
        record(&path, &[answers("deny")], "g1", Some(at(END))).unwrap();
        assert!(!decide_at(&path, true, at(NOW)));
        let kept: Seen = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert!(kept.denied);
    }

    #[test]
    fn record_and_forget_at_the_same_time_never_lose_a_deny_or_tear_the_file() {
        for round in 0..20 {
            let (_d, path) = file();
            record(&path, &[answers("permit")], "g1", Some(at(END))).unwrap();
            std::thread::scope(|s| {
                for i in 0..8 {
                    let path = &path;
                    s.spawn(move || {
                        for _ in 0..25 {
                            if i == 0 {
                                record(path, &[answers("deny")], "g1", Some(at(END))).unwrap();
                            } else if i % 2 == 0 {
                                record(path, &[answers("permit")], "g1", Some(at(END))).unwrap();
                            } else {
                                forget_permit(path, None);
                            }
                        }
                    });
                }
            });
            let kept: Seen = serde_json::from_str(&std::fs::read_to_string(&path).unwrap())
                .unwrap_or_else(|e| panic!("round {round}: torn file: {e}"));
            assert!(
                kept.denied && kept.permit.is_none(),
                "round {round}: {kept:?}"
            );
            let left: Vec<_> = std::fs::read_dir(path.parent().unwrap())
                .unwrap()
                .filter_map(Result::ok)
                .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
                .collect();
            assert!(left.is_empty(), "round {round}: temporary files left");
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_owner_only_whatever_a_leftover_temporary_file_had() {
        use std::os::unix::fs::PermissionsExt;
        let (_d, path) = file();
        // A leftover with a wide mode at every name the next writes could take.
        for n in 0..4 {
            let tmp = path.with_extension(format!("json.{}.{n}.tmp", std::process::id()));
            std::fs::write(&tmp, "{}").unwrap();
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o666)).unwrap();
        }
        record(&path, &[answers("permit")], "g1", Some(at(END))).unwrap();
        record(&path, &[answers("deny")], "g1", Some(at(END))).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn the_file_holds_no_directive_text_or_id() {
        let (_d, path) = file();
        record(&path, &[answers("permit")], "g1", Some(at(END))).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(
            !raw.contains("answer other people")
                && !raw.contains("urn:uuid:0d0d0d0d-0000-4000-8000-000000000001")
        );
        assert!(!raw.contains("directive"), "{raw}");
    }
}
