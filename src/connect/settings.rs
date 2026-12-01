//! The owner's settings for the agent, as Keyring last sent them (`keyring/agent/settings/1.0`, al-5 finding 5;
//! plan §3.13): `{ version, answersOthers, locale, handle }`, kept in the plugin's own owner-only file.
//!
//! With no file, "Answers other people" is **off** and the locale is `en`. The envelope decides what is applied: a
//! document of another major is refused there (`version-mismatch`) and never reaches this file, so the last good
//! settings stay; a higher minor's extra members are ignored here; an older settings document after a newer one is
//! refused there (`older-state`).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The locales Keyring is localised in; anything else is read as `en`.
pub const LOCALES: [&str; 3] = ["en", "fr", "pt-br"];

/// A handle as Keyring derives one (plan §3.6): one or more of `a-z`, `0-9` and `-`. Anything else is not taken, so
/// the plugin never matches a handle Keyring's own rule could not give; the handle already known stays.
pub fn handle_allowed(handle: &str) -> bool {
    !handle.is_empty()
        && handle
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The file, beside the configuration.
pub fn path_beside(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-settings.json")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    /// "Answers other people": off unless the owner turned it on.
    pub answers_others: bool,
    /// The owner's app language, for the fixed reply.
    pub locale: String,
    /// The agent's handle as Keyring derived and stored it, matched whole in a room.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            answers_others: false,
            locale: "en".into(),
            handle: None,
        }
    }
}

impl Settings {
    /// The settings at `path`, or the defaults when there are none or they cannot be read.
    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        crate::config::write_owner_only(path, &serde_json::to_string_pretty(self)?)
    }

    /// The settings an accepted `settings` payload sets. `answersOthers` is the one member the envelope requires; a
    /// missing or unknown `locale` reads as `en`, and a missing `handle`, or one outside `a-z`, `0-9` and `-` ([`handle_allowed`]), keeps the one already known.
    pub fn applied(&self, payload: &Map<String, Value>) -> Self {
        let locale = payload
            .get("locale")
            .and_then(Value::as_str)
            .filter(|l| LOCALES.contains(l))
            .unwrap_or("en")
            .to_string();
        Self {
            answers_others: payload
                .get("answersOthers")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            locale,
            handle: payload
                .get("handle")
                .and_then(Value::as_str)
                .filter(|h| handle_allowed(h))
                .map(str::to_string)
                .or_else(|| self.handle.clone()),
        }
    }
}

/// Whether the agent answers other people now (plan §3.13): the base switch in the settings at `path` (RM5), and, with
/// the `hcp` feature, the "Answers on" directive once one has been seen (B8, [`super::hcp::answers`]). Every place
/// that holds Off reads this.
pub fn answers_others(path: &Path) -> bool {
    answers_others_from(path, Settings::load(path).answers_others)
}

/// [`answers_others`] with the base switch already read from the settings at `path` (`base`): without the `hcp`
/// feature, `base` itself.
#[cfg_attr(not(feature = "hcp"), allow(unused_variables))]
pub fn answers_others_from(path: &Path, base: bool) -> bool {
    #[cfg(feature = "hcp")]
    let base = super::hcp::answers::decide_at(
        &super::hcp::answers::path_beside(path),
        base,
        chrono::Utc::now(),
    );
    base
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn answers_others_is_on_only_for_the_boolean_true() {
        let with = |v: Value| {
            Settings::default()
                .applied(json!({ "answersOthers": v }).as_object().unwrap())
                .answers_others
        };
        for not_a_boolean in [
            json!("true"),
            json!(1),
            json!(null),
            json!(["true"]),
            json!({ "on": true }),
        ] {
            assert!(!with(not_a_boolean.clone()), "{not_a_boolean}");
        }
        assert!(!with(json!(false)));
        // Control: the boolean true turns it on.
        assert!(with(json!(true)));
    }

    #[test]
    fn only_a_handle_keyrings_rule_could_give_is_taken() {
        let with = |h: &str| {
            json!({ "answersOthers": false, "handle": h })
                .as_object()
                .unwrap()
                .clone()
        };
        let s = Settings::default().applied(&with("notes-helper-7f3k"));
        assert_eq!(s.handle.as_deref(), Some("notes-helper-7f3k"));
        for bad in [
            "Notes-Helper-7f3k",
            "notes helper",
            "notes-helper-7f3k!",
            "café-7f3k",
            "",
        ] {
            // A bad handle is not taken: the one already known stays.
            assert_eq!(
                s.applied(&with(bad)).handle.as_deref(),
                Some("notes-helper-7f3k"),
                "{bad:?}"
            );
            assert_eq!(
                Settings::default().applied(&with(bad)).handle,
                None,
                "{bad:?}"
            );
        }
    }
}
