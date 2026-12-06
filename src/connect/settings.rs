//! The owner's settings for the agent, as Keyring last sent them (`keyring/agent/settings/1.0`, al-5 finding 5;
//! plan §3.13): `{ version, answersOthers, locale, handle, defaultMemory }`, kept in the plugin's own owner-only file.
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
    /// The context id of the memory the owner chose as the default save slot. Only a bound memory counts; the
    /// plugin checks that where it picks the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_memory: Option<String>,
    /// The agent's memories as the owner's phone names them (Keyring's `memories`). The entry also reaches a room's
    /// persona contexts, and the VTA does not say which of its contexts are memories, so a memory granted after
    /// pairing is read only when it is named here as well as granted ([`crate::bound`]). Absent: the phone has not
    /// said, and no memory is added.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memories: Option<Vec<String>>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            answers_others: false,
            locale: "en".into(),
            handle: None,
            default_memory: None,
            memories: None,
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
            // Absent, blank or not a string clears it: the newest settings are the whole truth about it.
            default_memory: payload
                .get("defaultMemory")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .map(str::to_string),
            // The whole list each time, as for the rest: absent or not a list reads as "not said". Entries that are
            // not strings, or are blank, are left out; the rest are trimmed, sorted and taken once.
            memories: payload
                .get("memories")
                .and_then(Value::as_array)
                .map(|list| {
                    let mut ids: Vec<String> = list
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|m| !m.is_empty())
                        .map(str::to_string)
                        .collect();
                    ids.sort();
                    ids.dedup();
                    ids
                }),
        }
    }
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
    fn default_memory_is_taken_trimmed_and_cleared_by_later_settings() {
        let doc = |v: Value| v.as_object().unwrap().clone();
        let s = Settings::default().applied(&doc(
            json!({ "answersOthers": false, "defaultMemory": " ctx-1 ", "futureKey": 1 }),
        ));
        assert_eq!(s.default_memory.as_deref(), Some("ctx-1"));
        // Settings without it clear it; so do a blank or non-string value.
        for later in [
            json!({ "answersOthers": false }),
            json!({ "answersOthers": false, "defaultMemory": "  " }),
            json!({ "answersOthers": false, "defaultMemory": 7 }),
        ] {
            assert_eq!(s.applied(&doc(later)).default_memory, None);
        }
    }

    #[test]
    fn default_memory_survives_a_save_and_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connect-settings.json");
        let s = Settings {
            default_memory: Some("ctx-1".into()),
            ..Settings::default()
        };
        s.save(&path).unwrap();
        assert_eq!(Settings::load(&path), s);
        // A file written before the member existed still loads.
        std::fs::write(&path, r#"{"answersOthers":true,"locale":"fr"}"#).unwrap();
        assert_eq!(Settings::load(&path).default_memory, None);
    }

    #[test]
    fn memories_are_the_whole_list_each_time_and_absent_means_not_said() {
        let doc = |v: Value| v.as_object().unwrap().clone();
        let s = Settings::default().applied(&doc(json!({
            "answersOthers": false,
            "memories": [" ctx-b ", "ctx-a", "ctx-b", "", 7, null],
        })));
        assert_eq!(
            s.memories,
            Some(vec!["ctx-a".to_string(), "ctx-b".to_string()])
        );
        // A later settings without the list does not keep the old one: the phone has not said.
        assert_eq!(
            s.applied(&doc(json!({ "answersOthers": false }))).memories,
            None
        );
        assert_eq!(
            s.applied(&doc(json!({ "answersOthers": false, "memories": "ctx-a" })))
                .memories,
            None
        );
        // An empty list is said: no memories.
        assert_eq!(
            s.applied(&doc(json!({ "answersOthers": false, "memories": [] })))
                .memories,
            Some(Vec::new())
        );
        // Kept across a save and load.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connect-settings.json");
        s.save(&path).unwrap();
        assert_eq!(Settings::load(&path), s);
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
