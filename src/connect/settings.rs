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
    /// missing or unknown `locale` reads as `en`, and a missing `handle` keeps the one already known.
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
                .map(str::to_string)
                .or_else(|| self.handle.clone()),
        }
    }
}
