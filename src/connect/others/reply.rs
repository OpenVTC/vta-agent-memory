//! The fixed reply's text (plan §3.13): one per locale Keyring is localised in, from `messages.json`, which is
//! Keyring's own vector (`connected-agents/vectors/others-reply.json`) copied unchanged, so the two copies cannot drift:
//! as of `05b2173cb` on `feat/agent-connect`, blob `0a7ad087b36720f293a9f18f67eacec48fe7f9c8` (`git hash-object` against it
//! is the whole check).
//!
//! **Never an unreviewed wording.** Each locale's `source` says whether its text may be sent: English, the source text
//! (`plan §3.13`), always; another locale only once it is `{ "reviewed": "<date>" }`, which is set only on the reviewers'
//! word. Until then, and for a locale not there at all, the reply is in English.

use std::sync::OnceLock;

use serde_json::Value;

/// The vector, as vendored.
pub const MESSAGES: &str = include_str!("messages.json");

fn messages() -> &'static Value {
    static PARSED: OnceLock<Value> = OnceLock::new();
    PARSED.get_or_init(|| {
        serde_json::from_str(MESSAGES).expect("messages.json is the vendored vector")
    })
}

/// The fixed reply in `locale`, or in English where that locale's wording is not reviewed.
pub fn fixed_reply(locale: &str) -> &'static str {
    reply_in(messages(), locale)
}

/// The fixed reply in `locale` from `vector`, by its `source` rule.
pub fn reply_in<'a>(vector: &'a Value, locale: &str) -> &'a str {
    let english = vector["en"].as_str().unwrap_or_default();
    let reviewed = locale == "en"
        || vector["source"][locale]
            .get("reviewed")
            .is_some_and(Value::is_string);
    match vector[locale].as_str() {
        Some(text) if reviewed && !text.is_empty() => text,
        _ => english,
    }
}
