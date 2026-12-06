//! Memory slots by the names the person gave them.
//!
//! A paired agent is bound to one or more VTA contexts ("slots"). Their ids are random; the person knows them by
//! the name they typed in Keyring ("General", "School"). This module turns the ids into names for the model:
//!
//! - [`SlotNames`] reads `vta/contexts/list/1.0` (the contexts the caller can reach, each with `id` and `name`) on the
//!   first memory call, keeps the answer for a few minutes and reads it again when a name is not found.
//! - [`Slots`] is the bound set with those names: it resolves the `memory` argument (a name, or an id) and picks the
//!   default slot for a save.
//!
//! When the names cannot be read the id stands in for the name inside the plugin only, nothing is cached, and the
//! tool result tells the model to ask the person which memory they mean. A memory call never fails because of it.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::store::Store;

/// How long a read list of names is used before it is read again.
const NAMES_TTL: Duration = Duration::from_secs(300);

/// What the model is told when the names could not be read.
pub const NAMES_UNAVAILABLE: &str = "Memory names could not be read right now. Do not guess which memory is \
    meant and do not print identifiers: ask the person which memory they mean.";

/// The name of the slot a save goes to when none is given and it exists.
const DEFAULT_NAME: &str = "General";

/// One bound slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    /// The context id.
    pub id: String,
    /// The name the person gave it, when it could be read.
    pub name: Option<String>,
}

/// Why a `memory` argument matched no single slot. The text is for the model: it names slots by name only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unresolved {
    /// No bound slot has that name (or id).
    Unknown(String),
    /// More than one bound slot has that name.
    Ambiguous(String),
}

impl Unresolved {
    /// The message for the model.
    pub fn message(&self) -> String {
        match self {
            Unresolved::Unknown(m) | Unresolved::Ambiguous(m) => m.clone(),
        }
    }
}

/// The bound slots with their names, and the one a save goes to by default.
#[derive(Debug, Clone)]
pub struct Slots {
    slots: Vec<Slot>,
    /// Whether every slot has a name.
    names_known: bool,
    default: String,
}

impl Slots {
    /// `ids` are the bound contexts, the store's own context first; `names` maps context id to name, when read.
    /// `preferred` is the context id the owner chose as the default in Keyring's settings; it counts only when it is
    /// one of `ids`.
    pub fn build(
        ids: &[&str],
        names: Option<&BTreeMap<String, String>>,
        preferred: Option<&str>,
    ) -> Self {
        let slots: Vec<Slot> = ids
            .iter()
            .map(|id| Slot {
                id: (*id).to_string(),
                name: names
                    .and_then(|n| n.get(*id))
                    .map(|n| n.trim().to_string())
                    .filter(|n| !n.is_empty()),
            })
            .collect();
        let names_known = !slots.is_empty() && slots.iter().all(|s| s.name.is_some());
        let default = Self::pick_default(&slots, preferred);
        Self {
            slots,
            names_known,
            default,
        }
    }

    /// The owner's chosen slot if it is bound, else "General" if a slot has that name, else the first by name (not by
    /// id); with no names, the store's own context.
    fn pick_default(slots: &[Slot], preferred: Option<&str>) -> String {
        if let Some(p) = preferred.map(str::trim)
            && let Some(s) = slots.iter().find(|s| s.id == p)
        {
            return s.id.clone();
        }
        let named = || slots.iter().filter(|s| s.name.is_some());
        if let Some(g) = named().find(|s| {
            s.name
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(DEFAULT_NAME))
        }) {
            return g.id.clone();
        }
        named()
            .min_by_key(|s| (s.name.as_deref().unwrap_or("").to_lowercase(), s.id.clone()))
            .or_else(|| slots.first())
            .map(|s| s.id.clone())
            .unwrap_or_default()
    }

    /// Whether every slot's name is known.
    pub fn names_known(&self) -> bool {
        self.names_known
    }

    /// The id of the slot a save goes to when none is named.
    pub fn default_id(&self) -> &str {
        &self.default
    }

    /// The slot with this id.
    pub fn by_id(&self, id: &str) -> Option<&Slot> {
        self.slots.iter().find(|s| s.id == id)
    }

    /// The name of the slot with this id, if known.
    pub fn name_of(&self, id: &str) -> Option<&str> {
        self.by_id(id).and_then(|s| s.name.as_deref())
    }

    /// The names of the slots that have one, in name order.
    pub fn names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self
            .slots
            .iter()
            .filter_map(|s| s.name.as_deref())
            .collect();
        names.sort_by_key(|n| n.to_lowercase());
        names
    }

    /// The slot id a `memory` argument means: absent or blank is the default; an exact id is accepted as it always
    /// was; otherwise a name, trimmed and compared without regard to case, which must match exactly one slot.
    pub fn resolve(&self, memory: Option<&str>) -> Result<&str, Unresolved> {
        let wanted = memory.map(str::trim).filter(|m| !m.is_empty());
        let Some(wanted) = wanted else {
            return Ok(self.default_id());
        };
        if let Some(s) = self.by_id(wanted) {
            return Ok(&s.id);
        }
        let lower = wanted.to_lowercase();
        let hits: Vec<&Slot> = self
            .slots
            .iter()
            .filter(|s| s.name.as_deref().is_some_and(|n| n.to_lowercase() == lower))
            .collect();
        match hits.as_slice() {
            [one] => Ok(&one.id),
            [] => Err(Unresolved::Unknown(self.unknown_message(wanted))),
            _ => Err(Unresolved::Ambiguous(format!(
                "more than one memory is called `{wanted}`; ask the person which one they mean (they can rename \
                 one in Keyring). Memories: {}.",
                self.list_for_humans()
            ))),
        }
    }

    fn unknown_message(&self, wanted: &str) -> String {
        if self.names_known {
            format!(
                "no memory called `{wanted}`. Ask the person which memory they mean; the ones you can use are: {}.",
                self.list_for_humans()
            )
        } else {
            format!(
                "no memory matches `{wanted}`. {NAMES_UNAVAILABLE}{}",
                if self.names().is_empty() {
                    String::new()
                } else {
                    format!(" Known names: {}.", self.list_for_humans())
                }
            )
        }
    }

    fn list_for_humans(&self) -> String {
        let names = self.names();
        if names.is_empty() {
            "(names unavailable)".to_string()
        } else {
            names.join(", ")
        }
    }

    /// `{ "name": "School", "id": "..." }`: the name to show, the id to keep out of the text. The name is null
    /// when it could not be read.
    pub fn describe(&self, id: &str) -> Value {
        json!({ "name": self.name_of(id), "id": id })
    }

    /// The person-facing way to refer to a slot in a sentence. With no name, it says only that the name could not be
    /// read: never that the person chose it (they may have chosen nothing), and never the id, which stays out of the
    /// text.
    pub fn phrase(&self, id: &str) -> String {
        match self.name_of(id) {
            Some(n) => n.to_string(),
            None => "one of your memories (its name could not be read just now)".to_string(),
        }
    }

    /// Add `memory` (name and id) to a tool result and, when names are unavailable, the note saying so.
    pub fn stamp(&self, out: &mut Value, id: &str) {
        out["memory"] = self.describe(id);
        self.note_into(out);
    }

    /// Add the names-unavailable note when it applies.
    pub fn note_into(&self, out: &mut Value) {
        if !self.names_known {
            out["memoryNamesNote"] = Value::String(NAMES_UNAVAILABLE.to_string());
        }
    }

    /// `memory_context`'s list: name, whether saves go there by default, and the id apart from the name.
    pub fn listing(&self) -> Vec<Value> {
        let mut slots: Vec<&Slot> = self.slots.iter().collect();
        slots.sort_by_key(|s| (s.name.as_deref().map(str::to_lowercase), s.id.clone()));
        slots
            .into_iter()
            .map(|s| json!({ "name": s.name, "isDefault": s.id == self.default, "id": s.id }))
            .collect()
    }
}

/// Reads and keeps the slot names.
#[derive(Default)]
pub struct SlotNames {
    cache: tokio::sync::Mutex<Option<(Instant, BTreeMap<String, String>)>>,
    logged: AtomicBool,
}

impl SlotNames {
    /// The store's bound slots with their names. `refresh` reads the names again whatever the cache holds (a name
    /// the caller used was not found: it may have been renamed). Never fails: unreadable names give slots without.
    pub async fn slots(&self, store: &Store, refresh: bool, preferred: Option<&str>) -> Slots {
        let ids = store.memories();
        let mut cache = self.cache.lock().await;
        let covers = |c: &BTreeMap<String, String>| ids.iter().all(|id| c.contains_key(*id));
        if !refresh
            && let Some((at, names)) = cache.as_ref()
            && at.elapsed() < NAMES_TTL
            && covers(names)
        {
            return Slots::build(&ids, Some(names), preferred);
        }
        match store.client().list_contexts().await {
            Ok(list) => {
                let names: BTreeMap<String, String> =
                    list.contexts.into_iter().map(|c| (c.id, c.name)).collect();
                let slots = Slots::build(&ids, Some(&names), preferred);
                *cache = Some((Instant::now(), names));
                slots
            }
            Err(e) => {
                if !self.logged.swap(true, Ordering::Relaxed) {
                    tracing::info!(error = %e, "memory names could not be read; memories are not named for the model");
                }
                // Names read earlier still serve a rename-only staleness; nothing new is cached.
                match cache.as_ref() {
                    Some((_, names)) if covers(names) => Slots::build(&ids, Some(names), preferred),
                    _ => Slots::build(&ids, None, preferred),
                }
            }
        }
    }

    /// The slots for `ids` from what is already cached, without calling the VTA.
    pub async fn peek(&self, ids: &[&str], preferred: Option<&str>) -> Slots {
        let cache = self.cache.lock().await;
        Slots::build(ids, cache.as_ref().map(|(_, n)| n), preferred)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(i, n)| (i.to_string(), n.to_string()))
            .collect()
    }

    fn slots(pairs: &[(&str, &str)]) -> Slots {
        let ids: Vec<&str> = pairs.iter().map(|(i, _)| *i).collect();
        Slots::build(&ids, Some(&names(pairs)), None)
    }

    #[test]
    fn a_name_resolves_trimmed_and_without_regard_to_case() {
        let s = slots(&[
            ("keyring-memory-b", "General"),
            ("keyring-memory-a", "School"),
        ]);
        assert_eq!(s.resolve(Some("  school ")), Ok("keyring-memory-a"));
        assert_eq!(s.resolve(Some("GENERAL")), Ok("keyring-memory-b"));
    }

    #[test]
    fn an_id_is_still_accepted() {
        let s = slots(&[
            ("keyring-memory-b", "General"),
            ("keyring-memory-a", "School"),
        ]);
        assert_eq!(s.resolve(Some("keyring-memory-a")), Ok("keyring-memory-a"));
    }

    #[test]
    fn an_unknown_name_lists_the_available_names_and_no_ids() {
        let s = slots(&[
            ("keyring-memory-b", "General"),
            ("keyring-memory-a", "School"),
        ]);
        let Err(Unresolved::Unknown(m)) = s.resolve(Some("Work")) else {
            panic!("unknown expected")
        };
        assert!(m.contains("General, School"), "{m}");
        assert!(!m.contains("keyring-memory"), "{m}");
    }

    #[test]
    fn a_name_two_slots_share_is_ambiguous() {
        let s = slots(&[
            ("keyring-memory-b", "School"),
            ("keyring-memory-a", "school"),
        ]);
        let Err(Unresolved::Ambiguous(m)) = s.resolve(Some("SCHOOL")) else {
            panic!("ambiguous expected")
        };
        assert!(m.contains("more than one"), "{m}");
        assert!(!m.contains("keyring-memory"), "{m}");
    }

    #[test]
    fn the_default_is_general_when_there_is_one() {
        let s = slots(&[
            ("keyring-memory-a", "Archive"),
            ("keyring-memory-z", " general "),
        ]);
        assert_eq!(s.resolve(None), Ok("keyring-memory-z"));
        assert_eq!(s.resolve(Some("  ")), Ok("keyring-memory-z"));
    }

    #[test]
    fn the_owners_chosen_id_wins_over_general_only_when_it_is_bound() {
        let pairs = [
            ("keyring-memory-a", "Work"),
            ("keyring-memory-z", "General"),
        ];
        let ids: Vec<&str> = pairs.iter().map(|(i, _)| *i).collect();
        let n = names(&pairs);
        let with = |p: Option<&str>| Slots::build(&ids, Some(&n), p);
        assert_eq!(
            with(Some("keyring-memory-a")).default_id(),
            "keyring-memory-a"
        );
        assert_eq!(
            with(Some(" keyring-memory-a ")).default_id(),
            "keyring-memory-a"
        );
        // Not bound, or a name rather than an id: the name rule stands.
        assert_eq!(
            with(Some("keyring-memory-q")).default_id(),
            "keyring-memory-z"
        );
        assert_eq!(with(Some("Work")).default_id(), "keyring-memory-z");
        assert_eq!(with(None).default_id(), "keyring-memory-z");
        // It also holds when the names could not be read.
        let unnamed = Slots::build(&ids, None, Some("keyring-memory-z"));
        assert_eq!(unnamed.default_id(), "keyring-memory-z");
        // The listing (and so memory_context's isDefault and newMemoriesGoTo) follows the chosen one.
        let chosen = with(Some("keyring-memory-a"));
        let l = chosen.listing();
        assert_eq!(
            l[0],
            json!({ "name": "General", "isDefault": false, "id": "keyring-memory-z" })
        );
        assert_eq!(
            l[1],
            json!({ "name": "Work", "isDefault": true, "id": "keyring-memory-a" })
        );
        assert_eq!(chosen.describe(chosen.default_id())["name"], "Work");
    }

    #[test]
    fn without_general_the_default_is_first_by_name_not_by_id() {
        // The id order is the reverse of the name order.
        let s = slots(&[("keyring-memory-a", "Work"), ("keyring-memory-z", "School")]);
        assert_eq!(s.default_id(), "keyring-memory-z");
    }

    #[test]
    fn without_names_the_first_bound_slot_is_the_default_and_names_are_unavailable() {
        let s = Slots::build(&["keyring-memory-q", "keyring-memory-a"], None, None);
        assert_eq!(s.default_id(), "keyring-memory-q");
        assert!(!s.names_known());
        // The id still resolves; a name never does.
        assert_eq!(s.resolve(Some("keyring-memory-a")), Ok("keyring-memory-a"));
        let Err(Unresolved::Unknown(m)) = s.resolve(Some("School")) else {
            panic!("unknown expected")
        };
        assert!(m.contains("ask the person"), "{m}");
        assert!(!m.contains("keyring-memory"), "{m}");
    }

    #[test]
    fn a_blank_name_counts_as_unnamed() {
        let s = slots(&[("keyring-memory-a", "  ")]);
        assert!(!s.names_known());
        assert_eq!(s.name_of("keyring-memory-a"), None);
    }

    #[test]
    fn the_listing_is_by_name_and_marks_the_default() {
        let s = slots(&[("keyring-memory-a", "Work"), ("keyring-memory-z", "School")]);
        let l = s.listing();
        assert_eq!(
            l[0],
            json!({ "name": "School", "isDefault": true, "id": "keyring-memory-z" })
        );
        assert_eq!(l[1]["name"], "Work");
        assert_eq!(l[1]["isDefault"], false);
    }

    #[test]
    fn a_result_without_names_carries_the_note_and_one_with_names_does_not() {
        let mut out = json!({});
        slots(&[("keyring-memory-a", "Work")]).stamp(&mut out, "keyring-memory-a");
        assert_eq!(out["memory"]["name"], "Work");
        assert!(out.get("memoryNamesNote").is_none());
        let mut out = json!({});
        Slots::build(&["keyring-memory-a"], None, None).stamp(&mut out, "keyring-memory-a");
        assert_eq!(out["memory"]["name"], Value::Null);
        assert!(
            out["memoryNamesNote"]
                .as_str()
                .unwrap()
                .contains("ask the person")
        );
    }
}
