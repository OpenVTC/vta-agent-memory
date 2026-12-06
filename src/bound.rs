//! Which memories a paired agent reads, kept in step with what its entry grants now.
//!
//! Pairing writes `Config::bound_contexts` once, from the VTA's `auth/whoami/0.1` answer. A memory the owner gives the
//! agent later, or takes away, changed only the VTA's entry: recall kept reading the memories of the day it paired,
//! and a restart read the same file again.
//!
//! So a paired agent asks again: at every connect, and while connected at most once a minute or as soon as the owner's
//! settings or a kept VDC grant change on disk. The answer moves the bound set two ways, from two sources:
//!
//! - **Removals from the VTA.** A bound memory the entry no longer reaches is dropped. The VTA is the authority on
//!   what the agent may read, and nothing has to tell the agent: a revoke is seen at the next ask.
//! - **Additions only where the VTA and the owner's phone agree.** The entry's scopes are every context it reaches
//!   (`ctx:<id>`), memories and a room's persona alike, with capabilities that are the entry's, not a context's, so
//!   the VTA cannot say which of them is a memory. Keyring can: its settings carry the agent's memories (`memories`).
//!   A context is added only when it is in both, so a room's persona never becomes a memory and the phone can never
//!   name one the VTA does not grant.
//!
//! The agent's own memory (`context_id`, where every write goes unless one is named) always stays. An agent set up by
//! `init` or `setup` (no bound set: one memory) is left as it is.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use vta_sdk::client::VtaClient;

use crate::config::Config;

/// How long a connected agent goes without asking the VTA again, when nothing on disk says to ask sooner.
pub const RECHECK: Duration = Duration::from_secs(60);

/// The bound set after asking: the bound memories the entry still reaches, the agent's own memory `own` whatever the
/// entry says, and every memory the owner names (`memories`) that the entry also reaches (`granted`). Sorted, without
/// duplicates. `memories` absent (the phone has not said) adds nothing.
pub fn reconcile(
    bound: &[String],
    own: &str,
    granted: &[String],
    memories: Option<&[String]>,
) -> Vec<String> {
    let mut out: Vec<String> = bound
        .iter()
        .filter(|c| c.as_str() == own || granted.contains(c))
        .cloned()
        .collect();
    if let Some(memories) = memories {
        out.extend(memories.iter().filter(|m| granted.contains(m)).cloned());
    }
    if !out.iter().any(|c| c == own) {
        out.push(own.to_string());
    }
    out.sort();
    out.dedup();
    out
}

/// The files whose change means "ask again now": the owner's settings (the `memories` they name) and the kept VDC
/// grant, both beside the config.
pub fn watched(config_path: &Path) -> [PathBuf; 2] {
    [
        crate::connect::settings::path_beside(config_path),
        crate::connect::profile::delegation_path(config_path),
    ]
}

/// Ask the VTA what this agent's entry reaches now, and when the bound set changes, write it to the config at
/// `config_path`. Returns the new set when it changed. `None` (nothing changed, nothing written) for an agent with no
/// bound set, or when the VTA could not be asked: what was bound stays bound.
pub async fn refresh(client: &VtaClient, config_path: &Path) -> Option<Vec<String>> {
    let cfg = Config::load(config_path).ok()?;
    if cfg.bound_contexts.is_empty() {
        return None;
    }
    let granted = match crate::connect::agent_enrol::granted(client).await {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!(
                error = %format!("{e:#}"),
                "the VTA was not asked which memories this agent's entry reaches; the bound memories stay as they are"
            );
            return None;
        }
    };
    let memories = crate::connect::settings::Settings::load(
        &crate::connect::settings::path_beside(config_path),
    )
    .memories;
    apply(config_path, cfg, &granted.contexts, memories.as_deref())
}

/// The half of [`refresh`] after the VTA answered: reconcile `cfg`'s bound set and, when it changed, save it. The new
/// set is returned even when the save fails (logged), so the running store reads what the entry grants now.
pub fn apply(
    config_path: &Path,
    mut cfg: Config,
    granted: &[String],
    memories: Option<&[String]>,
) -> Option<Vec<String>> {
    if cfg.bound_contexts.is_empty() {
        return None;
    }
    let next = reconcile(&cfg.bound_contexts, &cfg.context_id, granted, memories);
    if next == cfg.bound_contexts {
        return None;
    }
    tracing::info!(
        before = ?cfg.bound_contexts,
        after = ?next,
        "the memories this agent reads changed with its grant"
    );
    // Write the new set into the config as it is on disk now, not the copy read before the VTA was asked: a `pair`
    // that rewrote the config meanwhile must not be undone by a refresh writing the old pairing back. If the pairing
    // on disk is no longer the one that was reconciled, nothing is written.
    match Config::load(config_path) {
        Ok(mut now)
            if now.context_id == cfg.context_id
                && now.identity.session_key == cfg.identity.session_key
                && now.identity.vta_did == cfg.identity.vta_did =>
        {
            now.bound_contexts = next.clone();
            if let Err(e) = now.save(config_path) {
                tracing::warn!(error = %format!("{e:#}"), "the new bound memories were not written to the config");
            }
        }
        Ok(_) => {
            tracing::info!(
                "the config was re-paired while the grant was read; the new bound memories were not written"
            );
            return None;
        }
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "the new bound memories were not written to the config");
        }
    }
    cfg.bound_contexts = next.clone();
    Some(next)
}

/// When a connected agent asks again: never asked, [`RECHECK`] gone by, or a [`watched`] file changed since.
#[derive(Default)]
pub struct Due {
    last: Mutex<Option<(Instant, Vec<Option<SystemTime>>)>>,
}

impl Due {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether to ask now, at `now`, given the [`watched`] `files`; a yes counts as asked.
    pub fn take(&self, files: &[PathBuf], now: Instant) -> bool {
        let seen: Vec<Option<SystemTime>> = files
            .iter()
            .map(|f| std::fs::metadata(f).and_then(|m| m.modified()).ok())
            .collect();
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let due = match last.as_ref() {
            None => true,
            Some((at, before)) => now.saturating_duration_since(*at) >= RECHECK || *before != seen,
        };
        if due {
            *last = Some((now, seen));
        }
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;

    use serde_json::{Value, json};
    use vta_sdk::client::loopback::LoopbackSink;
    use vta_sdk::error::VtaError;

    fn v(ids: &[&str]) -> Vec<String> {
        ids.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_later_memory_is_added_when_the_vta_and_the_phone_both_name_it() {
        let out = reconcile(&v(&["a"]), "a", &v(&["a", "b"]), Some(&v(&["a", "b"])));
        assert_eq!(out, v(&["a", "b"]));
    }

    #[test]
    fn a_memory_the_entry_no_longer_reaches_is_dropped_and_the_own_one_stays() {
        // `c` was taken away; `a`, the agent's own, is kept even though this answer leaves it out.
        let out = reconcile(
            &v(&["a", "b", "c"]),
            "a",
            &v(&["b"]),
            Some(&v(&["a", "b", "c"])),
        );
        assert_eq!(out, v(&["a", "b"]));
    }

    #[test]
    fn control_a_context_the_entry_reaches_that_the_phone_does_not_call_a_memory_is_never_added() {
        // A room's persona context is on the entry too.
        let out = reconcile(
            &v(&["a"]),
            "a",
            &v(&["a", "room-persona"]),
            Some(&v(&["a"])),
        );
        assert_eq!(out, v(&["a"]));
    }

    #[test]
    fn control_a_memory_the_phone_names_that_the_entry_does_not_reach_is_never_added() {
        let out = reconcile(&v(&["a"]), "a", &v(&["a"]), Some(&v(&["a", "x"])));
        assert_eq!(out, v(&["a"]));
    }

    #[test]
    fn with_no_memories_from_the_phone_nothing_is_added_but_removals_still_apply() {
        let out = reconcile(&v(&["a", "b"]), "a", &v(&["a", "c"]), None);
        assert_eq!(out, v(&["a"]));
    }

    fn paired(dir: &Path, bound: &[&str]) -> PathBuf {
        let path = dir.join("config.json");
        let cfg = json!({
            "version": crate::config::CONFIG_VERSION,
            "contextId": bound[0],
            "identity": {
                "serviceName": "vta-agent-memory",
                "sessionKey": "agent:test",
                "sessionsDir": dir.join("sessions"),
                "vtaDid": "did:webvh:abc:example.com:vta",
                "operatorLogin": false,
            },
            "recallLimit": 8,
            "boundContexts": bound,
        });
        std::fs::write(&path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
        // Written again as the plugin writes it (pairing saves through `Config` too), so later writes compare alike.
        Config::load(&path).unwrap().save(&path).unwrap();
        path
    }

    fn settings(config_path: &Path, memories: &[&str]) {
        let s = json!({ "answersOthers": false, "locale": "en", "memories": memories });
        std::fs::write(
            crate::connect::settings::path_beside(config_path),
            serde_json::to_string(&s).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn apply_writes_a_changed_set_and_leaves_an_unchanged_config_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = paired(dir.path(), &["a"]);
        let cfg = Config::load(&path).unwrap();
        assert_eq!(
            apply(&path, cfg, &v(&["a", "b"]), Some(&v(&["b"]))),
            Some(v(&["a", "b"]))
        );
        assert_eq!(Config::load(&path).unwrap().bound_contexts, v(&["a", "b"]));
        // Asked again with the same answer: nothing changes and the file is not rewritten.
        let before = std::fs::read(&path).unwrap();
        let cfg = Config::load(&path).unwrap();
        assert_eq!(apply(&path, cfg, &v(&["a", "b"]), Some(&v(&["b"]))), None);
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn a_refresh_never_writes_an_old_pairing_back_over_a_new_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = paired(dir.path(), &["a"]);
        // Read before the VTA was asked...
        let read_then = Config::load(&path).unwrap();
        // ...and meanwhile `pair` wrote a new pairing.
        let mut repaired = Config::load(&path).unwrap();
        repaired.identity.session_key = "connect:did:webvh:abc:example.com:vta@new".into();
        repaired.recall_limit = 3;
        repaired.save(&path).unwrap();
        let after_pair = std::fs::read(&path).unwrap();
        assert_eq!(
            apply(&path, read_then, &v(&["a", "b"]), Some(&v(&["b"]))),
            None
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            after_pair,
            "the new pairing stands"
        );

        // Control: a change to some other field on the same pairing is kept, and the bound set is still written.
        let read_then = Config::load(&path).unwrap();
        let mut edited = Config::load(&path).unwrap();
        edited.recall_limit = 5;
        edited.save(&path).unwrap();
        assert_eq!(
            apply(&path, read_then, &v(&["a", "b"]), Some(&v(&["b"]))),
            Some(v(&["a", "b"]))
        );
        let now = Config::load(&path).unwrap();
        assert_eq!(now.bound_contexts, v(&["a", "b"]));
        assert_eq!(now.recall_limit, 5);
    }

    #[test]
    fn an_agent_with_no_bound_set_is_left_as_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let path = paired(dir.path(), &["a"]);
        let mut cfg = Config::load(&path).unwrap();
        cfg.bound_contexts.clear();
        assert_eq!(apply(&path, cfg, &v(&["a", "b"]), Some(&v(&["b"]))), None);
    }

    /// A VTA that answers `auth/whoami/0.1` for an `application` entry reaching `scopes`, or refuses it.
    struct Whoami {
        scopes: Option<Vec<String>>,
    }

    impl LoopbackSink for Whoami {
        fn dispatch(&self, type_uri: &str, _payload: &Value) -> Result<Value, VtaError> {
            assert!(
                type_uri.ends_with("/auth/whoami/0.1"),
                "only whoami is asked: {type_uri}"
            );
            match &self.scopes {
                Some(scopes) => Ok(json!({
                    "session": { "subject": "did:key:z6MkAgent" },
                    "roles": ["application"],
                    "scopes": scopes.iter().map(|c| format!("ctx:{c}")).collect::<Vec<_>>(),
                    "capabilities": [],
                })),
                None => Err(VtaError::Validation("unreachable".into())),
            }
        }
    }

    fn client(scopes: Option<&[&str]>) -> VtaClient {
        VtaClient::loopback(Arc::new(Whoami {
            scopes: scopes.map(v),
        }))
    }

    #[tokio::test]
    async fn refresh_takes_a_later_grant_the_phone_names_and_drops_a_revoked_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = paired(dir.path(), &["a", "old"]);
        settings(&path, &["a", "later", "old"]);
        // `old` was revoked, `later` granted, and the entry also reaches a room's persona.
        let got = refresh(&client(Some(&["a", "later", "room-persona"])), &path).await;
        assert_eq!(got, Some(v(&["a", "later"])));
        assert_eq!(
            Config::load(&path).unwrap().bound_contexts,
            v(&["a", "later"])
        );
    }

    #[tokio::test]
    async fn control_refresh_changes_nothing_when_the_vta_cannot_be_asked() {
        let dir = tempfile::tempdir().unwrap();
        let path = paired(dir.path(), &["a", "b"]);
        settings(&path, &["a", "b", "c"]);
        let before = std::fs::read(&path).unwrap();
        assert_eq!(refresh(&client(None), &path).await, None);
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn a_changed_bound_set_is_not_a_new_pairing_and_a_changed_memory_is() {
        let dir = tempfile::tempdir().unwrap();
        let path = paired(dir.path(), &["a"]);
        let before = crate::connect::owner::pairing_fingerprint(&path);
        let cfg = Config::load(&path).unwrap();
        assert!(apply(&path, cfg, &v(&["a", "b"]), Some(&v(&["b"]))).is_some());
        assert_eq!(crate::connect::owner::pairing_fingerprint(&path), before);
        // Control: the pairing's own memory changing is a new pairing.
        let mut cfg = Config::load(&path).unwrap();
        cfg.context_id = "b".into();
        cfg.save(&path).unwrap();
        assert_ne!(crate::connect::owner::pairing_fingerprint(&path), before);
    }

    #[test]
    fn due_asks_first_then_after_a_minute_or_when_a_watched_file_changes() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.json");
        let files = watched(&config);
        let due = Due::new();
        let t0 = Instant::now();
        assert!(due.take(&files, t0), "never asked: asks");
        assert!(
            !due.take(&files, t0 + Duration::from_secs(5)),
            "asked 5 s ago, nothing changed"
        );
        // The owner's settings arrive: ask now, not in a minute.
        std::fs::write(&files[0], "{}").unwrap();
        assert!(due.take(&files, t0 + Duration::from_secs(6)));
        assert!(!due.take(&files, t0 + Duration::from_secs(7)));
        assert!(
            due.take(&files, t0 + Duration::from_secs(6) + RECHECK),
            "a minute on: asks"
        );
    }
}
