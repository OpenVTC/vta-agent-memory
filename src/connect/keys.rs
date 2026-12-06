//! The keys a pairing uses, and what is kept about one while it is under way (the Keyring wallet's agent connect
//! plan, §3.2 and §3.12 `keys`).
//!
//! A pairing mints a throwaway `did:key` `K_t`. Its private half goes straight into this crate's session store,
//! exactly as `init` does for a memory agent ([`crate::enrol`]), and is never returned, printed, logged or written
//! anywhere else; on the first successful authentication the session store rotates it to `K_a` (`acl/swap-key`) and
//! drops it. No key is ever taken from, or put on, a command line (the plan's §3.12: "never on a command line").
//!
//! What a pairing does keep is [`PendingPairing`]: the identity awaiting a grant, the one VTA it may be granted at,
//! the link's own id and deadline, and what the agent asked for. It holds no key, and is still written owner-only,
//! because it names an identity awaiting a grant.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::write_owner_only;

const PENDING_PAIRING_VERSION: u8 = 1;

/// Session key for one pairing of the default agent at `vta_did`, named by the pairing link's own `link_id`
/// ([`session_key_in_slot`] of the default slot). Its own namespace, so it never collides with a memory agent's
/// (`agent:<context>`, [`crate::enrol::session_key_for`]) or with `pnm`'s (`vta:`).
pub fn session_key_for_pairing(vta_did: &str, link_id: &str) -> String {
    session_key_in_slot(&session_key_for_agent(vta_did, DEFAULT_AGENT_NAME), link_id)
}

/// The name `pair` registers an agent under when `--name` is not given.
pub const DEFAULT_AGENT_NAME: &str = "vta-agent-memory";

/// The slot of the agent called `name` at `vta_did`: `connect:<vta>` for the default name, `connect:<vta>#<name>` for
/// any other, so two agents at one VTA never share a key. A slot names *which agent*; the key a pairing actually
/// stores is [`session_key_in_slot`], one per pairing.
pub fn session_key_for_agent(vta_did: &str, name: &str) -> String {
    let name = name.trim();
    if name.is_empty() || name == DEFAULT_AGENT_NAME {
        format!("connect:{vta_did}")
    } else {
        format!("connect:{vta_did}#{name}")
    }
}

/// The session key of one pairing in `slot`: `<slot>@<link id>`.
///
/// **One key per pairing, never one per slot.** Minting a pairing stores its throwaway `K_t` under its key at once,
/// long before the owner approves anything. Were the key the slot itself, pairing again (`pair --force`) would
/// overwrite the working agent's `K_a` there and then, and a link that expired, a Ctrl-C or a grant that failed its
/// checks would leave this machine with no identity that signs in. With a key of its own, the working pairing is
/// untouched until the new one is confirmed and its config written; only then is the old one retired.
pub fn session_key_in_slot(slot: &str, link_id: &str) -> String {
    format!("{slot}@{link_id}")
}

/// Whether `session_key` belongs to `slot`: one pairing in it (`<slot>@<link id>`), or the slot itself (a pairing made
/// before keys were per pairing). Another agent's slot never matches: `connect:<vta>#b@x` is not in `connect:<vta>`.
pub fn is_in_slot(session_key: &str, slot: &str) -> bool {
    match session_key.strip_prefix(slot) {
        Some("") => true,
        Some(rest) => rest
            .strip_prefix('@')
            .is_some_and(|id| !id.is_empty() && !id.contains(['@', '#'])),
        None => false,
    }
}

/// Refuses an agent name that could make one agent's slot look like another's, or like one pairing in a slot: `#`
/// and `@` are the separators [`session_key_for_agent`] and [`session_key_in_slot`] use.
pub fn check_agent_name(name: &str) -> anyhow::Result<()> {
    if name.contains(['#', '@']) {
        anyhow::bail!("an agent name cannot contain `#` or `@`: {name:?}");
    }
    Ok(())
}

/// What the agent asks for in the pairing link: the phone shows it on Approve as a starting choice the owner can
/// change. Names only, never a key or a grant: what is granted is the owner's choice, written by the phone.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestedScope {
    /// Memory capabilities, as the VTA names them (`memory-read`, `memory-write`).
    pub capabilities: Vec<String>,
    /// Purposes, as registered names (`personalisation`, `taskExecution`).
    pub purposes: Vec<String>,
}

/// What a pairing under way keeps. **Holds no key**: the throwaway is already in the session store.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingPairing {
    pub version: u8,
    /// The throwaway `did:key` `K_t` the link carries in `_from`, awaiting the owner's grant.
    pub ephemeral_did: String,
    /// The one VTA this pairing may be granted at: the owner's, pinned before the link was shown. A grant or an
    /// answer naming another VTA is refused, and nothing is enrolled.
    pub pinned_vta_did: String,
    /// The link's `_id`, a fresh random value per pairing.
    pub link_id: String,
    /// The link's `_exp`, in seconds since the epoch: its own deadline, at most 300 s after it was shown. Not the
    /// grant's expiry, which is the owner's choice on the phone.
    pub link_exp: u64,
    /// What the agent asked for, if anything; absent when it asks nothing and the phone shows its own default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested: Option<RequestedScope>,
    /// Session store coordinates, so the rest of the pairing opens exactly what was minted.
    pub session_key: String,
    pub sessions_dir: PathBuf,
    /// When the owner's grant first let the agent in (seconds since the epoch). The session store has rotated off
    /// `K_t` by then, so a pairing with this set is not started over without `--force`. Absent until then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticated_at: Option<u64>,
}

impl PendingPairing {
    /// A pairing's record, before anything is written.
    pub fn new(
        ephemeral_did: impl Into<String>,
        pinned_vta_did: impl Into<String>,
        link_id: impl Into<String>,
        link_exp: u64,
        requested: Option<RequestedScope>,
        sessions_dir: PathBuf,
    ) -> Self {
        let pinned_vta_did = pinned_vta_did.into();
        let link_id = link_id.into();
        Self {
            version: PENDING_PAIRING_VERSION,
            ephemeral_did: ephemeral_did.into(),
            session_key: session_key_for_pairing(&pinned_vta_did, &link_id),
            pinned_vta_did,
            link_id,
            link_exp,
            requested,
            sessions_dir,
            authenticated_at: None,
        }
    }

    /// The same pairing, kept in `slot` (a named agent's own) instead of the VTA's default one: its key is this
    /// pairing's own in that slot ([`session_key_in_slot`]), never the slot's working key.
    #[must_use]
    pub fn in_slot(mut self, slot: &str) -> Self {
        self.session_key = session_key_in_slot(slot, &self.link_id);
        self
    }

    /// Where the record lives, beside the config it leads to.
    pub fn path_beside(config_path: &Path) -> PathBuf {
        config_path.with_file_name("pending-pairing.json")
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        write_owner_only(path, &serde_json::to_string_pretty(self)?)
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            anyhow::anyhow!(
                "no pairing under way at {} ({e}): run `vta-agent-memory pair` first",
                path.display()
            )
        })?;
        let pending: Self = serde_json::from_str(&raw)?;
        anyhow::ensure!(
            pending.version == PENDING_PAIRING_VERSION,
            "{} was written by another version of this plugin (version {}); start the pairing again",
            path.display(),
            pending.version
        );
        Ok(pending)
    }

    /// Whether `vta_did` is the VTA this pairing may be granted at. Anything else is refused.
    pub fn is_pinned(&self, vta_did: &str) -> bool {
        self.pinned_vta_did == vta_did
    }

    /// Whether the link has passed its own deadline at `now` (seconds since the epoch).
    pub fn link_expired(&self, now: u64) -> bool {
        now > self.link_exp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending() -> PendingPairing {
        PendingPairing::new(
            "did:key:z6MkTemp",
            "did:webvh:owner.example:vta",
            "Zp3kq9X2mT8vL1sR6wYb0a",
            1_800_000_300,
            Some(RequestedScope {
                capabilities: vec!["memory-read".into(), "memory-write".into()],
                purposes: vec!["personalisation".into(), "taskExecution".into()],
            }),
            PathBuf::from("/tmp/sessions"),
        )
    }

    #[test]
    fn the_pending_file_carries_no_key_material() {
        let json = serde_json::to_string(&pending()).unwrap();
        for word in [
            "privateKey",
            "private_key",
            "secret",
            "seed",
            "privateKeyMultibase",
            "jwk",
        ] {
            assert!(
                !json.to_lowercase().contains(&word.to_lowercase()),
                "{word} in {json}"
            );
        }
    }

    #[test]
    fn pending_round_trips_and_is_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = PendingPairing::path_beside(&dir.path().join("config.json"));
        assert_eq!(path.file_name().unwrap(), "pending-pairing.json");
        pending().save(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let back = PendingPairing::load(&path).unwrap();
        assert_eq!(back.ephemeral_did, "did:key:z6MkTemp");
        assert_eq!(
            back.session_key,
            "connect:did:webvh:owner.example:vta@Zp3kq9X2mT8vL1sR6wYb0a"
        );
        assert_eq!(back.requested, pending().requested);
    }

    #[test]
    fn nothing_asked_is_absent_from_the_file_not_an_empty_ask() {
        let mut p = pending();
        p.requested = None;
        let json = serde_json::to_string(&p).unwrap();
        assert!(!json.contains("requested"), "{json}");
    }

    #[test]
    fn a_missing_pending_file_points_at_pair() {
        let err = PendingPairing::load(Path::new("/nonexistent/pending-pairing.json")).unwrap_err();
        assert!(err.to_string().contains("vta-agent-memory pair"), "{err}");
    }

    #[test]
    fn a_pending_file_from_another_version_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pending-pairing.json");
        let mut p = pending();
        p.version = 9;
        p.save(&path).unwrap();
        assert!(
            PendingPairing::load(&path)
                .unwrap_err()
                .to_string()
                .contains("version 9")
        );
    }

    #[test]
    fn only_the_pinned_vta_is_accepted() {
        let p = pending();
        assert!(p.is_pinned("did:webvh:owner.example:vta"));
        assert!(!p.is_pinned("did:webvh:someone-else.example:vta"));
    }

    #[test]
    fn the_link_expires_after_its_own_deadline_only() {
        let p = pending();
        assert!(!p.link_expired(1_800_000_300));
        assert!(p.link_expired(1_800_000_301));
    }

    #[test]
    fn pairing_sessions_never_collide_with_memory_agents_or_pnm() {
        let key = session_key_for_pairing("did:webvh:owner.example:vta", "link1");
        assert!(!key.starts_with("agent:"));
        assert!(!key.starts_with("vta:"));
        assert_ne!(
            key,
            crate::enrol::session_key_for("did:webvh:owner.example:vta")
        );
    }

    #[test]
    fn each_pairing_has_a_session_key_of_its_own() {
        // Pairing again at the same VTA must not mint over the working agent's key.
        let vta = "did:webvh:owner.example:vta";
        assert_ne!(
            session_key_for_pairing(vta, "link1"),
            session_key_for_pairing(vta, "link2")
        );
        assert!(session_key_for_pairing(vta, "link1").starts_with("connect:"));
    }
}
