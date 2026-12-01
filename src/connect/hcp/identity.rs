//! The HCP identity and its one owner (v2 plan §3.2 "one socket per DID", §3.4; working assumptions A2 and G5).
//!
//! **The identity.** The agent talks HCP as its own Ed25519 `did:key` (decision B2: the agent identity in phases P0
//! and P1), apart from the memory agent's `K_a`. It is minted on first use and kept in this crate's session store under
//! [`session_key_for_hcp`] (`hcp:<vta_did>`), as `pair` keeps a pairing's key (`connect:<vta_did>`) and `init` a
//! memory agent's (`agent:<context>`). The private half is never printed, logged or written anywhere else. The
//! identity holds no VTA ACL entry: it reaches the VTA only through the grant flow (G5).
//!
//! **One owner.** A mediator keeps one socket per DID, and two sessions for one DID fight over it. So exactly one
//! process at a time connects as the HCP identity (A2): the `hcp` CLI's `connect` or `ask`, which holds
//! [`OwnerLock`] for as long as it runs. A second one is refused before it opens a socket. The lock is an OS file lock
//! (`flock`), so a process that dies releases it, and there is nothing stale to clear. `status` and `follow` never
//! take it and never connect. The lock belongs to the identity, not to a configuration: it is keyed by the session
//! store's service and the session key, in one per-user directory ([`owner_lock_dir`]).

use std::fs::File;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use vta_sdk::session::SessionStore;
use vta_sdk::trust_task_sign::HolderKey;

use super::link::is_ed25519_did_key;

/// Session key for the HCP identity at `vta_did`. Its own namespace, apart from a pairing's (`connect:`), a memory
/// agent's (`agent:`) and `pnm`'s (`vta:`).
pub fn session_key_for_hcp(vta_did: &str) -> String {
    format!("hcp:{vta_did}")
}

/// The HCP identity: its DID, and its private key, which only this process holds. `Debug` never shows the key.
#[derive(Clone)]
pub struct HcpIdentity {
    pub did: String,
    private_key_multibase: String,
}

impl std::fmt::Debug for HcpIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HcpIdentity")
            .field("did", &self.did)
            .field("private_key_multibase", &"<redacted>")
            .finish()
    }
}

impl HcpIdentity {
    /// The key that signs this identity's documents.
    pub fn holder_key(&self) -> anyhow::Result<HolderKey> {
        HolderKey::from_did_key(&self.did, &self.private_key_multibase)
            .map_err(|e| anyhow::anyhow!("the HCP identity's key cannot sign: {e}"))
    }

    /// The private key, for the one place that needs it: opening the identity's TSP session.
    pub(crate) fn private_key_multibase(&self) -> &str {
        &self.private_key_multibase
    }
}

/// The HCP identity at `vta_did` from `store`, minted and stored on first use. Answers it and whether it was minted
/// now. A stored session that is not an Ed25519 `did:key` for this VTA is refused, never replaced.
pub fn load_or_create(store: &SessionStore, vta_did: &str) -> anyhow::Result<(HcpIdentity, bool)> {
    let key = session_key_for_hcp(vta_did);
    if let Some(s) = store.loaded_session(&key) {
        anyhow::ensure!(
            s.vta_did.as_deref() == Some(vta_did),
            "the session `{key}` names another VTA ({}); nothing was changed",
            s.vta_did.as_deref().unwrap_or("none")
        );
        anyhow::ensure!(
            is_ed25519_did_key(&s.client_did),
            "the session `{key}` is not an Ed25519 did:key ({}); nothing was changed",
            s.client_did
        );
        return Ok((
            HcpIdentity {
                did: s.client_did,
                private_key_multibase: s.private_key_multibase,
            },
            false,
        ));
    }
    let (did, private_key_multibase, _) = vta_sdk::did_key::generate_did_key()
        .map_err(|e| anyhow::anyhow!("minting the HCP identity: {e}"))?;
    store
        .store_direct(&key, &did, &private_key_multibase, vta_did)
        .map_err(|e| anyhow::anyhow!("keeping the HCP identity in the session store: {e}"))?;
    Ok((
        HcpIdentity {
            did,
            private_key_multibase,
        },
        true,
    ))
}

/// The HCP identity at `vta_did` from `store`, if one was minted. Never mints.
pub fn stored_did(store: &SessionStore, vta_did: &str) -> Option<String> {
    store
        .loaded_session(&session_key_for_hcp(vta_did))
        .map(|s| s.client_did)
}

/// Where owner locks live: one directory per user, whatever configuration or environment a process runs with, so two
/// processes that load the same identity (the same session store entry) still meet on one lock: `serve` started by a
/// host without `$XDG_RUNTIME_DIR` and `hcp connect` in a terminal with it alike. The user's cache directory
/// ([`owner_lock_dir_in`]), never the runtime directory, which only some sessions have.
pub fn owner_lock_dir() -> anyhow::Result<PathBuf> {
    dirs::cache_dir()
        .map(|d| owner_lock_dir_in(&d))
        .ok_or_else(|| anyhow::anyhow!("no cache directory for the HCP owner lock"))
}

/// The owner lock directory under the cache directory `cache`: `<cache>/vta-agent-memory/locks`, created owner-only
/// (0700) when the first lock is taken.
pub fn owner_lock_dir_in(cache: &Path) -> PathBuf {
    cache.join(crate::enrol::SERVICE_NAME).join("locks")
}

/// The owner lock's file for the identity stored under `session_key` in the session store `service`: keyed by the
/// store entry (the OS keyring keys it by service and key alone), so one identity has one lock wherever it is loaded
/// from.
pub fn owner_lock_path(dir: &Path, service: &str, session_key: &str) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(service.as_bytes());
    hasher.update([0]);
    hasher.update(session_key.as_bytes());
    let digest = hasher.finalize();
    let short: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    dir.join(format!("hcp-owner-{short}.lock"))
}

/// Proof that this process is the one owner of an HCP identity's socket. Released when dropped (or when the process
/// ends, however it ends).
#[derive(Debug)]
pub struct OwnerLock {
    _file: File,
    pub path: PathBuf,
}

impl OwnerLock {
    /// Take the owner lock in `dir` for the identity under `session_key` in store `service`, or fail at once when
    /// another process holds it.
    pub fn acquire(dir: &Path, service: &str, session_key: &str) -> anyhow::Result<Self> {
        use std::io::Write;
        let path = owner_lock_path(dir, service, session_key);
        let mut file = open_lock(&path)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => anyhow::bail!(
                "another process already owns the HCP identity `{session_key}` (lock {}). One process at a time \
                 connects as one DID: stop the other `hcp connect`, `hcp ask` or `serve` first.",
                path.display()
            ),
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(anyhow::anyhow!("locking {}: {e}", path.display()));
            }
        }
        // Who holds it, for a person looking: written only once the lock is ours.
        file.set_len(0)?;
        writeln!(
            file,
            "{}",
            serde_json::json!({ "sessionKey": session_key, "pid": std::process::id() })
        )?;
        Ok(Self { _file: file, path })
    }

    /// Whether some process holds the owner lock for `session_key` now. Takes and drops it at once when free.
    pub fn is_held(dir: &Path, service: &str, session_key: &str) -> bool {
        let path = owner_lock_path(dir, service, session_key);
        if !path.exists() {
            return false;
        }
        match open_lock(&path) {
            Ok(file) => matches!(file.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
            Err(_) => false,
        }
    }
}

fn open_lock(path: &Path) -> anyhow::Result<File> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(parent)?;
        // Owner-only even when it was made before (or by a tool with another umask).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
            {
                tracing::warn!(error = %e, dir = %parent.display(), "HCP: making the owner lock directory owner-only");
            }
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .map_err(|e| anyhow::anyhow!("opening {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use vta_sdk::session::SessionBackend;

    #[derive(Default, Clone)]
    struct MemBackend(Arc<Mutex<HashMap<String, String>>>);

    impl SessionBackend for MemBackend {
        fn load(&self, key: &str) -> Option<String> {
            self.0.lock().unwrap().get(key).cloned()
        }
        fn save(&self, key: &str, value: &str) -> Result<(), Box<dyn std::error::Error>> {
            self.0.lock().unwrap().insert(key.into(), value.into());
            Ok(())
        }
        fn clear(&self, key: &str) {
            self.0.lock().unwrap().remove(key);
        }
    }

    const VTA: &str = "did:webvh:QmScid:vta.example";

    #[test]
    fn the_identity_is_minted_once_and_kept_under_its_own_key() {
        let backend = MemBackend::default();
        let store = SessionStore::with_backend(Box::new(backend.clone()));
        let (first, minted) = load_or_create(&store, VTA).unwrap();
        assert!(minted);
        assert!(is_ed25519_did_key(&first.did), "{}", first.did);
        let (again, minted) = load_or_create(&store, VTA).unwrap();
        assert!(!minted);
        assert_eq!(again.did, first.did);
        assert_eq!(
            backend
                .0
                .lock()
                .unwrap()
                .keys()
                .cloned()
                .collect::<Vec<_>>(),
            vec![format!("hcp:{VTA}")]
        );
        assert_eq!(stored_did(&store, VTA).as_deref(), Some(first.did.as_str()));
        assert!(first.holder_key().is_ok());
    }

    #[test]
    fn the_key_is_never_in_debug() {
        let store = SessionStore::with_backend(Box::new(MemBackend::default()));
        let (id, _) = load_or_create(&store, VTA).unwrap();
        let shown = format!("{id:?}");
        assert!(!shown.contains(id.private_key_multibase()), "{shown}");
        assert!(shown.contains("redacted"));
    }

    #[test]
    fn a_stored_session_for_another_vta_or_not_a_did_key_is_refused_not_replaced() {
        let backend = MemBackend::default();
        let store = SessionStore::with_backend(Box::new(backend.clone()));
        let (did, key, _) = vta_sdk::did_key::generate_did_key().unwrap();
        store
            .store_direct(&session_key_for_hcp(VTA), &did, &key, "did:webvh:other")
            .unwrap();
        assert!(
            load_or_create(&store, VTA)
                .unwrap_err()
                .to_string()
                .contains("another VTA")
        );
        store
            .store_direct(&session_key_for_hcp(VTA), "did:webvh:x:y", &key, VTA)
            .unwrap();
        assert!(
            load_or_create(&store, VTA)
                .unwrap_err()
                .to_string()
                .contains("not an Ed25519 did:key")
        );
        assert_eq!(stored_did(&store, VTA).as_deref(), Some("did:webvh:x:y"));
    }

    #[test]
    fn hcp_sessions_never_collide_with_a_pairing_or_a_memory_agent() {
        let key = session_key_for_hcp(VTA);
        assert_ne!(key, crate::connect::keys::session_key_for_pairing(VTA));
        assert_ne!(key, crate::enrol::session_key_for(VTA));
        assert!(!key.starts_with("vta:"));
    }

    #[test]
    fn a_second_owner_for_one_identity_is_refused_and_the_lock_frees_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let locks = dir.path().join("locks");
        let key = session_key_for_hcp(VTA);
        assert!(!OwnerLock::is_held(&locks, "svc", &key));
        let first = OwnerLock::acquire(&locks, "svc", &key).unwrap();
        assert!(OwnerLock::is_held(&locks, "svc", &key));
        let err = OwnerLock::acquire(&locks, "svc", &key)
            .unwrap_err()
            .to_string();
        assert!(err.contains("already owns"), "{err}");
        // Another identity (another VTA, or another store) has its own lock.
        let other =
            OwnerLock::acquire(&locks, "svc", &session_key_for_hcp("did:webvh:other")).unwrap();
        let _elsewhere = OwnerLock::acquire(&locks, "other-svc", &key).unwrap();
        drop(first);
        assert!(!OwnerLock::is_held(&locks, "svc", &key));
        let _again = OwnerLock::acquire(&locks, "svc", &key).unwrap();
        drop(other);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(owner_lock_path(&locks, "svc", &key))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn the_lock_is_the_identity_s_not_the_configuration_s() {
        // Two configurations in two directories that load one identity (one store entry) meet on one lock.
        let dir = tempfile::tempdir().unwrap();
        let locks = dir.path().join("locks");
        let key = session_key_for_hcp(VTA);
        let a = owner_lock_path(&locks, "svc", &key);
        assert_eq!(a, owner_lock_path(&locks, "svc", &key));
        assert_ne!(a, owner_lock_path(&locks, "svc2", &key));
        let _held = OwnerLock::acquire(&locks, "svc", &key).unwrap();
        assert!(OwnerLock::acquire(&locks, "svc", &key).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn the_lock_directory_is_one_fixed_place_under_the_cache_and_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let cache = tempfile::tempdir().unwrap();
        let dir = owner_lock_dir_in(cache.path());
        assert_eq!(dir, cache.path().join("vta-agent-memory").join("locks"));
        // Made earlier with a looser mode: taking a lock makes it owner-only.
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _lock = OwnerLock::acquire(&dir, "svc", "hcp:did:webvh:vta").unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }
}
