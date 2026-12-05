//! Connecting to the VTA on first use, not at launch.
//!
//! Claude Code starts an MCP server when a session starts and takes what it
//! gets. A server that exits before speaking MCP does not appear as a broken
//! memory service — it does not appear at all: the memory tools are simply absent,
//! and the model has no way to tell anyone why, because the thing it would use
//! to say so is the thing that is missing.
//!
//! That is what connecting in `main` produced. An unreachable VTA, a laptop on
//! a train, a revoked ACL grant, or a machine where `setup` was never run all
//! ended the process with a message on stderr that nobody reads.
//!
//! So the server starts unconditionally and this type defers the work:
//!
//! - **The config is loaded on demand**, so `setup` can be run *during* a
//!   session and the next tool call picks it up. No restart.
//! - **The connection is made on demand**, and — because
//!   a `OnceCell`-style load does not cache errors — a failure is
//!   retried on the next call rather than latched for the life of the session.
//!   A VTA that comes back stops being a problem without anyone intervening.
//! - **Failures reach the model as tool errors**, which it can relay: "your
//!   memory service can't reach the VTA" is a useful thing to be told, and
//!   "run `vta-agent-memory setup`" is an actionable one.
//!
//! The cost is that the first memory call in a session pays the DIDComm
//! handshake. That is the right place for it — a session that never touches
//! memory now never opens a mediator socket at all.

use crate::config::Config;
use crate::store::Store;

/// A store that connects the first time it is actually needed.
pub struct LazyStore {
    config_path: std::path::PathBuf,
    /// The loaded config, kept until [`reload`](Self::reload) drops it so a changed pairing is read again.
    config: std::sync::RwLock<Option<std::sync::Arc<Config>>>,
    /// The connected store, replaceable: a dead mediator session is rebuilt by [`reset`](Self::reset), and the next
    /// use connects afresh. Handed out as `Arc`s, so a call in flight keeps the store it started with.
    store: tokio::sync::RwLock<Option<std::sync::Arc<Store>>>,
    /// Whether an operator-login config may be used. Read from the environment
    /// once, at construction. See [`Identity::ensure_permitted`].
    ///
    /// [`Identity::ensure_permitted`]: crate::config::Identity::ensure_permitted
    allow_operator_login: bool,
    /// Whether the connect keeps the mediator inbox rather than flushing it ([`LazyStore::keep_inbox`]).
    keep_inbox: std::sync::atomic::AtomicBool,
    /// When a paired agent asks the VTA again which memories its entry reaches ([`crate::bound`]).
    bound_due: crate::bound::Due,
}

impl LazyStore {
    /// Wrap a config path. Does no I/O — deliberately: the whole point is that
    /// construction cannot fail.
    pub fn new(config_path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            config_path: config_path.into(),
            config: std::sync::RwLock::new(None),
            store: tokio::sync::RwLock::new(None),
            allow_operator_login: crate::config::operator_login_allowed_by_env(),
            keep_inbox: std::sync::atomic::AtomicBool::new(false),
            bound_due: crate::bound::Due::new(),
        }
    }

    /// From the next connect on, keep the agent's mediator inbox instead of flushing it: for the process that owns the
    /// agent's chat, whose queued messages (introduction, grant, chats, room offers) must reach it. Not for a process
    /// without the owner (a standby `serve`, a CLI command): nothing would read what the stream delivers. Set before
    /// the owner connects; a session already open keeps the choice it connected with.
    pub fn keep_inbox(&self) {
        self.keep_inbox
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// A store that is already connected. Lets the MCP tools be exercised
    /// against the SDK's in-process loopback transport.
    #[cfg(test)]
    pub(crate) fn connected(store: Store) -> Self {
        Self {
            config_path: std::path::PathBuf::new(),
            config: std::sync::RwLock::new(None),
            store: tokio::sync::RwLock::new(Some(std::sync::Arc::new(store))),
            allow_operator_login: false,
            keep_inbox: std::sync::atomic::AtomicBool::new(false),
            bound_due: crate::bound::Due::new(),
        }
    }

    /// Override the environment's operator-login opt-in, so tests do not
    /// depend on (or change) the process environment.
    #[cfg(test)]
    fn allowing_operator_login(mut self, allow: bool) -> Self {
        self.allow_operator_login = allow;
        self
    }

    /// The loaded config, provided its identity is one this process may
    /// connect as. Checked before any connection is attempted.
    async fn usable_config(&self) -> anyhow::Result<std::sync::Arc<Config>> {
        let cfg = self.config().await?;
        cfg.identity.ensure_permitted(self.allow_operator_login)?;
        Ok(cfg)
    }

    /// The loaded config. Cheap — a local file read, no network.
    ///
    /// Kept separate from [`store`](Self::store) so diagnostics can answer
    /// "which VTA and which context?" while the VTA itself is unreachable.
    /// That is precisely when someone asks.
    pub async fn config(&self) -> anyhow::Result<std::sync::Arc<Config>> {
        if let Some(cfg) = self
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            return Ok(cfg.clone());
        }
        // Errors are not kept: a config that could not be read is read again on the next call.
        let cfg = std::sync::Arc::new(Config::load(&self.config_path)?);
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = Some(cfg.clone());
        Ok(cfg)
    }

    /// Forget the loaded config and the connection, so the next use reads the file again and connects afresh. For a
    /// pairing that changed on disk while `serve` ran.
    pub async fn reload(&self) {
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = None;
        self.reset().await;
    }

    /// The connected store, connecting on first use.
    ///
    /// Errors are **not** cached: `get_or_try_init` only stores a success, so a
    /// transient failure is retried on the next call.
    pub async fn store(&self) -> anyhow::Result<std::sync::Arc<Store>> {
        let held = self.store.read().await.as_ref().cloned();
        if let Some(store) = held {
            return Ok(self.rebound_if_due(store).await);
        }
        let mut slot = self.store.write().await;
        // Another caller may have connected while this one waited for the lock.
        if let Some(store) = slot.as_ref() {
            return Ok(store.clone());
        }
        let connected = {
            let cfg = (*self.usable_config().await?).clone();
            let context_id = cfg.context_id.clone();
            let bound = cfg.bound_contexts.clone();
            let purpose = cfg.purpose();
            // A paired agent asks the VTA what its entry reaches now as part of connecting ([`crate::bound`]); that
            // counts as asked for the next minute.
            let ask_bound = !bound.is_empty()
                && self.bound_due.take(
                    &crate::bound::watched(&self.config_path),
                    std::time::Instant::now(),
                );
            let config_path = self.config_path.clone();
            // The chat-owning session keeps the agent's mailbox through its own connect; every other session (a
            // standby `serve`, the room and turn sessions, a tool run with no pairing) reaches the VTA without
            // touching it.
            let keep_inbox = self.keep_inbox.load(std::sync::atomic::Ordering::Acquire);

            // The connect future is **not `Send`**: the session rung goes
            // through `SessionStore::connect_with_transport`, which returns
            // `Box<dyn Error>` and holds one across an await. An MCP tool
            // handler requires a `Send` future, so awaiting it directly
            // here does not compile.
            //
            // Driving it on a blocking-pool thread with `block_on` is the
            // fix that does not require changing the SDK: the future never
            // migrates between threads, so `Send` is not needed, and the
            // `VtaClient` it produces *is* `Send + Sync` (vta-mcp already
            // shares one across an rmcp handler). `block_on` from the
            // blocking pool is supported — what is forbidden is blocking
            // inside an async task, which this deliberately is not.
            let (client, signer, rebound) = tokio::task::spawn_blocking(move || {
                let client = tokio::runtime::Handle::current().block_on(async {
                    if keep_inbox {
                        cfg.to_agent_connect_keeping_inbox().connect().await
                    } else {
                        cfg.connect_without_mailbox().await
                    }
                })?;
                let rebound = if ask_bound {
                    tokio::runtime::Handle::current()
                        .block_on(crate::bound::refresh(&client, &config_path))
                } else {
                    None
                };
                // After connecting: the first connect of a freshly enrolled
                // identity rotates its key, and records are signed with the
                // one that survives. A session store read, so it belongs on
                // this blocking thread too.
                match cfg.signer() {
                    Ok(signer) => Ok((client, signer, rebound)),
                    Err(e) => {
                        tokio::runtime::Handle::current().block_on(client.shutdown());
                        Err(e)
                    }
                }
            })
            .await
            .map_err(|e| anyhow::anyhow!("the VTA connection task failed: {e}"))??;
            // The config on disk now holds the new bound set: read it again rather than keep the old one.
            if rebound.is_some() {
                *self.config.write().unwrap_or_else(|e| e.into_inner()) = None;
            }
            let bound = rebound.unwrap_or(bound);

            std::sync::Arc::new(
                Store::new(client, context_id)
                    .with_purpose(purpose)
                    .with_signer(signer)
                    .with_bound(bound),
            )
        };
        *slot = Some(connected.clone());
        Ok(connected)
    }

    /// `store` as it is, or, when a paired agent is due to ask again ([`crate::bound::Due`]) and its entry now reaches
    /// other memories, the same connection bound to them. The new store replaces `store` in the slot unless a
    /// reconnect replaced it meanwhile (that one read the config afresh). The VTA not answering keeps `store`.
    async fn rebound_if_due(&self, store: std::sync::Arc<Store>) -> std::sync::Arc<Store> {
        if store.bound().is_empty()
            || !self.bound_due.take(
                &crate::bound::watched(&self.config_path),
                std::time::Instant::now(),
            )
        {
            return store;
        }
        let Some(next) = crate::bound::refresh(store.client(), &self.config_path).await else {
            return store;
        };
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = None;
        let rebound = std::sync::Arc::new(store.rebound(next));
        let mut slot = self.store.write().await;
        if slot
            .as_ref()
            .is_some_and(|s| std::sync::Arc::ptr_eq(s, &store))
        {
            *slot = Some(rebound.clone());
        }
        rebound
    }

    /// Whether a connection has actually been established and is held now. A connect under way holds the slot's write
    /// lock, and has no store yet, so it answers no: this never says yes without a store.
    pub fn is_connected(&self) -> bool {
        self.connected_store().is_some()
    }

    /// The store, only if one is connected right now: never waits for a connect under way and never starts one.
    pub fn connected_store(&self) -> Option<std::sync::Arc<Store>> {
        self.store.try_read().ok().and_then(|s| s.clone())
    }

    /// Close the current connection and forget it, so the next [`store`](Self::store) connects afresh: for a
    /// mediator session the SDK reports dead ("the session is no longer live", `didcomm_session.rs:905-922`). A call
    /// still holding the old store finishes or fails on its own; nothing is retried here.
    pub async fn reset(&self) {
        let old = self.store.write().await.take();
        if let Some(store) = old {
            store.client().shutdown().await;
        }
    }

    /// Close the transport if one was ever opened.
    ///
    /// A DIDComm or TSP client owns a live, auto-reconnecting mediator socket
    /// that `Drop` cannot close, and the mediator permits one per DID — so a
    /// leaked client duels the next connection for that slot. A session that
    /// never touched memory has nothing to close, which is the other half of
    /// why connecting lazily is worth it.
    pub async fn shutdown(&self) {
        if let Some(store) = self.store.read().await.as_ref() {
            store.client().shutdown().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reset_forgets_the_store_so_the_next_use_connects_afresh() {
        struct Nothing;
        impl vta_sdk::client::loopback::LoopbackSink for Nothing {
            fn dispatch(
                &self,
                _: &str,
                _: &serde_json::Value,
            ) -> Result<serde_json::Value, vta_sdk::error::VtaError> {
                Err(vta_sdk::error::VtaError::Validation("nothing here".into()))
            }
        }
        let client = vta_sdk::client::VtaClient::loopback(std::sync::Arc::new(Nothing));
        let lazy = LazyStore::connected(Store::new(client, "ctx"));
        assert!(lazy.is_connected());
        let held = lazy.store().await.unwrap();
        lazy.reset().await;
        assert!(!lazy.is_connected());
        // The next use does not get the old store back: it connects, and with no configuration here that fails.
        assert!(lazy.store().await.is_err());
        // A caller that held the old store still has it.
        assert_eq!(held.context_id(), "ctx");
    }

    #[tokio::test]
    async fn a_connect_under_way_is_not_connected_and_is_never_waited_for() {
        struct Nothing;
        impl vta_sdk::client::loopback::LoopbackSink for Nothing {
            fn dispatch(
                &self,
                _: &str,
                _: &serde_json::Value,
            ) -> Result<serde_json::Value, vta_sdk::error::VtaError> {
                Err(vta_sdk::error::VtaError::Validation("nothing here".into()))
            }
        }
        let client = vta_sdk::client::VtaClient::loopback(std::sync::Arc::new(Nothing));
        let lazy = LazyStore::connected(Store::new(client, "ctx"));
        // Control: a connected store reads as connected.
        assert!(lazy.is_connected());
        assert!(lazy.connected_store().is_some());
        // A connect under way holds the write lock, as `store()` does for the whole connect.
        let held = lazy.store.write().await;
        assert!(
            !lazy.is_connected(),
            "no store is held while a connect is under way"
        );
        assert!(lazy.connected_store().is_none(), "and nothing waits for it");
        drop(held);
        assert!(lazy.is_connected());
    }

    fn missing() -> LazyStore {
        LazyStore::new("/nonexistent/vta-agent-memory/config.json")
    }

    #[tokio::test]
    async fn construction_never_fails_and_never_connects() {
        // The property the whole module exists for: whatever the state of the
        // config or the network, there is always a server to serve tools.
        let lazy = missing();
        assert!(!lazy.is_connected());
    }

    #[tokio::test]
    async fn a_missing_config_surfaces_as_an_error_the_model_can_relay() {
        // `Store` is not `Debug`, so `unwrap_err` is unavailable — match.
        let Err(err) = missing().store().await else {
            panic!("a missing config cannot produce a connected store");
        };
        assert!(
            format!("{err:#}").contains("vta-agent-memory setup"),
            "the error must name the fix, since it reaches a person via the model: {err:#}"
        );
    }

    #[tokio::test]
    async fn failures_are_retried_rather_than_latched() {
        // `get_or_try_init` caches successes only. A VTA that comes back must
        // stop being a problem without restarting the session.
        let lazy = missing();
        assert!(lazy.store().await.is_err());
        assert!(!lazy.is_connected(), "a failed attempt must not be cached");
        assert!(lazy.store().await.is_err(), "and it is tried again");
        assert!(!lazy.is_connected());
    }

    #[tokio::test]
    async fn reload_reads_a_config_that_changed_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let write = |context: &str| {
            std::fs::write(
                &path,
                format!(
                    r#"{{"version":1,"contextId":"{context}","identity":{{"serviceName":"s","sessionKey":"connect:v","sessionsDir":"/tmp","vtaDid":"did:key:zV"}}}}"#
                ),
            )
            .unwrap();
        };
        write("one");
        let lazy = LazyStore::new(&path);
        assert_eq!(lazy.config().await.unwrap().context_id, "one");
        write("two");
        assert_eq!(
            lazy.config().await.unwrap().context_id,
            "one",
            "kept until reloaded"
        );
        lazy.reload().await;
        assert_eq!(lazy.config().await.unwrap().context_id, "two");
    }

    #[tokio::test]
    async fn shutting_down_an_unconnected_store_is_a_no_op() {
        missing().shutdown().await;
    }

    #[tokio::test]
    async fn config_is_readable_without_a_connection() {
        // Diagnostics have to work while the VTA is unreachable — that is when
        // they are asked for.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(
            &path,
            r#"{"version":1,"contextId":"proj","identity":{"serviceName":"vta-agent-memory",
                "sessionKey":"agent:proj","sessionsDir":"/tmp","vtaDid":"did:key:zV"}}"#,
        )
        .unwrap();

        let lazy = LazyStore::new(&path);
        let cfg = lazy.config().await.unwrap();
        assert_eq!(cfg.context_id, "proj");
        assert_eq!(cfg.identity.vta_did(), "did:key:zV");
        assert!(!lazy.is_connected(), "reading config must not connect");
    }

    fn operator_login_config(dir: &tempfile::TempDir) -> std::path::PathBuf {
        let path = dir.path().join("config.json");
        std::fs::write(
            &path,
            r#"{"version":1,"contextId":"proj","identity":{"serviceName":"pnm-cli",
                "sessionKey":"vta:mine","sessionsDir":"/nonexistent","vtaDid":"did:key:zV",
                "operatorLogin":true}}"#,
        )
        .unwrap();
        path
    }

    #[tokio::test]
    async fn an_operator_login_is_refused_before_connecting_without_the_opt_in() {
        let dir = tempfile::tempdir().unwrap();
        let lazy = LazyStore::new(operator_login_config(&dir)).allowing_operator_login(false);

        let Err(err) = lazy.store().await else {
            panic!("an operator login must not produce a store without the opt-in");
        };
        assert!(
            format!("{err:#}").contains(crate::config::ALLOW_OPERATOR_LOGIN_ENV),
            "the refusal must name the opt-in, since it reaches a person via the model: {err:#}"
        );
        assert!(!lazy.is_connected());

        // Diagnostics still work: `memory_context` reads the config directly.
        assert!(lazy.config().await.unwrap().identity.operator_login);
    }

    #[tokio::test]
    async fn with_the_opt_in_an_operator_login_goes_on_to_connect() {
        // Stops short of connecting, which would need a real session: the
        // config `store()` would connect with is handed over.
        let dir = tempfile::tempdir().unwrap();
        let lazy = LazyStore::new(operator_login_config(&dir)).allowing_operator_login(true);
        let cfg = lazy
            .usable_config()
            .await
            .expect("permitted with the opt-in");
        assert!(cfg.identity.operator_login);
    }
}
