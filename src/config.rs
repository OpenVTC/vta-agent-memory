//! On-disk configuration: what `setup` writes and every other subcommand reads.
//!
//! Written once by `vta-agent-memory setup`, so the MCP server, the hooks, and
//! the slash commands all reach the same VTA and the same trust context without
//! any of them carrying flags. The file is the reason a hook can be a bare
//! `vta-agent-memory recall` with no arguments.
//!
//! **It holds a private key** when setup mints a dedicated agent identity, so
//! it is written `0600` and nothing here ever logs a field it has not been
//! asked to. That is also why setup offers to reuse the operator's `pnm`
//! session instead: that path stores no key at all.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Config-file schema version.
pub const CONFIG_VERSION: u8 = 1;

/// How this machine authenticates to the VTA.
///
/// Always a **session in a session store** — never a private key in this file.
/// The key lives in the OS keyring (or whichever backend the SDK selected), and
/// for a dedicated agent it is one the VTA has never seen in a paste-able form:
/// see `crate::enrol` for the rotation that makes that true.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Identity {
    /// Service namespace the session is stored under.
    pub service_name: String,
    /// Key within that namespace.
    pub session_key: String,
    /// Directory the session backend was opened against. Stored rather than
    /// derived: the one bug this crate keeps meeting is a path that looked
    /// obvious and was wrong on somebody else's platform.
    pub sessions_dir: PathBuf,
    /// The VTA's DID — the identifier worth writing down, and the only one
    /// that means anything on another machine.
    pub vta_did: String,
    /// True when this reuses the **operator's own** `pnm` login rather than a
    /// dedicated, context-scoped agent identity. Convenient on a workstation,
    /// and far more reach than a memory service should have anywhere else.
    #[serde(default)]
    pub operator_login: bool,
}

impl Identity {
    /// The VTA these memories live in.
    pub fn vta_did(&self) -> &str {
        &self.vta_did
    }

    /// Short label for diagnostics.
    pub fn label(&self) -> &'static str {
        if self.operator_login {
            "pnm session (operator identity)"
        } else {
            "dedicated agent (rotated)"
        }
    }

    /// Refuse an operator login unless this process has opted in to it.
    ///
    /// The MCP server and the `SessionStart` hook run unattended in every
    /// session and act with whatever the configured identity can reach. For a
    /// dedicated agent that is one trust context. For an operator login it is
    /// everything the operator can do on the VTA. So that mode needs an
    /// explicit opt-in in the environment it runs in, not just a config file
    /// that was written once.
    pub fn ensure_permitted(&self, allow_operator_login: bool) -> anyhow::Result<()> {
        if self.operator_login && !allow_operator_login {
            anyhow::bail!(
                "this memory config reuses the operator's own `pnm` login (written by `setup \
                 --use-session`), which gives the memory service everything that login can \
                 reach. It is refused unless {ALLOW_OPERATOR_LOGIN_ENV}=1 is set in the \
                 environment this runs in.\n\nTo switch to a dedicated agent scoped to one trust \
                 context instead:\n  vta-agent-memory setup --force"
            );
        }
        Ok(())
    }
}

/// Set to `1` to let the MCP server and the connecting CLI commands use an
/// operator-login config. See [`Identity::ensure_permitted`].
pub const ALLOW_OPERATOR_LOGIN_ENV: &str = "VTA_AGENT_MEMORY_ALLOW_OPERATOR_LOGIN";

/// Whether [`ALLOW_OPERATOR_LOGIN_ENV`] is set to opt in.
pub fn operator_login_allowed_by_env() -> bool {
    is_opt_in(std::env::var(ALLOW_OPERATOR_LOGIN_ENV).ok().as_deref())
}

/// `1` or `true` (any case) opts in. Anything else, including unset, does not.
fn is_opt_in(value: Option<&str>) -> bool {
    value.is_some_and(|v| {
        let v = v.trim();
        v == "1" || v.eq_ignore_ascii_case("true")
    })
}

/// Write `contents` to `path`, creating parents, readable only by its owner.
///
/// The permissions are set on the file **before** anything goes into it, not
/// after: a create-then-chmod leaves a window where a freshly-minted agent key
/// is world-readable, and that window is exactly when the file is most
/// interesting. Shared with the pending-enrolment file, which holds the same
/// key before the config does.
pub fn write_owner_only(path: &Path, contents: &str) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, contents.as_bytes())?;
    }
    Ok(())
}

/// Sync the folder that holds `path`, so a rename into it is durable. A bare file name's folder is the current one.
/// Unix only: on Windows a folder cannot be opened to sync, and the rename is left to the file system.
pub fn sync_folder_of(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        let dir = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        std::fs::File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Where an unreadable `path` is moved aside: `<path>.unreadable-<when>`, to the nanosecond, and `-<n>` after it when
/// that name is taken, so a second unreadable file never replaces the first.
pub fn aside_path(path: &Path, now: chrono::DateTime<chrono::Utc>) -> std::path::PathBuf {
    let mut base = path.as_os_str().to_owned();
    base.push(format!(".unreadable-{}", now.format("%Y%m%dT%H%M%S%.9fZ")));
    let first = std::path::PathBuf::from(&base);
    if !first.exists() {
        return first;
    }
    (1u32..)
        .map(|n| {
            let mut name = base.clone();
            name.push(format!("-{n}"));
            std::path::PathBuf::from(name)
        })
        .find(|p| !p.exists())
        .expect("some suffix is free")
}

/// The whole config file.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Config {
    /// Schema version.
    pub version: u8,
    /// The trust context memories live in. **This is the isolation boundary** —
    /// the VTA gates every `vta/memory/*` call on access to it, so a context-A
    /// agent cannot read context-B memory. One context per project (or per
    /// domain) is the intended shape.
    pub context_id: String,
    /// How to authenticate.
    pub identity: Identity,
    /// How many memories a bare `recall` returns. Kept small: a session-start
    /// hook that pastes fifty memories into the context window has made the
    /// session worse, not better.
    #[serde(default = "default_recall_limit")]
    pub recall_limit: usize,
    /// The purpose every memory operation names (VTI-ACL-103): what the
    /// assistant will use what it reads for. Absent means
    /// [`crate::store::DEFAULT_PURPOSE`]; [`PURPOSE_ENV`] overrides either.
    /// Must be one the agent's access entry grants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    /// Data Rooms recall also reads (#34), each with the host it is read from —
    /// nothing maps a room to its host, so it is named here. Read only, never
    /// written to: saving to a room stays an explicit act of the user's.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rooms: Vec<crate::rooms::RoomSource>,
    /// Every memory a paired agent's grant reaches, sorted (`pair`, `connect::agent_enrol`). The store works in
    /// `context_id`, the first of them; the rest are recorded so a later change can widen what the agent reads without
    /// asking the VTA again. Empty for an agent set up by `init` or `setup`, which grant one memory.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bound_contexts: Vec<String>,
}

/// Overrides the configured purpose for this process.
pub const PURPOSE_ENV: &str = "VTA_AGENT_MEMORY_PURPOSE";

fn default_recall_limit() -> usize {
    8
}

impl Config {
    /// The purpose memory operations name: [`PURPOSE_ENV`], else the config's
    /// `purpose`, else [`crate::store::DEFAULT_PURPOSE`].
    pub fn purpose(&self) -> String {
        std::env::var(PURPOSE_ENV)
            .ok()
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .or_else(|| self.purpose.clone())
            .unwrap_or_else(|| crate::store::DEFAULT_PURPOSE.to_string())
    }

    /// `$VTA_AGENT_MEMORY_CONFIG`, else `~/.config/vta-agent-memory/config.json`.
    pub fn default_path() -> anyhow::Result<PathBuf> {
        if let Ok(p) = std::env::var("VTA_AGENT_MEMORY_CONFIG")
            && !p.is_empty()
        {
            return Ok(PathBuf::from(p));
        }
        let base = dirs::config_dir()
            .ok_or_else(|| anyhow::anyhow!("no config directory; set VTA_AGENT_MEMORY_CONFIG"))?;
        Ok(base.join("vta-agent-memory").join("config.json"))
    }

    /// Load from `path`, with an error that names the fix rather than the file.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            anyhow::anyhow!(
                "no memory configuration at {} ({e}).\n\nRun:\n  vta-agent-memory setup --vta <did:… or pnm name>\n\n(or just `vta-agent-memory setup`, to use your default `pnm` VTA)",
                path.display()
            )
        })?;
        let cfg: Config = serde_json::from_str(&raw)
            .map_err(|e| anyhow::anyhow!("parsing {}: {e}", path.display()))?;
        if cfg.version > CONFIG_VERSION {
            anyhow::bail!(
                "{} was written by a newer vta-agent-memory (config version {}, this build understands {CONFIG_VERSION}) — upgrade the binary",
                path.display(),
                cfg.version
            );
        }
        Ok(cfg)
    }

    /// Write to `path`, creating parents, owner-only. See [`write_owner_only`].
    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        write_owner_only(path, &serde_json::to_string_pretty(self)?)
    }

    /// Turn the stored identity into the SDK's connect ladder.
    ///
    /// Always the session rung, and always with an explicit `sessions_dir` —
    /// the SDK's default was wrong on macOS and Windows until VTI #1087, and
    /// resolving it here means this crate never depended on that being right.
    pub fn to_agent_connect(&self) -> vta_sdk::agent_connect::AgentConnect {
        vta_sdk::agent_connect::AgentConnect {
            session_key: Some(self.identity.session_key.clone()),
            service_name: Some(self.identity.service_name.clone()),
            sessions_dir: Some(self.identity.sessions_dir.clone()),
            ..Default::default()
        }
    }

    /// [`to_agent_connect`](Self::to_agent_connect) for a long-running session that owns the agent's chat (`serve`
    /// with a pairing, the headless daemon): the DIDComm connect keeps the mediator inbox instead of flushing it, so
    /// what was queued while the agent was away (the owner's introduction, a grant, a chat, a room offer) arrives
    /// through the live stream. Without this, the SDK's connect deletes every queued message before the stream opens.
    pub fn to_agent_connect_keeping_inbox(&self) -> vta_sdk::agent_connect::AgentConnect {
        self.to_agent_connect().keep_inbox()
    }

    /// Whether this identity is a paired agent's (`pair` mints its keys under `connect:`): its mediator mailbox
    /// carries its owner's chat, introductions, grants and room offers, which only the process holding the chat may
    /// take.
    pub fn is_paired(&self) -> bool {
        self.identity.session_key.starts_with("connect:")
    }

    /// The connect for a command, hook or tool that only needs the VTA's memory API and does not own the agent's chat
    /// (`recall`, `list`, `export`, `doctor`, a standby `serve`).
    ///
    /// - **A paired agent: REST only.** Any mediator session here would lose the owner's mail: the default flushes the
    ///   inbox at connect, and one that keeps it turns live delivery on, so the mediator hands the backlog and every
    ///   new chat to a process that drops them (and takes the one socket per DID from the running `serve`). The SDK
    ///   has no session that leaves the mailbox alone, so there is no mediator fallback.
    /// - **Any other identity: the SDK's own choice**, as before agent connect: its mailbox carries nothing anybody
    ///   waits for.
    pub fn mailbox_free_connect(&self) -> vta_sdk::agent_connect::AgentConnect {
        if self.is_paired() {
            self.to_agent_connect()
                .transport(vta_sdk::session::TransportChoice::Rest)
        } else {
            self.to_agent_connect()
        }
    }

    /// Connect for the memory API only, leaving the agent's mailbox alone
    /// ([`mailbox_free_connect`](Self::mailbox_free_connect)). A paired agent whose VTA cannot be reached over REST
    /// gets an error saying where memory does work, never a mediator session that would eat its owner's messages.
    pub async fn connect_without_mailbox(
        &self,
    ) -> Result<vta_sdk::client::VtaClient, vta_sdk::error::VtaError> {
        let paired = self.is_paired();
        self.mailbox_free_connect().connect().await.map_err(|e| {
            if paired {
                vta_sdk::error::VtaError::UnsupportedTransport(format!(
                    "outside the process that holds this paired agent's chat, memory is reached over the VTA's REST \
                     API, and that failed ({e}). A mediator session here would take the chat's socket and the \
                     owner's queued messages with it, so none is opened. Use memory from the Claude Code session or \
                     daemon that holds the chat."
                ))
            } else {
                e
            }
        })
    }

    /// Connect over REST only, for a hook: it never opens a mediator session, because a short-lived process has
    /// no reader for what the live stream pushes, and the SDK deletes each message once it hands it on. A VTA with
    /// no REST endpoint is an error here (the hook reports it and starts the session without memory).
    pub async fn connect_rest_only(
        &self,
    ) -> Result<vta_sdk::client::VtaClient, vta_sdk::error::VtaError> {
        self.to_agent_connect()
            .transport(vta_sdk::session::TransportChoice::Rest)
            .connect()
            .await
    }

    /// The key this identity signs the memory records it saves with: the
    /// session's own `did:key` and private key, read from the session store.
    ///
    /// Call it **after** connecting. A freshly enrolled identity's first
    /// connect rotates the throwaway key the operator saw to a new one, and
    /// records must be signed by the key that survives — the one the ACL now
    /// names. The private key is read from the session store and held in
    /// memory only; it is never written here.
    pub fn signer(&self) -> anyhow::Result<crate::authorship::Signer> {
        let id = &self.identity;
        let session =
            vta_sdk::session::SessionStore::new(&id.service_name, id.sessions_dir.clone())
                .loaded_session(&id.session_key)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "no session `{}` in the session store, so there is no key to sign memories \
                     with — run `vta-agent-memory setup`",
                        id.session_key
                    )
                })?;
        let kind = if id.operator_login {
            crate::authorship::AuthorKind::Operator
        } else {
            crate::authorship::AuthorKind::Agent
        };
        crate::authorship::Signer::from_did_key(
            &session.client_did,
            &session.private_key_multibase,
            kind,
        )
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_bare_file_names_folder_is_the_current_one_and_syncs() {
        // `--config config.json`: the parent is empty, which is the current folder, not an error.
        super::sync_folder_of(std::path::Path::new("config.json")).unwrap();
        let dir = tempfile::tempdir().unwrap();
        super::sync_folder_of(&dir.path().join("config.json")).unwrap();
        // Control: a folder that does not exist is an error.
        #[cfg(unix)]
        assert!(super::sync_folder_of(&dir.path().join("missing/config.json")).is_err());
    }

    #[test]
    fn an_aside_name_is_never_one_already_taken() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connect-outgoing.json");
        let now = chrono::Utc::now();
        let first = super::aside_path(&path, now);
        std::fs::write(&first, "a").unwrap();
        let second = super::aside_path(&path, now);
        assert_ne!(first, second, "the same instant gives another name");
        assert!(
            first.to_string_lossy().contains(".unreadable-")
                && first.to_string_lossy().ends_with('Z')
        );
        // Control: with nothing there, the first name is the plain one.
        std::fs::remove_file(&first).unwrap();
        assert_eq!(super::aside_path(&path, now), first);
    }
    use super::*;

    fn agent_config() -> Config {
        Config {
            version: CONFIG_VERSION,
            context_id: "my-project".into(),
            identity: Identity {
                service_name: "vta-agent-memory".into(),
                session_key: "agent:my-project".into(),
                sessions_dir: PathBuf::from("/tmp/vam-sessions"),
                vta_did: "did:webvh:abc:example.com:vta".into(),
                operator_login: false,
            },
            recall_limit: 8,
            purpose: None,
            rooms: Vec::new(),
            bound_contexts: Vec::new(),
        }
    }

    #[test]
    fn config_round_trips_through_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("config.json");
        agent_config().save(&path).unwrap();
        let back = Config::load(&path).unwrap();
        assert_eq!(back.context_id, "my-project");
        assert_eq!(back.identity.session_key, "agent:my-project");
        assert!(!back.identity.operator_login);
    }

    #[test]
    fn the_config_holds_no_key_material() {
        // The whole point of routing enrolment through the session store: the
        // key lives in the OS keyring, and this file only says which session to
        // open. A regression here would put a private key back in plain JSON.
        let json = serde_json::to_string(&agent_config()).unwrap();
        for forbidden in ["privateKey", "private_key", "multibase", "secret"] {
            assert!(!json.contains(forbidden), "`{forbidden}` in config: {json}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_config_is_owner_only() {
        // It no longer holds a key, but it names an identity and a VTA, and
        // there is no reason for that to be world-readable.
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        agent_config().save(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn a_missing_config_points_at_setup() {
        let err = Config::load(Path::new("/nonexistent/vta-agent-memory.json")).unwrap_err();
        assert!(err.to_string().contains("vta-agent-memory setup"), "{err}");
    }

    #[test]
    fn a_newer_config_version_is_refused_rather_than_half_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let mut cfg = agent_config();
        cfg.version = CONFIG_VERSION + 1;
        cfg.save(&path).unwrap();
        let err = Config::load(&path).unwrap_err();
        assert!(err.to_string().contains("upgrade the binary"), "{err}");
    }

    #[test]
    fn only_the_chat_owning_connect_keeps_the_inbox() {
        let cfg = agent_config();
        assert!(cfg.to_agent_connect().connect_options.flush_inbox);
        let keeping = cfg.to_agent_connect_keeping_inbox();
        assert!(!keeping.connect_options.flush_inbox);
        // Nothing else about the connect changes.
        assert_eq!(
            keeping.mode().unwrap(),
            cfg.to_agent_connect().mode().unwrap()
        );
    }

    #[test]
    fn a_connect_that_does_not_own_the_chat_never_opens_a_paired_agents_mailbox() {
        use vta_sdk::session::TransportChoice;
        let mut paired = agent_config();
        paired.identity.session_key = "connect:did:webvh:vta.example@link".into();
        assert!(paired.is_paired());
        // REST only: no mediator session, so no flush and no live delivery into a process that drops what it gets.
        assert_eq!(
            paired.mailbox_free_connect().transport,
            TransportChoice::Rest
        );
        // Control: a memory agent that is not paired connects as it always did.
        let plain = agent_config();
        assert!(!plain.is_paired());
        assert_eq!(
            plain.mailbox_free_connect().transport,
            plain.to_agent_connect().transport
        );
    }

    #[test]
    fn every_identity_connects_through_the_session_rung() {
        use vta_sdk::agent_connect::ConnectMode;
        assert_eq!(
            agent_config().to_agent_connect().mode().unwrap(),
            ConnectMode::Session {
                key: "agent:my-project".into()
            }
        );
    }

    #[test]
    fn an_operator_login_is_labelled_as_one() {
        // It is the higher-privilege choice, so diagnostics must not present it
        // as equivalent to a scoped agent.
        let mut cfg = agent_config();
        cfg.identity.operator_login = true;
        assert!(cfg.identity.label().contains("operator"));
        assert!(!agent_config().identity.label().contains("operator"));
    }

    #[test]
    fn recall_limit_defaults_when_absent() {
        let cfg: Config = serde_json::from_str(
            r#"{"version":1,"contextId":"c","identity":{"serviceName":"s","sessionKey":"k",
                "sessionsDir":"/tmp","vtaDid":"did:key:zV"}}"#,
        )
        .unwrap();
        assert_eq!(cfg.recall_limit, 8);
        assert!(
            !cfg.identity.operator_login,
            "absent means the safer reading"
        );
    }

    #[test]
    fn an_operator_login_needs_the_explicit_opt_in() {
        // A dedicated agent needs nothing.
        assert!(agent_config().identity.ensure_permitted(false).is_ok());

        let mut cfg = agent_config();
        cfg.identity.operator_login = true;
        let err = cfg.identity.ensure_permitted(false).unwrap_err();
        assert!(
            err.to_string().contains(ALLOW_OPERATOR_LOGIN_ENV),
            "the refusal must name the opt-in: {err}"
        );
        assert!(cfg.identity.ensure_permitted(true).is_ok());
    }

    #[test]
    fn only_an_affirmative_value_opts_in() {
        for yes in ["1", "true", "TRUE", " 1 "] {
            assert!(is_opt_in(Some(yes)), "{yes:?}");
        }
        for no in ["", "0", "false", "no", "yes please"] {
            assert!(!is_opt_in(Some(no)), "{no:?}");
        }
        assert!(!is_opt_in(None));
    }
}
