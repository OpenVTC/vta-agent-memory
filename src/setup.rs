//! Online setup: turn an existing `pnm` login into a working memory service.
//!
//! Every step here rides a flow the VTI stack already has. Nothing new is
//! invented, and that is the design:
//!
//! | Step | Existing asset |
//! |---|---|
//! | Authenticate as the operator | the `pnm` keyring session (`AgentConnect`'s session rung) |
//! | Find the trust context | `contexts/list/1.0` |
//! | Mint the agent identity | `vta_sdk::provision_client::setup_key::EphemeralSetupKey` |
//! | Authorize it | `acl/create` with role `application`, scoped to one context |
//! | Find the agent's way back in | `vta_sdk::session::resolve_vta_endpoint` |
//! | Prove it works | a real `vta/memory/list/0.3` as the new identity |
//!
//! **Online only.** There is no offline/air-gapped path: setup requires a
//! reachable VTA, because the last step is the one that matters — connecting as
//! the newly-minted identity and actually listing memories. A setup that writes
//! a config it has not exercised is a setup that fails later, in a hook, with
//! no operator watching.
//!
//! # Why a dedicated identity is the default
//!
//! Reusing the operator's `pnm` session is one flag away and stores no key. It
//! is also wrong for anything long-running: the memory service would
//! authenticate as the operator, inheriting every context and every capability
//! that login has, and revoking it would mean revoking the operator's own
//! login. The dedicated path mints a `did:key` whose ACL entry names exactly
//! one context and the least-privileged role that can reach memory, so
//! `pnm acl delete --did <agent>` is a complete off switch.

use anyhow::{Context as _, bail};
use vta_sdk::agent_connect::AgentConnect;
use vta_sdk::client::VtaClient;
use vta_sdk::prelude::CreateAclRequest;
use vta_sdk::session::{VtaEndpoint, resolve_vta_endpoint};
use vti_secrets::onboarding::IntegrationOnboarding;

use crate::config::{CONFIG_VERSION, Config, Identity};
use crate::pnm::{PnmConfig, ResolvedVta};

/// The role granted to a dedicated memory agent.
///
/// `application` is the least-privileged role that still satisfies the memory
/// tasks' gate. Those are gated on `require_context(payload.contextId)` and on
/// `memory-read`/`memory-write` (see [`AGENT_CAPABILITIES`]), so what matters is
/// context access, and the role only has to be one whose non-empty context list
/// means "these contexts". It must
/// **not** be `admin`: for `admin` an empty context list means *unrestricted*,
/// so an admin entry that ever lost its context scoping would silently reach
/// every context in the VTA. It must not be `monitor` either — that role is
/// authorized nowhere.
pub const AGENT_ROLE: &str = "application";

/// The capabilities a memory agent is granted, named on the wire (kebab-case). An explicit list, never empty:
/// an empty list means the whole of [`AGENT_ROLE`]'s ceiling, which includes the six persona-signing capabilities
/// (`sign`, `sign-sshsig`, `sign-jws`, `sign-csr`, `sign-document`, `sign-trust-task`). This agent signs with its
/// own key (`authorship`) and never asks the VTA to sign, so it asks for none of them. These four
/// are what its calls need: `memory/*` (read, write) and the room operations (present, open); the same four the
/// pairing link has letters for (`connect::pairing`). All are inside the `application` ceiling, so the list only
/// narrows.
pub const AGENT_CAPABILITIES: [&str; 4] =
    ["memory-read", "memory-write", "room-present", "room-open"];

/// The six capabilities that sign with a key the VTA holds (`vti_common::acl::PERSONA_SIGNING_CAPABILITIES`).
/// A memory agent never holds one.
pub const PERSONA_SIGNING_CAPABILITIES: [&str; 6] = [
    "sign",
    "sign-sshsig",
    "sign-jws",
    "sign-csr",
    "sign-document",
    "sign-trust-task",
];

/// What `setup` decided, for printing.
pub struct SetupOutcome {
    pub config_path: std::path::PathBuf,
    /// The VTA's DID — what to write down, and what to pass to `--vta` on the
    /// next machine.
    pub vta_did: String,
    pub context_id: String,
    pub identity_label: String,
    /// The config reuses the operator's own login, which the server and hook
    /// refuse without an explicit opt-in — so setup has to say so.
    pub operator_login: bool,
    pub agent_did: Option<String>,
    pub memories_found: usize,
}

/// Inputs, straight off the CLI.
pub struct SetupArgs {
    /// Which VTA to bootstrap from: its **DID** (the identifier worth writing
    /// down), or the local `pnm` name. `None` uses `pnm`'s own default.
    pub vta: Option<String>,
    /// Service name the session is stored under.
    pub service_name: Option<String>,
    /// Trust context for memories. Resolved from the VTA when absent.
    pub context: Option<String>,
    /// Reuse the operator session instead of minting a dedicated agent.
    pub use_session: bool,
    /// Where to write the config.
    pub config_path: std::path::PathBuf,
    /// Overwrite an existing config.
    pub force: bool,
}

/// Run setup end to end.
pub async fn run(args: SetupArgs) -> anyhow::Result<SetupOutcome> {
    if args.config_path.exists() && !args.force {
        bail!(
            "{} already exists — pass --force to replace it (this discards the current agent \
             identity; revoke it afterwards with `pnm acl delete`)",
            args.config_path.display()
        );
    }

    // 1. Work out *which* VTA, and where its session actually lives. Both are
    //    `pnm`'s answers to give — see `crate::pnm` for why neither is as
    //    obvious as it looks.
    let pnm_dir = PnmConfig::default_dir()?;
    let target = PnmConfig::load(&pnm_dir)?.resolve(args.vta.as_deref())?;

    // 2. Authenticate as the operator, over whatever transport the VTA
    //    advertises. This is the only privileged connection setup makes.
    let operator = AgentConnect {
        session_key: Some(target.session_key()),
        service_name: args.service_name.clone(),
        sessions_dir: Some(pnm_dir),
        ..Default::default()
    }
    .connect()
    .await
    .with_context(|| {
        format!(
            "connecting to `{}` ({}) with its stored `pnm` session — check it with `pnm auth \
             status`, or log in again with `pnm setup`",
            target.slug, target.vta_did
        )
    })?;

    // Everything from here can fail, and the operator connection holds a live
    // mediator socket that Drop cannot close. Run the body, then shut down
    // unconditionally before propagating — a bare `?` would leak the socket and
    // leave it duelling the mediator's one-per-DID slot on reconnect.
    let result = setup_body(&operator, &args, &target).await;
    operator.shutdown().await;
    result
}

async fn setup_body(
    operator: &VtaClient,
    args: &SetupArgs,
    target: &ResolvedVta,
) -> anyhow::Result<SetupOutcome> {
    // 3. Resolve the trust context. This is the isolation boundary for every
    //    memory, so it is chosen explicitly rather than defaulted to something
    //    convenient.
    let context_id = resolve_context(operator, args.context.as_deref()).await?;

    // 4 + 5. Identity.
    let (identity, agent_did) = if args.use_session {
        (
            Identity {
                service_name: args
                    .service_name
                    .clone()
                    .unwrap_or_else(|| vta_sdk::agent_connect::DEFAULT_SERVICE_NAME.to_string()),
                session_key: target.session_key(),
                sessions_dir: crate::pnm::PnmConfig::default_dir()?,
                vta_did: target.vta_did.clone(),
                operator_login: true,
            },
            None,
        )
    } else {
        onboard_dedicated_agent(operator, target, &context_id).await?
    };

    // 5. Prove it. Connect as the identity we just chose and do the real thing.
    let cfg = Config {
        version: CONFIG_VERSION,
        context_id: context_id.clone(),
        identity,
        recall_limit: 8,
        purpose: None,
        rooms: Vec::new(),
        bound_contexts: Vec::new(),
    };
    let memories_found = verify(&cfg).await?;

    // 6. Only now does anything land on disk.
    cfg.save(&args.config_path)
        .with_context(|| format!("writing {}", args.config_path.display()))?;

    Ok(SetupOutcome {
        config_path: args.config_path.clone(),
        vta_did: target.vta_did.clone(),
        context_id,
        identity_label: cfg.identity.label().to_string(),
        operator_login: cfg.identity.operator_login,
        agent_did,
        memories_found,
    })
}

/// Pick the trust context, or explain how to.
///
/// An explicit `--context` is checked against what the VTA actually has, so a
/// typo fails here rather than as a `permissionDenied` on the first save.
async fn resolve_context(client: &VtaClient, requested: Option<&str>) -> anyhow::Result<String> {
    let listed = client
        .list_contexts()
        .await
        .context("listing trust contexts")?;
    let ids: Vec<String> = listed.contexts.iter().map(|c| c.id.clone()).collect();

    match requested {
        Some(id) => {
            if !ids.iter().any(|c| c == id) {
                bail!(
                    "no trust context `{id}` on this VTA.\n\nAvailable: {}\n\nCreate one with:\n  \
                     pnm contexts create --id {id} --name {id}",
                    render_list(&ids)
                );
            }
            Ok(id.to_string())
        }
        None if ids.len() == 1 => Ok(ids[0].clone()),
        None if ids.is_empty() => bail!(
            "this VTA has no trust contexts yet. Create one for your memories:\n  \
             pnm contexts create --id memory --name memory"
        ),
        None => bail!(
            "several trust contexts exist — choose which one holds these memories with \
             --context <id>.\n\nAvailable: {}",
            render_list(&ids)
        ),
    }
}

fn render_list(ids: &[String]) -> String {
    if ids.is_empty() {
        "(none)".to_string()
    } else {
        ids.join(", ")
    }
}

/// Mint a throwaway identity, grant it with the operator's own client, then
/// connect — which rotates it away.
///
/// Identical to the two-phase flow in `crate::enrol`; the only difference is
/// that the grant is made here instead of by somebody else. Routing both
/// through `IntegrationOnboarding` means the same rotation happens either way,
/// so the convenience path is not quietly the less safe one.
async fn onboard_dedicated_agent(
    operator: &VtaClient,
    target: &ResolvedVta,
    context_id: &str,
) -> anyhow::Result<(Identity, Option<String>)> {
    let sessions_dir = crate::enrol::sessions_dir()?;
    let session_key = crate::enrol::session_key_for(context_id);
    let onboarding = IntegrationOnboarding::with_default_backend(
        crate::enrol::SERVICE_NAME,
        sessions_dir.clone(),
        session_key.clone(),
    );

    let ticket = onboarding
        .begin(&target.vta_did)
        .map_err(|e| anyhow::anyhow!("minting the enrolment identity: {e}"))?;

    // Remote-first: the grant lands before anything about this identity is
    // recorded. If the process dies next line, the operator has an unused ACL
    // entry visible in `pnm acl list` — the other ordering leaves a config
    // pointing at a session that authorizes nothing, which reads as a bug in
    // the agent rather than an incomplete setup.
    operator
        .create_acl(CreateAclRequest {
            did: ticket.ephemeral_did().to_string(),
            role: AGENT_ROLE.to_string(),
            label: Some("vta-agent-memory".to_string()),
            allowed_contexts: vec![context_id.to_string()],
            expires_at: None,
            step_up_approver: None,
            step_up_require: None,
            approve_all_contexts: false,
            approve_contexts: Vec::new(),
            allowed_keys: None,
            // An explicit list that leaves out the six persona-signing capabilities;
            // empty would leave the entry holding everything `AGENT_ROLE` implies.
            capabilities: AGENT_CAPABILITIES.iter().map(|c| c.to_string()).collect(),
            // Not a hand-off entry (VTI-ACL-054): the agent identity rolls over
            // through `IntegrationOnboarding`, not through this flag.
            handoff: false,
            // A grant to a software agent lists what its task needs rather than
            // `any` (VTI-VTA-044): the one purpose every memory operation names.
            purposes: vta_sdk::acl::PurposeScope::listed([crate::store::DEFAULT_PURPOSE])
                .map_err(|e| anyhow::anyhow!("the agent's purposes: {e}"))?,
            // The agent signs no attestations (VTI-ACL-111).
            attestation_grants: Vec::new(),
        })
        .await
        .with_context(|| {
            format!(
                "granting the memory agent access to context `{context_id}` (needs an operator \
                 login with admin over that context)"
            )
        })?;

    // Connecting rotates the throwaway key away, mirroring the ACL entry onto
    // a fresh DID and dropping the temp one.
    let client = onboarding
        .connect(target.url.as_deref(), target.mediator_did.as_deref())
        .await
        .map_err(|e| anyhow::anyhow!("connecting as the new memory agent: {e}"))?;
    client.shutdown().await;

    let rotated_did = onboarding
        .session_store()
        .loaded_session(&session_key)
        .map(|s| s.client_did);

    Ok((
        Identity {
            service_name: crate::enrol::SERVICE_NAME.to_string(),
            session_key,
            sessions_dir,
            vta_did: target.vta_did.clone(),
            operator_login: false,
        },
        rotated_did,
    ))
}

/// The DIDComm mediator a dedicated agent identity must route through, plus any
/// REST fallback.
///
/// `mediator_override` / `url_override` win outright. They exist for VTAs that
/// **cannot** advertise a service endpoint — a `did:key` VTA, an airgapped
/// deployment — so preferring discovery would fail for exactly the cases that
/// need them. When absent, the VTA's own DID document is read, which keeps an
/// ordinary deployment to no endpoint flags at all.
///
/// Resolving a DID document is a public read, so this works before anybody has
/// granted this machine anything — which is what lets phase-1 enrolment run
/// with no credential.
pub async fn discover_didcomm_endpoint(
    vta_did: &str,
    mediator_override: Option<String>,
    url_override: Option<String>,
) -> anyhow::Result<(String, Option<String>)> {
    if let Some(mediator_did) = mediator_override {
        return Ok((mediator_did, url_override));
    }

    let advice = "Supply it explicitly with --mediator-did (or, if you bootstrap from a `pnm` \
                  login, set `mediator_did` under that VTA in pnm's config.toml).";
    let (mediator_did, rest_url) = match resolve_vta_endpoint(vta_did)
        .await
        .map_err(|e| {
            anyhow::anyhow!(
                "resolving the VTA's DID document ({vta_did}) did not give a DIDComm mediator to sign in through: {e}\n\n\
                 {advice}"
            )
        })?
    {
        // A dedicated agent authenticates over DIDComm, so it needs a mediator.
        // A TSP-advertising VTA still has to give us its DIDComm one: the
        // client's TSP leg rides an existing DIDComm session, so there is no
        // TSP-only way in for this identity.
        VtaEndpoint::DIDComm {
            mediator_did,
            rest_url,
            ..
        } => (mediator_did, rest_url),
        VtaEndpoint::Tsp {
            didcomm_mediator_did: Some(mediator_did),
            rest_url,
            ..
        } => (mediator_did, rest_url),
        VtaEndpoint::Tsp { rest_url, .. } => bail!(
            "this VTA advertises TSP but no DIDComm mediator, so a dedicated agent identity has \
             no way to connect{}.\n\n{advice}",
            rest_url
                .as_deref()
                .map(|u| format!(
                    " (REST is available at {u}, but a did:key agent authenticates over DIDComm)"
                ))
                .unwrap_or_default()
        ),
        VtaEndpoint::Rest { url } => bail!(
            "this VTA advertises only REST ({url}), so a dedicated agent identity cannot \
             authenticate over DIDComm.\n\n{advice}"
        ),
        // `VtaEndpoint` is `#[non_exhaustive]`: a transport added upstream
        // arrives here as an unknown variant. Refusing beats guessing — a
        // dedicated identity needs a mediator DID this arm cannot supply.
        _ => bail!(
            "this VTA advertises a transport this build does not know how to give a dedicated \
             agent identity.\n\n{advice}"
        ),
    };
    Ok((mediator_did, url_override.or(rest_url)))
}

/// Connect as the configured identity and list memories.
///
/// The probe is `memory/list/0.3` and not a cheaper `whoami`, because listing
/// is the operation gated on exactly what setup just arranged: access to the
/// chosen context. A successful `whoami` proves the key authenticates and
/// nothing about whether it can reach the memories.
pub async fn verify(cfg: &Config) -> anyhow::Result<usize> {
    let client = cfg
        .connect_without_mailbox()
        .await
        .with_context(|| format!("connecting as the {} just configured", cfg.identity.label()))?;
    // Loaded after connecting, which is what rotates a freshly enrolled key: a
    // session that cannot sign memory records fails setup, not every save.
    let signer = match cfg.signer() {
        Ok(s) => s,
        Err(e) => {
            client.shutdown().await;
            return Err(e);
        }
    };
    let store = crate::store::Store::new(client, cfg.context_id.clone()).with_signer(signer);
    let result = store.list().await.with_context(|| {
        format!(
            "the identity connected but cannot read memories in context `{}` — check \
             `pnm acl list` shows it with access to that context",
            cfg.context_id
        )
    });
    let count = match result {
        Ok(listing) => listing.entries.len(),
        Err(e) => {
            store.shutdown().await;
            return Err(e);
        }
    };
    store.shutdown().await;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_agent_role_is_never_admin() {
        // For `admin` an empty context list means *unrestricted*, so an admin
        // entry that ever lost its scoping would reach every context on the
        // VTA. A memory agent must not be one bad edit away from that.
        assert_ne!(AGENT_ROLE, "admin");
        assert_eq!(AGENT_ROLE, "application");
    }

    #[test]
    fn the_agent_asks_for_none_of_the_six_signing_capabilities() {
        assert!(!AGENT_CAPABILITIES.is_empty(), "empty means the whole role");
        for c in AGENT_CAPABILITIES {
            assert!(
                !PERSONA_SIGNING_CAPABILITIES.contains(&c),
                "{c} signs with a key the VTA holds"
            );
        }
    }

    #[test]
    fn the_agent_capabilities_are_inside_the_application_ceiling() {
        let ceiling = vta_sdk::acl::role_capability_ceiling(AGENT_ROLE).expect("a known role");
        for c in AGENT_CAPABILITIES {
            assert!(
                ceiling.contains(&c),
                "{c} is not in the {AGENT_ROLE} ceiling"
            );
            assert!(
                !vta_sdk::acl::ADDITIVE_CAPABILITIES.contains(&c),
                "{c} is additive"
            );
        }
    }

    #[test]
    fn empty_context_lists_render_readably() {
        assert_eq!(render_list(&[]), "(none)");
        assert_eq!(render_list(&["a".into(), "b".into()]), "a, b");
    }
}
