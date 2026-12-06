//! The `pair` command's core: mint the throwaway `K_t`, show the fallback link for the owner's phone, and wait until
//! the owner's grant lets `K_t` authenticate at the pinned VTA.
//!
//! Only the pinned VTA is ever contacted. It comes from this machine's config when there is one (`identity.vta_did`,
//! set by `init` or `setup`), and is otherwise typed twice by the owner; a typed DID that differs from the config's is
//! refused. After the first successful authentication the session store has already rotated off `K_t` (`vta-sdk`'s
//! session store swaps inside that authentication), and the VTA it authenticated at is checked against the pin before
//! anything else is done with it.
//!
//! What follows the grant (registering as an AI agent, the memory probe, writing the configuration) is the next step's;
//! the pairing record is kept for it, marked authenticated.

use std::future::Future;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use qrcode::QrCode;
use qrcode::render::unicode::Dense1x2;

use super::keys::{PendingPairing, RequestedScope};
use super::pair_mailbox::TempKey;
use super::pairing::{agent_connect_link, encode_scope, link_deadline, new_request_id, pair_link};
use crate::config::Config;

/// How long after the link's own deadline the command keeps trying to authenticate. The phone refuses a link past
/// its `_exp`, but an owner who approved just before it lapsed has made a grant the agent should still pick up.
pub const GRANT_GRACE_SECS: u64 = 120;

/// The VTA a pairing may be granted at: this machine's configured VTA when there is one, else the DID the owner
/// typed and confirmed. Anything else is refused before a key is minted.
pub fn pinned_vta(
    configured: Option<&str>,
    typed: Option<&str>,
    confirmed: Option<&str>,
) -> anyhow::Result<String> {
    let typed = typed.map(str::trim).filter(|s| !s.is_empty());
    match (configured, typed) {
        (Some(pinned), Some(t)) if t != pinned => bail!(
            "this machine is set up for the VTA {pinned}, not {t}. A pairing is only ever sent to the configured VTA; \
             leave out --vta-did, or set this machine up for the other VTA first."
        ),
        (Some(pinned), _) => Ok(pinned.to_string()),
        (None, None) => bail!(
            "no VTA is configured on this machine: pass your VTA's DID with --vta-did (you will be asked to type it \
             again)."
        ),
        (None, Some(t)) => {
            anyhow::ensure!(
                t.starts_with("did:"),
                "`{t}` is not a DID; your VTA's DID starts with `did:`"
            );
            let again = confirmed.map(str::trim).unwrap_or_default();
            anyhow::ensure!(
                again == t,
                "the two VTA DIDs you typed differ, so nothing was started. Type the same DID both times."
            );
            Ok(t.to_string())
        }
    }
}

/// What `pair` starts with.
pub struct PairArgs {
    /// The pinned VTA ([`pinned_vta`]).
    pub vta_did: String,
    /// What the agent asks for, shown on the phone as a starting choice; `None` asks nothing.
    pub requested: Option<RequestedScope>,
    /// The link's lifetime in seconds, at most 300.
    pub lifetime_secs: u64,
    pub config_path: PathBuf,
    /// Replace a pairing still under way.
    pub force: bool,
}

/// A pairing just started: its record (already saved) and the link to show.
pub struct Started {
    pub pending: PendingPairing,
    pub link: String,
}

/// Refuses to start over a pairing still under way, unless `force`: a link nobody can use any more, never granted,
/// is nothing to keep.
fn refuse_if_under_way(pending_path: &Path, force: bool, now: u64) -> anyhow::Result<()> {
    if pending_path.exists() && !force {
        let existing = PendingPairing::load(pending_path)?;
        let dead = existing.authenticated_at.is_none()
            && existing.link_expired(now.saturating_sub(GRANT_GRACE_SECS));
        if !dead {
            bail!(
                "a pairing is already under way for {} at {}{}. Run `vta-agent-memory pair` again once it ends, or \
                 pass --force to start over.",
                existing.ephemeral_did,
                existing.pinned_vta_did,
                if existing.authenticated_at.is_some() {
                    " and was already granted (revoke it on your phone if you start over)"
                } else {
                    ""
                }
            );
        }
    }
    Ok(())
}

/// What `pair` starts with when the VTA is not known yet (D63: the phone names it after the number matched).
pub struct OpenArgs {
    pub requested: Option<RequestedScope>,
    pub lifetime_secs: u64,
    pub config_path: PathBuf,
    pub force: bool,
    /// The link's mediator (`_m`): a registry id or a host.
    pub mediator: String,
    /// The agent's display name (`_n`), cut to what the link has room for.
    pub name: Option<String>,
}

/// A pairing started without a VTA: `K_t` in memory only, the link, and the deadline.
pub struct OpenStarted {
    pub key: TempKey,
    pub request_id: String,
    pub link: String,
    /// The link's `_exp`, seconds since the epoch.
    pub deadline: u64,
}

/// The no-VTA variant of [`begin`]: nothing is written and nothing is put in the session store, because the session
/// key names the VTA (`connect:<vta>@<link id>`) and the VTA is not known. Refuses what must not be replaced and builds D63's link (`_m`,
/// `_n`) for `key` (`K_t`, minted by the caller so its mediator account can exist before the link does, R4). [`OpenStarted::park`] keeps it once the phone has named the VTA.
pub fn begin_open(args: &OpenArgs, key: TempKey, now: u64) -> anyhow::Result<OpenStarted> {
    refuse_if_under_way(
        &PendingPairing::path_beside(&args.config_path),
        args.force,
        now,
    )?;
    let deadline = link_deadline(now, args.lifetime_secs)?;
    let request_id = new_request_id()?;
    let link = pair_link(
        key.did(),
        &request_id,
        deadline,
        args.requested.as_ref(),
        &args.mediator,
        args.name.as_deref(),
    )
    .context("the pairing link")?;
    Ok(OpenStarted {
        key,
        request_id,
        link,
        deadline,
    })
}

impl OpenStarted {
    /// Once the VTA is known: put `K_t` in the session store as the pending rotation at `vta_did`, under this
    /// pairing's own key (never the working agent's, so a pairing that fails after this leaves it signing in), and save
    /// the pairing's record beside the config. From here on the pairing is the same as [`begin`]'s.
    pub fn park(
        &self,
        vta_did: &str,
        requested: Option<RequestedScope>,
        config_path: &Path,
        sessions_dir: PathBuf,
    ) -> anyhow::Result<PendingPairing> {
        let session_key = super::keys::session_key_for_pairing(vta_did, &self.request_id);
        let onboarding = vti_secrets::onboarding::IntegrationOnboarding::with_default_backend(
            crate::enrol::SERVICE_NAME,
            sessions_dir.clone(),
            session_key.clone(),
        );
        self.key
            .park_for(onboarding.session_store(), &session_key, vta_did)?;
        let pending = PendingPairing::new(
            self.key.did(),
            vta_did,
            self.request_id.clone(),
            self.deadline,
            requested,
            sessions_dir,
        );
        let path = PendingPairing::path_beside(config_path);
        pending
            .save(&path)
            .with_context(|| format!("writing {}", path.display()))?;
        Ok(pending)
    }
}

/// Start a pairing at `now` (seconds since the epoch): refuse what must not be replaced, mint `K_t` into the session
/// store, build the link, and save the record. The scope is checked before anything is minted.
pub fn begin(args: PairArgs, now: u64, sessions_dir: PathBuf) -> anyhow::Result<Started> {
    let pending_path = PendingPairing::path_beside(&args.config_path);
    refuse_if_under_way(&pending_path, args.force, now)?;
    if let Some(scope) = &args.requested {
        encode_scope(scope).context("what this agent asks for cannot go in a pairing link")?;
    }
    let deadline = link_deadline(now, args.lifetime_secs)?;
    let link_id = new_request_id()?;

    let session_key = super::keys::session_key_for_pairing(&args.vta_did, &link_id);
    let onboarding = vti_secrets::onboarding::IntegrationOnboarding::with_default_backend(
        crate::enrol::SERVICE_NAME,
        sessions_dir.clone(),
        session_key,
    );
    // The private half goes straight into the session store and is never returned here.
    let ticket = onboarding
        .begin(&args.vta_did)
        .map_err(|e| anyhow::anyhow!("minting the pairing identity: {e}"))?;
    let link = agent_connect_link(
        ticket.ephemeral_did(),
        &link_id,
        deadline,
        args.requested.as_ref(),
    )?;
    let pending = PendingPairing::new(
        ticket.ephemeral_did(),
        &args.vta_did,
        link_id,
        deadline,
        args.requested,
        sessions_dir,
    );
    pending
        .save(&pending_path)
        .with_context(|| format!("writing {}", pending_path.display()))?;
    Ok(Started { pending, link })
}

/// The link as a QR code for a terminal: two rows of modules per line, with the quiet zone. A block character is drawn
/// in the terminal's text colour, so on a dark terminal (`dark_terminal`, the default) the code's dark modules are the
/// spaces and its light modules the blocks; on a light terminal it is the other way round. Either way a camera sees
/// dark modules on a light ground.
pub fn terminal_qr(link: &str, dark_terminal: bool) -> anyhow::Result<String> {
    let code = QrCode::new(link.as_bytes()).context("the link does not fit a QR code")?;
    let mut render = code.render::<Dense1x2>();
    if dark_terminal {
        render
            .dark_color(Dense1x2::Light)
            .light_color(Dense1x2::Dark);
    }
    Ok(render.quiet_zone(true).build())
}

/// Wait for the owner's grant: try `attempt` until it succeeds, pausing with `pause` between tries, and give up once
/// `now` is past the link's deadline plus [`GRANT_GRACE_SECS`].
///
/// This retries **authentication only**, which changes nothing at the VTA until it succeeds: a `K_t` with no grant
/// is simply not let in. It is not the operation retry the crate's rule forbids (`VtaClient::idempotent` owns that).
/// Every failure before the deadline is taken as "not granted yet"; the last one is in the message when it gives up.
pub async fn wait_for_grant<T, A, AF, P, PF>(
    pending: &PendingPairing,
    now: impl Fn() -> u64,
    mut attempt: A,
    mut pause: P,
) -> anyhow::Result<T>
where
    A: FnMut() -> AF,
    AF: Future<Output = anyhow::Result<T>>,
    P: FnMut() -> PF,
    PF: Future<Output = ()>,
{
    let give_up = pending.link_exp.saturating_add(GRANT_GRACE_SECS);
    let mut last = None;
    loop {
        if now() > give_up {
            bail!(
                "no grant arrived for {} before the pairing link expired{}. Run `vta-agent-memory pair` again for a \
                 new link.",
                pending.ephemeral_did,
                last.map(|e: String| format!(" (last answer: {e})"))
                    .unwrap_or_default()
            );
        }
        match attempt().await {
            Ok(value) => return Ok(value),
            Err(e) => last = Some(e.to_string()),
        }
        pause().await;
    }
}

/// After the first authentication: the session store's record of who this agent now is and where it signed in. The
/// VTA it names must be the pinned one; a pairing that authenticated anywhere else is refused, and the caller writes
/// nothing.
pub fn check_signed_in(
    pending: &PendingPairing,
    signed_in_at: Option<&str>,
    client_did: &str,
) -> anyhow::Result<()> {
    match signed_in_at {
        Some(vta) if pending.is_pinned(vta) => Ok(()),
        Some(vta) => bail!(
            "The pairing named a different VTA ({vta}, not {}). Nothing was changed.",
            pending.pinned_vta_did
        ),
        None => bail!(
            "signed in as {client_did}, but the session store does not say at which VTA, so the pairing cannot be \
             checked against {}. Nothing was changed.",
            pending.pinned_vta_did
        ),
    }
}

/// The configured VTA of the config at `path`, if there is one.
pub fn configured_vta(path: &Path) -> anyhow::Result<Option<String>> {
    if !path.exists() {
        return Ok(None);
    }
    Ok(Some(Config::load(path)?.identity.vta_did))
}
