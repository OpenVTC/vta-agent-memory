//! Where the owner persona's DID may be resolved, to check its VDC grant's proof (plan §11 Q7(b), decided
//! on 2026-11-29: option 1a). The persona is the grant's issuer and the introduction names it (`ownerPersonaDid`).
//!
//! - **`did:key`** carries its key in the identifier: resolved here, with no network call.
//! - **`did:webvh` whose host is the pinned VTA's own host**: resolved by fetching its log from that host, which the
//!   agent already reaches, so no new host is contacted. The log is self-certifying (its SCID chain), so the host can
//!   withhold it or serve a stale one but cannot forge it.
//! - **Anything else is refused** in its own words, and its grant is not accepted: a persona hosted elsewhere would
//!   be a network call to a host beyond the pinned VTA and its mediator.
//!
//! The target design (the same decision) pins the persona's verification method in the introduction instead, so
//! nothing is resolved; it waits for the next revision of the shared `introduction.json`.

use vta_sdk::trust_task_proof::TrustTaskVmResolver;

/// How a persona's DID is to be resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersonaResolution {
    /// `did:key`: no network.
    Offline,
    /// `did:webvh` at the pinned VTA's own host.
    AtTheVtaHost(String),
    /// Not resolved: the words to log.
    Refused(String),
}

/// The host a `did:webvh` names (`did:webvh:<scid>:<host>[:<path>…]`), lower-case, with a port's `%3A` decoded.
pub fn webvh_host(did: &str) -> Option<String> {
    let rest = did.strip_prefix("did:webvh:")?;
    let mut parts = rest.split(':');
    let _scid = parts.next().filter(|s| !s.is_empty())?;
    let host = parts.next().filter(|h| !h.is_empty())?;
    Some(
        host.replace("%3A", ":")
            .replace("%3a", ":")
            .to_ascii_lowercase(),
    )
}

/// Decide how `persona_did` is resolved for an agent pinned to `vta_did`.
pub fn persona_resolution(persona_did: &str, vta_did: &str) -> PersonaResolution {
    if persona_did.starts_with("did:key:") {
        return PersonaResolution::Offline;
    }
    let Some(persona_host) = webvh_host(persona_did) else {
        return PersonaResolution::Refused(format!(
            "the owner's persona {persona_did} is not a did:key or a did:webvh, so this plugin does not resolve it \
             and did not accept its delegation credential"
        ));
    };
    match webvh_host(vta_did) {
        Some(vta_host) if vta_host == persona_host => PersonaResolution::AtTheVtaHost(persona_host),
        Some(vta_host) => PersonaResolution::Refused(format!(
            "the owner's persona is published at {persona_host}, not at your VTA's host ({vta_host}), so this plugin \
             does not fetch it and did not accept its delegation credential"
        )),
        None => PersonaResolution::Refused(format!(
            "the owner's persona is published at {persona_host}, and your VTA ({vta_did}) is not a did:webvh with a \
             host to compare it with, so this plugin does not fetch it and did not accept its delegation credential"
        )),
    }
}

/// The resolver for `persona_did`, or the refusal's words. A network resolver is built only for a persona at the
/// pinned VTA's own host, and in local mode (never a resolver service named by the environment), so the only host it
/// reaches is that one.
pub async fn resolver_for(persona_did: &str, vta_did: &str) -> Result<TrustTaskVmResolver, String> {
    match persona_resolution(persona_did, vta_did) {
        PersonaResolution::Offline => Ok(TrustTaskVmResolver::did_key_only()),
        PersonaResolution::AtTheVtaHost(_) => vta_sdk::resolver::shared_did_resolver(None)
            .await
            .map(TrustTaskVmResolver::new)
            .map_err(|e| format!("the DID resolver did not start: {e}")),
        PersonaResolution::Refused(words) => Err(words),
    }
}
