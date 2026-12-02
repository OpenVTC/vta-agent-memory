//! After the owner's grant: register the agent as an AI agent, learn which memories the grant reaches, prove each one
//! is readable, and only then write this machine's configuration for the agent's lasting key `K_a`.
//!
//! The session store has already rotated off `K_t` by the time this runs (`vta-sdk`'s session store swaps inside the
//! first authentication), so every call here is made as `K_a`. That is the SDK's order, not the plan's: the plan
//! listed `device/register` before the swap, and a swap carries the device across with its `deviceId` and kind
//! (step 7.1's measurement), so registering after it ends in the same entry and device.
//!
//! Remote first, as `setup` does: nothing is written until every memory the grant names has answered a real
//! `vta/memory/list/0.3`. A memory the grant names but this agent cannot read means enrolment fails and nothing is
//! written, so the configuration never names a memory that does not work.

use std::collections::BTreeMap;

use anyhow::{Context, bail};
use serde_json::{Map, Value, json};
use vta_sdk::client::VtaClient;
use vta_sdk::error::VtaError;

use super::keys::PendingPairing;
use crate::config::{CONFIG_VERSION, Config, Identity};

/// The task that says what this session's entry grants.
pub const WHOAMI: &str = "https://trusttasks.org/spec/auth/whoami/0.1";

/// The role a connected agent's entry must have. An empty context list means *unrestricted* for `admin` and
/// *authorized nowhere* for every other role, so a memory agent is never one bad edit away from every context.
pub const AGENT_ROLE: &str = "application";

/// What the agent's entry is, read back from the VTA rather than from anything the owner's phone said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Granted {
    /// The session's subject: `K_a`.
    pub subject: String,
    pub role: String,
    /// The memories the entry's `act` reaches, sorted and without duplicates.
    pub contexts: Vec<String>,
}

/// Read the entry through `auth/whoami/0.1`: its subject, its role, and its context scopes (`ctx:<id>`).
pub async fn granted(client: &VtaClient) -> anyhow::Result<Granted> {
    let answer = client
        .dispatch_trust_task(WHOAMI, json!({}), 30)
        .await
        .context("asking the VTA what this agent's entry grants")?;
    granted_from(&answer)
}

/// The pure half of [`granted`], so the refusals are tested without a VTA.
pub fn granted_from(answer: &Value) -> anyhow::Result<Granted> {
    let subject = answer
        .pointer("/session/subject")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("the VTA's answer names no session subject: {answer}"))?
        .to_string();
    let roles: Vec<&str> = answer
        .get("roles")
        .and_then(Value::as_array)
        .map(|r| r.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let role = match roles.as_slice() {
        [one] => one.to_string(),
        _ => bail!(
            "the VTA's answer names {} roles for this agent, not one",
            roles.len()
        ),
    };
    if role != AGENT_ROLE {
        bail!(
            "this agent's entry has the role `{role}`, not `{AGENT_ROLE}`. A connected agent never holds an \
             administrator's reach, so nothing was written. Remove it on your phone and pair again."
        );
    }
    check_capabilities(answer)?;
    let mut contexts: Vec<String> = answer
        .get("scopes")
        .and_then(Value::as_array)
        .map(|s| {
            s.iter()
                .filter_map(Value::as_str)
                .filter_map(|s| s.strip_prefix("ctx:"))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    contexts.sort();
    contexts.dedup();
    if contexts.is_empty() {
        bail!(
            "this agent's entry reaches no memory, so it has nothing to remember with. Nothing was written; choose \
             a memory for it on your phone."
        );
    }
    Ok(Granted {
        subject,
        role,
        contexts,
    })
}

/// The VTA's own record of who made this agent's entry (D63, bam-4 finding 2 step 9; the plan's Q6): the entry's
/// `createdBy`, read **after the swap**, as `K_a`.
///
/// `vta-sdk` 0.98's `rotate_key_over_client` discards the entry `swap_acl_for` returns, and the session store swaps
/// inside its first sign-in, so the swap's own answer is out of reach. The swap keeps the entry (it changes the
/// subject, not who created it), so the plugin reads the entry back with `acl/show` for its own subject once it is
/// `K_a`. An entry with no `createdBy` is refused, never read as "no granter": the check below needs a value.
pub async fn created_by(client: &VtaClient, subject: &str) -> anyhow::Result<String> {
    let entry = client.get_acl(subject).await.map_err(|e| {
        let said = format!("{e:#}");
        if said.contains("admin or initiator role required") {
            // Seen on a real VTA (2026-12-02): `acl/show` is for managers, and the agent's entry is
            // an `application`. The grant exists; the granter cannot be confirmed, so nothing is kept.
            anyhow::anyhow!(
                "the VTA does not let this agent read its own entry (`acl/show` needs an administrator), so who made                  the grant cannot be confirmed and nothing was kept. The entry the VTA made still exists: remove it                  in Keyring or at the VTA. ({said})"
            )
        } else {
            anyhow::anyhow!("reading this agent's own entry back from the VTA: {said}")
        }
    })?;
    anyhow::ensure!(
        entry.did == subject,
        "the VTA answered with the entry of {}, not this agent's ({subject})",
        entry.did
    );
    anyhow::ensure!(
        !entry.created_by.trim().is_empty(),
        "the VTA's record of this agent's entry does not say who made it, so the grant cannot be checked against \
         the administrator the phone named. Nothing was kept."
    );
    Ok(entry.created_by)
}

/// R5: the VTA's `createdBy` with a `#fragment` removed (a key id names a key of the DID, not another DID), then
/// compared **exactly** with the granter DID the phone named. No conversion between methods or numalgos.
pub fn granter_matches(created_by: &str, named_granter: &str) -> bool {
    let did = created_by.split('#').next().unwrap_or(created_by);
    did == named_granter
}

/// The terminal's line when [`granter_matches`] fails (bam-4 finding 2 step 9). The entry exists under `K_a`, so the
/// line says to remove it.
pub const GRANTER_MISMATCH_LINE: &str = "The VTA says the grant came from another administrator. Nothing was kept. \
The entry the VTA made still exists: remove it in Keyring or at the VTA.";

/// Step 9 as one call: `Ok` only when the VTA's `createdBy` names the granter the phone named.
pub fn check_granter(created_by: &str, named_granter: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        granter_matches(created_by, named_granter),
        GRANTER_MISMATCH_LINE
    );
    Ok(())
}

/// The entry's **effective** capabilities, as whoami reports them (vta-service `trust_tasks/auth.rs`, `capabilities`
/// beside `roles` and `scopes`, present from 0.83.0 on), must sit inside [`AGENT_ROLE`]'s own ceiling. The role check
/// alone cannot see an additive grant: `persona-holder` and `context-create` are derived by no role and are held
/// only where granted by name (`vta_sdk::acl::ADDITIVE_CAPABILITIES`), so an `application` entry granted
/// `context-create` can make contexts, which is reach beyond its memories. An answer with no `capabilities` member
/// is refused too, since then the additive grants cannot be seen at all.
fn check_capabilities(answer: &Value) -> anyhow::Result<()> {
    let Some(listed) = answer.get("capabilities").and_then(Value::as_array) else {
        bail!(
            "the VTA's answer does not say what this agent's entry may do, so its reach cannot be checked and \
             nothing was written. Remove it on your phone and pair again."
        );
    };
    let ceiling = vta_sdk::acl::role_capability_ceiling(AGENT_ROLE).unwrap_or(&[]);
    let mut beyond: Vec<String> = Vec::new();
    for c in listed {
        match c.as_str() {
            Some(name)
                if ceiling.contains(&name)
                    && !vta_sdk::acl::ADDITIVE_CAPABILITIES.contains(&name) => {}
            Some(name) => beyond.push(name.to_string()),
            None => beyond.push(c.to_string()),
        }
    }
    if !beyond.is_empty() {
        beyond.sort();
        beyond.dedup();
        bail!(
            "this agent's entry may also do {}, which is more than an AI agent is given, so nothing was written. \
             Remove it on your phone and pair again.",
            beyond.join(", ")
        );
    }
    Ok(())
}

/// Whether `device/register` made a new binding or found this agent already registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Registered {
    New,
    AlreadyRegistered,
}

/// `device/register/0.2` as `{ kind: service, serviceKind: aiAgent }`: what makes the entry a delegate. Idempotent:
/// an agent already registered keeps its binding.
pub async fn register_as_ai_agent(
    client: &VtaClient,
    display_name: &str,
) -> anyhow::Result<Registered> {
    let kind = json!({ "kind": "service", "serviceKind": "aiAgent" });
    match client.device_register(kind, display_name, None, None).await {
        Ok(_) => Ok(Registered::New),
        Err(e) if already_registered(&e) => Ok(Registered::AlreadyRegistered),
        Err(e) => Err(anyhow::anyhow!(
            "registering this agent with the VTA failed: {e}"
        )),
    }
}

/// The SDK's own test for a binding that already exists (`agent_session.rs:403-409`, private there): a `Conflict`,
/// or the code's old and new spellings.
fn already_registered(e: &VtaError) -> bool {
    if matches!(e, VtaError::Conflict(_)) {
        return true;
    }
    let msg = e.to_string();
    msg.contains("alreadyRegistered") || msg.contains("already_registered")
}

/// One `vta/memory/list/0.3` page per memory, naming `purpose`: proof that each memory the grant names is readable.
/// The first that fails ends the probe, naming it, so the configuration is never written for a memory that does
/// not work. Returns how many live memories each first page held.
pub async fn probe(
    client: &VtaClient,
    contexts: &[String],
    purpose: &str,
) -> anyhow::Result<BTreeMap<String, usize>> {
    let mut found = BTreeMap::new();
    for context in contexts {
        let mut query = Map::new();
        query.insert("limit".into(), json!(1));
        let page = client
            .memory_list_page_for(context, query, Some(purpose))
            .await
            .with_context(|| {
                format!(
                    "the grant names the memory `{context}`, but this agent cannot read it, so nothing was written"
                )
            })?;
        let live = page
            .get("items")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter(|i| !i.get("deleted").and_then(Value::as_bool).unwrap_or(false))
                    .count()
            })
            .unwrap_or(0);
        found.insert(context.clone(), live);
    }
    Ok(found)
}

/// The configuration for the paired agent: its session in the store, the pinned VTA, and the memories its grant
/// reaches. What the previous configuration chose for itself (how many memories a bare `recall` returns, the purpose,
/// the rooms recall reads) is kept.
pub fn agent_config(
    pending: &PendingPairing,
    granted: &Granted,
    previous: Option<&Config>,
) -> Config {
    Config {
        version: CONFIG_VERSION,
        // The store works in one memory; the first of the sorted set, so the choice does not depend on the order the
        // VTA listed them in. All of them are in `bound_contexts`.
        context_id: granted.contexts[0].clone(),
        identity: Identity {
            service_name: crate::enrol::SERVICE_NAME.to_string(),
            session_key: pending.session_key.clone(),
            sessions_dir: pending.sessions_dir.clone(),
            vta_did: pending.pinned_vta_did.clone(),
            operator_login: false,
        },
        recall_limit: previous.map(|p| p.recall_limit).unwrap_or(8),
        purpose: previous.and_then(|p| p.purpose.clone()),
        rooms: previous.map(|p| p.rooms.clone()).unwrap_or_default(),
        bound_contexts: granted.contexts.clone(),
    }
}
