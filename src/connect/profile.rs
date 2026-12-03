//! The agent's own name record in each room it was offered, carrying its delegation where the room asks for it (track
//! 4's RM6; plan step 7.15, §3.16 and D30).
//!
//! A member who taps the agent in a room should see whose agent it is, from evidence the agent publishes itself: its
//! `memberProfile` record (`rooms/_shared/0.3` `MemberProfileRecord`, the name in `title`) carries a member
//! **`delegation`**, `{ grant, acceptance }`: the owner's VDC grant and the agent's acceptance of it (§3.4). Keyring
//! reads and verifies it (`connected-agents/rooms/delegationRecord.ts`, `verifyDelegationRecord`); the plugin, which
//! holds the agent's key, writes it. Keyring never signs as the agent.
//!
//! **What is written, and when** (7.15's acceptance):
//!
//! - **When:** at the first room offer, and again when the VDC is re-issued. Concretely, once per room for each pair
//!   ([`keep`] keeps the newest accepted grant and its acceptance) and each offer: a room is written again when its
//!   offer or the kept grant changes, and not otherwise. A write that failed for a reason that may pass (no leaf, the
//!   host unreachable, the profile unreadable) is tried again after a wait that doubles from 30 seconds to 10 minutes
//!   ([`retry_delay`]), not on every pass; a host's refusal is not, until the
//!   next offer or re-issue. A room's profile listing is likewise read once per offer and pair: a room that starts
//!   listing `delegation` (or `memberProfile`) after its record was settled gets the new record at the next offer or
//!   re-issue, which Keyring makes at least every five days (§3.4), not at once. That is deliberate: it keeps a host
//!   from being asked for its profile on every pass.
//! - **Where:** only in rooms the current pairing offered ([`super::room_offer::current`]), through the room writer
//!   and so within D52's bounds ([`super::room_write::write`]), and only where the room's profile lists `kind` and
//!   `memberProfile` in `recordMembers`, which a name record needs. Elsewhere nothing is written.
//! - **With `delegation` only where the room's profile also lists `delegation`.** `delegation` is not a registered
//!   record member today (VTI-Q38), so no profile lists it yet and the SDK's writer rule does not govern it: this
//!   module reads the listing itself ([`super::room_write::RoomVta::record_members`]) rather than relying on the rule
//!   to drop it. Where it is not listed the body is **byte-identical to a plain name record**: [`profile_body`] with
//!   no delegation, `{ kind, title, body: "" }`, nothing else.
//! - **Which pair:** the kept one, and only where it belongs to this room's pairing (the `chatDid` that offered the
//!   room), names this agent's own DID as the grant's subject and the acceptance's issuer, and has not lapsed. A pair
//!   that fails any of those is left out, and the plain name record is written in its place.
//!
//! **The name.** The plugin is not told the name the owner gave it: no control message carries it. The room offer
//! carries `handleToMention`, `<slug>-<suffix>` (§3.6), and another member derives the handle from the name record's
//! `title` and the agent's DID. So the title is the handle's slug ([`title_from_handle`]): it derives back to the same
//! slug, and the handle a member computes from it is the one Keyring inserts (unless a collision lengthened Keyring's
//! suffix to six characters, which only Keyring knows). A room offered with no handle gets no name record.
//!
//! **Files**, owner-only and beside the configuration: `connect-delegation.json` (the kept pair) and
//! `connect-room-profiles.json` (what was last written to each room). Both belong to the pairing, and a new pairing
//! removes them ([`super::owner::start_after_pairing`]).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use vta_sdk::trust_task_sign::HolderKey;

use super::room_offer::OfferedRoom;
use super::room_write::{HostPort, RoomVta, WriteRefusal};

/// The record member that carries the pair (§3.16; Keyring's `DELEGATION_MEMBER`).
pub const DELEGATION_MEMBER: &str = "delegation";
/// The record kind of a member's name (`rooms/_shared/0.3`; the SDK's `MEMBER_PROFILE_KIND`).
pub const KIND: &str = super::others::names::KIND;
/// The `recordMembers` a name record needs listed: `kind`, and the kind's own value.
pub const NAME_RECORD_MEMBERS: [&str; 2] = ["kind", KIND];

pub fn delegation_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-delegation.json")
}

pub fn state_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-room-profiles.json")
}

/// The owner's grant and the agent's acceptance of it, as last accepted, with the `chatDid` it came from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Delegation {
    /// The pairing the grant came through: only that pairing's rooms carry it.
    pub chat_did: String,
    pub grant: Value,
    pub acceptance: Value,
}

impl Delegation {
    /// The grant's digest, as the acceptance's `accepts` names it: what tells one issue from the next.
    pub fn grant_digest(&self) -> anyhow::Result<String> {
        super::vdc::digest_multibase(&self.grant)
    }

    /// Whether this pair may be published by `agent_did` in a room `offered_by` offered, at `now`: the same pairing,
    /// this agent's own grant and acceptance, and not lapsed (`now` before the grant's `validUntil`).
    pub fn usable(&self, agent_did: &str, offered_by: &str, now: DateTime<Utc>) -> bool {
        self.chat_did == offered_by
            && self.grant["credentialSubject"]["id"] == agent_did
            && self.acceptance["issuer"] == agent_did
            && date(&self.grant["validUntil"]).is_some_and(|until| now < until)
    }
}

fn date(v: &Value) -> Option<DateTime<Utc>> {
    v.as_str()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
}

fn load<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
}

fn save<T: Serialize>(path: &Path, value: &T) -> anyhow::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    crate::config::write_owner_only(&tmp, &serde_json::to_string_pretty(value)?)?;
    std::fs::rename(&tmp, path).inspect_err(|_| {
        std::fs::remove_file(&tmp).ok();
    })?;
    crate::config::sync_folder_of(path)?;
    Ok(())
}

/// The pair kept beside `config_path`, if any.
pub fn kept(config_path: &Path) -> Option<Delegation> {
    load(&delegation_path(config_path))
}

/// Keep `grant` and the agent's `acceptance` of it, from `chat_did`, as the pair the agent's name records carry. An
/// earlier issue does not replace a later one from the same pairing (by the grant's `validFrom`): `false` when it was
/// not kept for that reason.
pub fn keep(
    config_path: &Path,
    chat_did: &str,
    grant: &Value,
    acceptance: &Value,
) -> anyhow::Result<bool> {
    if let Some(current) = kept(config_path)
        && current.chat_did == chat_did
        && date(&grant["validFrom"]) < date(&current.grant["validFrom"])
    {
        return Ok(false);
    }
    save(
        &delegation_path(config_path),
        &Delegation {
            chat_did: chat_did.to_string(),
            grant: grant.clone(),
            acceptance: acceptance.clone(),
        },
    )?;
    Ok(true)
}

/// The key the agent's name record is written under in every room: one per agent, so each write replaces the last.
pub fn record_key(agent_did: &str) -> String {
    let digest = Sha256::digest(agent_did.as_bytes());
    let hex: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!("member-profile-{hex}")
}

/// The name record's `title` for the handle Keyring sent (`<slug>-<suffix>`, §3.6): the slug, which derives back to
/// itself. `None` for a handle that is not of that form: a suffix of 4 or 6 lowercase base32 characters, after a slug
/// of `a-z0-9-` that is not empty, at most 32 characters, and does not start or end with `-`.
pub fn title_from_handle(handle: &str) -> Option<String> {
    let (slug, suffix) = handle.rsplit_once('-')?;
    let suffix_ok = matches!(suffix.len(), 4 | 6)
        && suffix
            .chars()
            .all(|c| c.is_ascii_lowercase() || ('2'..='7').contains(&c));
    let slug_ok = !slug.is_empty()
        && slug.len() <= 32
        && !slug.starts_with('-')
        && !slug.ends_with('-')
        && slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    (suffix_ok && slug_ok).then(|| slug.to_string())
}

/// The name record's body: `{ kind: "memberProfile", title, body: "" }`, and `delegation: { grant, acceptance }` only
/// when `delegation` is given. Without one it is a plain name record and nothing else.
pub fn profile_body(title: &str, delegation: Option<&Delegation>) -> Map<String, Value> {
    let mut body = Map::new();
    body.insert("kind".into(), json!(KIND));
    body.insert("title".into(), json!(title));
    body.insert("body".into(), json!(""));
    if let Some(d) = delegation {
        body.insert(
            DELEGATION_MEMBER.into(),
            json!({ "grant": d.grant, "acceptance": d.acceptance }),
        );
    }
    body
}

/// What became of a room's name record, the last time it was settled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "outcome")]
pub enum Settled {
    /// Written, with the pair or without it.
    Written { with_delegation: bool },
    /// The room's profile does not list `kind` and `memberProfile`, so no name record may be written there.
    NotListed,
    /// The offer carried no handle to take a name from.
    NoName,
    /// The host refused the write, with its code.
    Refused { code: String },
}

/// One room's last settled write: for which offer and which grant, and what came of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Done {
    offer_id: String,
    /// The digest of the grant that was usable then; `None` when none was.
    grant_digest: Option<String>,
    #[serde(flatten)]
    settled: Settled,
    at: DateTime<Utc>,
}

/// A failed write's wait before the next try is this long after the first failure, and doubles with each further one.
pub const RETRY_BASE: chrono::Duration = chrono::Duration::seconds(30);
/// The longest a failing write waits between tries.
pub const RETRY_MAX: chrono::Duration = chrono::Duration::minutes(10);

/// How long to wait after the `failures`-th failure in a row (1 for the first): [`RETRY_BASE`] doubling to [`RETRY_MAX`].
pub fn retry_delay(failures: u32) -> chrono::Duration {
    let doublings = failures.saturating_sub(1).min(16);
    (RETRY_BASE * 2i32.pow(doublings)).min(RETRY_MAX)
}

/// A room whose name record keeps failing: for which offer and pair, how often in a row, and not tried before when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Retry {
    offer_id: String,
    grant_digest: Option<String>,
    failures: u32,
    not_before: DateTime<Utc>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    rooms: BTreeMap<String, Done>,
    /// Rooms backing off after a failed write. Absent in a file written before this existed.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    retries: BTreeMap<String, Retry>,
}

/// What one pass did, room by room.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Pass {
    /// Rooms settled this pass, and how.
    pub settled: Vec<(String, Settled)>,
    /// Rooms left to try again next pass, with the reason's code.
    pub failed: Vec<(String, String)>,
}

/// Write the agent's name record to every room the current pairing offered whose record is not yet settled for its
/// offer and the usable pair, as `key_a`, within D52's bounds. Rooms already settled are not asked anything.
pub async fn write_pending(
    config_path: &Path,
    vta: &impl RoomVta,
    host: &impl HostPort,
    key_a: &HolderKey,
    now: DateTime<Utc>,
) -> anyhow::Result<Pass> {
    let agent_did = key_a.holder_did().to_string();
    let pair = kept(config_path);
    let mut state: State = load(&state_path(config_path)).unwrap_or_default();
    let mut pass = Pass::default();
    for room in super::room_offer::current(config_path) {
        let usable = pair
            .as_ref()
            .filter(|p| p.usable(&agent_did, &room.offered_by, now));
        let digest = usable.map(Delegation::grant_digest).transpose()?;
        if state
            .rooms
            .get(&room.room_id)
            .is_some_and(|d| d.offer_id == room.offer_id && d.grant_digest == digest)
        {
            continue;
        }
        // A write that keeps failing backs off (30 s, doubling to 10 min) rather than being tried on every pass. A new
        // offer or grant is a new try.
        if state.retries.get(&room.room_id).is_some_and(|r| {
            r.offer_id == room.offer_id && r.grant_digest == digest && now < r.not_before
        }) {
            continue;
        }
        match write_one(config_path, vta, host, key_a, &room, usable, now).await? {
            Ok(settled) => {
                state.retries.remove(&room.room_id);
                state.rooms.insert(
                    room.room_id.clone(),
                    Done {
                        offer_id: room.offer_id.clone(),
                        grant_digest: digest,
                        settled: settled.clone(),
                        at: now,
                    },
                );
                save(&state_path(config_path), &state)?;
                pass.settled.push((room.room_id, settled));
            }
            Err(code) => {
                let failures = state
                    .retries
                    .get(&room.room_id)
                    .filter(|r| r.offer_id == room.offer_id && r.grant_digest == digest)
                    .map_or(0, |r| r.failures)
                    .saturating_add(1);
                let wait = retry_delay(failures);
                tracing::warn!(room = %room.room_id, reason = %code, failures, retry_in_s = wait.num_seconds(), "the agent's name record was not written; it is tried again later");
                state.retries.insert(
                    room.room_id.clone(),
                    Retry {
                        offer_id: room.offer_id.clone(),
                        grant_digest: digest,
                        failures,
                        not_before: now + wait,
                    },
                );
                if let Err(e) = save(&state_path(config_path), &state) {
                    tracing::warn!(error = %e, "the name record's retry wait could not be kept");
                }
                pass.failed.push((room.room_id, code));
            }
        }
    }
    Ok(pass)
}

/// One room: `Ok` when it is settled (written, or not to be written for this offer and pair), `Err` with a code when
/// it is to be tried again.
async fn write_one(
    config_path: &Path,
    vta: &impl RoomVta,
    host: &impl HostPort,
    key_a: &HolderKey,
    room: &OfferedRoom,
    usable: Option<&Delegation>,
    now: DateTime<Utc>,
) -> anyhow::Result<Result<Settled, String>> {
    let Some(title) = room
        .handle_to_mention
        .as_deref()
        .and_then(title_from_handle)
    else {
        return Ok(Ok(Settled::NoName));
    };
    let listed = match vta.record_members(&room.room_id, &room.host_did).await {
        Ok(listed) => listed.unwrap_or_default(),
        Err(e) => return Ok(Err(format!("profile-unreadable: {e}"))),
    };
    let lists = |member: &str| listed.iter().any(|l| l == member);
    if !NAME_RECORD_MEMBERS.iter().all(|m| lists(m)) {
        return Ok(Ok(Settled::NotListed));
    }
    let delegation = usable.filter(|_| lists(DELEGATION_MEMBER));
    let body = profile_body(&title, delegation);
    let written = super::room_write::write(
        config_path,
        vta,
        host,
        key_a,
        &room.room_id,
        &record_key(key_a.holder_did()),
        body,
        now,
    )
    .await?;
    Ok(match written {
        // The writer dropped `kind` (the profile changed between the two reads): what was sent is not a name record,
        // so the next pass writes it again.
        Ok(w) if w.dropped_members.iter().any(|m| m == "kind") => {
            Err("profile-changed".to_string())
        }
        Ok(_) => Ok(Settled::Written {
            with_delegation: delegation.is_some(),
        }),
        Err(WriteRefusal::HostRefused(code)) => Ok(Settled::Refused { code }),
        Err(refusal) => Err(refusal.code().to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_title_is_the_handles_slug() {
        assert_eq!(
            title_from_handle("notes-helper-qvi7").as_deref(),
            Some("notes-helper")
        );
        assert_eq!(
            title_from_handle("notes-helper-qvi7ib").as_deref(),
            Some("notes-helper")
        );
        assert_eq!(title_from_handle("agent-2a3b").as_deref(), Some("agent"));
        // Not a handle: no suffix, a suffix of another length or alphabet, an empty or upper-case slug.
        for bad in [
            "notes",
            "notes-qv",
            "notes-qvi7i",
            "notes-QVI7",
            "notes-qv18",
            "-qvi7",
            "Notes-qvi7",
            "notes--qvi7",
            "",
        ] {
            assert_eq!(title_from_handle(bad), None, "{bad}");
        }
        let long = format!("{}-qvi7", "a".repeat(33));
        assert_eq!(title_from_handle(&long), None);
        let at_cap = format!("{}-qvi7", "a".repeat(32));
        assert_eq!(title_from_handle(&at_cap), Some("a".repeat(32)));
    }

    #[test]
    fn a_plain_name_record_has_three_members_and_passes_the_name_check() {
        let body = profile_body("notes-helper", None);
        assert_eq!(
            Value::Object(body.clone()),
            json!({ "kind": "memberProfile", "title": "notes-helper", "body": "" })
        );
        assert_eq!(
            super::super::others::names::member_profile_name(&body).as_deref(),
            Some("notes-helper")
        );
    }

    #[test]
    fn the_record_key_is_one_per_agent() {
        let a = record_key("did:key:z6MkA");
        assert_eq!(a, record_key("did:key:z6MkA"));
        assert_ne!(a, record_key("did:key:z6MkB"));
        assert!(a.starts_with("member-profile-") && a.len() == "member-profile-".len() + 32);
    }
}
