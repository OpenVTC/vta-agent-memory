//! The agent's half of `auth/oob` `deviceEnrol`: the starter side, against **draft** trustoverip/dtgwg-trust-tasks-tf
//! #1386 at `ceda53bca` (track 4, P4; plan §3.2). Behind one seam ([`OobStarter`]) so the draft can move without
//! touching callers. **Proven against a fake service only:** no VTA serves `deviceEnrol` (VTI 0.79.0 to 0.87.2).
//!
//! The flow, as the draft has it:
//! 1. **Request** (`auth/oob/request/0.3`): the starter's fresh key `K_t` asks the owner's VTA, and only the pinned
//!    one, to open a request for `deviceEnrol`, naming itself (`client`: an `aiAgent` and a display name) and the
//!    ceiling it asks for (`requestedScope`). The answer is a handle and the instant its claim window closes.
//! 2. **The link:** `https://<host>/t#_from=<VTA DID>&_id=<requestId>&_exp=<claim close, epoch seconds>&_type=
//!    /vti/flow/sign-in/0.1` (the draft's `TRIGGER-LINK.md`), shown as text and a QR code.
//! 3. **Redeem** (`auth/oob/redeem/0.3`), polled with `K_t`, each poll signed afresh. Until approval the VTA answers
//!    `auth/oob/redeem:pending` with `details.state`, and, once the owner's phone has claimed the request,
//!    `details.matchNumber`, which the agent prints for the owner to type on the phone. On approval it answers
//!    `{ vtaDid, aclEntry, swapClosesAt }`.
//! 4. **The enrolment is checked:** `vtaDid` must be the pinned VTA ("The pairing named a different VTA. Nothing was
//!    changed."), and the entry's subject `K_t`. Its granter is the entry's `delegatedBy` ("the grant's issuer", the
//!    draft's redeem schema), else its `createdBy`, which is the source of the granter the introduction is checked
//!    against. Whether `createdBy` may ever name the VTA itself, and so make the VTA the granter, is an open question
//!    for the plan owner; it does not arise on `deviceEnrol`, where both members are present.
//! 5. **The swap** off `K_t` must happen before `swapClosesAt`; the SDK's session store swaps on the first
//!    authentication, and [`swap_in_time`] says, in its own words, when it did not.

use std::future::Future;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use vta_sdk::trust_task_sign::{HolderKey, build_signed_with};

use super::pairing::{LINK_HOST, encode_from};

pub const REQUEST: &str = "https://trusttasks.org/spec/auth/oob/request/0.3";
pub const REDEEM: &str = "https://trusttasks.org/spec/auth/oob/redeem/0.3";
/// The trigger link's flow, in path form.
pub const SIGN_IN_FLOW: &str = "/vti/flow/sign-in/0.1";
/// The code of the "not approved yet" answer.
pub const PENDING: &str = "auth/oob/redeem:pending";
/// The plan's words for an enrolment at another VTA.
pub const OTHER_VTA_LINE: &str = "The pairing named a different VTA. Nothing was changed.";

/// The one seam to the service: POST a signed document, get the answer document back.
pub trait OobStarter {
    fn post(&self, document: String) -> impl Future<Output = Result<Value, OobError>>;
}

/// Why a step failed.
#[derive(Debug, Clone, PartialEq)]
pub enum OobError {
    /// The service refused, with the draft's code (`auth/oob/request:scopeUnsupported`, `auth/oob:rateLimited`, …).
    Refused {
        code: String,
        message: String,
        details: Option<Value>,
    },
    /// The document did not reach the service, or its answer is not one the draft defines.
    Transport(String),
    /// Signing the document failed.
    Sign(String),
}

/// The ceiling the agent asks to be enrolled under. Capabilities by reference (`memory.read`), purposes listed,
/// keys `none`, as the draft asks a starter to ask for the least it needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ceiling {
    pub capabilities: Vec<String>,
    pub purposes: Vec<String>,
    pub max_lifetime_days: Option<u32>,
}

impl Ceiling {
    fn to_json(&self) -> Value {
        let mut v = json!({
            "capabilities": self.capabilities.iter().map(|c| json!({ "capability": c })).collect::<Vec<_>>(),
            "purposes": { "scope": "listed", "purposes": self.purposes },
            "keys": { "scope": "none" },
        });
        if let Some(days) = self.max_lifetime_days {
            v["maxLifetimeDays"] = json!(days);
        }
        v
    }
}

/// A request the service opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    pub request_id: String,
    pub claim_closes_at: DateTime<Utc>,
}

/// What a redeem said.
#[derive(Debug, Clone, PartialEq)]
pub enum Redeemed {
    Pending {
        state: String,
        match_number: Option<String>,
    },
    Enrolled(Value),
}

/// The enrolment, checked.
#[derive(Debug, Clone, PartialEq)]
pub struct Enrolment {
    pub vta_did: String,
    pub acl_entry: Value,
    pub swap_closes_at: DateTime<Utc>,
    /// The entry's `delegatedBy`, else its `createdBy`: the granter an introduction is checked against.
    pub granter: Option<String>,
}

/// The entry's granter: `delegatedBy`, else `createdBy`. The same rule as the introduction check's `granter_of`.
fn granter_of(entry: &Value) -> Option<String> {
    ["delegatedBy", "createdBy"]
        .into_iter()
        .find_map(|m| entry.get(m).and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn answer_or_refusal(answer: Value) -> Result<Value, OobError> {
    let kind = answer
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if kind.starts_with("https://trusttasks.org/spec/trust-task-error/") {
        let p = &answer["payload"];
        return Err(OobError::Refused {
            code: p["code"].as_str().unwrap_or_default().to_string(),
            message: p["message"].as_str().unwrap_or_default().to_string(),
            details: p.get("details").cloned(),
        });
    }
    answer
        .get("payload")
        .cloned()
        .ok_or_else(|| OobError::Transport(format!("an answer with no payload: {answer}")))
}

fn time(v: &Value, member: &str) -> Result<DateTime<Utc>, OobError> {
    v.get(member)
        .and_then(Value::as_str)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
        .ok_or_else(|| OobError::Transport(format!("`{member}` is not a date-time")))
}

/// Step 1: open a `deviceEnrol` request at the pinned VTA only.
pub async fn open<S: OobStarter>(
    starter: &S,
    key: &HolderKey,
    pinned_vta: &str,
    display_name: &str,
    ceiling: &Ceiling,
) -> Result<Opened, OobError> {
    let payload = json!({
        "purpose": "deviceEnrol",
        "mode": "scan",
        "client": {
            "consumerKind": { "kind": "service", "serviceKind": "aiAgent" },
            "displayName": display_name,
        },
        "requestedScope": ceiling.to_json(),
    });
    let doc = build_signed_with(REQUEST, payload, key, pinned_vta)
        .await
        .map_err(|e| OobError::Sign(e.to_string()))?;
    let answer = answer_or_refusal(starter.post(doc).await?)?;
    let request_id = answer
        .get("requestId")
        .and_then(Value::as_str)
        .ok_or_else(|| OobError::Transport("the answer names no requestId".into()))?
        .to_string();
    Ok(Opened {
        request_id,
        claim_closes_at: time(&answer, "claimClosesAt")?,
    })
}

/// Step 2: the trigger link the owner's phone scans.
pub fn sign_in_link(pinned_vta: &str, opened: &Opened) -> String {
    format!(
        "https://{LINK_HOST}/t#_from={}&_id={}&_exp={}&_type={SIGN_IN_FLOW}",
        encode_from(pinned_vta),
        opened.request_id,
        opened.claim_closes_at.timestamp()
    )
}

/// Step 3, once: one redeem, signed afresh with `K_t`.
pub async fn redeem_once<S: OobStarter>(
    starter: &S,
    key: &HolderKey,
    pinned_vta: &str,
    request_id: &str,
) -> Result<Redeemed, OobError> {
    let doc = build_signed_with(REDEEM, json!({ "requestId": request_id }), key, pinned_vta)
        .await
        .map_err(|e| OobError::Sign(e.to_string()))?;
    match answer_or_refusal(starter.post(doc).await?) {
        Ok(enrolled) => Ok(Redeemed::Enrolled(enrolled)),
        Err(OobError::Refused { code, details, .. }) if code == PENDING => {
            let details = details.unwrap_or(Value::Null);
            Ok(Redeemed::Pending {
                state: details["state"].as_str().unwrap_or("pending").to_string(),
                match_number: details["matchNumber"].as_str().map(str::to_string),
            })
        }
        Err(e) => Err(e),
    }
}

/// Step 4: check what the VTA enrolled, before anything is written. Refused unless it is the pinned VTA and the entry
/// is `K_t`'s.
pub fn check_enrolment(
    answer: &Value,
    pinned_vta: &str,
    starter_did: &str,
) -> Result<Enrolment, String> {
    let vta_did = answer
        .get("vtaDid")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if vta_did != pinned_vta {
        return Err(OTHER_VTA_LINE.into());
    }
    let entry = answer.get("aclEntry").cloned().unwrap_or(Value::Null);
    if entry.get("subject").and_then(Value::as_str) != Some(starter_did) {
        return Err("the VTA's entry is not for this agent's key. Nothing was changed.".into());
    }
    let swap_closes_at =
        time(answer, "swapClosesAt").map_err(|_| "the VTA gave no swap deadline".to_string())?;
    let granter = granter_of(&entry);
    Ok(Enrolment {
        vta_did: vta_did.to_string(),
        acl_entry: entry,
        swap_closes_at,
        granter,
    })
}

/// One open request, as the starter redeems it.
pub struct Redeemer<'a, S: OobStarter> {
    pub starter: &'a S,
    pub key: &'a HolderKey,
    pub pinned_vta: &'a str,
    pub request_id: &'a str,
}

impl<S: OobStarter> Redeemer<'_, S> {
    /// Step 3 to 4: redeem until enrolled, pausing with `pause` between polls, printing the match number through
    /// `show_number` once, the first time the VTA gives it. Gives up past `deadline`.
    pub async fn wait_enrolled<P, PF>(
        &self,
        now: impl Fn() -> DateTime<Utc>,
        deadline: DateTime<Utc>,
        mut show_number: impl FnMut(&str),
        mut pause: P,
    ) -> Result<Enrolment, String>
    where
        P: FnMut() -> PF,
        PF: Future<Output = ()>,
    {
        let mut shown: Option<String> = None;
        loop {
            if now() > deadline {
                return Err(
                    "the request was not approved in time. Run `vta-agent-memory pair` again."
                        .into(),
                );
            }
            match redeem_once(self.starter, self.key, self.pinned_vta, self.request_id).await {
                Ok(Redeemed::Enrolled(answer)) => {
                    return check_enrolment(&answer, self.pinned_vta, self.key.holder_did());
                }
                Ok(Redeemed::Pending { match_number, .. }) => {
                    if let Some(number) =
                        match_number.filter(|n| shown.as_deref() != Some(n.as_str()))
                    {
                        show_number(&number);
                        shown = Some(number);
                    }
                }
                Err(OobError::Refused { code, message, .. }) => {
                    return Err(format!("the VTA refused: {code}: {message}"));
                }
                Err(OobError::Transport(_)) => {}
                Err(OobError::Sign(e)) => return Err(e),
            }
            pause().await;
        }
    }
}

/// Step 5: whether the swap off `K_t` happened before `swapClosesAt`. The VTA removes an entry not swapped in time.
pub fn swap_in_time(enrolment: &Enrolment, swapped_at: DateTime<Utc>) -> Result<(), String> {
    if swapped_at <= enrolment.swap_closes_at {
        Ok(())
    } else {
        Err(format!(
            "the key swap came after the VTA's deadline ({}), so the VTA has removed the entry. Pair again.",
            enrolment.swap_closes_at.to_rfc3339()
        ))
    }
}
