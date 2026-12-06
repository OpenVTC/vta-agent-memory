//! The agent's report to its owner about mentions by other people: a `keyring/agent/mention-report/1.0` envelope,
//! from the agent (`K_a`) to Keyring's `chatDid` only, whose payload is `{ version, member, room, count, replied }`.
//! Keyring draws it in the owner's language with a plural count, so the agent sends structure, never text.
//!
//! The rules and their order are keyring-wallet's, held by the shared `mention-report.json` vectors (merged into
//! `feat/agent-connect` by #1176, `5dd2c9f04`, its name rule revised by #1200): `missing`, `extraMember`, `member`, `room`, `count`, `replied`, so a
//! payload with two defects is refused for the first. The agent builds every report through [`build`], which applies
//! the same checks, so it never sends a report Keyring would refuse.
//!
//! **White space is Unicode's White_Space property**, exactly the set Rust's `char::is_whitespace` and `str::trim`
//! use, as the vectors' `whiteSpace` rule states (keyring-wallet #1200). JavaScript's `String.prototype.trim()` is a
//! different set and is not used. The two characters where they differ are refused anywhere in a name: U+0085 as a
//! C1 control, and U+FEFF by name, so the two sides cannot disagree on them.

use serde_json::{Map, Value, json};

/// The report's type, at this version.
pub const MENTION_REPORT: &str = "keyring/agent/mention-report/1.0";
/// The payload version the agent writes.
pub const REPORT_VERSION: &str = "1.0";
/// A name is at most this many Unicode code points.
pub const MAX_NAME_CHARS: usize = 200;
/// The largest count: 2^53 - 1, the largest whole number a JSON reader keeps exactly.
pub const MAX_COUNT: u64 = 9_007_199_254_740_991;

/// The members a payload at major 1 has.
const MEMBERS: [&str; 5] = ["version", "member", "room", "count", "replied"];

/// A report, as Keyring reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub member: String,
    pub room: String,
    pub count: u64,
    pub replied: bool,
}

/// Why a payload is not a report: the vectors' reasons, one for one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportProblem {
    Version,
    Missing,
    ExtraMember,
    Member,
    Room,
    Count,
    Replied,
}

impl ReportProblem {
    /// The vectors' spelling.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Version => "version",
            Self::Missing => "missing",
            Self::ExtraMember => "extraMember",
            Self::Member => "member",
            Self::Room => "room",
            Self::Count => "count",
            Self::Replied => "replied",
        }
    }
}

/// White space as the vectors' `whiteSpace` rule has it: Unicode's White_Space property, which is Rust's own.
pub fn is_name_white_space(c: char) -> bool {
    c.is_whitespace()
}

/// A name with its White_Space trimmed from both ends.
pub fn trim_name(s: &str) -> &str {
    s.trim_matches(is_name_white_space)
}

/// A character no name may hold anywhere: one that starts a second line or reorders the line it is drawn in.
fn is_forbidden_in_name(c: char) -> bool {
    matches!(
        c,
        '\u{0000}'..='\u{001F}' | '\u{007F}'..='\u{009F}' | '\u{061C}' | '\u{200E}' | '\u{200F}'
            | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// A member or room name as the vectors' `names` rule has it: 1 to 200 code points, no white space at either end, and
/// no forbidden character anywhere.
pub fn name_ok(value: &Value) -> bool {
    let Some(s) = value.as_str() else {
        return false;
    };
    let chars = s.chars().count();
    (1..=MAX_NAME_CHARS).contains(&chars)
        && trim_name(s) == s
        && !s.chars().any(is_forbidden_in_name)
}

/// A count as the vectors' rule has it: a whole number from 1 to 2^53 - 1, not a boolean or a string. A JSON number
/// written with a fraction of zero (`2.0`) is a whole number, as it is to JavaScript's `Number.isSafeInteger`.
fn count_of(value: &Value) -> Option<u64> {
    let n = value.as_number()?;
    if let Some(u) = n.as_u64() {
        return (1..=MAX_COUNT).contains(&u).then_some(u);
    }
    let f = n.as_f64()?;
    (f.fract() == 0.0 && f >= 1.0 && f <= MAX_COUNT as f64).then_some(f as u64)
}

/// The minor of a `1.<minor>` version, as Keyring's `/^1\.(\d+)$/` reads it: one or more ASCII digits and nothing else.
/// A minor too large to hold is a later minor than any this knows, not a missing one.
fn minor_of(payload: &Map<String, Value>) -> Option<u64> {
    let (major, minor) = payload.get("version")?.as_str()?.split_once('.')?;
    if major != "1" || minor.is_empty() || !minor.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(minor.parse().unwrap_or(u64::MAX))
}

/// Read a report's payload by Keyring's rules, in their order: version, missing, extraMember, member, room, count,
/// replied. A payload that names no `1.<minor>` version of digits only is refused as `version` (Keyring's envelope
/// check refuses it first).
pub fn check_payload(payload: &Map<String, Value>) -> Result<Report, ReportProblem> {
    let Some(minor) = minor_of(payload) else {
        return Err(ReportProblem::Version);
    };
    if MEMBERS.iter().any(|m| !payload.contains_key(*m)) {
        return Err(ReportProblem::Missing);
    }
    if minor == 0 && payload.keys().any(|k| !MEMBERS.contains(&k.as_str())) {
        return Err(ReportProblem::ExtraMember);
    }
    if !name_ok(&payload["member"]) {
        return Err(ReportProblem::Member);
    }
    if !name_ok(&payload["room"]) {
        return Err(ReportProblem::Room);
    }
    let Some(count) = count_of(&payload["count"]) else {
        return Err(ReportProblem::Count);
    };
    let Some(replied) = payload["replied"].as_bool() else {
        return Err(ReportProblem::Replied);
    };
    Ok(Report {
        member: payload["member"].as_str().unwrap_or_default().to_string(),
        room: payload["room"].as_str().unwrap_or_default().to_string(),
        count,
        replied,
    })
}

/// The payload the agent sends for `count` mentions by `member` in `room`: the names with their White_Space trimmed,
/// then held to [`check_payload`], so what goes out is what Keyring takes. A name that is still not a name once
/// trimmed (empty, too long, or holding a forbidden character such as U+FEFF) is refused here, not sent.
pub fn build(
    member: &str,
    room: &str,
    count: u64,
    replied: bool,
) -> Result<Map<String, Value>, ReportProblem> {
    let payload = json!({
        "version": REPORT_VERSION,
        "member": trim_name(member),
        "room": trim_name(room),
        "count": count,
        "replied": replied,
    });
    let payload = payload.as_object().cloned().unwrap_or_default();
    check_payload(&payload)?;
    Ok(payload)
}
