//! The `hcp` command line: the HCP Context Client's owner CLI (v2 plan §6 P6). Behind the `hcp` feature.
//!
//! - **`hcp connect`** connects as the HCP identity, shows the connect link (a QR code, the link, and the four-digit
//!   match number the phone shows too), waits through the hold until the person approves on the phone, then answers
//!   questions read one per line on stdin, each answer one JSON line on stdout, until end of input, `quit`, or the
//!   person revokes the grant. Revocation notices are handled the whole time.
//! - **`hcp ask <question>…`** does the same with the questions given, then stops.
//!   Two lines are commands, not questions (HCP V1; no VTI build serves them yet, see [`crate::hcp::own_grant`]):
//!   [`GRANT_COMMAND`] prints the grant as the VTA holds it now, and [`RELINQUISH_COMMAND`] gives the grant up and
//!   ends the session.
//! - **`hcp status`** and **`hcp follow`** read files only and never connect, like `status` and `inbox --follow`.
//!
//! **One owner.** `connect` and `ask` take the HCP identity's owner lock before anything else
//! ([`crate::connect::hcp::identity::OwnerLock`]); a second one is refused before it opens a socket.
//!
//! **Tokens stay in memory** (decision B4): a grant lives as long as the process that was approved. `connect` and
//! `ask` both ask for approval; a restart means approving again. Nothing here writes a token anywhere, and every
//! answer passes L1's last token guard.
//!
//! **What other processes see** is the events file (`hcp-events.jsonl`, [`crate::connect::hcp::events`]): the link
//! shown, holds, the grant, revocations, reconnects. Never a token, and never what a query answered.

use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use serde_json::{Value, json};

use crate::connect::hcp::events::{self, HcpPaths, kinds};
use crate::connect::hcp::identity::{self, OwnerLock, session_key_for_hcp};
use crate::connect::hcp::link::hcp_connect_link;
use crate::hcp::agent::{Agent, AgentError};
use crate::hcp::correlate::ExchangeError;
use crate::hcp::document::timestamp;
use crate::hcp::grant::{GrantOutcome, Held};
use crate::hcp::own_grant::{ReadOwnOutcome, RelinquishOutcome};
use crate::hcp::query::{QueryInput, QueryOutcome};
use crate::hcp::results::{ModelResult, guard};
use crate::hcp::transport::HcpTransport;
use crate::hcp::wallet::ends_at;
use crate::hcp::wire::{AccessRequest, GrantAction, GrantRequest, RequestedPurpose};

/// The access type the agent asks for (the V0 demo's, as the TS client asks).
pub const CONTEXT_ACCESS: &str = "https://hcp.example/spec/authorization/context-access";
/// The DTG registry's draft purpose the demo asks for.
pub const DEFAULT_PURPOSE: &str = "https://registry.trustoverip.org/dtg/purpose/task-execution/1";
/// The words the person sees for it.
pub const DEFAULT_PURPOSE_DESCRIPTION: &str = "Answer your questions from what you've told Keyring";
/// The category the demo asks to read.
pub const DEFAULT_CATEGORY: &str = "general_preferences";
/// How long the receive loop waits before looking again.
pub const IDLE: Duration = Duration::from_secs(20);

/// What the agent asks the person for: read access to `categories`, for `purpose`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    pub categories: Vec<String>,
    pub purpose: String,
    pub purpose_description: String,
    /// Seconds, 60 to 86400; the VTA's default when absent.
    pub expires_in: Option<u32>,
}

impl Default for Ask {
    fn default() -> Self {
        Self {
            categories: vec![DEFAULT_CATEGORY.to_string()],
            purpose: DEFAULT_PURPOSE.to_string(),
            purpose_description: DEFAULT_PURPOSE_DESCRIPTION.to_string(),
            expires_in: None,
        }
    }
}

impl Ask {
    /// The grant request: read only, temporary (never persistent, D42).
    pub fn request(&self) -> GrantRequest {
        GrantRequest {
            access: vec![AccessRequest {
                access_type: CONTEXT_ACCESS.to_string(),
                actions: vec![GrantAction::Read],
                categories: self.categories.clone(),
                purposes: Some(vec![RequestedPurpose {
                    code: self.purpose.clone(),
                    description: self.purpose_description.clone(),
                }]),
                narrowed_to: None,
                onward_sharing: None,
            }],
            expires_in: self.expires_in,
            grant_type: None,
            requesting_party: None,
            subject_hint: None,
        }
    }
}

/// How the QR code is drawn, if at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Qr {
    None,
    /// For a dark terminal (the default).
    Dark,
    /// For a light terminal.
    Light,
}

/// How the pairing ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Paired {
    Granted {
        grant_id: String,
        thread_id: String,
    },
    /// Refused, declined, or still held at the hold limit.
    NotGranted {
        code: String,
        message: String,
    },
}

pub(crate) fn note(paths: &HcpPaths, kind: &str, detail: Value) {
    if let Err(e) = events::append(paths, kind, detail, Utc::now()) {
        tracing::warn!(error = %e, kind, "HCP: could not write the events file");
    }
}

/// Ask for `request`: open the grant request, show its link, QR code and match number on `out`, then wait through
/// the hold (`on_held` is told of each hold too). Every step goes to the events file.
pub async fn pair<T: HcpTransport>(
    agent: &Agent<T>,
    request: &GrantRequest,
    qr: Qr,
    out: &mut (dyn Write + Send),
    paths: &HcpPaths,
    on_held: &mut (dyn FnMut(&Held) + Send),
) -> anyhow::Result<Paired> {
    let thread = agent.open_grant(request)?;
    let link = hcp_connect_link(agent.vid(), &thread.thread_id)?;
    note(
        paths,
        kinds::LINK_SHOWN,
        json!({ "threadId": thread.thread_id, "matchNumber": thread.match_number, "link": link }),
    );
    writeln!(out, "Scan this with your phone (AI agents, Connect):\n")?;
    match qr {
        Qr::None => {}
        Qr::Dark | Qr::Light => {
            writeln!(
                out,
                "{}",
                crate::connect::pair::terminal_qr(&link, qr == Qr::Dark)?
            )?;
        }
    }
    writeln!(out, "  link          {link}")?;
    writeln!(out, "  match number  {}", thread.match_number)?;
    writeln!(out, "  agent         {}", agent.vid())?;
    writeln!(
        out,
        "\nCheck that your phone shows the same match number before you approve."
    )?;
    out.flush()?;

    let mut held = |h: &Held| {
        note(
            paths,
            kinds::HELD,
            json!({ "threadId": h.thread_id, "attempt": h.attempt, "retryAfter": h.retry_after }),
        );
        if h.attempt == 1 {
            let _ = writeln!(out, "Waiting for your approval on the phone…");
            let _ = out.flush();
        }
        on_held(h);
    };
    let outcome = agent.hold_through(&thread.thread_id, &mut held).await?;
    finish_pairing(outcome, paths, out)
}

pub(crate) fn finish_pairing(
    outcome: GrantOutcome,
    paths: &HcpPaths,
    out: &mut (dyn Write + Send),
) -> anyhow::Result<Paired> {
    match outcome {
        GrantOutcome::Granted(g) => {
            // A grant with no `expiresAt` (persistent) is used as a temporary one (`wallet::ends_at`).
            let until =
                ends_at(&g.grant).map_or_else(|| "an unreadable time".to_string(), timestamp);
            note(
                paths,
                kinds::GRANTED,
                json!({ "threadId": g.thread_id, "grantId": g.grant_id, "expiresAt": g.grant.expires_at,
                        "usedUntil": until, "tokenExpiresAt": g.token_expires_at }),
            );
            writeln!(out, "Approved. Grant {} until {until}.", g.grant_id)?;
            Ok(Paired::Granted {
                grant_id: g.grant_id,
                thread_id: g.thread_id,
            })
        }
        GrantOutcome::Held { thread_id, .. } => {
            let message =
                "Still waiting when the hold limit passed: nothing was approved.".to_string();
            note(
                paths,
                kinds::REFUSED,
                json!({ "threadId": thread_id, "code": "held", "message": message }),
            );
            writeln!(out, "{message}")?;
            Ok(Paired::NotGranted {
                code: "held".into(),
                message,
            })
        }
        GrantOutcome::Refused {
            thread_id,
            code,
            message,
        } => {
            note(
                paths,
                kinds::REFUSED,
                json!({ "threadId": thread_id, "code": code, "message": message }),
            );
            writeln!(out, "Not approved ({code}): {message}")?;
            Ok(Paired::NotGranted { code, message })
        }
    }
}

/// The words for a failed ask, by kind of failure. Our own: the error's text (which may quote what the provider or the
/// mediator sent, or name a thread) goes to the log, never to the model.
pub mod failed_words {
    pub const TIMEOUT: &str = "The person's context did not answer in time. Try again later.";
    pub const GONE: &str = "The connection to the person's context was lost. Try again later.";
    pub const BUSY: &str = "Another question is still being answered. Try again in a moment.";
    pub const REFUSED_REPLY: &str =
        "The answer from the person's context could not be checked, so it was not used.";
    pub const NOT_SERVED: &str = "The person's VTA does not offer this. It may be too old, or built without \
        context access. Nothing was sent.";
    pub const OTHER: &str = "The question could not be asked.";
}

fn failed(agent_error: AgentError, purpose: &str) -> ModelResult {
    tracing::warn!(error = %agent_error, "HCP: the question could not be asked");
    let text = match &agent_error {
        AgentError::Exchange(ExchangeError::Timeout) => failed_words::TIMEOUT,
        AgentError::Exchange(ExchangeError::Gone(_)) => failed_words::GONE,
        AgentError::Exchange(ExchangeError::Busy { .. }) => failed_words::BUSY,
        AgentError::Reply(_) => failed_words::REFUSED_REPLY,
        AgentError::NotServed { .. } => failed_words::NOT_SERVED,
        _ => failed_words::OTHER,
    };
    ModelResult {
        is_error: true,
        text: text.to_string(),
        entries: Vec::new(),
        purpose: Some(purpose.to_string()),
    }
}

/// Ask `question` under `grant_id`, for `purpose`: the model's view of the answer, already through L1's token guard.
///
/// - A token past its own expiry is renewed once by resubmitting on the grant's thread, then the query is sent again.
/// - A query that timed out (its reply lost, say while the socket was rebuilt) is sent once more.
/// - The person's directives are applied in code ([`model_view`]), never shown.
/// - A question longer than [`crate::connect::hcp::plugin::MAX_QUESTION_BYTES`] is refused before anything is sent,
///   whichever front-end asked it (`context_query`, `hcp ask`, a line to `hcp connect`).
pub async fn ask<T: HcpTransport>(
    agent: &Agent<T>,
    grant_id: &str,
    question: &str,
    purpose: &str,
    paths: &HcpPaths,
) -> ModelResult {
    if question.len() > crate::connect::hcp::plugin::MAX_QUESTION_BYTES {
        return ModelResult {
            is_error: true,
            text: crate::connect::hcp::plugin::words::QUESTION_TOO_LONG.to_string(),
            entries: Vec::new(),
            purpose: None,
        };
    }
    let input = QueryInput {
        query: question.to_string(),
        purpose: purpose.to_string(),
        categories: None,
        max_entries: Some(MAX_ENTRIES),
    };
    let mut renewed = false;
    let mut retried = false;
    let result = loop {
        match agent.query(grant_id, &input).await {
            Ok(QueryOutcome::TokenExpired { thread_id, .. }) if !renewed => {
                renewed = true;
                match agent.resubmit(&thread_id).await {
                    Ok(GrantOutcome::Granted(_)) => continue,
                    Ok(other) => {
                        tracing::info!(?other, "HCP: renewing the token did not grant one");
                        break agent.model_result(
                            &QueryOutcome::NoGrant {
                                grant_id: grant_id.to_string(),
                            },
                            None,
                        );
                    }
                    Err(e) => break failed(e, purpose),
                }
            }
            Ok(outcome) => {
                // "Answers on" (B8): kept for the room hook, in code; never part of the model's view.
                let until = agent
                    .grant(grant_id)
                    .and_then(|g| crate::hcp::wallet::ends_at(&g.grant));
                crate::connect::hcp::answers::record_outcome(
                    &paths.answers,
                    &outcome,
                    grant_id,
                    until,
                );
                break model_view(agent, &outcome);
            }
            Err(AgentError::Exchange(ExchangeError::Timeout)) if !retried => {
                retried = true;
                tracing::info!("HCP: no answer in time; asking once more");
            }
            Err(e) => break failed(e, purpose),
        }
    };
    // Revoked while it was asked: a permit this answer brought must not outlive the grant (the notice's own forget may
    // have run before it was kept).
    if agent.is_revoked(grant_id) {
        crate::connect::hcp::answers::forget_permit(&paths.answers, Some(grant_id));
    }
    let result = guard(result, |t| agent.contains_token(t));
    note(
        paths,
        kinds::ASKED,
        json!({ "grantId": grant_id, "isError": result.is_error, "entries": result.entries.len() }),
    );
    result
}

/// At most this many entries are asked for, and shown.
pub const MAX_ENTRIES: u32 = 20;
/// An entry's text is cut to this many characters.
pub const MAX_ENTRY_CHARS: usize = 2000;
/// The serialised model view, its note included, is kept under this many bytes: entries past it are left out, last
/// first.
pub const MAX_RESULT_BYTES: usize = 32 * 1024;
/// Appended to a cut entry's text.
pub const CUT_MARK: &str = " […cut]";
/// The purpose the provider echoes is cut to this many characters (it is shown up to three times).
pub const MAX_PURPOSE_CHARS: usize = 300;
/// At most this many of an entry's categories are shown, each cut to [`MAX_CATEGORY_CHARS`].
pub const MAX_CATEGORIES: usize = 10;
pub const MAX_CATEGORY_CHARS: usize = 64;
/// An entry's `useUntil` (a timestamp) is cut to this many characters.
pub const MAX_USE_UNTIL_CHARS: usize = 64;

/// `text` cut to `max` characters, with [`CUT_MARK`] when it was cut. Answers whether it was.
fn cut_to(text: &mut String, max: usize) -> bool {
    if text.chars().count() <= max {
        return false;
    }
    *text = text.chars().take(max).collect::<String>() + CUT_MARK;
    true
}

/// The note saying what was left out or cut short, if anything was.
fn bound_note(left_out: usize, cut: usize) -> Option<String> {
    if left_out == 0 && cut == 0 {
        return None;
    }
    let mut note = String::from("\n(");
    if left_out > 0 {
        note.push_str(&format!("{left_out} more entries were left out"));
    }
    if cut > 0 {
        if left_out > 0 {
            note.push_str("; ");
        }
        note.push_str(&format!("{cut} entries were cut short"));
    }
    note.push_str(": ask a narrower question for more.)");
    Some(note)
}

/// The model's view of `outcome`: the person's directives applied in code by the host's hook
/// ([`crate::connect::hcp::directives`]), then bounded ([`MAX_ENTRIES`], [`MAX_ENTRY_CHARS`], the provider-echoed
/// purpose, categories and `useUntil`, and [`MAX_RESULT_BYTES`] for the whole, the note saying what was left out
/// counted in), then L1's rendering and last token guard. The directives are never shown.
///
/// L1's view carries each entry twice (in `text` and in `entries`); that is its documented shape and is kept, and the
/// byte bound counts both. With every entry left out, what remains is bounded by the purpose's cut, so the bound holds.
pub fn model_view<T>(agent: &Agent<T>, outcome: &QueryOutcome) -> ModelResult {
    let applied = crate::connect::hcp::directives::apply(outcome);
    let decision = applied.decision;
    let hook = move |_: &[crate::hcp::wire::Directive]| decision.clone();
    let mut bounded = applied.outcome;
    // For each entry kept, whether its text was cut: an entry left out later is not counted as cut.
    let mut was_cut: Vec<bool> = Vec::new();
    let mut left_out = 0usize;
    if let QueryOutcome::Entries(found) = &mut bounded {
        cut_to(&mut found.purpose, MAX_PURPOSE_CHARS);
        let max = MAX_ENTRIES as usize;
        if found.entries.len() > max {
            left_out += found.entries.len() - max;
            found.entries.truncate(max);
        }
        for e in &mut found.entries {
            was_cut.push(
                e.text
                    .as_mut()
                    .is_some_and(|text| cut_to(text, MAX_ENTRY_CHARS)),
            );
            e.categories.truncate(MAX_CATEGORIES);
            for c in &mut e.categories {
                cut_to(c, MAX_CATEGORY_CHARS);
            }
            cut_to(&mut e.use_until, MAX_USE_UNTIL_CHARS);
        }
    }
    let finish = |bounded: &QueryOutcome, left_out: usize, was_cut: &[bool]| {
        let mut result = agent.model_result(bounded, Some(&hook));
        let cut = was_cut.iter().filter(|c| **c).count();
        if !result.is_error
            && let Some(note) = bound_note(left_out, cut)
        {
            result.text.push_str(&note);
        }
        result
    };
    let mut result = finish(&bounded, left_out, &was_cut);
    while serde_json::to_string(&result).map_or(0, |s| s.len()) > MAX_RESULT_BYTES {
        let QueryOutcome::Entries(found) = &mut bounded else {
            break;
        };
        if found.entries.pop().is_none() {
            break;
        }
        was_cut.pop();
        left_out += 1;
        result = finish(&bounded, left_out, &was_cut);
    }
    result
}

/// One answer as its stdout line.
pub fn answer_line(question: &str, result: &ModelResult) -> String {
    json!({ "question": question, "result": result }).to_string()
}

/// The line on stdin that prints the session's grant as the VTA holds it now (hcp/grants/read-own).
pub const GRANT_COMMAND: &str = "/grant";
/// The line on stdin that gives the session's grant up (hcp/grants/relinquish) and ends the session.
pub const RELINQUISH_COMMAND: &str = "/relinquish";

/// Runs `op` once more after renewing the token by resubmitting on `thread_id`, when the first answer was that
/// every token had expired (as [`ask`] does for a query).
async fn renewed<T, O, F, Fut>(
    agent: &Agent<T>,
    op: F,
    expired: impl Fn(&O) -> Option<String>,
) -> Result<O, AgentError>
where
    T: HcpTransport,
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<O, AgentError>>,
{
    let first = op().await?;
    let Some(thread_id) = expired(&first) else {
        return Ok(first);
    };
    match agent.resubmit(&thread_id).await {
        Ok(GrantOutcome::Granted(_)) => op().await,
        _ => Ok(first),
    }
}

/// [`GRANT_COMMAND`]'s JSON line: the grant's terms as the VTA holds them now, and how many directives apply. Never
/// a token, and never a directive's text (directives are applied in code, not shown).
pub async fn grant_line<T: HcpTransport>(agent: &Agent<T>, grant_id: &str) -> String {
    let outcome = renewed(
        agent,
        || agent.read_own_grant(grant_id),
        |o| match o {
            ReadOwnOutcome::TokenExpired { thread_id, .. } => Some(thread_id.clone()),
            _ => None,
        },
    )
    .await;
    let line = match outcome {
        Ok(ReadOwnOutcome::Grant { grant, directives }) => json!({ "grant": {
            "grantId": grant.grant_id,
            "status": grant.status,
            "grantType": grant.grant_type,
            "issuedAt": grant.issued_at,
            "expiresAt": grant.expires_at,
            "access": grant.access,
        }, "directives": directives.len() }),
        Ok(ReadOwnOutcome::Ended { grant_id, status }) => {
            json!({ "grant": { "grantId": grant_id, "status": status } })
        }
        Ok(ReadOwnOutcome::Refused { code, message, .. }) => {
            json!({ "grant": { "grantId": grant_id, "error": code, "message": message } })
        }
        Ok(ReadOwnOutcome::TokenExpired { .. }) => {
            json!({ "grant": { "grantId": grant_id, "error": "tokenExpired" } })
        }
        Ok(ReadOwnOutcome::NoGrant { .. }) => {
            json!({ "grant": { "grantId": grant_id, "error": "noGrant" } })
        }
        Err(e) => json!({ "grant": { "grantId": grant_id, "error": e.to_string() } }),
    }
    .to_string();
    if agent.contains_token(&line) {
        return json!({ "grant": { "grantId": grant_id, "error": "withheld" } }).to_string();
    }
    line
}

/// Gives the grant up for [`RELINQUISH_COMMAND`]: writes its JSON line, and on success the events line. Answers
/// whether the grant is now over (relinquished, or already ended at the VTA).
pub async fn relinquish_line<T: HcpTransport>(
    agent: &Agent<T>,
    grant_id: &str,
    out: &mut (dyn Write + Send),
    paths: &HcpPaths,
) -> anyhow::Result<bool> {
    let outcome = renewed(
        agent,
        || agent.relinquish(grant_id),
        |o| match o {
            RelinquishOutcome::TokenExpired { thread_id, .. } => Some(thread_id.clone()),
            _ => None,
        },
    )
    .await;
    let ended = match &outcome {
        Ok(RelinquishOutcome::Relinquished { .. }) => Some("relinquished"),
        Ok(RelinquishOutcome::AlreadyEnded { .. }) => Some("already-ended"),
        _ => None,
    };
    if let Some(how) = ended {
        note(
            paths,
            kinds::RELINQUISHED,
            json!({ "grantId": grant_id, "outcome": how }),
        );
        writeln!(
            out,
            "{}",
            json!({ "stopped": "relinquished", "grantId": grant_id, "outcome": how })
        )?;
        out.flush()?;
        return Ok(true);
    }
    let why = match outcome {
        Ok(RelinquishOutcome::Refused { code, message, .. }) => {
            json!({ "error": code, "message": message })
        }
        // Not a final refusal: nothing ended, the grant is kept, and `/relinquish` may be sent again.
        Ok(RelinquishOutcome::Unavailable {
            message,
            retry_after,
            ..
        }) => json!({
            "error": "unavailable", "retryable": true, "message": message, "retryAfter": retry_after,
            "note": "The VTA could not take this just now. The grant is kept; try /relinquish again later.",
        }),
        Ok(RelinquishOutcome::TokenExpired { .. }) => json!({ "error": "tokenExpired" }),
        Ok(RelinquishOutcome::NoGrant { .. }) => json!({ "error": "noGrant" }),
        Err(e) => json!({ "error": e.to_string() }),
        Ok(_) => json!({}),
    };
    writeln!(
        out,
        "{}",
        json!({ "relinquish": { "grantId": grant_id, "result": why } })
    )?;
    out.flush()?;
    Ok(false)
}

/// Whether a line on stdin ends the session.
pub fn is_quit(line: &str) -> bool {
    matches!(line.trim(), "quit" | "exit")
}

/// `hcp follow`: print every events line after the cursor, one JSON line each, moving the cursor after each. Returns
/// how many were written.
pub fn print_pending(paths: &HcpPaths, out: &mut impl Write) -> anyhow::Result<usize> {
    let mut written = 0;
    for event in events::pending(paths)? {
        writeln!(out, "{}", serde_json::to_string(&event)?)?;
        out.flush()?;
        events::advance_cursor(paths, event.seq)?;
        written += 1;
    }
    Ok(written)
}

/// `hcp follow` without `--once`: [`print_pending`] every [`crate::cli_inbox::FOLLOW_EVERY`] until `stop` says so.
/// Never connects.
pub async fn follow(
    paths: &HcpPaths,
    out: &mut impl Write,
    mut stop: impl FnMut() -> bool,
) -> anyhow::Result<()> {
    loop {
        print_pending(paths, out)?;
        if stop() {
            return Ok(());
        }
        tokio::time::sleep(crate::cli_inbox::FOLLOW_EVERY).await;
    }
}

/// `hcp status`: the HCP client's state on this machine, from its files alone (nothing is contacted, no key is read).
pub fn status(config_path: &Path, vta_did: Option<&str>) -> Value {
    let paths = HcpPaths::beside(config_path);
    let all = events::read_events(&paths.events).unwrap_or_default();
    let cursor = events::read_cursor(&paths);
    let vta_did = vta_did.map(str::to_string).or_else(|| {
        crate::config::Config::load(config_path)
            .ok()
            .map(|c| c.identity.vta_did)
    });
    let session_key = vta_did.as_deref().map(session_key_for_hcp);
    let service = crate::config::Config::load(config_path)
        .map(|c| c.identity.service_name)
        .unwrap_or_else(|_| crate::enrol::SERVICE_NAME.to_string());
    let lock_dir = identity::owner_lock_dir().ok();
    let last_connected = all.iter().rev().find(|e| e.kind == kinds::CONNECTED);
    let revoked: Vec<&str> = all
        .iter()
        .filter(|e| e.kind == kinds::REVOKED)
        .filter_map(|e| e.detail["grantId"].as_str())
        .collect();
    let last_grant = all
        .iter()
        .rev()
        .find(|e| e.kind == kinds::GRANTED)
        .map(|e| {
            let id = e.detail["grantId"].as_str().unwrap_or_default();
            json!({ "grantId": id, "expiresAt": e.detail["expiresAt"], "at": e.at,
                    "revoked": revoked.contains(&id) })
        });
    json!({
        "vtaDid": vta_did,
        "sessionKey": session_key,
        "ownerRunning": session_key
            .as_deref()
            .zip(lock_dir.as_deref())
            .map(|(k, dir)| OwnerLock::is_held(dir, &service, k)),
        "vid": last_connected.map(|e| e.detail["vid"].clone()),
        "lastGrant": last_grant,
        "events": { "lines": all.len(), "notYetShown": all.iter().filter(|e| e.seq > cursor).count() },
        "note": "Read from this machine's files; nothing was contacted. A grant's tokens live only in the memory of \
                 the `hcp connect` or `hcp ask` that was approved.",
    })
}

/// The real owner: the HCP identity's TSP session, over the mediator, for `connect` and `ask`.
pub mod owner {
    use super::*;
    use crate::connect::hcp::events::FileNoticeLog;
    use crate::connect::hcp::identity::HcpIdentity;
    use crate::connect::hcp::tsp::{LinkState, Rebuild, SdkConnect, TspTransport};
    use crate::hcp::agent::AgentConfig;
    use crate::hcp::clock::SystemClock;
    use crate::hcp::notice::NoticeLog;

    pub type RealAgent = Agent<TspTransport<SdkConnect>>;

    /// What `connect` and `ask` start from.
    #[derive(Debug, Clone)]
    pub struct Options {
        pub config_path: std::path::PathBuf,
        pub vta_did: Option<String>,
        pub mediator_did: Option<String>,
    }

    /// A running owner: the agent, its receive loop, the transport (which holds the owner lock for as long as its
    /// socket is open), and a signal for the revocation of a grant.
    pub struct Owner {
        pub agent: Arc<RealAgent>,
        pub paths: HcpPaths,
        pub revoked: tokio::sync::watch::Receiver<Vec<String>>,
        pub serving: tokio::task::JoinHandle<()>,
        pub transport: Arc<TspTransport<SdkConnect>>,
    }

    impl Owner {
        /// Let the pushes already read be handled (at most [`crate::hcp::agent::SETTLE_WAIT`]: a revocation's
        /// acknowledgement in flight goes out), then stop the receive loop, shut the socket, and let the owner lock go.
        pub async fn close(&self) {
            if !self.agent.settle(crate::hcp::agent::SETTLE_WAIT).await {
                tracing::warn!("HCP: a notice was still being handled at shutdown");
            }
            self.serving.abort();
            self.transport.close().await;
            // The grant goes with this session, and so does any "Answers on" permit it brought (B8).
            crate::connect::hcp::answers::forget_permit(&self.paths.answers, None);
        }
    }

    /// The VTA: `--vta-did`, else this machine's configured one.
    pub fn vta_did(config_path: &Path, given: Option<&str>) -> anyhow::Result<String> {
        if let Some(v) = given.map(str::trim).filter(|v| !v.is_empty()) {
            anyhow::ensure!(v.starts_with("did:"), "`{v}` is not a DID");
            return Ok(v.to_string());
        }
        crate::config::Config::load(config_path)
            .map(|c| c.identity.vta_did)
            .map_err(|e| {
                anyhow::anyhow!(
                    "no VTA configured on this machine ({e}): pass your VTA's DID with --vta-did"
                )
            })
    }

    /// Take the owner lock, then load or mint the identity, connect and relate, and start the receive loop.
    pub async fn open(opts: &Options, out: &mut (dyn Write + Send)) -> anyhow::Result<Owner> {
        let vta_did = vta_did(&opts.config_path, opts.vta_did.as_deref())?;
        let session_key = session_key_for_hcp(&vta_did);
        let paths = HcpPaths::beside(&opts.config_path);
        let (service, sessions_dir) = match crate::config::Config::load(&opts.config_path) {
            Ok(c) => (c.identity.service_name, c.identity.sessions_dir),
            Err(_) => (
                crate::enrol::SERVICE_NAME.to_string(),
                crate::enrol::sessions_dir()?,
            ),
        };
        // First, before any key is read or socket opened: one owner per identity (its store entry), whichever
        // configuration it is loaded from.
        let lock = Arc::new(OwnerLock::acquire(
            &identity::owner_lock_dir()?,
            &service,
            &session_key,
        )?);
        let store = vta_sdk::session::SessionStore::new(&service, sessions_dir);
        let (hcp, minted): (HcpIdentity, bool) = identity::load_or_create(&store, &vta_did)?;
        writeln!(
            out,
            "HCP identity {}{}",
            hcp.did,
            if minted { " (new)" } else { "" }
        )?;

        let mediator_did = match &opts.mediator_did {
            Some(m) => m.clone(),
            None => {
                tokio::time::timeout(
                    crate::connect::hcp::tsp::CONNECT_TIMEOUT,
                    crate::setup::discover_didcomm_endpoint(&vta_did, None, None),
                )
                .await
                .map_err(|_| anyhow::anyhow!("the VTA's mediator could not be found in time"))??
                .0
            }
        };
        let events_paths = paths.clone();
        // The lock is held from the first connect on: if this is given up while it runs (`serve`'s connect
        // timeout), it goes only once what the connect built is shut.
        let transport = TspTransport::open_holding(
            SdkConnect {
                client_did: hcp.did.clone(),
                private_key_multibase: hcp.private_key_multibase().to_string(),
                mediator_did: mediator_did.clone(),
                vta_did: vta_did.clone(),
            },
            Rebuild::default(),
            Some(lock),
        )
        .await?
        .on_state(move |s| match s {
            LinkState::Rebuilt { attempt } => note(
                &events_paths,
                kinds::RECONNECTED,
                json!({ "attempt": attempt }),
            ),
            LinkState::Offline { why } => {
                note(&events_paths, kinds::OFFLINE, json!({ "why": why }))
            }
        });
        note(
            &paths,
            kinds::CONNECTED,
            json!({ "vid": hcp.did, "vta": vta_did, "mediator": mediator_did }),
        );
        writeln!(out, "Connected through the mediator {mediator_did}.")?;

        let resolver = match vta_sdk::resolver::shared_did_resolver_from_env().await {
            Ok(r) => vta_sdk::trust_task_proof::TrustTaskVmResolver::new(r),
            Err(e) => anyhow::bail!("no DID resolver for the VTA's proofs: {e}"),
        };
        let transport = Arc::new(transport);
        let (agent, revoked) = build_agent(
            hcp.holder_key()?,
            vta_did,
            transport.clone(),
            resolver,
            &paths,
        );
        let serving_agent = agent.clone();
        let stop_paths = paths.clone();
        let serving = tokio::spawn(async move {
            let gone = serving_agent.serve(IDLE).await;
            note(
                &stop_paths,
                kinds::STOPPED,
                json!({ "why": gone.to_string() }),
            );
        });
        Ok(Owner {
            agent,
            paths,
            revoked,
            serving,
            transport,
        })
    }

    /// The agent over any transport, with the file notice log and the revocation signal: shared by [`open`] and the
    /// tests, which run it over the fake VTA.
    pub fn build_agent<T: HcpTransport>(
        key: vta_sdk::trust_task_sign::HolderKey,
        vta_did: String,
        transport: Arc<T>,
        resolver: vta_sdk::trust_task_proof::TrustTaskVmResolver,
        paths: &HcpPaths,
    ) -> (Arc<Agent<T>>, tokio::sync::watch::Receiver<Vec<String>>) {
        build_agent_with(
            key,
            vta_did,
            transport,
            resolver,
            paths,
            Arc::new(SystemClock),
            AgentConfig::default(),
        )
    }

    /// [`build_agent`] with the clock and configuration given.
    pub fn build_agent_with<T: HcpTransport>(
        key: vta_sdk::trust_task_sign::HolderKey,
        vta_did: String,
        transport: Arc<T>,
        resolver: vta_sdk::trust_task_proof::TrustTaskVmResolver,
        paths: &HcpPaths,
        clock: Arc<dyn crate::hcp::clock::Clock>,
        config: AgentConfig,
    ) -> (Arc<Agent<T>>, tokio::sync::watch::Receiver<Vec<String>>) {
        let (tx, rx) = tokio::sync::watch::channel(Vec::new());
        let consent_paths = paths.clone();
        let answers_path = paths.answers.clone();
        let log: Arc<dyn NoticeLog> = Arc::new(FileNoticeLog::new(paths.clone()));
        let agent = Agent::new(key, vta_did, transport, resolver, clock, config)
            .with_notice_log(log)
            // The `revoked` line is the notice log's record, written before this runs.
            .on_revoked(move |n| {
                // A permit counts only while its grant is held (B8).
                crate::connect::hcp::answers::forget_permit(&answers_path, Some(&n.grant_id));
                tx.send_modify(|ids| ids.push(n.grant_id.clone()));
            })
            .on_consent_granted(move |n| {
                note(
                    &consent_paths,
                    kinds::CONSENT_GRANTED,
                    json!({ "taskType": n.task_type, "payloadDigest": n.payload_digest }),
                )
            });
        (Arc::new(agent), rx)
    }
}

/// Questions from `lines`, each answered on `out` as one JSON line, until end of input, `quit`, [`RELINQUISH_COMMAND`]
/// (`"relinquished"`), or the revocation of `grant_id` (seen on `revoked`). [`GRANT_COMMAND`] prints the grant.
/// Answers why it stopped.
pub async fn answer_lines<T, L>(
    agent: &Agent<T>,
    grant_id: &str,
    purpose: &str,
    lines: L,
    out: &mut (dyn Write + Send),
    paths: &HcpPaths,
    revoked: tokio::sync::watch::Receiver<Vec<String>>,
) -> anyhow::Result<&'static str>
where
    T: HcpTransport,
    L: tokio::io::AsyncBufRead + Unpin + Send,
{
    answer_lines_until(
        agent,
        grant_id,
        purpose,
        lines,
        out,
        paths,
        revoked,
        std::future::pending(),
    )
    .await
}

/// [`answer_lines`], also ending (`"offline"`, with a last JSON line saying so) once `offline` completes: the owner's
/// receive loop has stopped, so no question could be answered any more.
#[allow(clippy::too_many_arguments)]
pub async fn answer_lines_until<T, L, F>(
    agent: &Agent<T>,
    grant_id: &str,
    purpose: &str,
    mut lines: L,
    out: &mut (dyn Write + Send),
    paths: &HcpPaths,
    mut revoked: tokio::sync::watch::Receiver<Vec<String>>,
    offline: F,
) -> anyhow::Result<&'static str>
where
    T: HcpTransport,
    L: tokio::io::AsyncBufRead + Unpin + Send,
    F: std::future::Future<Output = ()> + Send,
{
    use tokio::io::AsyncBufReadExt;
    let mut offline = std::pin::pin!(offline);
    let is_revoked = |ids: &Vec<String>| ids.iter().any(|g| g == grant_id);
    // One buffer for the whole session: `read_line` is not cancel safe, and a read cut short by a notice has
    // already moved what it read into the buffer, where the next read goes on from.
    let mut line = String::new();
    loop {
        if is_revoked(&revoked.borrow()) {
            writeln!(
                out,
                "{}",
                json!({ "stopped": "revoked", "grantId": grant_id })
            )?;
            return Ok("revoked");
        }
        if agent.is_revoked(grant_id) {
            return revoked_before_the_ack(grant_id, out, &mut revoked).await;
        }
        let read = tokio::select! {
            () = &mut offline => {
                writeln!(out, "{}", json!({ "stopped": "offline" }))?;
                out.flush()?;
                return Ok("offline");
            }
            read = lines.read_line(&mut line) => read?,
            changed = revoked.changed() => {
                if changed.is_err() {
                    return Ok("stopped");
                }
                continue;
            }
        };
        let at_end = read == 0;
        let text = std::mem::take(&mut line);
        if is_quit(&text) {
            return Ok("quit");
        }
        let question = text.trim();
        // Revoked while the acknowledgement is still on its way: the grant is gone, and saying "no access" would hide why.
        if !question.is_empty() && agent.is_revoked(grant_id) {
            return revoked_before_the_ack(grant_id, out, &mut revoked).await;
        }
        if question == GRANT_COMMAND {
            writeln!(out, "{}", grant_line(agent, grant_id).await)?;
            out.flush()?;
        } else if question == RELINQUISH_COMMAND {
            if relinquish_line(agent, grant_id, out, paths).await? {
                return Ok("relinquished");
            }
        } else if !question.is_empty() {
            let result = ask(agent, grant_id, question, purpose, paths).await;
            writeln!(out, "{}", answer_line(question, &result))?;
            out.flush()?;
        }
        if at_end {
            return Ok("end of input");
        }
    }
}

/// How long a session that saw a revocation waits for its acknowledgement to be sent before it ends anyway. A send
/// during a rebuild of the socket takes about two minutes at worst ([`crate::connect::hcp::tsp::Rebuild`]).
pub const ACK_WAIT: Duration = Duration::from_secs(180);

/// The agent marked `grant_id` revoked but has not signalled it yet: its acknowledgement is still being sent. Says so
/// at once, then waits (at most [`ACK_WAIT`]) for the signal, so a host that exits on `"revoked"` never cuts the
/// acknowledgement off.
async fn revoked_before_the_ack(
    grant_id: &str,
    out: &mut (dyn Write + Send),
    revoked: &mut tokio::sync::watch::Receiver<Vec<String>>,
) -> anyhow::Result<&'static str> {
    writeln!(
        out,
        "{}",
        json!({ "stopped": "revoked", "grantId": grant_id })
    )?;
    out.flush()?;
    let signalled = revoked.wait_for(|ids| ids.iter().any(|g| g == grant_id));
    if tokio::time::timeout(ACK_WAIT, signalled).await.is_err() {
        tracing::warn!(
            "HCP: the revocation's acknowledgement was not sent in time; stopping anyway"
        );
    }
    Ok("revoked")
}
