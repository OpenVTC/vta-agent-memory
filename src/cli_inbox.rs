//! The command-line front-end of agent connect (track 4, P6; plan §3.12): `inbox [--follow]` and `status`, for a
//! session where no channel registers (a background session hears the owner through a Monitor on `inbox --follow`).
//!
//! **Neither command opens a mediator session.** The one process that owns the agent's socket is `serve`; these read
//! the files it keeps (al-5 finding 6). So they run beside a live session without fighting it for the socket.
//!
//! **Each event is one JSON line on stdout,** and nothing else goes there: `{ seq, kind, id, content }`. `content` is
//! the inbox's text (already fenced as the user's message), cut at [`MAX_CONTENT_CHARS`] **inside** the fence
//! ([`cut_inside_fence`]: the fence stays closed and the plugin's note goes after it), or fixed words for a control
//! event. Because each line is one JSON string, nothing inside a message (a newline, a
//! quote, a forged fence delimiter) can end its line or start another.
//!
//! **The cursor** is the inbox's (`connect-inbox.cursor`), moved after each line is written, so `--follow` resumes
//! where the last reader stopped.

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};

use crate::connect::inbox::{Event, Paths, advance_cursor, pending, read_cursor, read_events};

/// The longest `content` a line carries.
pub const MAX_CONTENT_CHARS: usize = 8_000;
/// How often `--follow` looks for new lines.
pub const FOLLOW_EVERY: Duration = Duration::from_secs(2);

/// The note a cut message carries: the plugin speaking, so it goes **outside** the user's fence.
pub const CUT_NOTE: &str = "[cut by the plugin: the message was longer than the inbox line allows]";

/// A control event's line: fixed words by base type, never a string taken from the document.
fn control_line(kind: &str) -> &'static str {
    match crate::connect::envelope::base_type(kind) {
        "keyring/agent/room-offer" => "Keyring offered a room to this agent.",
        "keyring/agent/room-withdraw" => "Keyring withdrew a room from this agent.",
        "keyring/agent/revoked" => "The owner revoked this agent's access.",
        "keyring/agent/vdc-grant" => "Keyring sent this agent its delegation credential.",
        _ => "A control event arrived.",
    }
}

/// Cut fenced text to at most `max` characters **inside** the fence, keeping the fence closed. The inbox keeps chat
/// text as the fence's preamble, `<<<UNTRUSTED-MEMORY:<nonce>>>`, the user's text, and
/// `<<</UNTRUSTED-MEMORY:<nonce>>>` (`crate::fence`); the nonce is read back from the opening delimiter, only the
/// user's text is cut, the fence's own close follows, and the plugin's note comes after it. The user's text was
/// sanitised when it was fenced, so the close with that nonce is the real one.
pub fn cut_inside_fence(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    const OPEN: &str = "<<<UNTRUSTED-MEMORY:";
    let fenced = text.find(OPEN).and_then(|open_at| {
        let end_open = open_at + text[open_at..].find(">>>")?;
        let nonce = &text[open_at + OPEN.len()..end_open];
        let close = format!("<<</UNTRUSTED-MEMORY:{nonce}>>>");
        let inner_start = end_open + 3;
        let close_at = text.rfind(&close).filter(|at| *at >= inner_start)?;
        Some((inner_start, close_at, close))
    });
    match fenced {
        Some((inner_start, close_at, close)) => {
            let head = &text[..inner_start];
            let budget = max.saturating_sub(head.chars().count() + close.chars().count() + 1);
            let cut: String = text[inner_start..close_at].chars().take(budget).collect();
            format!("{head}{cut}\n{close}\n{CUT_NOTE}")
        }
        // Not fenced text: never the user's (every chat line is fenced), so cut whole with the note after.
        None => {
            let cut: String = text.chars().take(max).collect();
            format!("{cut}\n{CUT_NOTE}")
        }
    }
}

fn content(event: &Event) -> String {
    match &event.text {
        Some(text) => cut_inside_fence(text, MAX_CONTENT_CHARS),
        None => control_line(&event.kind).to_string(),
    }
}

/// One event as its stdout line.
pub fn line_for(event: &Event) -> String {
    json!({ "seq": event.seq, "kind": event.kind, "id": event.id, "content": content(event) })
        .to_string()
}

/// Write every line after the cursor to `out`, moving the cursor after each. Returns how many were written.
pub fn print_pending(paths: &Paths, out: &mut impl Write) -> anyhow::Result<usize> {
    let mut written = 0;
    for event in pending(paths)? {
        writeln!(out, "{}", line_for(&event))?;
        out.flush()?;
        advance_cursor(paths, event.seq)?;
        written += 1;
    }
    Ok(written)
}

/// `inbox --follow`: [`print_pending`], again every [`FOLLOW_EVERY`], until `stop` says so. Never connects.
pub async fn follow(
    paths: &Paths,
    out: &mut impl Write,
    mut stop: impl FnMut() -> bool,
) -> anyhow::Result<()> {
    loop {
        print_pending(paths, out)?;
        if stop() {
            return Ok(());
        }
        tokio::time::sleep(FOLLOW_EVERY).await;
    }
}

fn load(path: &Path) -> Option<Value> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
}

/// `status`: what this machine's agent-connect state is, from its files alone.
pub fn status(config_path: &Path) -> Value {
    let paths = Paths::beside(config_path);
    let cfg = crate::config::Config::load(config_path).ok();
    let paired = cfg
        .as_ref()
        .is_some_and(|c| c.identity.session_key.starts_with("connect:"));
    let introduction = load(&crate::connect::owner::introduction_path(config_path));
    let granter = load(&crate::connect::owner::granter_path(config_path));
    let events = read_events(&paths.inbox).unwrap_or_default();
    let cursor = read_cursor(&paths);
    json!({
        "paired": paired,
        "vtaDid": cfg.as_ref().map(|c| c.identity.vta_did.clone()),
        "memories": cfg.as_ref().map(|c| if c.bound_contexts.is_empty() { vec![c.context_id.clone()] } else { c.bound_contexts.clone() }),
        "introduced": introduction.as_ref().map(|i| json!({ "chatDid": i["chatDid"], "ownerPersonaDid": i["ownerPersonaDid"] })),
        "granter": granter,
        "inbox": { "lines": events.len(), "notYetShown": events.iter().filter(|e| e.seq > cursor).count() },
        "settings": load(&paths.settings),
        "chatHeldBy": crate::connect::holder::current(&crate::connect::holder::path_beside(config_path))
            .map(|h| json!({ "pid": h.pid, "startedAt": h.started_at, "summary": format!("serve (pid {}) holds this agent's chat, started {}", h.pid, h.started_at.format("%Y-%m-%d %H:%M:%S UTC")) })),
        "note": "Read from this machine's files; nothing was contacted. The session that owns the agent's mediator socket is `serve`.",
    })
}
