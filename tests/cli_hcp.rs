//! The `hcp` owner CLI (v2 plan §6 P6).
//!
//! In process, against L1's fake VTA over `MemTransport` (no live mediator here; P9 runs live): the pairing shows a
//! link the phone's reader accepts and a QR code that reads back as it, waits through the hold, and asks; an expired
//! token is renewed once; a revocation stops the session and is kept once in the events file across a restart;
//! nothing a token could be found in reaches the events file.
//!
//! Over the real binary, in the `cli_inbox.rs` style: `hcp status` and `hcp follow` read files only, and a second
//! owner for one HCP identity is refused before it connects.

#![cfg(feature = "hcp")]

#[path = "support/vta_a9.rs"]
mod vta_a9;

#[path = "support/gated_acks.rs"]
mod gated_acks;

use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use vta_agent_memory::cli_hcp::{self, Paired, Qr, owner};
use vta_agent_memory::connect::hcp::events::{self, HcpPaths, kinds};
use vta_agent_memory::connect::hcp::identity::{OwnerLock, owner_lock_dir_in, session_key_for_hcp};
use vta_agent_memory::connect::hcp::link::read_hcp_connect_link;
use vta_agent_memory::hcp::agent::{Agent, AgentConfig};
use vta_agent_memory::hcp::clock::ManualClock;
use vta_agent_memory::hcp::match_number::match_number;
use vta_agent_memory::hcp::transport::MemTransport;
use vta_agent_memory::hcp::wire::GrantRequest;
use vta_sdk::did_key::generate_did_key;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vta_sdk::trust_task_sign::HolderKey;

use vta_a9::{FakeVta, PURPOSE, a9_ask};

fn start() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-30T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

struct Setup {
    _dir: tempfile::TempDir,
    paths: HcpPaths,
    vta: FakeVta,
    clock: ManualClock,
    key: HolderKey,
    agent: Arc<Agent<MemTransport>>,
    revoked: tokio::sync::watch::Receiver<Vec<String>>,
}

fn agent_on(
    key: &HolderKey,
    vta: &FakeVta,
    end: MemTransport,
    clock: &ManualClock,
    paths: &HcpPaths,
) -> (
    Arc<Agent<MemTransport>>,
    tokio::sync::watch::Receiver<Vec<String>>,
) {
    let (agent, revoked) = owner::build_agent_with(
        key.clone(),
        vta.vid.clone(),
        Arc::new(end),
        TrustTaskVmResolver::did_key_only(),
        paths,
        Arc::new(clock.clone()),
        AgentConfig::default(),
    );
    let serving = agent.clone();
    tokio::spawn(async move { serving.serve(Duration::from_millis(20)).await });
    (agent, revoked)
}

fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let paths = HcpPaths::beside(&config);
    let clock = ManualClock::at(start());
    let (vta, end) = FakeVta::start(clock.clone());
    let (did, private_key, _) = generate_did_key().unwrap();
    let key = HolderKey::from_did_key(&did, private_key).unwrap();
    let (agent, revoked) = agent_on(&key, &vta, end, &clock, &paths);
    Setup {
        _dir: dir,
        paths,
        vta,
        clock,
        key,
        agent,
        revoked,
    }
}

fn ask() -> GrantRequest {
    serde_json::from_value(a9_ask()).unwrap()
}

/// Pair, the person approving at the first hold. Answers the outcome and what the person was shown.
async fn pair(s: &Setup, qr: Qr) -> (Paired, String) {
    let mut out: Vec<u8> = Vec::new();
    let vta = s.vta.clone();
    let paired = cli_hcp::pair(&s.agent, &ask(), qr, &mut out, &s.paths, &mut |h| {
        if h.attempt == 1 {
            vta.approve(&h.thread_id)
        }
    })
    .await
    .unwrap();
    (paired, String::from_utf8(out).unwrap())
}

fn grant_id(p: &Paired) -> String {
    match p {
        Paired::Granted { grant_id, .. } => grant_id.clone(),
        other => panic!("expected a grant, got {other:?}"),
    }
}

fn kinds_of(paths: &HcpPaths) -> Vec<String> {
    events::read_events(&paths.events)
        .unwrap()
        .into_iter()
        .map(|e| e.kind)
        .collect()
}

/// Read the printed code back as a phone camera sees it (as `tests/connect_pair.rs` does for the pairing link).
fn decode_printed(printed: &str, dark_terminal: bool) -> Option<String> {
    let rows: Vec<Vec<char>> = printed.lines().map(|l| l.chars().collect()).collect();
    let width = rows.iter().map(Vec::len).max()?;
    let height = rows.len() * 2;
    let lit = |x: usize, y: usize| -> bool {
        let c = rows[y / 2].get(x).copied().unwrap_or(' ');
        matches!((c, y % 2), ('█', _) | ('▀', 0) | ('▄', 1))
    };
    let dark = |x: usize, y: usize| lit(x, y) != dark_terminal;
    const SCALE: usize = 4;
    let mut img =
        rqrr::PreparedImage::prepare_from_greyscale(width * SCALE, height * SCALE, |x, y| {
            if dark(x / SCALE, y / SCALE) { 0 } else { 255 }
        });
    let grids = img.detect_grids();
    let (_, text) = grids.first()?.decode().ok()?;
    Some(text)
}

/// The QR block of the pairing output: the lines between the heading and the `link` line.
fn qr_block(shown: &str) -> String {
    shown
        .lines()
        .skip_while(|l| !l.starts_with("Scan this"))
        .skip(2)
        .take_while(|l| !l.trim_start().starts_with("link "))
        .collect::<Vec<_>>()
        .join("\n")
}

fn shown_value(shown: &str, label: &str) -> String {
    shown
        .lines()
        .find_map(|l| l.trim_start().strip_prefix(label))
        .map(|v| v.trim().to_string())
        .unwrap_or_else(|| panic!("no {label} in {shown}"))
}

#[tokio::test]
async fn pairing_shows_a_link_the_phone_reads_and_a_code_that_reads_back_as_it() {
    for (qr, dark) in [(Qr::Dark, true), (Qr::Light, false)] {
        let s = setup();
        let (paired, shown) = pair(&s, qr).await;
        let Paired::Granted { thread_id, .. } = &paired else {
            panic!("{paired:?}");
        };
        let link = shown_value(&shown, "link");
        let read = read_hcp_connect_link(&link).expect("Keyring's reader takes the link");
        assert_eq!(read.client_vid, s.agent.vid());
        assert_eq!(
            &read.thread_id, thread_id,
            "the link names the request's thread"
        );
        assert!(link.len() <= 251);
        assert_eq!(
            shown_value(&shown, "match number"),
            match_number(thread_id, s.agent.vid())
        );
        assert_eq!(
            decode_printed(&qr_block(&shown), dark).as_deref(),
            Some(link.as_str()),
            "the printed code reads back as the link"
        );
        assert_eq!(
            kinds_of(&s.paths),
            vec![kinds::LINK_SHOWN, kinds::HELD, kinds::GRANTED]
        );
    }
}

#[tokio::test]
async fn without_a_code_only_the_link_is_shown() {
    let s = setup();
    let (_, shown) = pair(&s, Qr::None).await;
    assert!(!shown.contains('█'), "{shown}");
    assert!(read_hcp_connect_link(&shown_value(&shown, "link")).is_some());
}

#[tokio::test]
async fn a_declined_request_is_not_granted_and_says_so() {
    let s = setup();
    let vta = s.vta.clone();
    let mut out: Vec<u8> = Vec::new();
    let paired = cli_hcp::pair(&s.agent, &ask(), Qr::None, &mut out, &s.paths, &mut |h| {
        vta.decline(&h.thread_id)
    })
    .await
    .unwrap();
    assert!(matches!(paired, Paired::NotGranted { .. }), "{paired:?}");
    assert_eq!(kinds_of(&s.paths).last().unwrap(), kinds::REFUSED);
    assert!(s.agent.grants().is_empty());
}

#[tokio::test]
async fn an_answer_is_one_json_line_and_the_events_file_keeps_only_its_count() {
    let s = setup();
    let (paired, _) = pair(&s, Qr::None).await;
    let grant = grant_id(&paired);
    let result = cli_hcp::ask(
        &s.agent,
        &grant,
        "Where do I like to sit?",
        PURPOSE,
        &s.paths,
    )
    .await;
    assert!(!result.is_error, "{result:?}");
    assert_eq!(
        result.entries[0].text.as_deref(),
        Some("Prefers a window seat")
    );
    let line = cli_hcp::answer_line("Where do I like to sit?", &result);
    assert_eq!(line.lines().count(), 1);
    let parsed: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(
        parsed["result"]["entries"][0]["text"],
        "Prefers a window seat"
    );

    let raw = std::fs::read_to_string(&s.paths.events).unwrap();
    assert!(
        !raw.contains("window seat"),
        "never the person's context: {raw}"
    );
    assert!(!s.agent.contains_token(&raw), "never a token: {raw}");
    let asked = events::read_events(&s.paths.events).unwrap().pop().unwrap();
    assert_eq!(asked.kind, kinds::ASKED);
    assert_eq!(asked.detail["entries"], 1);
}

#[tokio::test]
async fn an_expired_token_is_renewed_once_by_resubmitting() {
    let s = setup();
    s.vta.set_token_seconds(60);
    let (paired, _) = pair(&s, Qr::None).await;
    let grant = grant_id(&paired);
    s.clock.advance(Duration::from_secs(120));
    let result = cli_hcp::ask(
        &s.agent,
        &grant,
        "Where do I like to sit?",
        PURPOSE,
        &s.paths,
    )
    .await;
    assert!(!result.is_error, "{result:?}");
    assert_eq!(s.agent.grant(&grant).unwrap().token_count, 2);
}

#[tokio::test]
async fn questions_are_answered_line_by_line_until_quit() {
    let s = setup();
    let (paired, _) = pair(&s, Qr::None).await;
    let grant = grant_id(&paired);
    let input = "Where do I like to sit?\n\n  \nquit\nnever asked\n";
    let mut out: Vec<u8> = Vec::new();
    let why = cli_hcp::answer_lines(
        &s.agent,
        &grant,
        PURPOSE,
        input.as_bytes(),
        &mut out,
        &s.paths,
        s.revoked.clone(),
    )
    .await
    .unwrap();
    assert_eq!(why, "quit");
    let lines: Vec<Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 1, "blank lines skipped, nothing after quit");
    assert_eq!(lines[0]["question"], "Where do I like to sit?");
}

#[tokio::test]
async fn a_revocation_stops_the_session_and_is_kept_once_across_a_restart() {
    let s = setup();
    let (paired, _) = pair(&s, Qr::None).await;
    let grant = grant_id(&paired);
    // stdin stays open: only the revocation can end the session.
    let (_keep_open, stdin) = tokio::io::duplex(64);
    let agent = s.agent.clone();
    let paths = s.paths.clone();
    let revoked = s.revoked.clone();
    let g = grant.clone();
    let session = tokio::spawn(async move {
        let mut out: Vec<u8> = Vec::new();
        let why = cli_hcp::answer_lines(
            &agent,
            &g,
            PURPOSE,
            tokio::io::BufReader::new(stdin),
            &mut out,
            &paths,
            revoked,
        )
        .await
        .unwrap();
        (why, String::from_utf8(out).unwrap())
    });
    let first = s.vta.send_notice(&grant, false).await;
    assert!(first.ack.is_some());
    let (why, out) = tokio::time::timeout(Duration::from_secs(5), session)
        .await
        .expect("the session stops")
        .unwrap();
    assert_eq!(why, "revoked");
    assert_eq!(
        serde_json::from_str::<Value>(out.trim()).unwrap()["stopped"],
        "revoked"
    );
    assert!(s.agent.grants().is_empty(), "the grant is forgotten");
    let revoked_lines = || {
        events::read_events(&s.paths.events)
            .unwrap()
            .into_iter()
            .filter(|e| e.kind == kinds::REVOKED)
            .count()
    };
    assert_eq!(revoked_lines(), 1);

    // A restart: a new agent, the same key and the same events file. The mediator re-delivers the notice: it is
    // acknowledged, and not handled again.
    s.agent.transport().close();
    let (restarted, revoked_after) = agent_on(
        &s.key,
        &s.vta,
        s.vta.connect_for(s.agent.vid()),
        &s.clock,
        &s.paths,
    );
    s.clock.advance(Duration::from_secs(3600));
    let again = s
        .vta
        .push_raw(restarted.vid(), &first.text)
        .await
        .expect("an acknowledgement");
    assert_eq!(again.thread_id, first.notice.thread_id);
    assert!(revoked_after.borrow().is_empty(), "not handled again");
    assert_eq!(revoked_lines(), 1, "kept once");
}

/// A question that arrives after the notice was handled but before its acknowledgement was sent: the session says it
/// was revoked (not "no access"), asks nothing, and ends only once the acknowledgement went out, so a CLI that exits
/// on "revoked" never cuts it off.
#[tokio::test]
async fn a_question_while_the_acknowledgement_is_on_its_way_stops_as_revoked_after_it() {
    use tokio::io::AsyncWriteExt;
    let dir = tempfile::tempdir().unwrap();
    let paths = HcpPaths::beside(&dir.path().join("config.json"));
    let clock = ManualClock::at(start());
    let (vta, end) = FakeVta::start(clock.clone());
    let gated = gated_acks::GatedAcks::new(end);
    let gate = gated.gate();
    let (did, private_key, _) = generate_did_key().unwrap();
    let key = HolderKey::from_did_key(&did, private_key).unwrap();
    let (agent, revoked) = owner::build_agent_with(
        key,
        vta.vid.clone(),
        Arc::new(gated),
        TrustTaskVmResolver::did_key_only(),
        &paths,
        Arc::new(clock),
        AgentConfig::default(),
    );
    let serving = agent.clone();
    tokio::spawn(async move { serving.serve(Duration::from_millis(20)).await });
    let person = vta.clone();
    let paired = cli_hcp::pair(
        &agent,
        &ask(),
        Qr::None,
        &mut Vec::new(),
        &paths,
        &mut |h| {
            if h.attempt == 1 {
                person.approve(&h.thread_id)
            }
        },
    )
    .await
    .unwrap();
    let grant = grant_id(&paired);

    let notice = tokio::spawn({
        let vta = vta.clone();
        let grant = grant.clone();
        async move { vta.send_notice(&grant, false).await }
    });
    gate.wait_held(Duration::from_secs(5)).await;
    let sent = vta.received().len();
    let (mut stdin_tx, stdin) = tokio::io::duplex(256);
    let session = tokio::spawn({
        let agent = agent.clone();
        let paths = paths.clone();
        let grant = grant.clone();
        async move {
            let mut out: Vec<u8> = Vec::new();
            let why = cli_hcp::answer_lines(
                &agent,
                &grant,
                PURPOSE,
                tokio::io::BufReader::new(stdin),
                &mut out,
                &paths,
                revoked,
            )
            .await
            .unwrap();
            (why, String::from_utf8(out).unwrap())
        }
    });
    stdin_tx
        .write_all(b"Where do I like to sit?\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !session.is_finished(),
        "it waits for the acknowledgement before it ends"
    );
    gate.release();
    let (why, out) = tokio::time::timeout(Duration::from_secs(5), session)
        .await
        .expect("the session stops")
        .unwrap();
    assert_eq!(why, "revoked");
    let lines: Vec<Value> = out
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        lines,
        vec![json!({ "stopped": "revoked", "grantId": grant })],
        "no answer line"
    );
    assert_eq!(vta.received().len(), sent, "nothing asked");
    assert!(notice.await.unwrap().ack.is_some());
}

#[tokio::test]
async fn a_question_too_long_is_refused_by_the_cli_before_anything_is_sent() {
    let s = setup();
    let (paired, _) = pair(&s, Qr::None).await;
    let grant = grant_id(&paired);
    let sent = s.vta.received().len();
    let long = "why ".repeat(600);
    let input = format!("{long}\n");
    let mut out: Vec<u8> = Vec::new();
    cli_hcp::answer_lines(
        &s.agent,
        &grant,
        PURPOSE,
        input.as_bytes(),
        &mut out,
        &s.paths,
        s.revoked.clone(),
    )
    .await
    .unwrap();
    let line: Value = serde_json::from_str(String::from_utf8(out).unwrap().trim()).unwrap();
    assert_eq!(line["result"]["isError"], true);
    assert_eq!(
        line["result"]["text"],
        vta_agent_memory::connect::hcp::plugin::words::QUESTION_TOO_LONG
    );
    assert_eq!(s.vta.received().len(), sent, "nothing sent");
    // `hcp ask` goes through the same `ask`.
    let r = cli_hcp::ask(&s.agent, &grant, &long, PURPOSE, &s.paths).await;
    assert!(r.is_error);
    let r = cli_hcp::ask(&s.agent, &grant, &"a".repeat(2048), PURPOSE, &s.paths).await;
    assert!(!r.is_error, "at the limit it is asked");
}

/// Whatever the provider echoes (a huge purpose, many long categories, a long `useUntil`, many long entries), the
/// model's view stays under the byte bound with its note, and the note counts only entries actually shown cut.
#[tokio::test]
async fn the_model_view_is_bounded_whatever_the_provider_echoes() {
    use vta_agent_memory::hcp::query::{DisclosedEntry, QueryEntries, QueryOutcome};
    let s = setup();
    let entry = |text: String| DisclosedEntry {
        reference: "hcp-ref-x".into(),
        text: Some(text),
        categories: (0..100)
            .map(|i| format!("{i}{}", "c".repeat(1000)))
            .collect(),
        use_until: "9".repeat(5000),
    };
    let outcome = |entries: Vec<DisclosedEntry>| {
        QueryOutcome::Entries(QueryEntries {
            grant_id: "urn:uuid:g".into(),
            purpose: "p".repeat(100_000),
            retrieval_id: "urn:uuid:r".into(),
            entries,
            categories_searched: vec![],
            minimization: json!({}),
            directives: vec![],
        })
    };
    // Every entry long: some are left out, and only those kept are counted as cut.
    let long = outcome((0..30).map(|_| entry("x".repeat(10_000))).collect());
    let r = cli_hcp::model_view(&s.agent, &long);
    let size = serde_json::to_string(&r).unwrap().len();
    assert!(size <= cli_hcp::MAX_RESULT_BYTES, "{size}");
    assert!(!r.is_error);
    let shown = r.entries.len();
    assert!(shown > 0 && shown < 20, "{shown}");
    assert!(
        r.text
            .contains(&format!("{} more entries were left out", 30 - shown)),
        "{}",
        r.text
    );
    assert!(
        r.text.contains(&format!("{shown} entries were cut short")),
        "{}",
        r.text
    );
    for e in &r.entries {
        assert!(e.categories.len() <= cli_hcp::MAX_CATEGORIES);
        assert!(
            e.categories
                .iter()
                .all(|c| c.chars().count() <= cli_hcp::MAX_CATEGORY_CHARS + 10)
        );
        assert!(e.use_until.chars().count() <= cli_hcp::MAX_USE_UNTIL_CHARS + 10);
    }
    let purpose = r.purpose.clone().unwrap();
    assert!(purpose.chars().count() <= cli_hcp::MAX_PURPOSE_CHARS + 10);
    // No entry at all: still bounded by the purpose's cut.
    let none = cli_hcp::model_view(&s.agent, &outcome(vec![]));
    assert!(serde_json::to_string(&none).unwrap().len() <= 4096);
}

// ---- over the binary ---------------------------------------------------------------------------------------------

fn run(config: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_vta-agent-memory"))
        .args(args)
        .env("VTA_AGENT_MEMORY_CONFIG", config)
        // Owner locks live in the user's cache directory: this test's own. A runtime directory changes nothing.
        // On macOS that is `$HOME/Library/Caches`, which ignores `XDG_CACHE_HOME`, so the home is this test's too.
        .env("HOME", home_dir(config))
        .env("XDG_CACHE_HOME", config.with_file_name("cache"))
        .env("XDG_RUNTIME_DIR", config.with_file_name("run"))
        .output()
        .unwrap()
}

const VTA: &str = "did:webvh:QmScid:vta.example";

fn home_dir(config: &std::path::Path) -> std::path::PathBuf {
    config.with_file_name("home")
}

/// The cache directory the binary sees under [`run`]'s environment, where `dirs::cache_dir` looks on this platform.
fn cache_dir(config: &std::path::Path) -> std::path::PathBuf {
    if cfg!(target_os = "macos") {
        home_dir(config).join("Library").join("Caches")
    } else {
        config.with_file_name("cache")
    }
}

#[test]
fn status_and_follow_read_the_events_file_and_contact_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let paths = HcpPaths::beside(&config);
    let now = Utc::now();
    events::append(
        &paths,
        kinds::CONNECTED,
        json!({ "vid": "did:key:z6MkAgent" }),
        now,
    )
    .unwrap();
    events::append(
        &paths,
        kinds::GRANTED,
        json!({ "grantId": "urn:uuid:g1", "expiresAt": "2026-11-30T16:00:00Z" }),
        now,
    )
    .unwrap();

    let out = run(&config, &["hcp", "status", "--vta-did", VTA]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let status: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(status["sessionKey"], session_key_for_hcp(VTA));
    assert_eq!(status["ownerRunning"], false);
    assert_eq!(status["vid"], "did:key:z6MkAgent");
    assert_eq!(status["lastGrant"]["grantId"], "urn:uuid:g1");
    assert_eq!(status["lastGrant"]["revoked"], false);
    assert_eq!(status["events"]["notYetShown"], 2);

    let out = run(&config, &["hcp", "follow", "--once"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).expect("each line is JSON"))
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[1]["kind"], kinds::GRANTED);
    // The cursor moved: a second reader sees only what is new.
    events::append(
        &paths,
        kinds::REVOKED,
        json!({ "grantId": "urn:uuid:g1" }),
        now,
    )
    .unwrap();
    let out = run(&config, &["hcp", "follow", "--once"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
    let out = run(&config, &["hcp", "status", "--vta-did", VTA]);
    let status: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(status["lastGrant"]["revoked"], true);
    assert_eq!(status["events"]["notYetShown"], 0);
}

#[test]
fn a_second_owner_for_one_identity_is_refused_before_it_connects() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    // Held under the default store (no configuration), where the binary looks for it.
    let locks = owner_lock_dir_in(&cache_dir(&config));
    let _first = OwnerLock::acquire(
        &locks,
        vta_agent_memory::enrol::SERVICE_NAME,
        &session_key_for_hcp(VTA),
    )
    .unwrap();
    let out = run(
        &config,
        &[
            "hcp",
            "connect",
            "--vta-did",
            VTA,
            "--mediator-did",
            "did:key:z6MkMediator",
        ],
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("already owns"), "{stderr}");
    assert!(out.stdout.is_empty(), "nothing on stdout");
    assert!(
        !HcpPaths::beside(&config).events.exists(),
        "it never connected, so it wrote no event"
    );
    let status: Value =
        serde_json::from_slice(&run(&config, &["hcp", "status", "--vta-did", VTA]).stdout).unwrap();
    assert_eq!(status["ownerRunning"], true);
}

#[tokio::test]
async fn a_last_question_without_a_newline_is_answered_before_the_end() {
    let s = setup();
    let (paired, _) = pair(&s, Qr::None).await;
    let grant = grant_id(&paired);
    let mut out: Vec<u8> = Vec::new();
    let why = cli_hcp::answer_lines(
        &s.agent,
        &grant,
        PURPOSE,
        "Where do I like to sit?".as_bytes(),
        &mut out,
        &s.paths,
        s.revoked.clone(),
    )
    .await
    .unwrap();
    assert_eq!(why, "end of input");
    assert_eq!(String::from_utf8(out).unwrap().lines().count(), 1);
}

#[tokio::test]
async fn the_session_ends_offline_once_the_receive_loop_has_stopped() {
    let s = setup();
    let (paired, _) = pair(&s, Qr::None).await;
    let grant = grant_id(&paired);
    // Stdin stays open with nothing on it, as a person who has stopped typing.
    let (_typing, stdin) = tokio::io::duplex(64);
    let (gone, offline) = tokio::sync::oneshot::channel::<()>();
    let mut out: Vec<u8> = Vec::new();
    let session = cli_hcp::answer_lines_until(
        &s.agent,
        &grant,
        PURPOSE,
        tokio::io::BufReader::new(stdin),
        &mut out,
        &s.paths,
        s.revoked.clone(),
        async move {
            let _ = offline.await;
        },
    );
    let stop = async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = gone.send(());
    };
    let (why, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(session, stop)
    })
    .await
    .expect("it ends, never hangs");
    assert_eq!(why.unwrap(), "offline");
    let last: Value = serde_json::from_str(String::from_utf8(out).unwrap().trim()).unwrap();
    assert_eq!(last["stopped"], "offline");
}

/// "Answers on" (B8): a permit kept for a grant that is revoked while it was asked is forgotten by the ask itself, even
/// when it was kept after the notice's own forget had run.
#[tokio::test]
async fn an_answers_on_permit_kept_for_a_revoked_grant_is_forgotten_by_the_next_ask() {
    use vta_agent_memory::connect::hcp::answers::{ANSWERS_OTHERS_ACTION, decide_at, record};
    let s = setup();
    let (paired, _) = pair(&s, Qr::None).await;
    let grant = grant_id(&paired);
    let notice = s.vta.send_notice(&grant, false).await;
    assert!(notice.ack.is_some());
    for _ in 0..100 {
        if s.agent.is_revoked(&grant) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(s.agent.is_revoked(&grant));
    // A query answer that raced the notice keeps its permit after the notice's forget.
    let d: vta_agent_memory::hcp::wire::Directive = serde_json::from_value(json!({
        "directiveId": "urn:uuid:a0a0a0a0-0000-4000-8000-0000000000a1", "action": ANSWERS_OTHERS_ACTION, "effect": "permit",
        "text": "You may answer other people in rooms you've been added to.", "setBy": "context-subject",
        "createdAt": "2026-11-30T11:00:00Z"
    }))
    .unwrap();
    let later = start() + chrono::Duration::hours(1);
    record(&s.paths.answers, &[d], &grant, Some(later)).unwrap();
    assert!(decide_at(&s.paths.answers, false, start()));
    cli_hcp::ask(
        &s.agent,
        &grant,
        "Where do I like to sit?",
        PURPOSE,
        &s.paths,
    )
    .await;
    assert!(
        !decide_at(&s.paths.answers, true, start()),
        "the permit went with its grant"
    );
}

/// Keyring's "Answers on" body for hcp/directives/set (`hcpAnswersPayload({ operatorId, on })`): the action, `permit`
/// or `deny`, the text, and the grant's operator (this agent's VID on a VTA with no `client_operator`); no categories.
fn keyring_answers(operator_id: &str, on: bool) -> Value {
    use vta_agent_memory::connect::hcp::answers::ANSWERS_OTHERS_ACTION;
    json!({
        "action": ANSWERS_OTHERS_ACTION,
        "effect": if on { "permit" } else { "deny" },
        "text": if on {
            "You may answer other people in rooms you've been added to."
        } else {
            "Do not answer other people in rooms."
        },
        "operators": [operator_id],
    })
}

/// "Answers on" (B8) end to end, as VTI #2956 delivers it: Keyring sets the directive, the agent's next query carries
/// it, and the room hook's input (`answers_others_from` ← `decide_at`) follows. Off is final.
#[tokio::test]
async fn answers_on_set_by_keyring_reaches_the_room_hook_through_the_next_query() {
    use vta_agent_memory::connect::hcp::answers::decide_at;
    use vta_agent_memory::connect::settings::answers_others_from;
    let s = setup();
    let (paired, _) = pair(&s, Qr::None).await;
    let grant = grant_id(&paired);
    let vid = s.agent.vid().to_string();
    let question = "Where do I like to sit?";

    s.vta.set_directive(keyring_answers(&vid, true)).unwrap();
    assert!(
        !decide_at(&s.paths.answers, false, start()),
        "not seen before a query"
    );
    cli_hcp::ask(&s.agent, &grant, question, PURPOSE, &s.paths).await;
    assert!(
        decide_at(&s.paths.answers, false, start()),
        "On, with the base switch off"
    );

    s.clock.advance(Duration::from_secs(1));
    s.vta.set_directive(keyring_answers(&vid, false)).unwrap();
    cli_hcp::ask(&s.agent, &grant, question, PURPOSE, &s.paths).await;
    assert!(
        !decide_at(&s.paths.answers, true, start()),
        "Off, with the base switch on"
    );
    assert!(!answers_others_from(&s.paths.answers, true));

    // A later permit (Keyring never sends one after Off, but the VTA would deliver both) changes nothing.
    s.clock.advance(Duration::from_secs(1));
    s.vta.set_directive(keyring_answers(&vid, true)).unwrap();
    cli_hcp::ask(&s.agent, &grant, question, PURPOSE, &s.paths).await;
    assert!(!decide_at(&s.paths.answers, true, start()), "Off is final");
    assert!(!answers_others_from(&s.paths.answers, true));
}

/// A directive naming another operator is not delivered to this agent, so it changes nothing.
#[tokio::test]
async fn answers_on_for_another_operator_changes_nothing() {
    use vta_agent_memory::connect::hcp::answers::decide_at;
    let s = setup();
    let (paired, _) = pair(&s, Qr::None).await;
    let grant = grant_id(&paired);
    let (other, _, _) = generate_did_key().unwrap();
    s.vta.set_directive(keyring_answers(&other, false)).unwrap();
    cli_hcp::ask(
        &s.agent,
        &grant,
        "Where do I like to sit?",
        PURPOSE,
        &s.paths,
    )
    .await;
    assert!(
        decide_at(&s.paths.answers, true, start()),
        "the base switch still decides"
    );
    assert!(!decide_at(&s.paths.answers, false, start()));
    assert!(!s.paths.answers.exists(), "nothing kept");
}

/// "Answers on" names no categories, so even a query that discloses no entry carries it.
#[tokio::test]
async fn answers_on_arrives_with_a_query_that_discloses_nothing() {
    use vta_agent_memory::connect::hcp::answers::decide_at;
    let s = setup();
    let (paired, _) = pair(&s, Qr::None).await;
    let grant = grant_id(&paired);
    s.vta.set_entries(&[]);
    s.vta
        .set_directive(keyring_answers(s.agent.vid(), true))
        .unwrap();
    let shown = cli_hcp::ask(
        &s.agent,
        &grant,
        "Where do I like to sit?",
        PURPOSE,
        &s.paths,
    )
    .await;
    assert!(shown.entries.is_empty(), "{shown:?}");
    assert!(decide_at(&s.paths.answers, false, start()));
}
