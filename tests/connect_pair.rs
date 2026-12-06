//! The `pair` command's core: which VTA a pairing may go to, the QR code a phone reads, waiting for the grant, the
//! check after signing in, and what `begin` refuses before it mints anything.

use std::cell::Cell;

use vta_agent_memory::connect::keys::{PendingPairing, RequestedScope};
use vta_agent_memory::connect::pair::{
    GRANT_GRACE_SECS, PairArgs, begin, check_signed_in, pinned_vta, terminal_qr, wait_for_grant,
};
use vta_agent_memory::connect::pairing::agent_connect_link;

const VTA: &str = "did:webvh:QmVta:vta.example.org";
const OTHER: &str = "did:webvh:QmOther:other.example.org";
const AGENT: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

fn pending(link_exp: u64) -> PendingPairing {
    PendingPairing::new(
        AGENT,
        VTA,
        "AAAAAAAAAAAAAAAAAAAAAA",
        link_exp,
        None,
        std::env::temp_dir(),
    )
}

// --- the pinned VTA ---------------------------------------------------------------------------------------------

#[test]
fn the_configured_vta_is_the_pin_whatever_else_is_typed() {
    assert_eq!(pinned_vta(Some(VTA), None, None).unwrap(), VTA);
    assert_eq!(pinned_vta(Some(VTA), Some(VTA), None).unwrap(), VTA);
    let err = pinned_vta(Some(VTA), Some(OTHER), Some(OTHER))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("only ever sent to the configured VTA"),
        "{err}"
    );
}

#[test]
fn with_no_config_the_vta_is_typed_twice() {
    assert_eq!(
        pinned_vta(None, Some(VTA), Some(&format!("{VTA}\n"))).unwrap(),
        VTA
    );
    for (typed, again, words) in [
        (None, None, "no VTA is configured"),
        (Some(VTA), Some(OTHER), "differ"),
        (Some(VTA), None, "differ"),
        (
            Some("vta.example.org"),
            Some("vta.example.org"),
            "not a DID",
        ),
    ] {
        let err = pinned_vta(None, typed, again).unwrap_err().to_string();
        assert!(err.contains(words), "{typed:?}/{again:?}: {err}");
    }
}

// --- the QR code ------------------------------------------------------------------------------------------------

/// Read the printed code back as a phone camera sees it: each character is two modules, a block character is drawn
/// in the terminal's text colour, and the ground is the terminal's background.
fn decode_printed(printed: &str, dark_terminal: bool) -> Option<String> {
    let rows: Vec<Vec<char>> = printed.lines().map(|l| l.chars().collect()).collect();
    let width = rows.iter().map(Vec::len).max()?;
    let height = rows.len() * 2;
    let lit = |x: usize, y: usize| -> bool {
        let c = rows[y / 2].get(x).copied().unwrap_or(' ');
        matches!((c, y % 2), ('█', _) | ('▀', 0) | ('▄', 1))
    };
    // What the camera sees as dark: unlit cells on a dark terminal, lit ones on a light terminal.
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

fn widest_link() -> String {
    let scope = RequestedScope {
        capabilities: vec!["memory-read".into(), "memory-write".into()],
        purposes: vec!["personalisation".into(), "taskExecution".into()],
    };
    agent_connect_link(AGENT, "AAAAAAAAAAAAAAAAAAAAAA", 1_764_000_000, Some(&scope)).unwrap()
}

#[test]
fn the_printed_code_reads_back_as_the_link_on_either_terminal() {
    let link = widest_link();
    assert_eq!(
        decode_printed(&terminal_qr(&link, true).unwrap(), true).as_deref(),
        Some(link.as_str())
    );
    assert_eq!(
        decode_printed(&terminal_qr(&link, false).unwrap(), false).as_deref(),
        Some(link.as_str())
    );
}

#[test]
fn control_the_code_drawn_for_the_other_terminal_does_not_read_back() {
    // Drawn for a dark terminal but shown on a light one is the photographic negative: a reader finds no code. This is
    // what makes the test above about the drawing, not only the encoder.
    let link = widest_link();
    assert_ne!(
        decode_printed(&terminal_qr(&link, true).unwrap(), false).as_deref(),
        Some(link.as_str())
    );
}

// --- waiting for the grant --------------------------------------------------------------------------------------

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

#[test]
fn it_tries_until_the_grant_lets_the_agent_in() {
    let p = pending(1_000);
    let tries = Cell::new(0);
    let pauses = Cell::new(0);
    let got = block_on(wait_for_grant(
        &p,
        || 900,
        || {
            tries.set(tries.get() + 1);
            let n = tries.get();
            async move {
                if n < 3 {
                    Err(anyhow::anyhow!("not in ACL"))
                } else {
                    Ok("signed in")
                }
            }
        },
        || {
            pauses.set(pauses.get() + 1);
            async {}
        },
    ))
    .unwrap();
    assert_eq!(got, "signed in");
    assert_eq!((tries.get(), pauses.get()), (3, 2));
}

#[test]
fn it_keeps_trying_through_the_grace_after_the_link_lapses_then_stops_and_says_why() {
    let p = pending(1_000);
    // The clock moves 50 s per try: 1_000 (the link's end), 1_050, 1_100, then 1_150 is past the grace of 120 s.
    let clock = Cell::new(950);
    let tries = Cell::new(0);
    let err = block_on(wait_for_grant(
        &p,
        || clock.get(),
        || {
            tries.set(tries.get() + 1);
            async { Err::<(), _>(anyhow::anyhow!("forbidden: DID not in ACL")) }
        },
        || {
            clock.set(clock.get() + 50);
            async {}
        },
    ))
    .unwrap_err()
    .to_string();
    assert_eq!(GRANT_GRACE_SECS, 120);
    assert_eq!(
        tries.get(),
        4,
        "tries at 950, 1_000, 1_050, 1_100; none at 1_150"
    );
    assert!(err.contains("before the pairing link expired"), "{err}");
    assert!(
        err.contains("last answer: forbidden: DID not in ACL"),
        "{err}"
    );
}

#[test]
fn control_a_grant_already_there_is_taken_at_once() {
    let p = pending(1_000);
    let pauses = Cell::new(0);
    let got = block_on(wait_for_grant(
        &p,
        || 10,
        || async { Ok(7) },
        || {
            pauses.set(pauses.get() + 1);
            async {}
        },
    ))
    .unwrap();
    assert_eq!((got, pauses.get()), (7, 0));
}

// --- after signing in -------------------------------------------------------------------------------------------

#[test]
fn signing_in_anywhere_but_the_pinned_vta_is_refused() {
    let p = pending(1_000);
    check_signed_in(&p, Some(VTA), "did:key:z6MkNew").unwrap();
    let other = check_signed_in(&p, Some(OTHER), "did:key:z6MkNew")
        .unwrap_err()
        .to_string();
    assert!(
        other.starts_with("The pairing named a different VTA"),
        "{other}"
    );
    assert!(other.ends_with("Nothing was changed."), "{other}");
    let unknown = check_signed_in(&p, None, "did:key:z6MkNew")
        .unwrap_err()
        .to_string();
    assert!(unknown.contains("does not say at which VTA"), "{unknown}");
}

// --- what begin refuses before minting anything -----------------------------------------------------------------

fn args(dir: &std::path::Path) -> PairArgs {
    PairArgs {
        vta_did: VTA.into(),
        requested: None,
        lifetime_secs: 300,
        config_path: dir.join("config.json"),
        force: false,
        agent_name: None,
    }
}

#[test]
fn a_pairing_under_way_is_not_replaced_without_force() {
    let dir = tempfile::tempdir().unwrap();
    let path = PendingPairing::path_beside(&dir.path().join("config.json"));
    pending(10_000).save(&path).unwrap();
    let before = std::fs::read(&path).unwrap();
    let err = begin(args(dir.path()), 9_000, dir.path().to_path_buf())
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("already under way"), "{err}");
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "the record is untouched"
    );

    let granted = PendingPairing {
        authenticated_at: Some(9_500),
        ..pending(1_000)
    };
    granted.save(&path).unwrap();
    // Long after its link lapsed, a granted pairing is still kept: it holds an ACL entry.
    let err = begin(args(dir.path()), 99_000, dir.path().to_path_buf())
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("already granted"), "{err}");
}

#[test]
fn a_scope_that_cannot_go_in_the_link_or_a_bad_lifetime_is_refused_before_a_key_is_minted() {
    let dir = tempfile::tempdir().unwrap();
    let bad_scope = PairArgs {
        requested: Some(RequestedScope {
            capabilities: vec!["memory-read".into()],
            purposes: vec!["has space".into()],
        }),
        ..args(dir.path())
    };
    assert!(begin(bad_scope, 1_000, dir.path().to_path_buf()).is_err());
    let too_long = PairArgs {
        lifetime_secs: 301,
        ..args(dir.path())
    };
    assert!(begin(too_long, 1_000, dir.path().to_path_buf()).is_err());
    // Nothing was written: no record, and nothing in the sessions folder.
    assert!(!PendingPairing::path_beside(&dir.path().join("config.json")).exists());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

// --- the no-VTA start (D63) ---------------------------------------------------------------------------------------

#[test]
fn a_pairing_without_a_vta_writes_nothing_until_the_vta_is_known() {
    use vta_agent_memory::connect::pair::{OpenArgs, begin_open};
    use vta_agent_memory::connect::pair_mailbox::TempKey;

    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let open = OpenArgs {
        requested: None,
        lifetime_secs: 300,
        config_path: config.clone(),
        force: false,
        mediator: "wm".into(),
        name: Some("my agent".into()),
    };
    let started = begin_open(&open, TempKey::mint().unwrap(), 1_000).unwrap();
    assert!(started.link.contains("_m=wm") && started.link.contains("_n=my"));
    assert!(started.link.contains(&format!("_exp={}", 1_300)));
    assert!(
        std::fs::read_dir(dir.path()).unwrap().next().is_none(),
        "nothing is written before the phone names the VTA"
    );
    // A pairing under way still stops a new one, as for `begin`.
    pending(10_000)
        .save(&PendingPairing::path_beside(&config))
        .unwrap();
    let err = begin_open(&open, TempKey::mint().unwrap(), 9_000)
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("already under way"), "{err}");
    let forced = OpenArgs {
        force: true,
        ..open
    };
    assert!(begin_open(&forced, TempKey::mint().unwrap(), 9_000).is_ok());
}

// --- a finished pairing is not replaced by accident ---------------------------------------------------------------

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use vta_agent_memory::connect::keys::{session_key_for_agent, session_key_in_slot};
use vta_agent_memory::connect::pair::{Retired, begin_in};
use vta_sdk::client::VtaClient;
use vta_sdk::client::loopback::LoopbackSink;
use vta_sdk::error::VtaError;
use vta_sdk::session::SessionBackend;
use vta_sdk::session::SessionStore;

/// An in-memory session backend, shared by every store a test opens (the real one is the OS keyring).
#[derive(Clone, Default)]
struct Mem(Arc<Mutex<std::collections::BTreeMap<String, String>>>);

impl SessionBackend for Mem {
    fn load(&self, key: &str) -> Option<String> {
        self.0.lock().unwrap().get(key).cloned()
    }
    fn save(&self, key: &str, value: &str) -> Result<(), Box<dyn std::error::Error>> {
        self.0.lock().unwrap().insert(key.into(), value.into());
        Ok(())
    }
    fn clear(&self, key: &str) {
        self.0.lock().unwrap().remove(key);
    }
}

fn mem_store(mem: &Mem) -> SessionStore {
    SessionStore::with_backend(Box::new(mem.clone()))
}

fn begin_mem(
    mem: &Mem,
    a: PairArgs,
    dir: &std::path::Path,
) -> anyhow::Result<vta_agent_memory::connect::pair::Started> {
    begin_in(a, 1_000, dir.to_path_buf(), |_| mem_store(mem))
}

/// The working agent's own session key: one pairing in the VTA's default slot.
fn old_key() -> String {
    session_key_in_slot(&session_key_for_agent(VTA, ""), "old-link")
}

/// A working pairing: the configuration in `dir` signs in under [`old_key`], which the session store holds.
fn seed_finished_pairing(mem: &Mem, dir: &std::path::Path) -> SessionStore {
    let store = mem_store(mem);
    store
        .store_direct(&old_key(), AGENT, "z-old-private-key", VTA)
        .unwrap();
    std::fs::write(
        dir.join("config.json"),
        json!({
            "version": 1,
            "contextId": "notes",
            "identity": {
                "serviceName": "vta-agent-memory",
                "sessionKey": old_key(),
                "sessionsDir": dir.join("sessions"),
                "vtaDid": VTA,
            },
        })
        .to_string(),
    )
    .unwrap();
    store
}

#[test]
fn a_second_pair_for_a_working_vta_is_refused_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mem = Mem::default();
    seed_finished_pairing(&mem, dir.path());
    let before = mem.0.lock().unwrap().clone();
    let err = begin_mem(&mem, args(dir.path()), dir.path())
        .err()
        .expect("refused")
        .to_string();
    assert!(err.contains("--force") && err.contains("--name"), "{err}");
    assert!(err.contains(AGENT), "{err}");
    assert_eq!(*mem.0.lock().unwrap(), before, "no key was written");
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        1,
        "no record was written beside the config"
    );
}

#[test]
fn force_replaces_it_only_once_confirmed_and_leaves_the_old_key_untouched_meanwhile() {
    let dir = tempfile::tempdir().unwrap();
    let mem = Mem::default();
    let store = seed_finished_pairing(&mem, dir.path());
    let forced = PairArgs {
        force: true,
        ..args(dir.path())
    };
    let started = begin_mem(&mem, forced, dir.path()).unwrap();
    let replaced = started.replaced.expect("the old pairing is reported");
    assert_eq!(replaced.did, AGENT);
    assert_eq!(replaced.old_key, old_key());
    // The new throwaway went under a key of its own in the same slot...
    assert_ne!(started.pending.session_key, old_key());
    assert!(
        started
            .pending
            .session_key
            .starts_with(&format!("{}@", session_key_for_agent(VTA, "")))
    );
    assert!(store.has_session(&started.pending.session_key));
    // ...so until it is confirmed the working agent still signs in exactly as before: a link that expires, a Ctrl-C
    // or a grant that fails its checks leaves it working.
    let kept = store.loaded_session(&old_key()).unwrap();
    assert_eq!(kept.client_did, AGENT);
    assert_eq!(kept.private_key_multibase, "z-old-private-key");
}

#[test]
fn a_dead_pairing_record_does_not_let_a_plain_pair_through() {
    let dir = tempfile::tempdir().unwrap();
    let mem = Mem::default();
    seed_finished_pairing(&mem, dir.path());
    // Another agent's pairing, long expired and never granted, left its record beside the config.
    PendingPairing::new(
        "did:key:z6MkDead",
        VTA,
        "dead-link",
        1,
        None,
        dir.path().join("sessions"),
    )
    .in_slot(&session_key_for_agent(VTA, "other"))
    .save(&PendingPairing::path_beside(
        &dir.path().join("config.json"),
    ))
    .unwrap();
    let err = begin_mem(&mem, args(dir.path()), dir.path())
        .err()
        .expect("still refused")
        .to_string();
    assert!(err.contains("--force"), "{err}");
}

#[test]
fn an_agent_name_cannot_borrow_another_slot() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["a#b", "x@y"] {
        let named = PairArgs {
            agent_name: Some(name.into()),
            ..args(dir.path())
        };
        let err = begin_mem(&Mem::default(), named, dir.path())
            .err()
            .expect("refused")
            .to_string();
        assert!(err.contains("cannot contain"), "{err}");
    }
}

#[test]
fn a_new_name_has_its_own_slot_and_both_coexist() {
    let dir = tempfile::tempdir().unwrap();
    let mem = Mem::default();
    let store = seed_finished_pairing(&mem, dir.path());
    let named = PairArgs {
        agent_name: Some("second agent".into()),
        ..args(dir.path())
    };
    let started = begin_mem(&mem, named, dir.path()).unwrap();
    assert!(started.replaced.is_none());
    assert!(
        started
            .pending
            .session_key
            .starts_with(&format!("{}@", session_key_for_agent(VTA, "second agent")))
    );
    let first = store.loaded_session(&old_key()).unwrap();
    assert_eq!(first.client_did, AGENT, "the first agent keeps its key");
    assert!(store.has_session(&started.pending.session_key));
    // Control: the default name is the original slot, so it is refused (a fresh config folder holding the same
    // configuration, since the second pairing is under way beside the first one's).
    let other = tempfile::tempdir().unwrap();
    std::fs::copy(
        dir.path().join("config.json"),
        other.path().join("config.json"),
    )
    .unwrap();
    let same = PairArgs {
        agent_name: Some("vta-agent-memory".into()),
        ..args(other.path())
    };
    let err = begin_mem(&mem, same, other.path())
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("--force"), "{err}");
}

#[derive(Default)]
struct RevokeVta {
    seen: Mutex<Vec<(String, Value)>>,
    refuse: bool,
}

impl LoopbackSink for RevokeVta {
    fn dispatch(&self, type_uri: &str, payload: &Value) -> Result<Value, VtaError> {
        self.seen
            .lock()
            .unwrap()
            .push((type_uri.into(), payload.clone()));
        if self.refuse {
            return Err(VtaError::Rejected {
                code: "acl/revoke:permissionDenied".into(),
                message: "not allowed".into(),
                details: None,
            });
        }
        Ok(json!({}))
    }
}

fn forced_replacement(
    mem: &Mem,
    dir: &std::path::Path,
) -> vta_agent_memory::connect::pair::Replaced {
    seed_finished_pairing(mem, dir);
    let forced = PairArgs {
        force: true,
        ..args(dir)
    };
    begin_mem(mem, forced, dir).unwrap().replaced.unwrap()
}

#[test]
fn the_old_entry_is_removed_after_confirmation_with_its_own_did() {
    let dir = tempfile::tempdir().unwrap();
    let mem = Mem::default();
    let replaced = forced_replacement(&mem, dir.path());
    let vta = Arc::new(RevokeVta::default());
    // Starting the new pairing contacted nothing: the removal only happens when `retire` is called.
    assert!(vta.seen.lock().unwrap().is_empty());
    let stash = replaced.old_key.clone();
    let sink = vta.clone();
    let store = mem_store(&mem);
    let out = block_on(replaced.retire(&store, || async move { Ok(VtaClient::loopback(sink)) }));
    assert_eq!(out, Retired::Removed);
    let seen = vta.seen.lock().unwrap().clone();
    let (_, payload) = seen
        .iter()
        .find(|(u, _)| u.ends_with("/acl/revoke/0.3"))
        .expect("an entry removal was sent");
    assert!(payload.to_string().contains(AGENT), "{payload}");
    assert!(!store.has_session(&stash), "the old key is dropped");
}

#[test]
fn if_the_old_entry_cannot_be_removed_the_notice_names_it() {
    let dir = tempfile::tempdir().unwrap();
    let mem = Mem::default();
    let replaced = forced_replacement(&mem, dir.path());
    let stash = replaced.old_key.clone();
    let vta = Arc::new(RevokeVta {
        refuse: true,
        ..Default::default()
    });
    let store = mem_store(&mem);
    let out = block_on(replaced.retire(&store, || async move { Ok(VtaClient::loopback(vta)) }));
    match out {
        Retired::Left(line) => assert!(line.contains(AGENT) && line.contains("Keyring"), "{line}"),
        other => panic!("{other:?}"),
    }
    assert!(!store.has_session(&stash));

    // Control: failing to sign in as the old agent gives the same notice.
    let dir2 = tempfile::tempdir().unwrap();
    let mem2 = Mem::default();
    let replaced = forced_replacement(&mem2, dir2.path());
    let out = block_on(replaced.retire(&mem_store(&mem2), || async {
        Err(anyhow::anyhow!("no route"))
    }));
    assert!(matches!(out, Retired::Left(l) if l.contains(AGENT) && l.contains("no route")));
}

// --- the old agent's name and day in the notice ------------------------------------------------------------------

fn record_old(dir: &std::path::Path) {
    // 2026-12-05 12:00:00 UTC
    vta_agent_memory::connect::pair::record_pairing(dir, &old_key(), "my-agent", 1_796_472_000)
        .unwrap();
}

#[test]
fn a_new_pairing_records_its_name_and_utc_day() {
    let dir = tempfile::tempdir().unwrap();
    record_old(dir.path());
    let note = vta_agent_memory::connect::pair::pairing_note(dir.path(), &old_key()).unwrap();
    assert_eq!(note.name.as_deref(), Some("my-agent"));
    assert_eq!(note.paired.as_deref(), Some("2026-12-05"));
}

#[test]
fn the_refusal_and_the_fallback_notice_name_the_old_agent_and_day() {
    let dir = tempfile::tempdir().unwrap();
    let mem = Mem::default();
    seed_finished_pairing(&mem, dir.path());
    record_old(dir.path());
    let err = begin_mem(&mem, args(dir.path()), dir.path())
        .err()
        .expect("refused")
        .to_string();
    assert!(err.contains("my-agent (paired 2026-12-05), "), "{err}");
    assert!(err.contains(AGENT), "{err}");

    let replaced = forced_replacement(&mem, dir.path());
    let vta = Arc::new(RevokeVta {
        refuse: true,
        ..Default::default()
    });
    let out =
        block_on(replaced.retire(
            &mem_store(&mem),
            || async move { Ok(VtaClient::loopback(vta)) },
        ));
    match out {
        Retired::Left(l) => assert!(
            l.contains(&format!("my-agent (paired 2026-12-05), {AGENT}")) && l.contains("Keyring"),
            "{l}"
        ),
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_old_pairing_without_a_record_prints_the_did_only() {
    let dir = tempfile::tempdir().unwrap();
    let mem = Mem::default();
    seed_finished_pairing(&mem, dir.path());
    let err = begin_mem(&mem, args(dir.path()), dir.path())
        .err()
        .expect("refused")
        .to_string();
    assert!(err.contains(&format!("(the agent {AGENT})")), "{err}");
    assert!(!err.contains("paired "), "{err}");
    let replaced = forced_replacement(&Mem::default(), dir.path());
    assert!(replaced.note.is_none());
    assert_eq!(replaced.describe(), AGENT);
    // A notes file from before either field existed still loads.
    std::fs::write(dir.path().join("pairing-notes.json"), "{\"x\":{}}").unwrap();
    assert!(vta_agent_memory::connect::pair::pairing_note(dir.path(), "x").is_none());
}
