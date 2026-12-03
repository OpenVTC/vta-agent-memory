//! D63's mailbox wiring (PR B2): R4's account before any send, and the agent half and the phone half run through a
//! fake mediator that behaves as the production probe measured (2026-12-02): a send needs `sendForwarded`, and a
//! forward to a DID with no account is refused `e.p.delivery.refused`.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{TimeDelta, Utc};
use serde_json::{Value, json};
use vta_agent_memory::connect::mediator::{
    CANNOT_SEND_LINE, MediatorPort, PROBLEM_REPORT, SendRefusal, send_refusal,
};
use vta_agent_memory::connect::pair_mailbox::{
    AccountFlags, AccountPort, Ended, TempKey, flags_of, mediator_did_for, mediator_host_for,
    open_account, serve, webvh_did_from_log,
};
use vta_agent_memory::connect::pair_protocol::agent::{AgentHalf, Event, Pin};
use vta_agent_memory::connect::pair_protocol::phone::{PhoneHalf, Received, ScannedLink, Stage};
use vta_sdk::did_key::generate_did_key;
use vta_sdk::error::VtaError;
use vta_sdk::trust_task_sign::HolderKey;

const REQUEST: &str = "AAAAAAAAAAAAAAAAAAAAAA";
const VTA: &str = "did:web:vta.example.org";
const GRANTER: &str = "did:webvh:QmScid:admin.example.org";

#[derive(Default)]
struct State {
    accounts: HashMap<String, AccountFlags>,
    queues: HashMap<String, VecDeque<String>>,
    /// What happened, in order: `account:<did>` and `send:<from>><to>`.
    log: Vec<String>,
}

struct Mediator {
    did: String,
    /// A mediator that will not turn `sendForwarded` on.
    refuses_send_forwarded: bool,
    state: Mutex<State>,
}

struct Endpoint {
    med: Arc<Mediator>,
    did: String,
}

impl Mediator {
    fn new(did: &str, refuses_send_forwarded: bool) -> Arc<Self> {
        Arc::new(Self {
            did: did.to_string(),
            refuses_send_forwarded,
            state: Mutex::default(),
        })
    }
    fn endpoint(self: &Arc<Self>, did: &str) -> Endpoint {
        Endpoint {
            med: self.clone(),
            did: did.to_string(),
        }
    }
    fn log(&self) -> Vec<String> {
        self.state.lock().unwrap().log.clone()
    }
}

impl AccountPort for Endpoint {
    async fn update_forwarded(&self) -> anyhow::Result<()> {
        let mut s = self.med.state.lock().unwrap();
        s.accounts.insert(
            self.did.clone(),
            AccountFlags {
                send_forwarded: !self.med.refuses_send_forwarded,
                receive_forwarded: true,
            },
        );
        s.log.push(format!("account:{}", self.did));
        Ok(())
    }
    async fn read(&self) -> anyhow::Result<AccountFlags> {
        let s = self.med.state.lock().unwrap();
        s.accounts
            .get(&self.did)
            .copied()
            .ok_or_else(|| anyhow::anyhow!("no account"))
    }
}

fn report(mediator: &str, code: &str) -> String {
    json!({"type": PROBLEM_REPORT, "from": mediator, "body": {"code": code, "comment": "x"}})
        .to_string()
}

impl MediatorPort for Endpoint {
    async fn receive(&self, _timeout_secs: u64) -> Result<Option<String>, VtaError> {
        let next = self
            .med
            .state
            .lock()
            .unwrap()
            .queues
            .get_mut(&self.did)
            .and_then(VecDeque::pop_front);
        if next.is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        Ok(next)
    }

    async fn send(&self, recipient: &str, msg_type: &str, body: Value) -> Result<(), VtaError> {
        let mut s = self.med.state.lock().unwrap();
        s.log.push(format!("send:{}>{recipient}", self.did));
        let sender = s.accounts.get(&self.did).copied();
        let refusal = if !sender.is_some_and(|a| a.send_forwarded) {
            Some("e.p.authorization.send_forwarded")
        } else if !s.accounts.contains_key(recipient) {
            Some("e.p.delivery.refused")
        } else {
            None
        };
        match refusal {
            Some(code) => {
                let r = report(&self.med.did, code);
                s.queues.entry(self.did.clone()).or_default().push_back(r);
            }
            None => {
                let m = json!({"type": msg_type, "from": self.did, "body": body}).to_string();
                s.queues
                    .entry(recipient.to_string())
                    .or_default()
                    .push_back(m);
            }
        }
        Ok(())
    }
}

fn holder() -> (String, HolderKey) {
    let (did, private_key, _) = generate_did_key().unwrap();
    let key = HolderKey::from_did_key(&did, private_key).unwrap();
    (did, key)
}

fn kind(doc: &Value) -> String {
    doc["type"].as_str().unwrap().to_string()
}

#[test]
fn the_mediator_host_comes_from_the_links_mediator() {
    assert_eq!(
        mediator_host_for("wm").unwrap(),
        "mediator-v2.asml.berkmancenter.org"
    );
    assert_eq!(mediator_host_for("m.example.org").unwrap(), "m.example.org");
    assert!(mediator_host_for("zz").is_err());
}

#[tokio::test]
async fn an_unknown_mediator_id_fails_before_any_network_use() {
    assert!(mediator_did_for("zz").await.is_err());
}

const WEBVH: &str =
    "did:webvh:QmbMWS4A1wnvD1ceY9kEzYV1J2zJ1jFzix1wpgyjfFPq2P:mediator-v2.asml.berkmancenter.org";
const HOST: &str = "mediator-v2.asml.berkmancenter.org";

fn log_entry(id: &str) -> String {
    json!({ "versionId": "1-x", "state": { "id": id } }).to_string()
}

#[test]
fn the_mediators_did_is_the_did_webvh_of_the_last_log_entry() {
    let log = format!(
        "{}\n{}\n\n",
        log_entry("did:webvh:Qmold:mediator-v2.asml.berkmancenter.org"),
        log_entry(WEBVH)
    );
    assert_eq!(webvh_did_from_log(HOST, &log).as_deref(), Some(WEBVH));
    assert_eq!(
        webvh_did_from_log(HOST, &log_entry(WEBVH)).as_deref(),
        Some(WEBVH)
    );
}

#[test]
fn a_log_that_does_not_name_this_hosts_did_webvh_is_not_used() {
    // Another host, a path below the host, a did:web, no state, not JSON, empty.
    for bad in [
        log_entry("did:webvh:Qm:other.example.org"),
        log_entry(&format!("{WEBVH}:path")),
        log_entry("did:web:mediator-v2.asml.berkmancenter.org"),
        log_entry("did:webvh::mediator-v2.asml.berkmancenter.org"),
        json!({ "versionId": "1" }).to_string(),
        "not json".to_string(),
        String::new(),
    ] {
        assert_eq!(webvh_did_from_log(HOST, &bad), None, "{bad}");
    }
}

#[test]
fn the_account_flags_are_read_in_either_spelling_and_a_missing_one_is_not_true() {
    let both = json!({"acl": {"sendForwarded": true, "receiveForwarded": true}});
    assert_eq!(
        flags_of(&both),
        AccountFlags {
            send_forwarded: true,
            receive_forwarded: true
        }
    );
    let snake = json!({"acl": {"send_forwarded": true, "receive_forwarded": false}});
    assert_eq!(
        flags_of(&snake),
        AccountFlags {
            send_forwarded: true,
            receive_forwarded: false
        }
    );
    assert_eq!(
        flags_of(&json!({"acl": {}})),
        AccountFlags {
            send_forwarded: false,
            receive_forwarded: false
        }
    );
}

#[tokio::test]
async fn a_mediator_that_will_not_let_the_key_send_fails_closed_with_the_plans_line() {
    let med = Mediator::new("did:web:m.example.org", true);
    let t = med.endpoint("did:key:z6MkT");
    let err = open_account(&t).await.unwrap_err();
    assert_eq!(err.to_string(), CANNOT_SEND_LINE);
    // And a sign-in that fails outright is the same line.
    struct Down;
    impl AccountPort for Down {
        async fn update_forwarded(&self) -> anyhow::Result<()> {
            anyhow::bail!("sign-up closed")
        }
        async fn read(&self) -> anyhow::Result<AccountFlags> {
            unreachable!("nothing is read after a failed update")
        }
    }
    assert_eq!(
        open_account(&Down).await.unwrap_err().to_string(),
        CANNOT_SEND_LINE
    );
}

#[tokio::test]
async fn a_send_to_a_did_with_no_account_is_refused_by_the_fake_as_production_does() {
    let med = Mediator::new("did:web:m.example.org", false);
    let phone = med.endpoint("did:key:z6MkP");
    open_account(&phone).await.unwrap();
    phone
        .send("did:key:z6MkNobody", "t", json!({}))
        .await
        .unwrap();
    let back = phone.receive(1).await.unwrap().unwrap();
    assert_eq!(
        send_refusal(
            &serde_json::from_str(&back).unwrap(),
            "did:web:m.example.org"
        ),
        Some(SendRefusal::DeliveryRefused)
    );
}

/// One pairing through the fake mediator. `typed` is what the person types on the phone (None: the right number).
struct Run {
    ended: Ended,
    log: Vec<String>,
    shown: Vec<(String, bool)>,
    phone_got: Vec<Received>,
}

async fn run(typed: Option<&str>, pin: Pin, phone_vta: &str) -> Run {
    let med = Mediator::new("did:web:mediator-v2.asml.berkmancenter.org", false);
    let k_t = TempKey::mint().unwrap();
    let (k_p_did, k_p) = holder();
    let agent_ep = med.endpoint(k_t.did());
    let phone_ep = med.endpoint(&k_p_did);

    // R4: the agent is signed in, with both flags, before there is a code.
    open_account(&agent_ep).await.unwrap();

    let expires = Utc::now() + TimeDelta::seconds(300);
    let mut half =
        AgentHalf::new(k_t.holder().unwrap(), REQUEST, "wm", expires, pin.clone()).unwrap();
    let mut phone = PhoneHalf::new(
        k_p,
        &ScannedLink {
            from: k_t.did().to_string(),
            id: REQUEST.into(),
            mediator: "wm".into(),
        },
    )
    .unwrap();

    let shown: Arc<Mutex<Vec<(String, bool)>>> = Arc::default();
    let sink = shown.clone();
    let agent_did = k_t.did().to_string();
    let mediator_did = med.did.clone();

    let agent_side = async {
        let mut show = |l: &vta_agent_memory::connect::pair_protocol::terminal::Line| {
            sink.lock().unwrap().push((l.text.clone(), l.secret));
        };
        serve(
            &agent_ep,
            &mediator_did,
            &mut half,
            &pin,
            Utc::now,
            &mut show,
            Duration::from_millis(100),
        )
        .await
        .unwrap()
    };

    let seen = shown.clone();
    let phone_side = async {
        // R4 on the phone: signed in before the claim.
        open_account(&phone_ep).await.unwrap();
        let claim = phone.claim(Utc::now()).await.unwrap();
        phone_ep
            .send(&agent_did, &kind(&claim), claim)
            .await
            .unwrap();
        let mut got = Vec::new();
        let mut number_sent = false;
        for _ in 0..2000 {
            if let Some(raw) = phone_ep.receive(1).await.unwrap() {
                let m: Value = serde_json::from_str(&raw).unwrap();
                let r = phone.receive(&m["body"], Utc::now()).await;
                let done = matches!(r, Received::Proceed { .. } | Received::Refused { .. });
                got.push(r);
                if done {
                    break;
                }
            }
            let number_line = seen
                .lock()
                .unwrap()
                .iter()
                .find(|(_, secret)| *secret)
                .map(|(t, _)| t.clone());
            if let (Some(line), false, true) = (
                number_line,
                number_sent,
                matches!(phone.stage(), Stage::NumberEntry),
            ) {
                let on_screen = line.rsplit_once(": ").unwrap().1.to_string();
                let typed = typed.map_or(on_screen, str::to_string);
                let n = phone
                    .enter_number(&typed, phone_vta, GRANTER, Utc::now())
                    .await
                    .unwrap();
                phone_ep.send(&agent_did, &kind(&n), n).await.unwrap();
                number_sent = true;
            }
        }
        got
    };

    let (ended, phone_got) = tokio::join!(agent_side, phone_side);
    let shown = shown.lock().unwrap().clone();
    Run {
        ended,
        log: med.log(),
        shown,
        phone_got,
    }
}

fn index(log: &[String], what: &str) -> usize {
    log.iter()
        .position(|l| l.contains(what))
        .unwrap_or_else(|| panic!("{what} not in {log:?}"))
}

#[tokio::test]
async fn loopback_the_accounts_exist_before_any_send_and_the_pairing_proceeds() {
    let run = run(None, Pin::default(), VTA).await;
    assert!(
        matches!(&run.ended, Ended::Proceed { vta_did, granter_did, .. }
        if vta_did == VTA && granter_did == GRANTER)
    );
    // R4's order: both accounts first, then the claim, the number and the verdicts.
    let first_send = run.log.iter().position(|l| l.starts_with("send:")).unwrap();
    assert!(index(&run.log, "account:did:key") < first_send);
    assert_eq!(
        run.log.iter().filter(|l| l.starts_with("account:")).count(),
        2
    );
    assert!(
        run.log[..first_send]
            .iter()
            .all(|l| l.starts_with("account:"))
    );
    // No send went to a missing account: the phone saw a waiting then a proceed, and no refusal reached either side.
    assert!(matches!(run.phone_got.first(), Some(Received::Waiting)));
    assert!(matches!(
        run.phone_got.last(),
        Some(Received::Proceed { .. })
    ));
    // The number was shown once, as a secret line, and nothing else is secret.
    assert_eq!(run.shown.iter().filter(|(_, s)| *s).count(), 1);
    assert!(run.shown.iter().all(|(t, _)| !t.contains("refused")));
}

#[tokio::test]
async fn loopback_a_wrong_number_ends_the_request_and_the_phone_is_told() {
    let run = run(Some("000 000"), Pin::default(), VTA).await;
    // The drawn number is 000000 once in a million; a match would be a Proceed.
    if matches!(run.ended, Ended::Proceed { .. }) {
        return;
    }
    assert_eq!(run.ended, Ended::Refused(Event::NumberMismatch));
    assert!(matches!(
        run.phone_got.last(),
        Some(Received::Refused {
            counts_as_wrong_number: true,
            ..
        })
    ));
}

#[tokio::test]
async fn loopback_a_pin_mismatch_is_named_on_the_terminal_only_and_nothing_is_connected() {
    let pin = Pin {
        vta_did: Some("did:web:mine.example.org".into()),
        granter_did: None,
    };
    let run = run(None, pin, VTA).await;
    assert!(matches!(
        run.ended,
        Ended::Refused(Event::PinMismatch { .. })
    ));
    assert!(
        run.shown
            .iter()
            .any(|(t, _)| t.contains("mine.example.org"))
    );
    assert!(matches!(
        run.phone_got.last(),
        Some(Received::Refused {
            counts_as_wrong_number: false,
            ..
        })
    ));
}
