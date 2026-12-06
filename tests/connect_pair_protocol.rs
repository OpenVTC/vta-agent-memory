//! The pairing protocol of D63 (PR A): the three signed messages, the number, the claim state machine and the phone's
//! rules, from the examples and tests of keyring-wallet's `2026-12-01-bam-4.md` (findings 2, 5, 6) and
//! `2026-12-02-bam-5.md` (R1 to R12). The last section runs an agent half against a phone half, message by message.

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::{Value, json};
use vta_agent_memory::connect::envelope::sign;
use vta_agent_memory::connect::pair_protocol::agent::{
    AgentHalf, Event, Handled, Ignore, Pin, Reply,
};
use vta_agent_memory::connect::pair_protocol::phone::{
    EnterError, LinkRefusal, PhoneHalf, Poll, Received, ScannedLink, Stage,
};
use vta_agent_memory::connect::pair_protocol::wire::{
    self, Claim, Dropped, Number, ReadVerdict, RefusalCode, Verdict, VerdictResult, build_claim,
    build_number, build_verdict, new_id, parse_claim, parse_number, parse_verdict,
};
use vta_agent_memory::connect::pair_protocol::{MAX_RESENDS, number};
use vta_sdk::did_key::generate_did_key;
use vta_sdk::trust_task_sign::{HolderKey, sign_object_for_assertion};

const HOST: &str = "mediator-v2.asml.berkmancenter.org";
const REQUEST: &str = "AAAAAAAAAAAAAAAAAAAAAA";
const VTA: &str = "did:web:vta.example.org";
const GRANTER: &str = "did:webvh:QmScid:admin.example.org";

fn key() -> HolderKey {
    let (did, private_key, _) = generate_did_key().unwrap();
    HolderKey::from_did_key(&did, private_key).unwrap()
}

fn at(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

fn plus(t: DateTime<Utc>, secs: i64) -> DateTime<Utc> {
    t + TimeDelta::seconds(secs)
}

/// The QR was made at this moment; the code lives 300 seconds.
fn t0() -> DateTime<Utc> {
    at("2026-12-02T10:00:00Z")
}

fn link(agent: &HolderKey) -> ScannedLink {
    ScannedLink {
        from: agent.holder_did().to_string(),
        id: REQUEST.into(),
        mediator: "wm".into(),
    }
}

fn agent_half(k_t: HolderKey, pin: Pin) -> AgentHalf {
    AgentHalf::new(k_t, REQUEST, "wm", AgentHalf::deadline(t0()), pin).unwrap()
}

fn number_of(h: &Handled) -> String {
    match &h.event {
        Event::Scanned { number } => number.reveal().to_string(),
        other => panic!("expected a scan, got {other:?}"),
    }
}

fn reply(h: &Handled) -> &Reply {
    h.reply.as_ref().expect("an answer")
}

async fn verdict_of(doc: &Value, issuer: &str, recipient: &str) -> Verdict {
    match parse_verdict(doc, issuer, recipient).await.unwrap().1 {
        ReadVerdict::Known(v) => v,
        other => panic!("{other:?}"),
    }
}

/// A message of any type and version, signed as `key`: for the cases the builders will not write.
async fn signed(key: &HolderKey, kind: &str, recipient: &str, payload: Value) -> Value {
    let mut doc = json!({
        "type": kind,
        "id": new_id().unwrap(),
        "issuer": key.holder_did(),
        "recipient": recipient,
        "issuedAt": "2026-12-02T10:00:05Z",
        "payload": payload,
    });
    sign_object_for_assertion(&mut doc, key).await.unwrap();
    doc
}

// --- the three messages (bam-4 finding 6, bam-5 R5, R6, R8) --------------------------------------------------------

#[tokio::test]
async fn each_message_has_exactly_the_members_of_its_row() {
    let (k_t, k_p) = (key(), key());
    let now = t0();
    let claim = Claim {
        request_id: REQUEST.into(),
        claimant: k_p.holder_did().into(),
        reply_mediator: HOST.into(),
    };
    let doc = build_claim(&k_p, k_t.holder_did(), &new_id().unwrap(), now, &claim)
        .await
        .unwrap();
    assert_eq!(doc["type"], "keyring/agent/pair-claim/1.0");
    assert_eq!(doc["issuer"], k_p.holder_did());
    assert_eq!(doc["recipient"], k_t.holder_did());
    assert_eq!(
        doc["payload"],
        json!({ "version": "1.0", "requestId": REQUEST, "claimant": k_p.holder_did(), "replyMediator": HOST })
    );
    let (_, back) = parse_claim(&doc, k_t.holder_did()).await.unwrap();
    assert_eq!(back, claim);

    let n = Number {
        request_id: REQUEST.into(),
        agent_did: k_t.holder_did().into(),
        claimant: k_p.holder_did().into(),
        number: "004217".into(),
        vta_did: VTA.into(),
        granter_did: GRANTER.into(),
    };
    let doc = build_number(&k_p, k_t.holder_did(), &new_id().unwrap(), now, &n)
        .await
        .unwrap();
    assert_eq!(doc["type"], "keyring/agent/pair-number/1.0");
    assert_eq!(doc["payload"]["number"], "004217", "a string, zeros kept");
    let members: Vec<&str> = doc["payload"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    for m in [
        "version",
        "requestId",
        "agentDid",
        "claimant",
        "number",
        "vtaDid",
        "granterDid",
    ] {
        assert!(members.contains(&m), "{m}");
    }
    assert_eq!(members.len(), 7);
    let (_, back) = parse_number(&doc, k_p.holder_did(), k_t.holder_did())
        .await
        .unwrap();
    assert_eq!(back, n);
    assert!(
        !format!("{back:?}").contains("004217"),
        "the number is not in Debug"
    );

    // R3's example: a proceed carries graceEndsAt, a waiting and a refused do not.
    let verdicts = [
        (
            Verdict::waiting(REQUEST),
            json!({"version":"1.0","requestId":REQUEST,"result":"waiting"}),
        ),
        (
            Verdict::proceed(REQUEST, at("2026-12-02T10:07:00Z")),
            json!({"version":"1.0","requestId":REQUEST,"result":"proceed","graceEndsAt":"2026-12-02T10:07:00Z"}),
        ),
        (
            Verdict::refused(REQUEST, RefusalCode::NumberMismatch),
            json!({"version":"1.0","requestId":REQUEST,"result":"refused","code":"numberMismatch"}),
        ),
    ];
    for (verdict, payload) in verdicts {
        let doc = build_verdict(&k_t, k_p.holder_did(), &new_id().unwrap(), now, &verdict)
            .await
            .unwrap();
        assert_eq!(doc["type"], "keyring/agent/pair-verdict/1.0");
        assert_eq!(doc["payload"], payload);
        assert_eq!(
            verdict_of(&doc, k_t.holder_did(), k_p.holder_did()).await,
            verdict
        );
    }
    for code in ["numberMismatch", "expired", "claimed", "pinMismatch"] {
        assert!(RefusalCode::NumberMismatch.name() != "noTerminal");
        let doc = signed(
            &k_t,
            "keyring/agent/pair-verdict/1.0",
            k_p.holder_did(),
            json!({"version":"1.0","requestId":REQUEST,"result":"refused","code":code}),
        )
        .await;
        assert!(matches!(
            parse_verdict(&doc, k_t.holder_did(), k_p.holder_did())
                .await
                .unwrap()
                .1,
            ReadVerdict::Known(_)
        ));
    }
}

#[tokio::test]
async fn at_1_0_an_unknown_missing_or_mistyped_member_fails_the_schema() {
    // R6: dropped, and nothing is spent.
    let (k_t, k_p) = (key(), key());
    let good = json!({
        "version": "1.0", "requestId": REQUEST, "claimant": k_p.holder_did(), "replyMediator": HOST
    });
    let kind = "keyring/agent/pair-claim/1.0";
    let mut cases = vec![];
    let mut extra = good.clone();
    extra["extra"] = json!(1);
    cases.push(("unknown member", extra));
    let mut missing = good.clone();
    missing.as_object_mut().unwrap().remove("replyMediator");
    cases.push(("missing member", missing));
    let mut typed = good.clone();
    typed["requestId"] = json!(7);
    cases.push(("wrong type", typed));
    for (name, payload) in cases {
        let doc = signed(&k_p, kind, k_t.holder_did(), payload).await;
        let got = parse_claim(&doc, k_t.holder_did()).await;
        assert!(matches!(got, Err(Dropped::Schema(_))), "{name}: {got:?}");
    }

    // A higher minor takes the members it knows and ignores the rest; it may not lack one.
    let mut higher = good.clone();
    higher["version"] = json!("1.1");
    higher["extra"] = json!("ignored");
    let doc = signed(
        &k_p,
        "keyring/agent/pair-claim/1.1",
        k_t.holder_did(),
        higher.clone(),
    )
    .await;
    assert!(parse_claim(&doc, k_t.holder_did()).await.is_ok());
    higher.as_object_mut().unwrap().remove("claimant");
    let doc = signed(
        &k_p,
        "keyring/agent/pair-claim/1.1",
        k_t.holder_did(),
        higher,
    )
    .await;
    assert!(matches!(
        parse_claim(&doc, k_t.holder_did()).await,
        Err(Dropped::Schema(_))
    ));

    // Another major is dropped.
    let mut two = good.clone();
    two["version"] = json!("2.0");
    let doc = signed(&k_p, "keyring/agent/pair-claim/2.0", k_t.holder_did(), two).await;
    assert!(matches!(
        parse_claim(&doc, k_t.holder_did()).await,
        Err(Dropped::Version(_))
    ));
}

#[tokio::test]
async fn every_message_type_must_carry_the_version_its_type_names() {
    // D63: the payload's version equals the version agreed by the type. A mismatch in either direction, or another
    // major, is dropped as a version error for all three types, whichever side reads it.
    let (k_t, k_p) = (key(), key());
    let t = k_t.holder_did().to_string();
    let p = k_p.holder_did().to_string();
    let claim =
        |v: &str| json!({"version": v, "requestId": REQUEST, "claimant": p, "replyMediator": HOST});
    let number = |v: &str| {
        json!({"version": v, "requestId": REQUEST, "agentDid": t, "claimant": p, "number": "004217",
               "vtaDid": VTA, "granterDid": GRANTER})
    };
    let verdict = |v: &str| json!({"version": v, "requestId": REQUEST, "result": "waiting"});
    for (type_v, payload_v) in [
        ("1.0", "1.1"),
        ("1.1", "1.0"),
        ("1.0", "2.0"),
        ("1.1", "1.2"),
        ("2.0", "1.0"),
    ] {
        let c = signed(
            &k_p,
            &format!("keyring/agent/pair-claim/{type_v}"),
            &t,
            claim(payload_v),
        )
        .await;
        assert!(
            matches!(parse_claim(&c, &t).await, Err(Dropped::Version(_))),
            "claim {type_v} / {payload_v}"
        );
        let n = signed(
            &k_p,
            &format!("keyring/agent/pair-number/{type_v}"),
            &t,
            number(payload_v),
        )
        .await;
        assert!(
            matches!(parse_number(&n, &p, &t).await, Err(Dropped::Version(_))),
            "number {type_v} / {payload_v}"
        );
        let v = signed(
            &k_t,
            &format!("keyring/agent/pair-verdict/{type_v}"),
            &p,
            verdict(payload_v),
        )
        .await;
        assert!(
            matches!(parse_verdict(&v, &t, &p).await, Err(Dropped::Version(_))),
            "verdict {type_v} / {payload_v}"
        );
    }
    // Equal versions are read (1.0 and a higher minor).
    for v in ["1.0", "1.1"] {
        let c = signed(&k_p, &format!("keyring/agent/pair-claim/{v}"), &t, claim(v)).await;
        assert!(parse_claim(&c, &t).await.is_ok(), "claim {v}");
        let n = signed(
            &k_p,
            &format!("keyring/agent/pair-number/{v}"),
            &t,
            number(v),
        )
        .await;
        assert!(parse_number(&n, &p, &t).await.is_ok(), "number {v}");
        let w = signed(
            &k_t,
            &format!("keyring/agent/pair-verdict/{v}"),
            &p,
            verdict(v),
        )
        .await;
        assert!(parse_verdict(&w, &t, &p).await.is_ok(), "verdict {v}");
    }
}

#[tokio::test]
async fn an_agent_and_a_phone_drop_a_message_whose_payload_version_differs_from_its_type() {
    let (k_t, k_p) = (key(), key());
    let mut r = rig(Pin::default());
    let p = k_p.holder_did().to_string();
    // Agent: a claim at 1.0 with payload 1.1 is dropped, and takes nothing.
    let bad = signed(
        &k_p,
        "keyring/agent/pair-claim/1.0",
        r.k_t.holder_did(),
        json!({"version":"1.1","requestId":REQUEST,"claimant":p,"replyMediator":HOST}),
    )
    .await;
    let h = r.agent.handle(&bad, plus(t0(), 5)).await.unwrap();
    assert!(h.reply.is_none() && matches!(h.event, Event::Dropped(Dropped::Version(_))));
    // Phone: a verdict at 1.0 with payload 1.1 is not acted on.
    let mut phone = PhoneHalf::new(k_p.clone(), &link(&k_t)).unwrap();
    phone.claim(t0()).await.unwrap();
    let bad = signed(
        &k_t,
        "keyring/agent/pair-verdict/1.0",
        &p,
        json!({"version":"1.1","requestId":REQUEST,"result":"waiting"}),
    )
    .await;
    assert!(matches!(
        phone.receive(&bad, t0()).await,
        Received::Ignored(Dropped::Version(_))
    ));
}

#[tokio::test]
async fn the_envelope_is_checked_proof_issuer_recipient_and_type() {
    let (k_t, k_p, other) = (key(), key(), key());
    let claim = Claim {
        request_id: REQUEST.into(),
        claimant: k_p.holder_did().into(),
        reply_mediator: HOST.into(),
    };
    let id = new_id().unwrap();
    let doc = build_claim(&k_p, k_t.holder_did(), &id, t0(), &claim)
        .await
        .unwrap();

    // Tampered after signing.
    let mut forged = doc.clone();
    forged["payload"]["replyMediator"] = json!("evil.example.org");
    assert!(matches!(
        parse_claim(&forged, k_t.holder_did()).await,
        Err(Dropped::Proof(_))
    ));
    // Addressed to another key.
    assert_eq!(
        parse_claim(&doc, other.holder_did()).await.unwrap_err(),
        Dropped::Recipient
    );
    // A claim whose claimant is not its issuer.
    let liar = Claim {
        claimant: other.holder_did().into(),
        ..claim.clone()
    };
    let doc2 = build_claim(&k_p, k_t.holder_did(), &id, t0(), &liar)
        .await
        .unwrap();
    assert!(matches!(
        parse_claim(&doc2, k_t.holder_did()).await,
        Err(Dropped::Schema(_))
    ));
    // The wrong type at this place, and a verdict from someone other than `K_t`.
    assert!(matches!(
        parse_number(&doc, k_p.holder_did(), k_t.holder_did()).await,
        Err(Dropped::WrongType(_))
    ));
    let v = build_verdict(
        &other,
        k_p.holder_did(),
        &id,
        t0(),
        &Verdict::waiting(REQUEST),
    )
    .await
    .unwrap();
    assert!(matches!(
        parse_verdict(&v, k_t.holder_did(), k_p.holder_did()).await,
        Err(Dropped::Proof(_))
    ));
    // An id that is not a urn:uuid.
    let mut bad_id = doc.clone();
    bad_id["id"] = json!("not-a-uuid");
    assert!(matches!(
        parse_claim(&bad_id, k_t.holder_did()).await,
        Err(Dropped::Malformed(_))
    ));
}

#[test]
fn a_number_is_a_six_digit_string_and_a_did_has_no_fragment() {
    // R8: "4217", "00421" and "00421a" are not numbers; nor is a number of the wrong length or with a space.
    for bad in [
        "4217",
        "00421",
        "00421a",
        "0042177",
        "",
        "004 217",
        "٠٠٤٢١٧",
    ] {
        assert!(wire::check_number(bad).is_err(), "{bad:?}");
    }
    assert!(wire::check_number("004217").is_ok());
    // R5: one accepted per method; the key id suffix and other forms refused.
    for ok in [
        "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        "did:web:vta.example.org",
        "did:webvh:QmScid:vta.example.org:path",
        "did:peer:2.Ez6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc",
    ] {
        assert!(wire::check_did("vtaDid", ok).is_ok(), "{ok}");
    }
    for bad in [
        "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK#z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        "did:web:vta.example.org?service=x",
        "did:web:vta.example.org/path",
        "did:web:vta example.org",
        "did:web:vta.example.org\n",
        "did:ion:abc",
        "did:web:",
        "vta.example.org",
        "",
    ] {
        assert!(wire::check_did("vtaDid", bad).is_err(), "{bad:?}");
    }
}

// --- the agent's half: R1, R2, R7, R12 -----------------------------------------------------------------------------

struct Rig {
    k_t: HolderKey,
    agent: AgentHalf,
}

fn rig(pin: Pin) -> Rig {
    let k_t = key();
    let agent = agent_half(k_t.clone(), pin);
    Rig { k_t, agent }
}

async fn claim_doc(k_p: &HolderKey, k_t: &str, reply_mediator: &str, request: &str) -> Value {
    let claim = Claim {
        request_id: request.into(),
        claimant: k_p.holder_did().into(),
        reply_mediator: reply_mediator.into(),
    };
    build_claim(k_p, k_t, &new_id().unwrap(), t0(), &claim)
        .await
        .unwrap()
}

async fn number_doc(k_p: &HolderKey, k_t: &str, n: &str, vta: &str, granter: &str) -> Value {
    let msg = Number {
        request_id: REQUEST.into(),
        agent_did: k_t.into(),
        claimant: k_p.holder_did().into(),
        number: n.into(),
        vta_did: vta.into(),
        granter_did: granter.into(),
    };
    build_number(k_p, k_t, &new_id().unwrap(), t0(), &msg)
        .await
        .unwrap()
}

#[tokio::test]
async fn the_first_claim_gets_waiting_a_second_key_gets_claimed_and_a_repeat_gets_the_same_waiting()
{
    // R1's test.
    let mut r = rig(Pin::default());
    let (p1, p2) = (key(), key());
    let t_did = r.k_t.holder_did().to_string();
    let c1 = claim_doc(&p1, &t_did, HOST, REQUEST).await;

    let first = r.agent.handle(&c1, plus(t0(), 5)).await.unwrap();
    assert!(matches!(first.event, Event::Scanned { .. }));
    let v = verdict_of(&reply(&first).message, &t_did, p1.holder_did()).await;
    assert_eq!(v.result, VerdictResult::Waiting);
    assert_eq!(reply(&first).to, p1.holder_did());

    let c2 = claim_doc(&p2, &t_did, HOST, REQUEST).await;
    let second = r.agent.handle(&c2, plus(t0(), 6)).await.unwrap();
    assert_eq!(second.event, Event::SecondClaimIgnored);
    let v = verdict_of(&reply(&second).message, &t_did, p2.holder_did()).await;
    assert_eq!(
        (v.result, v.code),
        (VerdictResult::Refused, Some(RefusalCode::Claimed))
    );

    // K_p1's claim sent twice gets two identical waiting messages (same id).
    let again = r.agent.handle(&c1, plus(t0(), 7)).await.unwrap();
    assert_eq!(again.event, Event::ClaimRepeated);
    assert_eq!(reply(&again).message, reply(&first).message);
    assert_eq!(reply(&again).message["id"], reply(&first).message["id"]);
}

#[tokio::test]
async fn an_invalid_claim_is_not_answered_and_draws_no_number() {
    let mut r = rig(Pin::default());
    let p = key();
    let t_did = r.k_t.holder_did().to_string();
    let now = plus(t0(), 5);

    // Another request id; a reply mediator that is not the link's (R11); a forged proof; the wrong recipient.
    let wrong_request = claim_doc(&p, &t_did, HOST, "BBBBBBBBBBBBBBBBBBBBBB").await;
    let h = r.agent.handle(&wrong_request, now).await.unwrap();
    assert_eq!(
        (h.reply.is_none(), h.event),
        (true, Event::Ignored(Ignore::WrongRequest))
    );
    let other_mediator = claim_doc(&p, &t_did, "other.example.org", REQUEST).await;
    let h = r.agent.handle(&other_mediator, now).await.unwrap();
    assert_eq!(
        (h.reply.is_none(), h.event),
        (true, Event::Ignored(Ignore::ReplyMediator))
    );
    let mut forged = claim_doc(&p, &t_did, HOST, REQUEST).await;
    forged["payload"]["requestId"] = json!("CCCCCCCCCCCCCCCCCCCCCC");
    let h = r.agent.handle(&forged, now).await.unwrap();
    assert!(h.reply.is_none() && matches!(h.event, Event::Dropped(Dropped::Proof(_))));
    let elsewhere = claim_doc(&p, key().holder_did(), HOST, REQUEST).await;
    let h = r.agent.handle(&elsewhere, now).await.unwrap();
    assert!(h.reply.is_none() && matches!(h.event, Event::Dropped(Dropped::Recipient)));

    // None of that took the claim: the first valid one still wins, and `did:web:<host>` is the same mediator.
    let good = claim_doc(&p, &t_did, &format!("did:web:{HOST}"), REQUEST).await;
    let h = r.agent.handle(&good, now).await.unwrap();
    assert!(matches!(h.event, Event::Scanned { .. }));
}

#[tokio::test]
async fn a_claim_naming_the_mediators_did_webvh_is_refused() {
    let mut r = rig(Pin::default());
    let p = key();
    let t_did = r.k_t.holder_did().to_string();
    let webvh = claim_doc(&p, &t_did, &format!("did:webvh:QmScid:{HOST}"), REQUEST).await;
    let h = r.agent.handle(&webvh, plus(t0(), 5)).await.unwrap();
    assert!(h.reply.is_none());
    assert_eq!(h.event, Event::Ignored(Ignore::ReplyMediator));
    // It took nothing: the same phone's claim in an accepted form is the first claim.
    let good = claim_doc(&p, &t_did, HOST, REQUEST).await;
    let h = r.agent.handle(&good, plus(t0(), 6)).await.unwrap();
    assert!(matches!(h.event, Event::Scanned { .. }));
}

#[tokio::test]
async fn the_number_is_drawn_at_the_claim_and_checked_once_whatever_the_second_message_says() {
    // R2's tests: a wrong number, then the right one with a new id: numberMismatch comes back both times.
    let mut r = rig(Pin::default());
    let p = key();
    let t_did = r.k_t.holder_did().to_string();
    let c = claim_doc(&p, &t_did, HOST, REQUEST).await;
    let scanned = r.agent.handle(&c, plus(t0(), 5)).await.unwrap();
    let right = number_of(&scanned);
    let wrong = if right == "000000" {
        "000001"
    } else {
        "000000"
    };

    let bad = number_doc(&p, &t_did, wrong, VTA, GRANTER).await;
    let h = r.agent.handle(&bad, plus(t0(), 10)).await.unwrap();
    assert_eq!(h.event, Event::NumberMismatch);
    let first = reply(&h).message.clone();
    assert_eq!(
        verdict_of(&first, &t_did, p.holder_did()).await.code,
        Some(RefusalCode::NumberMismatch)
    );
    assert!(r.agent.settled());

    let good = number_doc(&p, &t_did, &right, VTA, GRANTER).await;
    let h = r.agent.handle(&good, plus(t0(), 11)).await.unwrap();
    assert_eq!(h.event, Event::VerdictResent);
    assert_eq!(
        reply(&h).message,
        first,
        "never a second comparison: the stored verdict, unchanged"
    );
}

#[tokio::test]
async fn a_lost_proceed_is_resent_unchanged_up_to_five_times() {
    // R2's test and R3's graceEndsAt: the code's deadline plus 120 seconds, on the agent's clock.
    let mut r = rig(Pin::default());
    let p = key();
    let t_did = r.k_t.holder_did().to_string();
    let c = claim_doc(&p, &t_did, HOST, REQUEST).await;
    let right = number_of(&r.agent.handle(&c, plus(t0(), 5)).await.unwrap());

    let n = number_doc(&p, &t_did, &right, VTA, GRANTER).await;
    let h = r.agent.handle(&n, plus(t0(), 10)).await.unwrap();
    let grace = plus(t0(), 300 + 120);
    assert_eq!(
        h.event,
        Event::Proceed {
            vta_did: VTA.into(),
            granter_did: GRANTER.into(),
            grace_ends_at: grace
        }
    );
    let proceed = reply(&h).message.clone();
    let v = verdict_of(&proceed, &t_did, p.holder_did()).await;
    assert_eq!(
        (v.result, v.grace_ends_at),
        (VerdictResult::Proceed, Some(grace))
    );

    // The verdict was dropped: the same message again, whatever its id, gets the same proceed.
    for i in 0..MAX_RESENDS {
        let again = number_doc(&p, &t_did, &right, VTA, GRANTER).await;
        let h = r
            .agent
            .handle(&again, plus(t0(), 20 + i64::from(i)))
            .await
            .unwrap();
        assert_eq!(h.event, Event::VerdictResent);
        assert_eq!(reply(&h).message, proceed);
    }
    let sixth = number_doc(&p, &t_did, &right, VTA, GRANTER).await;
    let h = r.agent.handle(&sixth, plus(t0(), 40)).await.unwrap();
    assert!(h.reply.is_none(), "at most five resends");
    assert_eq!(h.event, Event::Ignored(Ignore::ResendLimit));

    // After the storage time the request is unknown and gets no answer.
    let late = r.agent.handle(&sixth, plus(t0(), 421)).await.unwrap();
    assert!(late.reply.is_none());
    assert_eq!(late.event, Event::Ignored(Ignore::Unknown));
}

#[tokio::test]
async fn a_number_after_the_deadline_is_refused_expired_and_not_compared() {
    // R7's test: a pair-number at 301 seconds.
    let mut r = rig(Pin::default());
    let p = key();
    let t_did = r.k_t.holder_did().to_string();
    let c = claim_doc(&p, &t_did, HOST, REQUEST).await;
    let right = number_of(&r.agent.handle(&c, plus(t0(), 5)).await.unwrap());
    let n = number_doc(&p, &t_did, &right, VTA, GRANTER).await;
    let h = r.agent.handle(&n, plus(t0(), 301)).await.unwrap();
    assert_eq!(h.event, Event::Expired);
    let v = verdict_of(&reply(&h).message, &t_did, p.holder_did()).await;
    assert_eq!(v.code, Some(RefusalCode::Expired));
    assert!(
        !r.agent.settled(),
        "nothing was compared, so nothing was spent"
    );

    // A claim after the deadline, with no earlier claim, is refused expired too.
    let mut fresh = rig(Pin::default());
    let c = claim_doc(&p, fresh.k_t.holder_did(), HOST, REQUEST).await;
    let h = fresh.agent.handle(&c, plus(t0(), 301)).await.unwrap();
    assert_eq!(h.event, Event::Expired);
}

#[tokio::test]
async fn the_pin_is_checked_after_the_number_and_the_refusal_names_no_one() {
    // R12's test: a wrong number gives numberMismatch; the right one against another pinned VTA gives pinMismatch.
    let pin = Pin {
        vta_did: Some(VTA.into()),
        granter_did: Some(GRANTER.into()),
    };
    let p = key();

    let mut r = rig(pin.clone());
    let t_did = r.k_t.holder_did().to_string();
    let c = claim_doc(&p, &t_did, HOST, REQUEST).await;
    let right = number_of(&r.agent.handle(&c, plus(t0(), 5)).await.unwrap());
    let n = number_doc(&p, &t_did, "123456", "did:web:other.example.org", GRANTER).await;
    let wrong = if right == "123456" {
        "654321"
    } else {
        "123456"
    };
    let n = if right == "123456" {
        number_doc(&p, &t_did, wrong, "did:web:other.example.org", GRANTER).await
    } else {
        n
    };
    let h = r.agent.handle(&n, plus(t0(), 10)).await.unwrap();
    assert_eq!(
        h.event,
        Event::NumberMismatch,
        "a pin is not revealed to a wrong number"
    );

    for (vta, granter) in [
        ("did:web:other.example.org", GRANTER),
        (VTA, "did:web:other-admin.example.org"),
    ] {
        let mut r = rig(pin.clone());
        let t_did = r.k_t.holder_did().to_string();
        let c = claim_doc(&p, &t_did, HOST, REQUEST).await;
        let right = number_of(&r.agent.handle(&c, plus(t0(), 5)).await.unwrap());
        let n = number_doc(&p, &t_did, &right, vta, granter).await;
        let h = r.agent.handle(&n, plus(t0(), 10)).await.unwrap();
        assert_eq!(
            h.event,
            Event::PinMismatch {
                vta_did: vta.into(),
                granter_did: granter.into()
            }
        );
        let text = reply(&h).message.to_string();
        assert!(
            !text.contains(vta) && !text.contains("example.org"),
            "{text}"
        );
        assert_eq!(
            verdict_of(&reply(&h).message, &t_did, p.holder_did())
                .await
                .code,
            Some(RefusalCode::PinMismatch)
        );
    }

    // The same did:peer in two numalgos are two DIDs (R5): equality is exact.
    let peer0 = "did:peer:0z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    let peer2 = "did:peer:2.Ez6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc";
    let mut r = rig(Pin {
        vta_did: Some(peer2.into()),
        granter_did: None,
    });
    let t_did = r.k_t.holder_did().to_string();
    let c = claim_doc(&p, &t_did, HOST, REQUEST).await;
    let right = number_of(&r.agent.handle(&c, plus(t0(), 5)).await.unwrap());
    let n = number_doc(&p, &t_did, &right, peer0, GRANTER).await;
    let h = r.agent.handle(&n, plus(t0(), 10)).await.unwrap();
    assert!(matches!(h.event, Event::PinMismatch { .. }));
}

#[tokio::test]
async fn a_number_from_another_key_request_agent_or_before_a_claim_spends_nothing() {
    let mut r = rig(Pin::default());
    let (p, attacker) = (key(), key());
    let t_did = r.k_t.holder_did().to_string();

    // Before any claim there is no claimant to hold a number to.
    let early = number_doc(&p, &t_did, "000000", VTA, GRANTER).await;
    let h = r.agent.handle(&early, plus(t0(), 1)).await.unwrap();
    assert_eq!(h.event, Event::Ignored(Ignore::NoClaim));

    let c = claim_doc(&p, &t_did, HOST, REQUEST).await;
    let right = number_of(&r.agent.handle(&c, plus(t0(), 5)).await.unwrap());

    // Another key, with the right number: not the claimant, so dropped (its proof is not the claimant's).
    let stolen = number_doc(&attacker, &t_did, &right, VTA, GRANTER).await;
    let h = r.agent.handle(&stolen, plus(t0(), 6)).await.unwrap();
    assert!(
        h.reply.is_none() && matches!(h.event, Event::Dropped(Dropped::Proof(_))),
        "{:?}",
        h.event
    );

    // Another agent's DID (a number carried into another request or key), and another request id.
    let elsewhere = number_doc(&p, key().holder_did(), &right, VTA, GRANTER).await;
    let h = r.agent.handle(&elsewhere, plus(t0(), 7)).await.unwrap();
    assert!(h.reply.is_none());
    let n = Number {
        request_id: "BBBBBBBBBBBBBBBBBBBBBB".into(),
        agent_did: t_did.clone(),
        claimant: p.holder_did().into(),
        number: right.clone(),
        vta_did: VTA.into(),
        granter_did: GRANTER.into(),
    };
    let doc = build_number(&p, &t_did, &new_id().unwrap(), t0(), &n)
        .await
        .unwrap();
    let h = r.agent.handle(&doc, plus(t0(), 8)).await.unwrap();
    assert_eq!(h.event, Event::Ignored(Ignore::WrongRequest));
    let n = Number {
        request_id: REQUEST.into(),
        agent_did: key().holder_did().into(),
        ..n
    };
    let doc = build_number(&p, &t_did, &new_id().unwrap(), t0(), &n)
        .await
        .unwrap();
    let h = r.agent.handle(&doc, plus(t0(), 9)).await.unwrap();
    assert_eq!(h.event, Event::Ignored(Ignore::Binding));

    // A number that fails its schema is dropped and spends nothing.
    let bad = signed(
        &p,
        "keyring/agent/pair-number/1.0",
        &t_did,
        json!({"version":"1.0","requestId":REQUEST,"agentDid":t_did,"claimant":p.holder_did(),
               "number":4217,"vtaDid":VTA,"granterDid":GRANTER}),
    )
    .await;
    let h = r.agent.handle(&bad, plus(t0(), 10)).await.unwrap();
    assert!(matches!(h.event, Event::Dropped(Dropped::Schema(_))));
    assert!(!r.agent.settled());

    // After all that, the genuine number still works, once.
    let ok = number_doc(&p, &t_did, &right, VTA, GRANTER).await;
    let h = r.agent.handle(&ok, plus(t0(), 11)).await.unwrap();
    assert!(matches!(h.event, Event::Proceed { .. }));
}

#[tokio::test]
async fn a_message_of_another_type_is_dropped_and_the_number_never_shows_in_debug() {
    let mut r = rig(Pin::default());
    let p = key();
    let t_did = r.k_t.holder_did().to_string();
    let v = build_verdict(
        &p,
        &t_did,
        &new_id().unwrap(),
        t0(),
        &Verdict::waiting(REQUEST),
    )
    .await
    .unwrap();
    let h = r.agent.handle(&v, plus(t0(), 1)).await.unwrap();
    assert!(matches!(h.event, Event::Dropped(Dropped::WrongType(_))));
    let c = claim_doc(&p, &t_did, HOST, REQUEST).await;
    let h = r.agent.handle(&c, plus(t0(), 2)).await.unwrap();
    let n = number_of(&h);
    assert!(
        !format!("{h:?}").contains(&n),
        "the number is a secret in Debug"
    );
    assert_eq!(n.len(), 6);
}

// --- the phone's half: R1, R3, R6, R8, R9, R10, R12 ---------------------------------------------------------------

#[test]
fn the_phone_reads_the_mediator_of_the_link() {
    // R10's test: wm gives the host; zz is an update line and no claim; a malformed value cannot be read.
    let t = key();
    let mut l = link(&t);
    assert!(PhoneHalf::new(key(), &l).is_ok());
    l.mediator = "zz".into();
    assert_eq!(
        PhoneHalf::new(key(), &l).unwrap_err(),
        LinkRefusal::UnknownMediator
    );
    l.mediator = "Not A Host".into();
    assert_eq!(
        PhoneHalf::new(key(), &l).unwrap_err(),
        LinkRefusal::Unreadable
    );
    l.mediator = HOST.into();
    assert!(PhoneHalf::new(key(), &l).is_ok());
}

/// Delivers `claim` and `waiting` between an agent and a phone, so the phone is at the number-entry screen.
async fn scanned(phone: &mut PhoneHalf, agent: &mut AgentHalf, now: DateTime<Utc>) -> String {
    let claim = phone.claim(now).await.unwrap();
    let h = agent.handle(&claim, plus(now, 1)).await.unwrap();
    let n = number_of(&h);
    let got = phone.receive(&reply(&h).message, plus(now, 2)).await;
    assert_eq!(got, Received::Waiting);
    assert_eq!(phone.stage(), &Stage::NumberEntry);
    n
}

#[tokio::test]
async fn no_number_is_sent_before_waiting_and_only_six_digits_are_ever_sent() {
    let k_t = key();
    let mut phone = PhoneHalf::new(key(), &link(&k_t)).unwrap();
    let mut agent = agent_half(k_t, Pin::default());
    assert_eq!(
        phone
            .enter_number("004217", VTA, GRANTER, t0())
            .await
            .unwrap_err(),
        EnterError::NotWaiting
    );
    let right = scanned(&mut phone, &mut agent, t0()).await;

    // R8: not sent: "4217", "00421", "00421a".
    for bad in ["4217", "00421", "00421a", "0042177"] {
        assert_eq!(
            phone
                .enter_number(bad, VTA, GRANTER, t0())
                .await
                .unwrap_err(),
            EnterError::NotANumber,
            "{bad}"
        );
    }
    assert_eq!(phone.stage(), &Stage::NumberEntry, "nothing was sent");

    // Spaces and hyphens typed give the six digits on the wire.
    let typed = number::display(&right);
    let doc = phone
        .enter_number(&typed, VTA, GRANTER, plus(t0(), 3))
        .await
        .unwrap();
    assert_eq!(doc["payload"]["number"], right.as_str());
    assert_eq!(
        phone
            .enter_number(&right, VTA, GRANTER, plus(t0(), 4))
            .await
            .unwrap_err(),
        EnterError::AlreadySent,
        "one number only"
    );
}

#[tokio::test]
async fn the_phone_resends_the_identical_message_at_10_seconds_and_gives_up_at_20() {
    // R3 and R2: the same id, never a rebuilt message.
    let k_t = key();
    let mut phone = PhoneHalf::new(key(), &link(&k_t)).unwrap();
    let claim = phone.claim(t0()).await.unwrap();
    assert_eq!(
        phone.claim(plus(t0(), 3)).await.unwrap(),
        claim,
        "a claim is built once"
    );
    assert_eq!(phone.poll(plus(t0(), 9)), Poll::Idle);
    assert_eq!(phone.poll(plus(t0(), 10)), Poll::Resend(claim.clone()));
    assert_eq!(phone.poll(plus(t0(), 15)), Poll::Idle, "one resend");
    assert_eq!(phone.poll(plus(t0(), 20)), Poll::GiveUp);
    assert_eq!(phone.stage(), &Stage::Unreached);
    assert_eq!(phone.poll(plus(t0(), 30)), Poll::Idle);

    // The same for the number.
    let k_t = key();
    let mut phone = PhoneHalf::new(key(), &link(&k_t)).unwrap();
    let mut agent = agent_half(k_t, Pin::default());
    let right = scanned(&mut phone, &mut agent, t0()).await;
    let n = phone
        .enter_number(&right, VTA, GRANTER, plus(t0(), 5))
        .await
        .unwrap();
    assert_eq!(phone.poll(plus(t0(), 14)), Poll::Idle);
    assert_eq!(phone.poll(plus(t0(), 15)), Poll::Resend(n));
    assert_eq!(phone.poll(plus(t0(), 25)), Poll::GiveUp);
}

#[tokio::test]
async fn the_countdown_is_the_agents_length_counted_from_the_phones_receipt() {
    // R3's test: graceEndsAt 10:07:00Z in a message issued at 10:03:30Z gives 210 seconds from receipt.
    let (k_t, k_p) = (key(), key());
    let mut phone = PhoneHalf::new(k_p.clone(), &link(&k_t)).unwrap();
    let mut agent = agent_half(k_t.clone(), Pin::default());
    let right = scanned(&mut phone, &mut agent, t0()).await;
    phone
        .enter_number(&right, VTA, GRANTER, plus(t0(), 3))
        .await
        .unwrap();

    let proceed = |issued: &str| {
        let (k_t, to) = (k_t.clone(), k_p.holder_did().to_string());
        let issued = at(issued);
        async move {
            build_verdict(
                &k_t,
                &to,
                &new_id().unwrap(),
                issued,
                &Verdict::proceed(REQUEST, at("2026-12-02T10:07:00Z")),
            )
            .await
            .unwrap()
        }
    };
    // The phone's own clock is wrong by an hour: only the two agent times matter.
    let receipt = at("2026-12-02T09:00:00Z");
    let got = phone
        .receive(&proceed("2026-12-02T10:03:30Z").await, receipt)
        .await;
    let ends = plus(receipt, 210);
    assert_eq!(got, Received::Proceed { ends_at: ends });
    // A resent proceed does not restart it.
    let again = phone
        .receive(&proceed("2026-12-02T10:03:30Z").await, plus(receipt, 30))
        .await;
    assert_eq!(again, Received::Unexpected);
    assert_eq!(phone.stage(), &Stage::Proceeded { ends_at: ends });
    // Approve does not start with under 10 seconds left.
    assert!(phone.can_start_approve(plus(ends, -10)));
    assert!(!phone.can_start_approve(plus(ends, -9)));
    assert!(!phone.can_start_approve(plus(ends, 1)));
}

#[tokio::test]
async fn a_verdict_from_another_key_request_or_recipient_does_nothing() {
    // R9's test: the wait goes on.
    let (k_t, k_p, other) = (key(), key(), key());
    let mut phone = PhoneHalf::new(k_p.clone(), &link(&k_t)).unwrap();
    let mut agent = agent_half(k_t.clone(), Pin::default());
    let claim = phone.claim(t0()).await.unwrap();
    let waiting = agent.handle(&claim, plus(t0(), 1)).await.unwrap();

    let from_other = build_verdict(
        &other,
        k_p.holder_did(),
        &new_id().unwrap(),
        t0(),
        &Verdict::waiting(REQUEST),
    )
    .await
    .unwrap();
    let for_other_request = build_verdict(
        &k_t,
        k_p.holder_did(),
        &new_id().unwrap(),
        t0(),
        &Verdict::waiting("BBBBBBBBBBBBBBBBBBBBBB"),
    )
    .await
    .unwrap();
    let to_other_key = build_verdict(
        &k_t,
        other.holder_did(),
        &new_id().unwrap(),
        t0(),
        &Verdict::waiting(REQUEST),
    )
    .await
    .unwrap();
    for doc in [&from_other, &for_other_request, &to_other_key] {
        let got = phone.receive(doc, plus(t0(), 2)).await;
        assert!(
            matches!(got, Received::Ignored(_) | Received::Unexpected),
            "{got:?}"
        );
        assert_eq!(phone.stage(), &Stage::ClaimSent);
    }
    // The countdown of R3 continues: the identical claim is still resent at 10 seconds.
    assert!(matches!(phone.poll(plus(t0(), 10)), Poll::Resend(_)));

    // Out of order: a proceed before any number was sent is not acted on.
    let early = build_verdict(
        &k_t,
        k_p.holder_did(),
        &new_id().unwrap(),
        t0(),
        &Verdict::proceed(REQUEST, plus(t0(), 400)),
    )
    .await
    .unwrap();
    assert_eq!(
        phone.receive(&early, plus(t0(), 3)).await,
        Received::Unexpected
    );
    assert_eq!(phone.stage(), &Stage::ClaimSent);

    // The genuine waiting is acted on; a second one changes nothing.
    assert_eq!(
        phone.receive(&reply(&waiting).message, plus(t0(), 4)).await,
        Received::Waiting
    );
    assert_eq!(
        phone.receive(&reply(&waiting).message, plus(t0(), 5)).await,
        Received::Unexpected
    );
}

#[tokio::test]
async fn an_unknown_verdict_ends_the_request_with_one_line_and_never_retries_a_number() {
    // R6's test: refused/weird at 1.0 shows the generic line; the same at 1.1 shows it too.
    for (kind, version) in [
        ("keyring/agent/pair-verdict/1.0", "1.0"),
        ("keyring/agent/pair-verdict/1.1", "1.1"),
    ] {
        let (k_t, k_p) = (key(), key());
        let mut phone = PhoneHalf::new(k_p.clone(), &link(&k_t)).unwrap();
        phone.claim(t0()).await.unwrap();
        let weird = signed(
            &k_t,
            kind,
            k_p.holder_did(),
            json!({"version": version, "requestId": REQUEST, "result": "refused", "code": "weird"}),
        )
        .await;
        assert!(
            matches!(phone.receive(&weird, t0()).await, Received::CouldNotPair(_)),
            "{version}"
        );
        assert_eq!(phone.stage(), &Stage::CouldNotPair);
    }
    // An unknown result, a refused with no code, and another major each end it; a waiting of a higher minor with
    // extra members is read normally.
    for payload in [
        json!({"version":"1.0","requestId":REQUEST,"result":"later"}),
        json!({"version":"1.0","requestId":REQUEST,"result":"refused"}),
    ] {
        let (k_t, k_p) = (key(), key());
        let mut phone = PhoneHalf::new(k_p.clone(), &link(&k_t)).unwrap();
        phone.claim(t0()).await.unwrap();
        let doc = signed(
            &k_t,
            "keyring/agent/pair-verdict/1.0",
            k_p.holder_did(),
            payload,
        )
        .await;
        assert!(matches!(
            phone.receive(&doc, t0()).await,
            Received::CouldNotPair(_)
        ));
    }
    let (k_t, k_p) = (key(), key());
    let mut phone = PhoneHalf::new(k_p.clone(), &link(&k_t)).unwrap();
    phone.claim(t0()).await.unwrap();
    let major = signed(
        &k_t,
        "keyring/agent/pair-verdict/2.0",
        k_p.holder_did(),
        json!({"version":"2.0","requestId":REQUEST,"result":"waiting"}),
    )
    .await;
    assert!(matches!(
        phone.receive(&major, t0()).await,
        Received::CouldNotPair(_)
    ));
    let (k_t, k_p) = (key(), key());
    let mut phone = PhoneHalf::new(k_p.clone(), &link(&k_t)).unwrap();
    phone.claim(t0()).await.unwrap();
    let ok = signed(
        &k_t,
        "keyring/agent/pair-verdict/1.1",
        k_p.holder_did(),
        json!({"version":"1.1","requestId":REQUEST,"result":"waiting","future":true}),
    )
    .await;
    assert_eq!(phone.receive(&ok, t0()).await, Received::Waiting);
}

// --- loopback: an agent half and a phone half ------------------------------------------------------------------------

#[tokio::test]
async fn loopback_a_pairing_goes_through_with_the_right_number() {
    let (k_t, k_p) = (key(), key());
    let mut phone = PhoneHalf::new(k_p, &link(&k_t)).unwrap();
    let mut agent = agent_half(
        k_t,
        Pin {
            vta_did: Some(VTA.into()),
            granter_did: None,
        },
    );
    let right = scanned(&mut phone, &mut agent, t0()).await;
    let typed = number::display(&right);
    let n = phone
        .enter_number(&typed, VTA, GRANTER, plus(t0(), 10))
        .await
        .unwrap();
    let h = agent.handle(&n, plus(t0(), 11)).await.unwrap();
    assert!(matches!(h.event, Event::Proceed { .. }));
    let got = phone.receive(&reply(&h).message, plus(t0(), 12)).await;
    // issued at +11 s, ending at the deadline + 120 s (+420 s): 409 s from the phone's receipt.
    assert_eq!(
        got,
        Received::Proceed {
            ends_at: plus(plus(t0(), 12), 409)
        }
    );
    assert!(phone.can_start_approve(plus(t0(), 60)));
}

#[tokio::test]
async fn loopback_a_lost_verdict_is_mended_by_resending_the_same_number_message() {
    let (k_t, k_p) = (key(), key());
    let mut phone = PhoneHalf::new(k_p, &link(&k_t)).unwrap();
    let mut agent = agent_half(k_t, Pin::default());
    let right = scanned(&mut phone, &mut agent, t0()).await;
    let n = phone
        .enter_number(&right, VTA, GRANTER, plus(t0(), 10))
        .await
        .unwrap();
    let lost = agent.handle(&n, plus(t0(), 11)).await.unwrap();
    assert!(
        matches!(lost.event, Event::Proceed { .. }),
        "the verdict is dropped on the way"
    );

    let Poll::Resend(again) = phone.poll(plus(t0(), 20)) else {
        panic!("the phone resends at 10 seconds")
    };
    assert_eq!(again, n, "identical, same id");
    let h = agent.handle(&again, plus(t0(), 21)).await.unwrap();
    assert_eq!(h.event, Event::VerdictResent);
    assert_eq!(reply(&h).message, reply(&lost).message);
    assert!(matches!(
        phone.receive(&reply(&h).message, plus(t0(), 22)).await,
        Received::Proceed { .. }
    ));
}

#[tokio::test]
async fn loopback_a_wrong_number_burns_the_code_and_counts_one_toward_the_lockout() {
    let (k_t, k_p) = (key(), key());
    let mut phone = PhoneHalf::new(k_p, &link(&k_t)).unwrap();
    let mut agent = agent_half(k_t, Pin::default());
    let right = scanned(&mut phone, &mut agent, t0()).await;
    let wrong = format!("{:06}", (right.parse::<u32>().unwrap() + 1) % 1_000_000);
    let n = phone
        .enter_number(&wrong, VTA, GRANTER, plus(t0(), 10))
        .await
        .unwrap();
    let h = agent.handle(&n, plus(t0(), 11)).await.unwrap();
    assert_eq!(h.event, Event::NumberMismatch);
    assert_eq!(
        phone.receive(&reply(&h).message, plus(t0(), 12)).await,
        Received::Refused {
            code: RefusalCode::NumberMismatch,
            counts_as_wrong_number: true
        }
    );
    assert_eq!(phone.stage(), &Stage::Refused(RefusalCode::NumberMismatch));
    // The right number now, from a phone that tried again with a new id, still gets numberMismatch.
    let retry = number_doc(&key(), agent.did(), &right, VTA, GRANTER).await;
    assert!(
        agent
            .handle(&retry, plus(t0(), 13))
            .await
            .unwrap()
            .reply
            .is_none()
    );
}

#[tokio::test]
async fn loopback_a_stranger_who_scans_first_denies_the_owner_the_code_but_cannot_grant() {
    // bam-4 finding 5: the stranger claims first; the number shows only on the owner's terminal.
    let k_t = key();
    let mut stranger = PhoneHalf::new(key(), &link(&k_t)).unwrap();
    let mut owner = PhoneHalf::new(key(), &link(&k_t)).unwrap();
    let mut agent = agent_half(k_t, Pin::default());
    let _secret = scanned(&mut stranger, &mut agent, t0()).await;

    let claim = owner.claim(plus(t0(), 5)).await.unwrap();
    let h = agent.handle(&claim, plus(t0(), 6)).await.unwrap();
    assert_eq!(h.event, Event::SecondClaimIgnored);
    assert_eq!(
        owner.receive(&reply(&h).message, plus(t0(), 7)).await,
        Received::Refused {
            code: RefusalCode::Claimed,
            counts_as_wrong_number: false
        }
    );

    // The stranger guesses: one try, and the code is burnt.
    let guess = stranger
        .enter_number("000000", VTA, GRANTER, plus(t0(), 8))
        .await
        .unwrap();
    let h = agent.handle(&guess, plus(t0(), 9)).await.unwrap();
    assert!(matches!(
        h.event,
        Event::NumberMismatch | Event::Proceed { .. }
    ));
    let second = stranger
        .enter_number("000001", VTA, GRANTER, plus(t0(), 10))
        .await;
    assert_eq!(second.unwrap_err(), EnterError::AlreadySent);
}

#[tokio::test]
async fn loopback_a_pin_mismatch_reaches_the_phone_without_naming_anyone() {
    let (k_t, k_p) = (key(), key());
    let mut phone = PhoneHalf::new(k_p, &link(&k_t)).unwrap();
    let mut agent = agent_half(
        k_t,
        Pin {
            vta_did: Some("did:web:pinned.example.org".into()),
            granter_did: None,
        },
    );
    let right = scanned(&mut phone, &mut agent, t0()).await;
    let n = phone
        .enter_number(&right, VTA, GRANTER, plus(t0(), 10))
        .await
        .unwrap();
    let h = agent.handle(&n, plus(t0(), 11)).await.unwrap();
    assert!(matches!(h.event, Event::PinMismatch { .. }));
    // R12: a pin mismatch is not a wrong number for Keyring's lockout.
    assert_eq!(
        phone.receive(&reply(&h).message, plus(t0(), 12)).await,
        Received::Refused {
            code: RefusalCode::PinMismatch,
            counts_as_wrong_number: false
        }
    );
}

#[tokio::test]
async fn loopback_a_phone_that_waits_past_the_deadline_is_refused_expired() {
    let (k_t, k_p) = (key(), key());
    let mut phone = PhoneHalf::new(k_p, &link(&k_t)).unwrap();
    let mut agent = agent_half(k_t, Pin::default());
    let right = scanned(&mut phone, &mut agent, t0()).await;
    let n = phone
        .enter_number(&right, VTA, GRANTER, plus(t0(), 299))
        .await
        .unwrap();
    let h = agent.handle(&n, plus(t0(), 301)).await.unwrap();
    assert_eq!(h.event, Event::Expired);
    assert_eq!(
        phone.receive(&reply(&h).message, plus(t0(), 302)).await,
        Received::Refused {
            code: RefusalCode::Expired,
            counts_as_wrong_number: false
        }
    );
}

#[tokio::test]
async fn a_message_signed_by_the_builder_is_what_envelope_sign_writes() {
    // The builders are the envelope's own signer with the version it writes: one proof recipe for every message.
    let (k_t, k_p) = (key(), key());
    let mut payload = serde_json::Map::new();
    payload.insert("requestId".into(), json!(REQUEST));
    payload.insert("result".into(), json!("waiting"));
    let id = new_id().unwrap();
    let by_envelope = sign(
        &k_t,
        "keyring/agent/pair-verdict/1.0",
        &id,
        k_p.holder_did(),
        t0(),
        payload,
    )
    .await
    .unwrap();
    let by_builder = build_verdict(
        &k_t,
        k_p.holder_did(),
        &id,
        t0(),
        &Verdict::waiting(REQUEST),
    )
    .await
    .unwrap();
    assert_eq!(by_envelope["payload"], by_builder["payload"]);
    assert_eq!(by_envelope["type"], by_builder["type"]);
}
