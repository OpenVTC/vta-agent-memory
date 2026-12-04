//! The shared D63 vector `pairing.json` (Keyring's `connected-agents/vectors/pairing.json`, copied unchanged to
//! `tests/fixtures/agent-connect/pairing.json`), held to every case. It lives in the crate, not in `tests/`, because
//! the vector's `verdicts` name the number the agent drew, which only the module can set.
//!
//! The agent's cases go through [`AgentHalf`]; the verdict cases go through the phone's reading of a verdict. The
//! keys are the vector's test keys: each seed is SHA-256 of a public label, so anyone can sign with them.

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};
use vta_sdk::trust_task_sign::HolderKey;

use super::agent::{AgentHalf, Event, Ignore, Pin, State};
use super::wire::{
    Claim, Dropped, ReadVerdict, RefusalCode, VerdictResult, build_claim, new_id, parse_verdict,
};

fn vector() -> Value {
    serde_json::from_str(include_str!(
        "../../../tests/fixtures/agent-connect/pairing.json"
    ))
    .unwrap()
}

fn key(v: &Value, name: &str) -> HolderKey {
    let seed = Sha256::digest(
        format!("keyring agent-connect pairing vectors 1, test keys only: {name}").as_bytes(),
    );
    let private = multibase::encode(multibase::Base::Base58Btc, seed);
    let did = v["dids"][name].as_str().unwrap();
    let key = HolderKey::from_did_key(did, private).unwrap();
    assert_eq!(key.holder_did(), did, "the seed of {name} is the vector's");
    key
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap()
}

fn at(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text)
        .unwrap()
        .with_timezone(&Utc)
}

/// The agent's clock when a message arrives: the vector's `issuedAt`.
fn now(case: &Value) -> DateTime<Utc> {
    at(s(&case["document"], "issuedAt"))
}

/// An agent for the case's receiver, whose code expires 90 s after `now`, so that its grace ends 210 s after it (R3's
/// own example, which the vector's `graceEndsAt` follows).
fn agent(v: &Value, case: &Value, pin: Pin) -> AgentHalf {
    let r = &case["receiver"];
    AgentHalf::new(
        key(v, "agent"),
        s(r, "requestId"),
        s(&v["link"], "_m"),
        now(case) + TimeDelta::seconds(90),
        pin,
    )
    .unwrap()
}

/// The first claim, from `claimant`, so that a number has a claim to follow.
async fn first_claim(v: &Value, agent: &mut AgentHalf, claimant: &str, at: DateTime<Utc>) {
    let k_p = key(v, claimant);
    let claim = Claim {
        request_id: s(&v["link"], "_id").into(),
        claimant: k_p.holder_did().into(),
        reply_mediator: s(&v["valid"][0]["receiver"], "mediator").into(),
    };
    let doc = build_claim(&k_p, agent.did(), &new_id().unwrap(), at, &claim)
        .await
        .unwrap();
    let h = agent.handle(&doc, at).await.unwrap();
    assert!(matches!(h.event, Event::Scanned { .. }), "{:?}", h.event);
}

fn is_number(case: &Value) -> bool {
    s(&case["document"], "type").contains("pair-number")
}

fn is_verdict(case: &Value) -> bool {
    s(&case["document"], "type").contains("pair-verdict")
}

#[test]
fn the_vector_is_the_one_these_tests_were_written_for() {
    let v = vector();
    assert_eq!(v["version"], 1);
    assert_eq!(v["testKeysOnly"], true);
    assert_eq!(v["valid"].as_array().unwrap().len(), 11);
    assert_eq!(v["refuse"].as_array().unwrap().len(), 34);
    assert_eq!(v["verdicts"].as_array().unwrap().len(), 6);
}

#[tokio::test]
async fn every_valid_message_is_accepted() {
    let v = vector();
    for case in v["valid"].as_array().unwrap() {
        let name = s(case, "name");
        assert_eq!(s(case, "expect"), "accept");
        let doc = &case["document"];
        if is_verdict(case) {
            let r = &case["receiver"];
            let (_, read) = parse_verdict(doc, s(r, "agent"), s(r, "did"))
                .await
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(matches!(read, ReadVerdict::Known(_)), "{name}");
            continue;
        }
        let mut a = agent(&v, case, Pin::default());
        if is_number(case) {
            first_claim(&v, &mut a, "claimant", now(case)).await;
        }
        let h = a.handle(doc, now(case)).await.unwrap();
        if is_number(case) {
            // A right number is the drawn one; here it is another, so the message was read and compared.
            assert!(
                matches!(h.event, Event::NumberMismatch | Event::Proceed { .. }),
                "{name}: {:?}",
                h.event
            );
        } else {
            assert!(
                matches!(h.event, Event::Scanned { .. }),
                "{name}: {:?}",
                h.event
            );
        }
    }
}

#[tokio::test]
async fn every_refused_message_is_refused_for_its_recorded_reason() {
    let v = vector();
    for case in v["refuse"].as_array().unwrap() {
        let name = s(case, "name");
        let reason = s(case, "reason");
        let doc = &case["document"];
        if is_verdict(case) {
            let r = &case["receiver"];
            let got = parse_verdict(doc, s(r, "agent"), s(r, "did")).await;
            let ok = match (reason, &got) {
                ("schema", Err(Dropped::Schema(_) | Dropped::Version(_))) => true,
                ("proof" | "issuer", Err(Dropped::Proof(_))) => true,
                ("recipient", Err(Dropped::Recipient)) => true,
                ("unknownVerdict", Ok((_, ReadVerdict::Unknown(_)))) => true,
                // The request is the phone's to compare, after the envelope.
                ("request", Ok((_, ReadVerdict::Known(k)))) => k.request_id != s(&v["link"], "_id"),
                _ => false,
            };
            assert!(ok, "{name} ({reason}): {got:?}");
            continue;
        }
        let mut a = agent(&v, case, Pin::default());
        if is_number(case) {
            first_claim(&v, &mut a, "claimant", now(case)).await;
        }
        let h = a.handle(doc, now(case)).await.unwrap();
        assert!(
            h.reply.is_none(),
            "{name}: nothing is answered, got {:?}",
            h.event
        );
        let ok = match reason {
            "schema" | "claimant" => matches!(
                h.event,
                Event::Dropped(Dropped::Schema(_) | Dropped::Version(_))
            ),
            "proof" | "issuer" => matches!(h.event, Event::Dropped(Dropped::Proof(_))),
            "recipient" => matches!(h.event, Event::Dropped(Dropped::Recipient)),
            "request" => matches!(
                h.event,
                Event::Ignored(Ignore::WrongRequest | Ignore::Binding)
            ),
            "replyMediator" => matches!(h.event, Event::Ignored(Ignore::ReplyMediator)),
            other => panic!("{name}: a reason this test does not know: {other}"),
        };
        assert!(ok, "{name} ({reason}): {:?}", h.event);
        if is_number(case) {
            assert!(!a.settled(), "{name}: a refused message spends nothing");
        } else {
            assert!(matches!(a.state, State::Open), "{name}: no claim was taken");
        }
    }
}

#[tokio::test]
async fn the_agents_verdict_for_a_typed_number_is_the_recorded_one() {
    let v = vector();
    for case in v["verdicts"].as_array().unwrap() {
        let name = s(case, "name");
        let r = &case["receiver"];
        let pin = Pin {
            vta_did: r.get("pinnedVta").map(|x| x.as_str().unwrap().to_string()),
            granter_did: r
                .get("pinnedGranter")
                .map(|x| x.as_str().unwrap().to_string()),
        };
        let mut a = agent(&v, case, pin);
        first_claim(&v, &mut a, "claimant", now(case)).await;
        // The agent drew a random number at the claim; the vector says which one it drew.
        let State::Claimed { number, .. } = &mut a.state else {
            panic!("{name}: claimed");
        };
        *number = super::agent::Secret::new(s(r, "drew").to_string());

        let h = a.handle(&case["document"], now(case)).await.unwrap();
        let reply = h.reply.unwrap_or_else(|| panic!("{name}: an answer"));
        let (_, read) = parse_verdict(&reply.message, a.did(), s(r, "claimant"))
            .await
            .unwrap();
        let ReadVerdict::Known(got) = read else {
            panic!("{name}: a known verdict");
        };
        let want = &case["verdict"];
        let result = match s(want, "result") {
            "proceed" => VerdictResult::Proceed,
            "refused" => VerdictResult::Refused,
            other => panic!("{name}: {other}"),
        };
        assert_eq!(got.result, result, "{name}");
        let code = want.get("code").map(|c| match c.as_str().unwrap() {
            "numberMismatch" => RefusalCode::NumberMismatch,
            "pinMismatch" => RefusalCode::PinMismatch,
            other => panic!("{name}: {other}"),
        });
        assert_eq!(got.code, code, "{name}");
        // Whatever the verdict, the number is spent (finding 2).
        assert!(a.settled(), "{name}");
        if result == VerdictResult::Proceed {
            let grace = got.grace_ends_at.expect("proceed carries graceEndsAt");
            assert_eq!(grace, a.grace_ends_at(), "{name}");
            assert!(grace - now(case) <= TimeDelta::seconds(420), "{name}");
        }
    }
}

#[test]
fn the_typed_number_cases_are_the_entry_rule() {
    let v = vector();
    for c in v["numberEntry"]["cases"].as_array().unwrap() {
        let typed = s(c, "typed");
        assert_eq!(
            super::number::from_typed(typed).as_deref(),
            c["sent"].as_str(),
            "{typed}"
        );
    }
}

// The three cases the vector leaves to the agent's own tests, run with the vector's keys and messages.

#[tokio::test]
async fn a_second_claim_from_another_key_is_refused_claimed_and_the_first_claim_stands() {
    let v = vector();
    let case = &v["valid"][0];
    let mut a = agent(&v, case, Pin::default());
    let t = now(case);
    first_claim(&v, &mut a, "claimant", t).await;
    let other = key(&v, "otherClaimant");
    let claim = Claim {
        request_id: s(&v["link"], "_id").into(),
        claimant: other.holder_did().into(),
        reply_mediator: s(&case["receiver"], "mediator").into(),
    };
    let doc = build_claim(&other, a.did(), &new_id().unwrap(), t, &claim)
        .await
        .unwrap();
    let h = a.handle(&doc, t).await.unwrap();
    assert_eq!(h.event, Event::SecondClaimIgnored);
    let reply = h.reply.unwrap();
    assert_eq!(reply.to, other.holder_did());
    let (_, read) = parse_verdict(&reply.message, a.did(), other.holder_did())
        .await
        .unwrap();
    let ReadVerdict::Known(got) = read else {
        panic!("a known verdict");
    };
    assert_eq!(got.code, Some(RefusalCode::Claimed));
    assert!(
        matches!(a.state, State::Claimed { ref claimant, .. } if claimant == s(&v["dids"], "claimant"))
    );
}

#[tokio::test]
async fn the_vectors_number_sent_twice_gets_the_stored_verdict_again() {
    let v = vector();
    let case = &v["verdicts"][0];
    let mut a = agent(&v, case, Pin::default());
    let t = now(case);
    first_claim(&v, &mut a, "claimant", t).await;
    let State::Claimed { number, .. } = &mut a.state else {
        panic!("claimed");
    };
    *number = super::agent::Secret::new(s(&case["receiver"], "drew").to_string());
    let first = a.handle(&case["document"], t).await.unwrap();
    assert!(matches!(first.event, Event::Proceed { .. }));
    let again = a
        .handle(&case["document"], t + TimeDelta::seconds(5))
        .await
        .unwrap();
    assert_eq!(again.event, Event::VerdictResent);
    assert_eq!(
        again.reply, first.reply,
        "the same signed message, unchanged"
    );
}

#[tokio::test]
async fn expiry_is_decided_on_the_agents_clock_at_receipt() {
    let v = vector();
    let case = &v["verdicts"][0];
    let mut a = agent(&v, case, Pin::default());
    let t = now(case);
    first_claim(&v, &mut a, "claimant", t).await;
    let State::Claimed { number, .. } = &mut a.state else {
        panic!("claimed");
    };
    *number = super::agent::Secret::new(s(&case["receiver"], "drew").to_string());
    // The message's own issuedAt is not read; the agent's clock is. 91 s on, the code is past its 90 s.
    let late = a
        .handle(&case["document"], t + TimeDelta::seconds(91))
        .await
        .unwrap();
    assert_eq!(late.event, Event::Expired);
    let (_, read) = parse_verdict(
        &late.reply.unwrap().message,
        a.did(),
        s(&v["dids"], "claimant"),
    )
    .await
    .unwrap();
    let ReadVerdict::Known(got) = read else {
        panic!("a known verdict");
    };
    assert_eq!(got.code, Some(RefusalCode::Expired));
    // Past the grace as well, the request is forgotten.
    let gone = a
        .handle(&case["document"], t + TimeDelta::seconds(90 + 121))
        .await
        .unwrap();
    assert_eq!(gone.event, Event::Ignored(Ignore::Unknown));
    assert!(gone.reply.is_none());
}
