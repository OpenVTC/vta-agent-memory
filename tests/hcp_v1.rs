//! HCP V1's agent-side tasks against the fake VTA (`tests/support/vta_a9.rs`): reading the agent's own grant
//! (hcp/grants/read-own 0.1) and giving it up (hcp/grants/relinquish 0.1). No VTI build serves either yet; the
//! fake answers them in the registry bundles' shapes, which `tests/hcp_v1_shapes.rs` holds both sides to.
//! Hermetic: in memory, on a manual clock.

#![cfg(feature = "hcp")]

#[path = "support/vta_a9.rs"]
mod vta_a9;

#[path = "support/hcp_v1.rs"]
mod hcp_v1;

use std::time::Duration;

use serde_json::{Value, json};
use vta_agent_memory::hcp::agent::{AgentConfig, AgentError};
use vta_agent_memory::hcp::correlate::ExchangeError;
use vta_agent_memory::hcp::grant::GrantOutcome;
use vta_agent_memory::hcp::own_grant::{ReadOwnOutcome, RelinquishOutcome};
use vta_agent_memory::hcp::query::{QueryInput, QueryOutcome};
use vta_agent_memory::hcp::uris;

use hcp_v1::{agent_on, granted, new_key, raw, setup, setup_with, token_of};
use vta_a9::{Inject, PURPOSE};

fn directive(effect: &str) -> Value {
    json!({
        "directiveId": "urn:uuid:5d1f6c1e-2b9b-4c39-9a51-3f3f0a1d2c11", "action": "share", "effect": effect,
        "text": "Never share my seat preference", "setBy": "context-subject", "createdAt": "2026-11-30T11:00:00Z"
    })
}

fn input() -> QueryInput {
    QueryInput {
        query: "seat".into(),
        purpose: PURPOSE.into(),
        ..QueryInput::default()
    }
}

// ---- hcp/grants/read-own -------------------------------------------------------------------------------------------

#[tokio::test]
async fn read_own_answers_the_grant_and_its_directives_and_the_held_record_follows() {
    let s = setup();
    let g = granted(&s).await;
    assert!(s.agent.grant(&g.grant_id).unwrap().directives.is_empty());
    s.vta.set_directives(vec![directive("deny")]);

    let outcome = s.agent.read_own_grant(&g.grant_id).await.unwrap();
    let ReadOwnOutcome::Grant { grant, directives } = outcome else {
        panic!("expected the grant, got {outcome:?}");
    };
    assert_eq!(grant.grant_id, g.grant_id);
    assert_eq!(grant.status, "active");
    assert_eq!(grant.access, g.grant.access);
    assert_eq!(grant.expires_at, g.grant.expires_at);
    assert_eq!(directives.len(), 1);
    assert_eq!(directives[0].effect, "deny");

    let held = s.agent.grant(&g.grant_id).unwrap();
    assert_eq!(held.directives, directives);
    assert_eq!(held.token_count, 1, "tokens are kept");

    // Sent as a fresh thread, carrying only the token, signed for authentication.
    let sent = s.vta.received().into_iter().last().unwrap();
    assert_eq!(sent.request.type_uri, uris::GRANTS_READ_OWN);
    assert_eq!(sent.request.thread_id, None);
    assert_eq!(
        sent.request.payload,
        json!({ "accessToken": token_of(&s, &g.grant_id) })
    );
    assert_eq!(sent.reply_type, uris::GRANTS_READ_OWN_RESPONSE);
}

#[tokio::test]
async fn read_own_of_a_revoked_grant_is_invalid_token_and_the_grant_is_forgotten() {
    let s = setup();
    let g = granted(&s).await;
    s.vta.revoke(&g.grant_id);
    let outcome = s.agent.read_own_grant(&g.grant_id).await.unwrap();
    assert!(
        matches!(&outcome, ReadOwnOutcome::Refused { code, grant_forgotten: true, .. } if code == "hcp:invalidToken"),
        "{outcome:?}"
    );
    assert!(s.agent.grant(&g.grant_id).is_none());
}

#[tokio::test]
async fn read_own_that_answers_an_ended_grant_forgets_it() {
    let s = setup();
    let g = granted(&s).await;
    s.vta.set_read_own_status("expired");
    let outcome = s.agent.read_own_grant(&g.grant_id).await.unwrap();
    assert_eq!(
        outcome,
        ReadOwnOutcome::Ended {
            grant_id: g.grant_id.clone(),
            status: "expired".into()
        }
    );
    assert!(s.agent.grant(&g.grant_id).is_none());
}

#[tokio::test]
async fn read_own_with_no_grant_or_an_expired_token_sends_nothing() {
    let s = setup();
    let none = s.agent.read_own_grant("urn:uuid:nope").await.unwrap();
    assert_eq!(
        none,
        ReadOwnOutcome::NoGrant {
            grant_id: "urn:uuid:nope".into()
        }
    );
    s.vta.set_token_seconds(60);
    let g = granted(&s).await;
    let before = s.vta.received().len();
    s.clock.advance(Duration::from_secs(61));
    let outcome = s.agent.read_own_grant(&g.grant_id).await.unwrap();
    assert_eq!(
        outcome,
        ReadOwnOutcome::TokenExpired {
            grant_id: g.grant_id.clone(),
            thread_id: g.thread_id.clone()
        }
    );
    let relinquish = s.agent.relinquish(&g.grant_id).await.unwrap();
    assert_eq!(
        relinquish,
        RelinquishOutcome::TokenExpired {
            grant_id: g.grant_id.clone(),
            thread_id: g.thread_id.clone()
        }
    );
    assert_eq!(s.vta.received().len(), before, "nothing was sent");
    assert!(s.agent.grant(&g.grant_id).is_some(), "the grant is kept");
}

#[tokio::test]
async fn another_vids_read_of_a_grant_is_permission_denied_and_an_unknown_token_invalid() {
    let s = setup();
    let g = granted(&s).await;
    let token = token_of(&s, &g.grant_id);
    let key = new_key();
    let other = agent_on(
        key.clone(),
        &s.vta,
        s.vta.connect(),
        &s.clock,
        AgentConfig::default(),
    );

    let (t, p) = raw(
        &s,
        &other,
        &key,
        uris::GRANTS_READ_OWN,
        json!({ "accessToken": token }),
    )
    .await;
    assert_eq!(
        (t.as_str(), p["code"].as_str()),
        (uris::TRUST_TASK_ERROR, Some("permissionDenied"))
    );
    let (t, p) = raw(
        &s,
        &other,
        &key,
        uris::GRANTS_READ_OWN,
        json!({ "accessToken": "hcp_at_unknown" }),
    )
    .await;
    assert_eq!(
        (t.as_str(), p["code"].as_str()),
        (uris::TRUST_TASK_ERROR, Some("hcp:invalidToken"))
    );
    let (t, p) = raw(
        &s,
        &other,
        &key,
        uris::GRANTS_RELINQUISH,
        json!({ "grantId": g.grant_id, "accessToken": token }),
    )
    .await;
    assert_eq!(
        (t.as_str(), p["code"].as_str()),
        (uris::TRUST_TASK_ERROR, Some("permissionDenied"))
    );
    assert!(
        s.vta.token_works(&token, s.agent.vid()),
        "the owner's grant is untouched"
    );
}

// ---- hcp/grants/relinquish -----------------------------------------------------------------------------------------

#[tokio::test]
async fn relinquish_ends_the_grant_at_the_vta_forgets_it_here_and_sends_no_notice() {
    let s = setup();
    s.vta
        .set_entries(&[("Prefers a window seat", "general_preferences")]);
    let g = granted(&s).await;
    let token = token_of(&s, &g.grant_id);
    assert!(matches!(
        s.agent.query(&g.grant_id, &input()).await.unwrap(),
        QueryOutcome::Entries(_)
    ));

    let outcome = s.agent.relinquish(&g.grant_id).await.unwrap();
    assert_eq!(
        outcome,
        RelinquishOutcome::Relinquished {
            grant_id: g.grant_id.clone()
        }
    );

    let sent = s.vta.received().into_iter().last().unwrap();
    assert_eq!(sent.request.type_uri, uris::GRANTS_RELINQUISH);
    assert_eq!(sent.request.thread_id, None);
    assert_eq!(
        sent.request.payload,
        json!({ "grantId": g.grant_id, "accessToken": token })
    );
    assert_eq!(sent.reply_type, uris::GRANTS_RELINQUISH_RESPONSE);

    // The VTA: the grant is over, its token dead, the client recorded as initiator, and no notice.
    let fake = s
        .vta
        .grants()
        .into_iter()
        .find(|x| x.grant_id == g.grant_id)
        .unwrap();
    assert!(fake.relinquished && fake.revoked);
    assert!(!s.vta.token_works(&token, s.agent.vid()));
    let audit = s.vta.audit();
    assert!(
        audit.iter().any(|e| e["type"] == "grant.revoked"
            && e["grantId"] == g.grant_id.as_str()
            && e["initiator"] == s.agent.vid()),
        "{audit:?}"
    );
    assert!(s.vta.notice(&g.grant_id).is_none());

    // The agent: nothing held, copies gone, the token guarded, and later answers granting it refused.
    assert!(s.agent.grant(&g.grant_id).is_none());
    assert!(s.agent.is_revoked(&g.grant_id));
    assert!(s.agent.contains_token(&format!("x{token}x")));
    assert_eq!(
        s.agent.query(&g.grant_id, &input()).await.unwrap(),
        QueryOutcome::NoGrant {
            grant_id: g.grant_id.clone()
        }
    );
    let again = s.agent.resubmit(&g.thread_id).await.unwrap();
    assert!(matches!(again, GrantOutcome::Refused { .. }), "{again:?}");
    assert!(s.agent.grant(&g.grant_id).is_none());
}

#[tokio::test]
async fn a_relinquishment_whose_answer_was_lost_is_sent_again_and_taken_as_already_ended() {
    let s = setup_with(AgentConfig {
        reply_timeout: Duration::from_millis(300),
        ..AgentConfig::default()
    });
    let g = granted(&s).await;
    s.vta.inject(&[&[Inject::Drop]]);
    let lost = s.agent.relinquish(&g.grant_id).await;
    assert!(
        matches!(lost, Err(AgentError::Exchange(ExchangeError::Timeout))),
        "{lost:?}"
    );
    assert!(
        s.agent.grant(&g.grant_id).is_some(),
        "kept, so it can be sent again"
    );
    assert!(s.vta.grants()[0].relinquished, "the VTA did end it");

    let again = s.agent.relinquish(&g.grant_id).await.unwrap();
    assert_eq!(
        again,
        RelinquishOutcome::AlreadyEnded {
            grant_id: g.grant_id.clone()
        }
    );
    assert!(s.agent.grant(&g.grant_id).is_none());
    let audit = s.vta.audit();
    assert_eq!(
        audit
            .iter()
            .filter(|e| e["type"] == "grant.revoked")
            .count(),
        1,
        "one grant.revoked event: {audit:?}"
    );
}

#[tokio::test]
async fn a_relinquishment_naming_another_grant_is_permission_denied_and_ends_nothing() {
    let s = setup();
    let g = granted(&s).await;
    let token = token_of(&s, &g.grant_id);
    // The agent only ever names the grant it presents (pinned above); a raw document shows the VTA's check.
    let (t, p) = raw(
        &s,
        &s.agent,
        &s.key,
        uris::GRANTS_RELINQUISH,
        json!({ "grantId": "urn:uuid:00000000-0000-4000-8000-00000000beef", "accessToken": token }),
    )
    .await;
    assert_eq!(
        (t.as_str(), p["code"].as_str()),
        (uris::TRUST_TASK_ERROR, Some("permissionDenied"))
    );
    assert!(s.vta.token_works(&token, s.agent.vid()));
    assert!(!s.vta.grants()[0].relinquished);
    assert!(s.vta.audit().is_empty());
}

#[tokio::test]
async fn a_task_the_vta_does_not_list_is_refused_locally_and_nothing_is_sent() {
    let s = setup();
    let g = granted(&s).await;
    // The list is asked for once, on the first HCP task, and kept: a VTA that narrows it later is not asked again.
    s.vta
        .serve_only(&[uris::GRANTS_REQUEST, uris::ENTRIES_QUERY]);
    assert!(matches!(
        s.agent.read_own_grant(&g.grant_id).await,
        Ok(ReadOwnOutcome::Grant { .. })
    ));
    assert_eq!(s.vta.discovery_requests().len(), 1);

    // A new agent meets the narrower list.
    let s2 = setup();
    s2.vta
        .serve_only(&[uris::GRANTS_REQUEST, uris::ENTRIES_QUERY]);
    let g2 = granted(&s2).await;
    let outcome = s2.agent.read_own_grant(&g2.grant_id).await;
    match outcome {
        Err(AgentError::NotServed { type_uri }) => assert_eq!(type_uri, uris::GRANTS_READ_OWN),
        other => panic!("expected NotServed, got {other:?}"),
    }
    let relinquished = s2.agent.relinquish(&g2.grant_id).await;
    assert!(
        matches!(relinquished, Err(AgentError::NotServed { .. })),
        "{relinquished:?}"
    );
    assert!(s2.agent.grant(&g2.grant_id).is_some(), "the grant is kept");
    let sent: Vec<_> = s2
        .vta
        .received()
        .iter()
        .map(|x| x.request.type_uri.clone())
        .collect();
    assert!(
        sent.iter().all(|t| t == uris::GRANTS_REQUEST),
        "nothing of the refused tasks went out: {sent:?}"
    );
    assert_eq!(
        s2.vta.discovery_requests().len(),
        1,
        "asked once, then remembered"
    );
}

#[tokio::test]
async fn discovery_asks_for_the_hcp_tasks_and_every_request_threads_its_reply_on_its_own_id() {
    let s = setup();
    let g = granted(&s).await;
    s.agent.read_own_grant(&g.grant_id).await.unwrap();
    let asked = s.vta.discovery_requests();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].type_uri, uris::TRUST_TASK_DISCOVERY);
    assert_eq!(asked[0].payload, json!({ "patterns": ["hcp/*"] }));
    for x in s.vta.received() {
        if x.request.thread_id.is_none() {
            assert_eq!(
                x.reply_thread_id.as_deref(),
                Some(x.request.id.as_str()),
                "{}",
                x.request.type_uri
            );
        }
    }
}

#[tokio::test]
async fn a_vta_that_denies_discovery_does_not_block_the_request() {
    let s = setup();
    s.vta.deny_discovery();
    let g = granted(&s).await;
    let outcome = s.agent.read_own_grant(&g.grant_id).await.unwrap();
    assert!(
        matches!(outcome, ReadOwnOutcome::Grant { .. }),
        "{outcome:?}"
    );
    assert!(
        s.vta.discovery_requests().len() >= 2,
        "not remembered, so asked again"
    );
}

#[tokio::test]
async fn an_unavailable_relinquish_is_retryable_not_a_refusal_and_keeps_the_grant() {
    let s = setup();
    let g = granted(&s).await;
    s.vta.set_relinquish_unavailable(true);
    let outcome = s.agent.relinquish(&g.grant_id).await.unwrap();
    assert!(
        matches!(&outcome, RelinquishOutcome::Unavailable { grant_id, .. } if *grant_id == g.grant_id),
        "{outcome:?}"
    );
    assert!(s.agent.grant(&g.grant_id).is_some());
    s.vta.set_relinquish_unavailable(false);
    let again = s.agent.relinquish(&g.grant_id).await.unwrap();
    assert!(
        matches!(again, RelinquishOutcome::Relinquished { .. }),
        "{again:?}"
    );
}
