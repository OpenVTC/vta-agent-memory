//! After the owner's grant: registering as an AI agent, reading the grant back from the VTA, proving every memory it
//! names, and the configuration written for `K_a`. Driven through the SDK's `test-loopback` transport, so the payloads
//! checked are the ones that ship (the SDK holds each to its published schema before the loopback answers).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use vta_sdk::client::VtaClient;
use vta_sdk::client::loopback::LoopbackSink;
use vta_sdk::error::VtaError;

use vta_agent_memory::config::Config;
use vta_agent_memory::connect::agent_enrol::{
    AGENT_ROLE, Granted, Registered, agent_config, check_granter, created_by, granted,
    granted_from, granter_matches, probe, register_as_ai_agent,
};
use vta_agent_memory::connect::keys::PendingPairing;

const VTA: &str = "did:webvh:QmVta:vta.example.org";
const K_A: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

/// A VTA that answers whoami, device/register and memory/list, and records what it was sent.
#[derive(Default)]
struct FakeVta {
    seen: Mutex<Vec<(String, Value)>>,
    role: Mutex<String>,
    scopes: Mutex<Vec<String>>,
    /// What device/register answers: `None` registers, `Some(e)` refuses with it.
    register_refusal: Mutex<Option<fn() -> VtaError>>,
    /// Memories this agent cannot read.
    unreadable: Mutex<Vec<String>>,
    /// What acl/show answers for `createdBy`; `None` leaves the member out.
    created_by: Mutex<Option<String>>,
}

impl FakeVta {
    fn with(role: &str, scopes: &[&str]) -> Arc<Self> {
        let vta = Self::default();
        *vta.role.lock().unwrap() = role.into();
        *vta.scopes.lock().unwrap() = scopes.iter().map(|s| s.to_string()).collect();
        Arc::new(vta)
    }
    fn sent(&self) -> Vec<(String, Value)> {
        self.seen.lock().unwrap().clone()
    }
}

impl LoopbackSink for FakeVta {
    fn dispatch(&self, type_uri: &str, payload: &Value) -> Result<Value, VtaError> {
        self.seen
            .lock()
            .unwrap()
            .push((type_uri.into(), payload.clone()));
        if type_uri.ends_with("/auth/whoami/0.1") {
            return Ok(json!({
                "session": { "id": "s1", "subject": K_A, "issuedAt": "2026-11-20T10:00:00Z",
                             "expiresAt": "2026-11-20T11:00:00Z", "amr": ["did"] },
                "roles": [self.role.lock().unwrap().clone()],
                "scopes": self.scopes.lock().unwrap().clone(),
                "capabilities": ["memory-read", "memory-write"],
            }));
        }
        if type_uri.ends_with("/acl/show/0.3") {
            let mut entry = json!({
                "subject": payload["subject"].clone(), "role": "application",
                "act": { "scope": "contexts", "contexts": ["memories"] },
                "capabilities": { "scope": "ceiling" }, "keys": { "scope": "none" },
            });
            if let Some(by) = self.created_by.lock().unwrap().clone() {
                entry["createdBy"] = json!(by);
            }
            return Ok(json!({ "entry": entry }));
        }
        if type_uri.contains("/device/register/") {
            if let Some(refuse) = *self.register_refusal.lock().unwrap() {
                return Err(refuse());
            }
            return Ok(
                json!({ "deviceId": "dev-1", "consumerKind": payload["consumerKind"].clone() }),
            );
        }
        if type_uri.ends_with("/vta/memory/list/0.3") {
            let context = payload["contextId"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            if self.unreadable.lock().unwrap().contains(&context) {
                return Err(VtaError::Rejected {
                    code: "vta/memory/list:contextForbidden".into(),
                    message: format!("not authorized for {context}"),
                    details: None,
                });
            }
            return Ok(json!({ "items": [], "highWatermark": 0 }));
        }
        Err(VtaError::Validation(format!("unexpected task {type_uri}")))
    }
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

fn client(vta: &Arc<FakeVta>) -> VtaClient {
    VtaClient::loopback(vta.clone())
}

// --- device/register ----------------------------------------------------------------------------------------------

#[test]
fn it_registers_as_an_ai_agent_with_the_wire_spelling() {
    let vta = FakeVta::with(AGENT_ROLE, &["ctx:notes"]);
    let got = block_on(register_as_ai_agent(&client(&vta), "Notes helper")).unwrap();
    assert_eq!(got, Registered::New);
    let sent = vta.sent();
    let (uri, payload) = sent
        .iter()
        .find(|(u, _)| u.contains("/device/register/"))
        .unwrap();
    assert!(uri.ends_with("/device/register/0.2"), "{uri}");
    assert_eq!(
        payload["consumerKind"],
        json!({ "kind": "service", "serviceKind": "aiAgent" })
    );
    assert_eq!(payload["displayName"], "Notes helper");
}

#[test]
fn an_agent_already_registered_keeps_its_binding_and_any_other_refusal_is_an_error() {
    let vta = FakeVta::with(AGENT_ROLE, &["ctx:notes"]);
    *vta.register_refusal.lock().unwrap() = Some(|| VtaError::Conflict("alreadyRegistered".into()));
    assert_eq!(
        block_on(register_as_ai_agent(&client(&vta), "n")).unwrap(),
        Registered::AlreadyRegistered
    );
    // Control: a refusal that is not "already registered" is not taken for one.
    *vta.register_refusal.lock().unwrap() = Some(|| VtaError::Rejected {
        code: "device/register:permissionDenied".into(),
        message: "not this entry's to register".into(),
        details: None,
    });
    let err = block_on(register_as_ai_agent(&client(&vta), "n"))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("registering this agent with the VTA failed"),
        "{err}"
    );
}

// --- the grant, read back from the VTA ----------------------------------------------------------------------------

#[test]
fn the_grant_is_read_from_whoami_sorted_and_without_duplicates() {
    let vta = FakeVta::with(
        AGENT_ROLE,
        &["ctx:work", "ctx:notes", "ctx:work", "other:x"],
    );
    let got = block_on(granted(&client(&vta))).unwrap();
    assert_eq!(
        got,
        Granted {
            subject: K_A.into(),
            role: AGENT_ROLE.into(),
            contexts: vec!["notes".into(), "work".into()],
        }
    );
}

#[test]
fn an_entry_that_is_not_an_application_or_reaches_no_memory_is_refused() {
    let answer = |role: &str, scopes: Value| json!({ "session": { "subject": K_A }, "roles": [role], "scopes": scopes, "capabilities": ["memory-read", "memory-write"] });
    for (what, a, words) in [
        (
            "admin",
            answer("admin", json!(["ctx:notes"])),
            "not `application`",
        ),
        (
            "no memory",
            answer(AGENT_ROLE, json!([])),
            "reaches no memory",
        ),
        (
            "two roles",
            json!({ "session": { "subject": K_A }, "roles": ["application", "admin"], "scopes": ["ctx:a"], "capabilities": [] }),
            "2 roles",
        ),
        (
            "no subject",
            json!({ "roles": ["application"], "scopes": ["ctx:a"], "capabilities": [] }),
            "no session subject",
        ),
    ] {
        let err = granted_from(&a).unwrap_err().to_string();
        assert!(err.contains(words), "{what}: {err}");
    }
    // Control: the same answer with the right role and a memory is taken.
    assert!(granted_from(&answer(AGENT_ROLE, json!(["ctx:notes"]))).is_ok());
}

#[test]
fn an_entry_with_an_additive_grant_or_a_capability_beyond_the_role_is_refused() {
    let with = |caps: Value| {
        let mut a = json!({ "session": { "subject": K_A }, "roles": [AGENT_ROLE], "scopes": ["ctx:notes"] });
        if !caps.is_null() {
            a["capabilities"] = caps;
        }
        a
    };
    for (what, caps, words) in [
        (
            "context-create",
            json!(["memory-read", "context-create"]),
            "context-create",
        ),
        (
            "persona-holder",
            json!(["persona-holder", "memory-write"]),
            "persona-holder",
        ),
        (
            "an admin-only capability",
            json!(["memory-read", "policy-admin"]),
            "policy-admin",
        ),
        ("a name not a string", json!(["memory-read", 7]), "7"),
        (
            "no capabilities member",
            Value::Null,
            "does not say what this agent's entry may do",
        ),
    ] {
        let err = granted_from(&with(caps)).unwrap_err().to_string();
        assert!(err.contains(words), "{what}: {err}");
        assert!(err.contains("nothing was written"), "{what}: {err}");
    }
    // Controls: the same answer without the extra grant is taken, both with a narrowing and with the role's whole
    // ceiling, which is what whoami reports for an entry that narrows nothing.
    assert!(granted_from(&with(json!(["memory-read", "memory-write"]))).is_ok());
    let ceiling = vta_sdk::acl::role_capability_ceiling(AGENT_ROLE).unwrap();
    assert!(granted_from(&with(json!(ceiling))).is_ok());
}

// --- the probe ------------------------------------------------------------------------------------------------------

#[test]
fn every_memory_the_grant_names_is_listed_naming_the_purpose() {
    let vta = FakeVta::with(AGENT_ROLE, &[]);
    let contexts = vec!["notes".to_string(), "work".to_string()];
    let found = block_on(probe(&client(&vta), &contexts, "personalisation")).unwrap();
    assert_eq!(found.keys().cloned().collect::<Vec<_>>(), contexts);
    let lists: Vec<Value> = vta
        .sent()
        .into_iter()
        .filter(|(u, _)| u.ends_with("/vta/memory/list/0.3"))
        .map(|(_, p)| p)
        .collect();
    assert_eq!(lists.len(), 2);
    for (p, c) in lists.iter().zip(&contexts) {
        assert_eq!(p["contextId"], c.as_str());
        assert_eq!(p["purpose"], "personalisation");
    }
}

#[test]
fn a_memory_the_agent_cannot_read_ends_the_probe_naming_it() {
    let vta = FakeVta::with(AGENT_ROLE, &[]);
    vta.unreadable.lock().unwrap().push("work".into());
    let contexts = vec!["notes".to_string(), "work".to_string(), "zeta".to_string()];
    let err = block_on(probe(&client(&vta), &contexts, "personalisation"))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("`work`") && err.contains("nothing was written"),
        "{err}"
    );
    // It stops there: `zeta` is never asked.
    assert!(!vta.sent().iter().any(|(_, p)| p["contextId"] == "zeta"));
}

// --- the configuration ----------------------------------------------------------------------------------------------

fn pending() -> PendingPairing {
    PendingPairing::new(
        "did:key:z6MkTemp",
        VTA,
        "AAAAAAAAAAAAAAAAAAAAAA",
        1_000,
        None,
        PathBuf::from("/tmp/sessions"),
    )
}

#[test]
fn the_configuration_is_for_the_paired_agent_and_keeps_what_the_previous_one_chose() {
    let g = Granted {
        subject: K_A.into(),
        role: AGENT_ROLE.into(),
        contexts: vec!["notes".into(), "work".into()],
    };
    let fresh = agent_config(&pending(), &g, None);
    assert_eq!(fresh.context_id, "notes");
    assert_eq!(
        fresh.bound_contexts,
        vec!["notes".to_string(), "work".to_string()]
    );
    assert_eq!(fresh.identity.vta_did, VTA);
    assert_eq!(
        fresh.identity.session_key,
        format!("connect:{VTA}@AAAAAAAAAAAAAAAAAAAAAA")
    );
    assert!(!fresh.identity.operator_login);

    let mut previous = fresh.clone();
    previous.recall_limit = 3;
    previous.purpose = Some("taskExecution".into());
    let kept = agent_config(&pending(), &g, Some(&previous));
    assert_eq!(
        (kept.recall_limit, kept.purpose.as_deref()),
        (3, Some("taskExecution"))
    );

    // Written and read back: the key material is never in it.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    kept.save(&path).unwrap();
    let raw = std::fs::read_to_string(&path).unwrap();
    assert!(!raw.contains("privateKey"), "{raw}");
    assert_eq!(
        Config::load(&path).unwrap().bound_contexts,
        kept.bound_contexts
    );
}

#[test]
fn control_a_config_from_init_or_setup_still_loads_without_bound_contexts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    let mut plain = agent_config(
        &pending(),
        &Granted {
            subject: K_A.into(),
            role: AGENT_ROLE.into(),
            contexts: vec!["notes".into()],
        },
        None,
    );
    plain.bound_contexts.clear();
    plain.save(&path).unwrap();
    assert!(
        !std::fs::read_to_string(&path)
            .unwrap()
            .contains("boundContexts")
    );
    assert!(Config::load(&path).unwrap().bound_contexts.is_empty());
}

// --- createdBy (Q6): the granter is read back from the VTA after the swap -----------------------------------------

#[test]
fn the_entrys_created_by_comes_back_and_a_missing_one_is_refused() {
    let vta = FakeVta::with("application", &["ctx:memories"]);
    *vta.created_by.lock().unwrap() = Some("did:web:phone.example#key-1".into());
    let c = client(&vta);
    let by = block_on(created_by(&c, K_A)).unwrap();
    assert_eq!(by, "did:web:phone.example#key-1");
    let sent = vta.sent();
    assert!(
        sent.iter()
            .any(|(t, p)| t.ends_with("/acl/show/0.3") && p["subject"] == K_A),
        "{sent:?}"
    );

    *vta.created_by.lock().unwrap() = None;
    let err = block_on(created_by(&c, K_A)).unwrap_err();
    assert!(
        err.to_string().contains("does not say who made it"),
        "{err}"
    );
}

#[test]
fn r5_the_granter_is_equal_after_stripping_a_fragment_and_nothing_else() {
    let g = "did:web:phone.example";
    assert!(granter_matches("did:web:phone.example#key-1", g));
    assert!(granter_matches(g, g));
    assert!(!granter_matches("did:web:phone.example:other", g));
    assert!(!granter_matches("did:web:PHONE.example", g));
    assert!(!granter_matches("did:key:z6MkA#z6MkA", "did:key:z6MkB"));
    assert!(
        check_granter("did:web:other.example", g)
            .unwrap_err()
            .to_string()
            .contains("another administrator")
    );
    assert!(check_granter(g, g).is_ok());
}
