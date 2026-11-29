//! The grant's signer must be the persona before it is checked: `vdc::check_grant` verifies a grant's proof only when
//! the proof's `verificationMethod` is the persona's own DID, so verifying never resolves another DID. Measured with
//! a real network resolver against two local listeners, one standing for the persona's host and one for any other,
//! counting the connections each receives.

use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use vta_agent_memory::connect::vdc::{VdcProblem, check_grant, signed_by};
use vta_sdk::trust_task_proof::TrustTaskVmResolver;

/// A listener on a free local port, counting the connections made to it; each is closed at once.
fn counting_listener() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            seen.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    (port, count)
}

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/agent-connect/vdc.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The vectors' grant, issued by `persona`, its proof naming `verification_method`.
fn grant_from(persona: &str, verification_method: &str) -> Value {
    let mut grant = vectors()["grant"].clone();
    grant["issuer"] = json!(persona);
    grant["proof"]["verificationMethod"] = json!(verification_method);
    grant
}

#[tokio::test]
async fn a_grant_whose_proof_names_another_host_is_refused_without_contacting_it() {
    // Local hosts may be resolved in this test process only, so both listeners are reachable. (An IP literal is
    // refused before any fetch, so they are named by `localhost`.)
    vta_sdk::http::set_allow_private_endpoints(true);
    let resolver =
        TrustTaskVmResolver::new(vta_sdk::resolver::shared_did_resolver(None).await.unwrap());
    assert!(resolver.resolves_over_the_network());
    let agent = vectors()["agentDid"].as_str().unwrap().to_string();
    let (persona_port, persona_hits) = counting_listener();
    let (other_port, other_hits) = counting_listener();
    let persona = format!("did:webvh:QmPersona:localhost%3A{persona_port}");
    let other = format!("did:webvh:QmOther:localhost%3A{other_port}#key-0");

    let foreign = grant_from(&persona, &other);
    assert!(!signed_by(&foreign, &persona));
    assert_eq!(
        check_grant(&foreign, &persona, &agent, &resolver).await,
        Err(VdcProblem::GrantProof)
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        other_hits.load(Ordering::SeqCst),
        0,
        "the other host was contacted"
    );
    assert_eq!(
        persona_hits.load(Ordering::SeqCst),
        0,
        "nothing was resolved at all"
    );

    // Control: a proof naming the persona's own DID is verified, so its host is asked (and the proof, made for
    // another issuer, still fails). This shows the listeners see a fetch when one is made.
    let own = grant_from(&persona, &format!("{persona}#key-0"));
    assert!(signed_by(&own, &persona));
    assert_eq!(
        check_grant(&own, &persona, &agent, &resolver).await,
        Err(VdcProblem::GrantProof)
    );
    for _ in 0..50 {
        if persona_hits.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        persona_hits.load(Ordering::SeqCst) > 0,
        "the persona's host was asked"
    );
    assert_eq!(other_hits.load(Ordering::SeqCst), 0);
}

#[test]
fn signed_by_reads_every_proof_and_compares_the_whole_did() {
    let persona = "did:webvh:QmPersona:vta.example.org";
    let with = |proof: Value| json!({ "proof": proof });
    assert!(signed_by(
        &with(json!({ "verificationMethod": format!("{persona}#key-0") })),
        persona
    ));
    assert!(signed_by(
        &with(json!({ "verificationMethod": persona })),
        persona
    ));
    // A DID that only begins like the persona's is another DID.
    assert!(!signed_by(
        &with(json!({ "verificationMethod": format!("{persona}:extra#key-0") })),
        persona
    ));
    // Every proof of a set must name the persona.
    assert!(!signed_by(
        &with(json!([
            { "verificationMethod": format!("{persona}#key-0") },
            { "verificationMethod": "did:webvh:QmOther:other.example#key-0" }
        ])),
        persona
    ));
    assert!(signed_by(
        &with(json!([{ "verificationMethod": format!("{persona}#key-0") }])),
        persona
    ));
    // No proof, an empty set, or no method: no.
    assert!(!signed_by(&json!({}), persona));
    assert!(!signed_by(&with(json!([])), persona));
    assert!(!signed_by(&with(json!({})), persona));
}

#[tokio::test]
async fn an_acceptance_whose_proof_names_another_host_is_refused_without_contacting_it() {
    use vta_agent_memory::connect::vdc::check_acceptance;
    vta_sdk::http::set_allow_private_endpoints(true);
    let resolver =
        TrustTaskVmResolver::new(vta_sdk::resolver::shared_did_resolver(None).await.unwrap());
    let v = vectors();
    let persona = v["ownerPersonaDid"].as_str().unwrap();
    let agent = v["agentDid"].as_str().unwrap();
    let (other_port, other_hits) = counting_listener();
    let mut foreign = v["acceptance"].clone();
    foreign["proof"]["verificationMethod"] =
        json!(format!("did:webvh:QmOther:localhost%3A{other_port}#key-0"));
    assert!(!signed_by(&foreign, agent));
    assert_eq!(
        check_acceptance(&foreign, &v["grant"], persona, agent, &resolver)
            .await
            .unwrap(),
        Err(VdcProblem::AcceptanceProof)
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        other_hits.load(Ordering::SeqCst),
        0,
        "the other host was contacted"
    );
    // Control: the vectors' acceptance, signed by the agent, checks with the same network resolver.
    assert_eq!(
        check_acceptance(&v["acceptance"], &v["grant"], persona, agent, &resolver)
            .await
            .unwrap(),
        Ok(())
    );
}
