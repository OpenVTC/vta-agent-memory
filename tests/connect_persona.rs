//! Where the owner persona's DID may be resolved (plan §11 Q7(b), option 1a): a `did:key` offline, a `did:webvh` only
//! at the pinned VTA's own host, and anything else refused in its own words.

use vta_agent_memory::connect::persona::{
    PersonaResolution, persona_resolution, resolver_for, webvh_host,
};

const VTA: &str = "did:webvh:QmVta:vta.example.org";

#[test]
fn a_persona_hosted_off_the_vtas_host_is_refused_and_one_on_it_is_resolved_there() {
    // Off the VTA's host: refused, naming both hosts.
    match persona_resolution("did:webvh:QmPersona:persona.example.org", VTA) {
        PersonaResolution::Refused(words) => {
            assert!(words.contains("persona.example.org"), "{words}");
            assert!(words.contains("vta.example.org"), "{words}");
            assert!(words.contains("did not accept"), "{words}");
        }
        other => panic!("{other:?}"),
    }
    // A host that only contains the VTA's name is another host.
    assert!(matches!(
        persona_resolution("did:webvh:QmPersona:vta.example.org.evil.test", VTA),
        PersonaResolution::Refused(_)
    ));
    // Control: the same persona on the VTA's own host, under a path, is resolved there.
    assert_eq!(
        persona_resolution("did:webvh:QmPersona:vta.example.org:people:alice", VTA),
        PersonaResolution::AtTheVtaHost("vta.example.org".into())
    );
    // Hosts compare case-blind, and a port is part of the host.
    assert_eq!(
        persona_resolution(
            "did:webvh:QmPersona:VTA.example.org%3A8443",
            "did:webvh:QmVta:vta.example.org%3A8443"
        ),
        PersonaResolution::AtTheVtaHost("vta.example.org:8443".into())
    );
    assert!(matches!(
        persona_resolution("did:webvh:QmPersona:vta.example.org%3A8443", VTA),
        PersonaResolution::Refused(_)
    ));
}

#[test]
fn a_did_key_persona_resolves_offline_and_other_methods_are_refused() {
    assert_eq!(
        persona_resolution(
            "did:key:z6MkmPWFdqsD1P8hwxfqenM967xtrcCvBh59yAybUV4qJqHC",
            VTA
        ),
        PersonaResolution::Offline
    );
    assert!(matches!(
        persona_resolution("did:web:vta.example.org", VTA),
        PersonaResolution::Refused(_)
    ));
    // A VTA with no webvh host has nothing to compare a webvh persona with.
    assert!(matches!(
        persona_resolution(
            "did:webvh:QmPersona:vta.example.org",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
        ),
        PersonaResolution::Refused(_)
    ));
    assert_eq!(
        webvh_host("did:webvh:Qm:host.test:a:b").as_deref(),
        Some("host.test")
    );
    assert_eq!(webvh_host("did:webvh::host.test"), None);
}

#[tokio::test]
async fn resolver_for_builds_no_network_resolver_for_a_refused_or_did_key_persona() {
    match resolver_for("did:webvh:QmPersona:persona.example.org", VTA).await {
        Err(words) => assert!(words.contains("persona.example.org"), "{words}"),
        Ok(_) => panic!("a persona off the VTA's host was given a resolver"),
    }
    match resolver_for(
        "did:key:z6MkmPWFdqsD1P8hwxfqenM967xtrcCvBh59yAybUV4qJqHC",
        VTA,
    )
    .await
    {
        Ok(offline) => assert!(!offline.resolves_over_the_network()),
        Err(words) => panic!("a did:key persona was refused: {words}"),
    }
}
