//! A mediator sign-in over REST for the agent's own DID, without the websocket: what the wake check reads the queue
//! through ([`super::wake`]).
//!
//! The inbox prefetch that used to live here (read the queue before each connect, because the SDK's connect deleted
//! it) is gone: `serve`'s owner session connects with `ConnectOptions::keep_inbox`, so nothing is deleted at connect and
//! what was queued arrives through the live stream (docs/inbox-prefetch.md).

/// The name of an error: the head of its `Debug` form (its variant), never its text, which may quote content.
pub(crate) fn error_name(e: &(impl std::fmt::Debug + ?Sized)) -> String {
    format!("{e:?}")
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .take(48)
        .collect()
}

/// An ATM of its own on the agent's DID at `mediator_did`, signed in over REST and never given a websocket, so it does
/// not take the mediator's one-socket-per-DID slot. Errors are the name of the failure only.
pub(crate) async fn rest_atm(
    did: &str,
    private_key_multibase: &str,
    mediator_did: &str,
) -> Result<
    (
        affinidi_tdk::messaging::ATM,
        std::sync::Arc<affinidi_tdk::messaging::profiles::ATMProfile>,
    ),
    String,
> {
    use affinidi_tdk::common::TDKSharedState;
    use affinidi_tdk::messaging::ATM;
    use affinidi_tdk::messaging::config::ATMConfig;
    use affinidi_tdk::messaging::profiles::ATMProfile;
    use affinidi_tdk::secrets_resolver::SecretsResolver;

    let seed = vta_sdk::did_key::decode_private_key_multibase(private_key_multibase)
        .map_err(|e| error_name(&e))?;
    let secrets = vta_sdk::did_key::secrets_from_did_key(did, &seed).map_err(|e| error_name(&e))?;
    let resolver = vta_sdk::resolver::shared_did_resolver(None)
        .await
        .map_err(|e| error_name(&e))?;
    let tdk_config = affinidi_tdk::common::config::TDKConfig::builder()
        .with_did_resolver(resolver)
        .build()
        .map_err(|e| error_name(&e))?;
    let tdk = std::sync::Arc::new(
        TDKSharedState::new(tdk_config)
            .await
            .map_err(|e| error_name(&e))?,
    );
    tdk.secrets_resolver().insert(secrets.signing).await;
    tdk.secrets_resolver().insert(secrets.key_agreement).await;
    let atm = ATM::new(
        ATMConfig::builder().build().map_err(|e| error_name(&e))?,
        tdk,
    )
    .await
    .map_err(|e| error_name(&e))?;
    let profile = ATMProfile::new(&atm, None, did.to_string(), Some(mediator_did.to_string()))
        .await
        .map_err(|e| error_name(&e))?;
    // `false`: added to the ATM but not started as a live stream.
    let profile = atm
        .profile_add(&profile, false)
        .await
        .map_err(|e| error_name(&e))?;
    Ok((atm, profile))
}
