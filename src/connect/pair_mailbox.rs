//! The agent's mailbox for D63's pairing (bam-5 R4, R11): the mediator account before the QR, and the loop that
//! carries one request's messages between the mediator and [`AgentHalf`].
//!
//! - **R4, the account first.** Before the link exists, `K_t` signs in on the link's mediator and sends one signed
//!   `messaging/account/update` naming both forwarded flags, then reads the account back (`messaging/account/get`)
//!   and goes on only if both are true. Anything else (sign-in failed, a flag refused, the answer unreadable) is
//!   [`CANNOT_SEND_LINE`]: fail closed, no QR. [`open_account`] is that rule over an [`AccountPort`];
//!   [`AtmAccount`] is the real port, on the messaging SDK's own `trust_tasks()` (it keeps the mediator's 0.1/0.2
//!   negotiation and the signing of the document, which `vta-sdk` 0.98 does not expose: its `SessionHub::attach` is
//!   crate-private and `set_client_acl_with_profile` takes the profile and hides its errors).
//! - **`K_t` before the VTA is known.** A first pairing learns the VTA from the phone, so `K_t` cannot be keyed
//!   `connect:<vta>` yet. [`TempKey`] holds it in memory only; once the phone has named the VTA and the number
//!   matched, [`TempKey::park_for`] writes it into the session store as the pending rotation, exactly where
//!   `IntegrationOnboarding::begin` would have put a minted one.
//! - **One socket per DID.** The account step and the mailbox each use `K_t`'s one socket in turn, never together,
//!   and the mailbox is shut down before `K_t` signs in at the VTA.
//! - [`serve`] is the loop: receive, [`AgentHalf::handle`], send the [`Reply`], hand the terminal its lines.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use chrono::{DateTime, Utc};
use serde_json::Value;
use vta_sdk::didcomm_session::DIDCommSession;
use vta_sdk::error::VtaError;
use vta_sdk::trust_task_sign::HolderKey;

use super::mediator::{CANNOT_SEND_LINE, MediatorPort, send_refusal};
use super::pair_protocol::agent::{AgentHalf, Event, Pin};
use super::pair_protocol::terminal::{self, Line};
use super::pair_protocol::{RESEND_AFTER, registry};

/// How long one receive waits before the loop looks at the clock again.
pub const POLL_SECS: u64 = 5;

/// After a `proceed`, the loop keeps answering for this long, so a phone whose verdict was lost and that asks again
/// (R2: after [`RESEND_AFTER`]) gets the stored one, before `K_t` is given up for the VTA.
pub const LINGER: Duration = Duration::from_secs(RESEND_AFTER.as_secs() + 3);

/// The two flags of R4, as the mediator reports them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountFlags {
    pub send_forwarded: bool,
    pub receive_forwarded: bool,
}

/// What R4 asks of a mediator account.
pub trait AccountPort {
    /// Sends the signed `messaging/account/update` for this key's own account: `sendForwarded` and
    /// `receiveForwarded` both true.
    fn update_forwarded(&self) -> impl Future<Output = anyhow::Result<()>>;
    /// `messaging/account/get` for this key's own account.
    fn read(&self) -> impl Future<Output = anyhow::Result<AccountFlags>>;
}

/// R4: update, read back, and continue only if both flags are true. `Err` is [`CANNOT_SEND_LINE`], with the cause
/// in the log.
pub async fn open_account(port: &impl AccountPort) -> anyhow::Result<()> {
    port.update_forwarded().await.map_err(|e| {
        tracing::warn!(error = %e, "the mediator account update failed");
        anyhow!(CANNOT_SEND_LINE)
    })?;
    let flags = port.read().await.map_err(|e| {
        tracing::warn!(error = %e, "the mediator account could not be read back");
        anyhow!(CANNOT_SEND_LINE)
    })?;
    if !(flags.send_forwarded && flags.receive_forwarded) {
        tracing::warn!(?flags, "the mediator account does not forward both ways");
        bail!(CANNOT_SEND_LINE);
    }
    Ok(())
}

/// The mediator's host for a link's `_m` (a registry id or a host).
pub fn mediator_host_for(mediator: &str) -> anyhow::Result<String> {
    registry::resolve(mediator).map_err(|e| anyhow!("the pairing mediator: {e:?}"))
}

/// The DID a mediator host answers to, from its published did:webvh log (`/.well-known/did.jsonl`): the `state.id` of
/// the log's last entry, if it is a `did:webvh:<scid>:<host>`. Mediators serve their `did.json` rewritten to
/// `did:web:<host>` for did:web resolvers, but hold their secrets under the did:webvh key ids, so a sign-in addressed
/// to the did:web form fails with "No local secret matches any JWE recipient" (the mediator finds no secret for the
/// `did:web:<host>#key-1` it was sent). `None` for a log that names no such DID.
pub fn webvh_did_from_log(host: &str, log: &str) -> Option<String> {
    let last = log.lines().rev().find(|l| !l.trim().is_empty())?;
    let entry: Value = serde_json::from_str(last).ok()?;
    let id = entry.pointer("/state/id")?.as_str()?;
    let rest = id.strip_prefix("did:webvh:")?;
    let (scid, on) = rest.split_once(':')?;
    // The host, with no path: this DID is the mediator's own, not a DID served below it.
    (!scid.is_empty() && on == host).then(|| id.to_string())
}

/// The mediator's DID for a link's `_m` (a registry id or a host): the host's did:webvh read from its
/// `/.well-known/did.jsonl` ([`webvh_did_from_log`]), else `did:web:<host>` (R10, R11) with a warning, for a mediator
/// that publishes no did:webvh log.
pub async fn mediator_did_for(mediator: &str) -> anyhow::Result<String> {
    let host = mediator_host_for(mediator)?;
    let url = format!("https://{host}/.well-known/did.jsonl");
    let fetched = async {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()?;
        let response = client.get(&url).send().await?.error_for_status()?;
        anyhow::Ok(response.text().await?)
    }
    .await;
    match fetched {
        Ok(log) => {
            if let Some(did) = webvh_did_from_log(&host, &log) {
                return Ok(did);
            }
            tracing::warn!(%host, "the mediator's did.jsonl names no did:webvh for it; using did:web");
        }
        Err(e) => {
            tracing::warn!(%host, error = %e, "the mediator's did.jsonl could not be read; using did:web")
        }
    }
    Ok(format!("did:web:{host}"))
}

/// `K_t`: the throwaway `did:key` of one pairing, in memory until the VTA is known. No `Debug` of the secret.
pub struct TempKey {
    did: String,
    private_key_multibase: String,
}

impl std::fmt::Debug for TempKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TempKey")
            .field("did", &self.did)
            .finish_non_exhaustive()
    }
}

impl TempKey {
    pub fn mint() -> anyhow::Result<Self> {
        let (did, private_key_multibase, _) =
            vta_sdk::did_key::generate_did_key().map_err(|e| anyhow!("minting K_t: {e}"))?;
        Ok(Self {
            did,
            private_key_multibase,
        })
    }

    pub fn did(&self) -> &str {
        &self.did
    }

    /// The signing key for the protocol's messages.
    pub fn holder(&self) -> anyhow::Result<HolderKey> {
        HolderKey::from_did_key(&self.did, self.private_key_multibase.clone())
            .map_err(|e| anyhow!("K_t as a signing key: {e}"))
    }

    /// Once the VTA is known: the key goes into the session store under `session_key` as a pending rotation bound
    /// to `vta_did`, which is what the first authentication at the VTA rotates off.
    pub fn park_for(
        &self,
        store: &vta_sdk::session::SessionStore,
        session_key: &str,
        vta_did: &str,
    ) -> anyhow::Result<()> {
        store
            .store_pending_rotation(session_key, &self.did, &self.private_key_multibase, vta_did)
            .map_err(|e| anyhow!("keeping K_t for the VTA sign-in: {e}"))
    }

    /// The mailbox session on `mediator_did`. The "VTA" the SDK wants here is the mediator: nothing is asked of it
    /// but the socket, and `send_one_way` and `receive_next` address whoever they are told to.
    pub async fn connect(&self, mediator_did: &str) -> anyhow::Result<DIDCommSession> {
        DIDCommSession::connect(
            &self.did,
            &self.private_key_multibase,
            mediator_did,
            mediator_did,
        )
        .await
        .map_err(|e| anyhow!("signing in on the mediator: {e}"))
    }

    /// The real account port, signed in as `K_t` on `mediator_did`.
    pub async fn account(&self, mediator_did: &str) -> anyhow::Result<AtmAccount> {
        AtmAccount::sign_in(&self.did, &self.private_key_multibase, mediator_did).await
    }
}

/// The mailbox, over the SDK's DIDComm session.
impl MediatorPort for MailboxSession {
    fn receive(&self, timeout_secs: u64) -> impl Future<Output = Result<Option<String>, VtaError>> {
        self.0.receive_next(timeout_secs)
    }
    fn send(
        &self,
        recipient: &str,
        msg_type: &str,
        body: Value,
    ) -> impl Future<Output = Result<(), VtaError>> {
        self.0.send_one_way(recipient, msg_type, body)
    }
}

/// A [`DIDCommSession`] as a [`MediatorPort`].
pub struct MailboxSession(pub DIDCommSession);

/// The real [`AccountPort`]: an ATM of its own with `K_t`'s profile on the mediator, used for the two account tasks
/// and then shut down ([`AtmAccount::shutdown`]) before the mailbox session takes the socket.
pub struct AtmAccount {
    atm: affinidi_tdk::messaging::ATM,
    profile: Arc<affinidi_tdk::messaging::profiles::ATMProfile>,
}

const ACCOUNT_STEP_SECS: u64 = 20;

impl AtmAccount {
    async fn sign_in(
        did: &str,
        private_key_multibase: &str,
        mediator_did: &str,
    ) -> anyhow::Result<Self> {
        use affinidi_tdk::common::TDKSharedState;
        use affinidi_tdk::messaging::ATM;
        use affinidi_tdk::messaging::config::ATMConfig;
        use affinidi_tdk::messaging::profiles::ATMProfile;
        use affinidi_tdk::secrets_resolver::SecretsResolver;

        let seed = vta_sdk::did_key::decode_private_key_multibase(private_key_multibase)
            .map_err(|e| anyhow!("{e}"))?;
        let secrets =
            vta_sdk::did_key::secrets_from_did_key(did, &seed).map_err(|e| anyhow!("{e}"))?;
        let resolver = vta_sdk::resolver::shared_did_resolver(None)
            .await
            .map_err(|e| anyhow!("DID resolver: {e}"))?;
        let tdk_config = affinidi_tdk::common::config::TDKConfig::builder()
            .with_did_resolver(resolver)
            .build()
            .map_err(|e| anyhow!("TDK config: {e}"))?;
        let tdk = Arc::new(TDKSharedState::new(tdk_config).await?);
        tdk.secrets_resolver().insert(secrets.signing).await;
        tdk.secrets_resolver().insert(secrets.key_agreement).await;
        let atm = ATM::new(ATMConfig::builder().build()?, tdk).await?;
        let profile =
            ATMProfile::new(&atm, None, did.to_string(), Some(mediator_did.to_string())).await?;
        let profile = atm.profile_add(&profile, false).await?;
        tokio::time::timeout(
            Duration::from_secs(ACCOUNT_STEP_SECS),
            atm.profile_enable_websocket(&profile),
        )
        .await
        .context("the mediator did not answer in time")??;
        Ok(Self { atm, profile })
    }

    /// Closes the socket. Always call it before `K_t` is used on the mediator again.
    pub async fn shutdown(self) {
        self.atm.graceful_shutdown().await;
    }
}

/// `acl.sendForwarded` / `acl.receiveForwarded` of an account as the mediator's view serialises it, in either
/// spelling. A flag that is not there is not true.
pub fn flags_of(account: &Value) -> AccountFlags {
    let flag = |camel: &str, snake: &str| {
        ["/acl/", "/"]
            .iter()
            .flat_map(|p| [format!("{p}{camel}"), format!("{p}{snake}")])
            .any(|ptr| account.pointer(&ptr).and_then(Value::as_bool) == Some(true))
    };
    AccountFlags {
        send_forwarded: flag("sendForwarded", "send_forwarded"),
        receive_forwarded: flag("receiveForwarded", "receive_forwarded"),
    }
}

impl AccountPort for AtmAccount {
    async fn update_forwarded(&self) -> anyhow::Result<()> {
        use affinidi_tdk::messaging::tasks::messaging::account::update::v0_2::MediatorAcl;
        // Only the two flags; every other member is left as the mediator has it.
        let acl: MediatorAcl = MediatorAcl::builder()
            .send_forwarded(Some(true))
            .receive_forwarded(Some(true))
            .try_into()
            .map_err(|e| anyhow!("the ACL: {e:?}"))?;
        tokio::time::timeout(
            Duration::from_secs(ACCOUNT_STEP_SECS),
            self.atm
                .trust_tasks()
                .account_update(&self.profile, None, None, Some(acl), None),
        )
        .await
        .context("the mediator did not answer the account update")??;
        Ok(())
    }

    async fn read(&self) -> anyhow::Result<AccountFlags> {
        let account = tokio::time::timeout(
            Duration::from_secs(ACCOUNT_STEP_SECS),
            self.atm.trust_tasks().account_get(&self.profile, None),
        )
        .await
        .context("the mediator did not answer the account read")??;
        Ok(flags_of(&serde_json::to_value(&account)?))
    }
}

/// How one request ended.
#[derive(Debug, Clone, PartialEq)]
pub enum Ended {
    /// The number matched and the pin agreed: the phone named this VTA and granter, and the agent waits for the
    /// grant until `grace_ends_at`.
    Proceed {
        vta_did: String,
        granter_did: String,
        grace_ends_at: DateTime<Utc>,
    },
    /// The request is over without a grant: the number was wrong or the pin did not agree.
    Refused(Event),
    /// The code's deadline passed with no pairing.
    TimedOut,
}

/// Runs one request's mailbox until it ends. `show` gets each terminal line (the caller sends a `secret` one to
/// the controlling terminal or the notice file, never to standard output). A reply that did not go is shown and not
/// retried (R11); the phone's resend asks again. After a `proceed` the loop goes on for `linger` ([`LINGER`]) so a
/// resent number still gets the stored verdict.
pub async fn serve<P: MediatorPort>(
    port: &P,
    mediator_did: &str,
    half: &mut AgentHalf,
    recorded: &Pin,
    now: impl Fn() -> DateTime<Utc>,
    show: &mut impl FnMut(&Line),
    linger: Duration,
) -> anyhow::Result<Ended> {
    let mut proceeded: Option<(Ended, DateTime<Utc>)> = None;
    loop {
        let t = now();
        if let Some((ended, since)) = &proceeded
            && t - *since >= chrono::TimeDelta::from_std(linger).unwrap_or_default()
        {
            return Ok(ended.clone());
        }
        if proceeded.is_none() && t > half.expires_at() {
            return Ok(Ended::TimedOut);
        }
        let Some(raw) = port
            .receive(POLL_SECS)
            .await
            .map_err(|e| anyhow!("the mediator session failed: {e}"))?
        else {
            continue;
        };
        let Ok(message) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        if let Some(refusal) = send_refusal(&message, mediator_did) {
            show(&Line {
                text: refusal.line().to_string(),
                secret: false,
            });
            continue;
        }
        let Some(doc) = message.get("body") else {
            continue;
        };
        let handled = half.handle(doc, now()).await?;
        for line in terminal::lines(&handled.event, recorded) {
            show(&line);
        }
        if let Some(reply) = &handled.reply {
            let kind = reply
                .message
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if let Err(e) = port.send(&reply.to, kind, reply.message.clone()).await {
                tracing::warn!(error = %e, "a pairing reply did not go");
                show(&Line {
                    text:
                        "A reply to your phone did not go; it will be sent again if the phone asks."
                            .into(),
                    secret: false,
                });
            }
        }
        match handled.event {
            Event::Proceed {
                vta_did,
                granter_did,
                grace_ends_at,
            } if proceeded.is_none() => {
                proceeded = Some((
                    Ended::Proceed {
                        vta_did,
                        granter_did,
                        grace_ends_at,
                    },
                    now(),
                ));
            }
            event @ (Event::NumberMismatch | Event::PinMismatch { .. }) => {
                return Ok(Ended::Refused(event));
            }
            _ => {}
        }
    }
}
