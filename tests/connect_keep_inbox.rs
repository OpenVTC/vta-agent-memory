//! The agent's owner session keeps what was queued for it (`ConnectOptions::keep_inbox`), so the owner's introduction
//! and a chat sent while `serve` was down reach the owner through the live stream. Nothing in the plugin reads the queue
//! ahead of the connect any more. What the plugin owns here is that a message the stream delivers more than once (a
//! rebuild after a drop, a redelivery of one the mediator did not see deleted) takes effect once.

use std::path::Path;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use vta_agent_memory::connect::envelope::{sign, types};
use vta_agent_memory::connect::inbox;
use vta_agent_memory::connect::mediator::InboundSink;
use vta_agent_memory::connect::owner::{Granter, GranterSource, Owner, save_granter};
use vta_agent_memory::connect::seen::SeenIds;
use vta_sdk::trust_task_sign::HolderKey;

const CHAT_SEED_HEX: &str = "3c407caf34bc803b907ab4a50d79bcb79061d4647a85a6ee595863bbaca2a608";

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/agent-connect/introduction.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn at(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

/// The owner as a sink, at the vectors' clock (the wall clock would find their documents stale).
struct OwnerAt {
    owner: Owner,
    now: DateTime<Utc>,
}
impl InboundSink for OwnerAt {
    async fn accept(&mut self, raw: &str) {
        let _ = self.owner.handle(raw, self.now).await;
    }
}

#[tokio::test]
async fn queued_messages_reach_the_owner_once_even_when_the_stream_delivers_them_again() {
    let v = vectors();
    let r = &v["valid"][0]["receiver"];
    let now = at(r["now"].as_str().unwrap());
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    SeenIds::open(
        vta_agent_memory::connect::seen::path_beside(&config),
        DateTime::UNIX_EPOCH,
    )
    .unwrap();
    save_granter(
        &config,
        &Granter {
            did: v["dids"]["granter"].as_str().unwrap().into(),
            source: GranterSource::DeclaredByHand,
        },
    )
    .unwrap();
    let owner = Owner::open(
        &config,
        r["did"].as_str().unwrap(),
        r["vtaDid"].as_str().unwrap(),
        DateTime::UNIX_EPOCH,
    )
    .unwrap();
    let mut sink = OwnerAt { owner, now };

    let wrap =
        |doc: &Value| json!({ "id": doc["id"], "type": doc["type"], "body": doc }).to_string();
    let intro = wrap(&v["valid"][0]["document"]);
    let seed: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&CHAT_SEED_HEX[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let key = HolderKey::from_did_key(
        v["dids"]["chatDid"].as_str().unwrap(),
        multibase::encode(multibase::Base::Base58Btc, &seed),
    )
    .unwrap();
    let chat_doc = sign(
        &key,
        types::CHAT,
        "urn:uuid:00000000-0000-4000-8000-000000000777",
        v["dids"]["agentDid"].as_str().unwrap(),
        now - chrono::Duration::seconds(30),
        json!({ "profile": "keyring.chat/1", "eventId": "01JDQ7Z8XK3V0N5T2W9R4M6B1C", "type": "message",
                "content": { "format": "text/plain", "text": "queued while serve was down" } })
        .as_object()
        .unwrap()
        .clone(),
    )
    .await
    .unwrap();
    let chat = wrap(&chat_doc);

    // What was queued while `serve` was down, as the live stream delivers it on connect: the introduction, then a chat.
    sink.accept(&intro).await;
    sink.accept(&chat).await;
    let kept = |paths: &inbox::Paths| inbox::read_events(&paths.inbox).unwrap().len();
    let paths = inbox::Paths::beside(&config);
    assert_eq!(kept(&paths), 1, "the chat was kept after the introduction");
    assert!(
        sink.owner.introduced().is_some(),
        "and the introduction took"
    );

    // The same two again (a rebuild after a drop, a redelivery): the seen-id store refuses the copies.
    sink.accept(&intro).await;
    sink.accept(&chat).await;
    assert_eq!(kept(&paths), 1, "the same chat is not kept twice");
}
