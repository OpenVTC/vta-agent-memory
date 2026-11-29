//! A lab tool for agent connect's step 7.12 run sheet (PR-11): the sends and calls a lab row needs from the paired
//! agent that no command of the plugin makes on its own yet. It is an example, so it is never installed with the
//! plugin.
//!
//! It signs in as the paired agent (`K_a`) from this machine's configuration, so **stop `serve` first** (close the
//! Claude Code session): a mediator keeps one socket per DID, and two would fight over it.
//!
//! ```sh
//! cargo run --example lab_agent -- reply --to <chatDid> --text "hello"     # A4: a reply Keyring verifies
//! cargo run --example lab_agent -- memory-list --context <id>              # A5: a memory outside the entry
//! cargo run --example lab_agent -- flood --to <chatDid> --count 51         # A7(c): past the queue's limit
//! ```

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use serde_json::{Map, json};
use vta_agent_memory::config::Config;
use vta_agent_memory::connect::envelope::{sign, types};
use vta_sdk::trust_task_sign::HolderKey;

#[derive(Parser)]
struct Lab {
    /// Path to the memory config (default: the plugin's own).
    #[arg(long, env = "VTA_AGENT_MEMORY_CONFIG")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Step,
}

#[derive(Subcommand)]
enum Step {
    /// Send one signed `keyring/chat/1.0` reply to Keyring's chat identity.
    Reply {
        #[arg(long)]
        to: String,
        #[arg(long)]
        text: String,
    },
    /// Ask for one page of a memory by id, naming the configured purpose; print the VTA's answer or refusal.
    MemoryList {
        #[arg(long)]
        context: String,
    },
    /// Send `count` signed chat messages, one after another, printing each send's outcome.
    Flood {
        #[arg(long)]
        to: String,
        #[arg(long, default_value_t = 51)]
        count: u32,
    },
}

/// A random v4 UUID, lower-case.
fn uuid_v4() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("randomness");
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

fn chat(text: &str) -> Map<String, serde_json::Value> {
    json!({ "profile": "keyring.chat/1", "eventId": uuid_v4(), "type": "message",
            "content": { "format": "text/plain", "text": text } })
    .as_object()
    .unwrap()
    .clone()
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let lab = Lab::parse();
    let config_path = match lab.config {
        Some(p) => p,
        None => Config::default_path()?,
    };
    let cfg = Config::load(&config_path)?;
    anyhow::ensure!(
        cfg.identity.session_key.starts_with("connect:"),
        "{} is not a paired agent's configuration (run `vta-agent-memory pair` first)",
        config_path.display()
    );
    let session = vta_sdk::session::SessionStore::new(
        &cfg.identity.service_name,
        cfg.identity.sessions_dir.clone(),
    )
    .loaded_session(&cfg.identity.session_key)
    .ok_or_else(|| {
        anyhow::anyhow!(
            "no session `{}` in the session store",
            cfg.identity.session_key
        )
    })?;
    let key = HolderKey::from_did_key(&session.client_did, &session.private_key_multibase)
        .map_err(|e| anyhow::anyhow!("the paired agent's key cannot sign: {e}"))?;
    let client = cfg.to_agent_connect().connect().await?;
    println!("signed in as {}", session.client_did);

    let outcome = async {
        match lab.command {
            Step::Reply { to, text } => {
                let id = format!("urn:uuid:{}", uuid_v4());
                let doc = sign(&key, types::CHAT, &id, &to, chrono::Utc::now(), chat(&text)).await?;
                client.send_message(&to, types::CHAT, doc).await?;
                println!("sent {id} to {to}");
            }
            Step::MemoryList { context } => {
                let mut query = Map::new();
                query.insert("limit".into(), json!(1));
                match client.memory_list_page_for(&context, query, Some(&cfg.purpose())).await {
                    Ok(page) => println!("answered: {page}"),
                    Err(e) => println!("refused: {e}"),
                }
            }
            Step::Flood { to, count } => {
                for n in 1..=count {
                    let id = format!("urn:uuid:{}", uuid_v4());
                    let doc = sign(&key, types::CHAT, &id, &to, chrono::Utc::now(), chat(&format!("message {n} of {count}"))).await?;
                    match client.send_message(&to, types::CHAT, doc).await {
                        Ok(()) => println!("{n}: sent {id}"),
                        Err(e) => println!("{n}: not sent: {e}"),
                    }
                }
                println!("the mediator's refusals, if any, arrive as problem reports on the agent's socket: run serve and read its log");
            }
        }
        anyhow::Ok(())
    }
    .await;
    // One socket per DID: always close it, error or not.
    client.shutdown().await;
    outcome
}
