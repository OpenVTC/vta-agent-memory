//! Agent connect: the core that pairs this agent with its owner's wallet, carries the owner's chat, and keeps a
//! stranger's text away from the model. A library with no host in it — the Claude Code channel, a CLI and a
//! headless daemon are front-ends over it — so another wallet or agent host implements against this code.
//!
//! The design is the agent connect plan of the Keyring wallet (§3.12 "The session plugin", §3.18 "The host
//! contract"); the names here are working names, to be agreed with this repository's maintainers.
//!
//! What the core may not do is name a model vendor: it imports no Claude, Anthropic, OpenAI or other vendor
//! library or crate, and `tests/connect_core_is_vendor_neutral.rs` fails on one.

pub mod agent_enrol;
pub mod envelope;
pub mod holder;
pub mod host;
pub mod inbox;
pub mod introduction;
pub mod keys;
pub mod mediator;
pub mod mentions;
pub mod oob;
pub mod others;
pub mod owner;
pub mod pair;
pub mod pair_mailbox;
pub mod pair_protocol;
pub mod pairing;
pub mod persona;
pub mod prefetch;
pub mod profile;
pub mod room_breaker;
pub mod room_events;
pub mod room_offer;
pub mod room_outbox;
pub mod room_own;
pub mod room_poll;
pub mod room_read;
pub mod room_write;
pub mod seen;
pub mod settings;
pub mod vdc;
pub mod wake;
