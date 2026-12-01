//! The HCP Context Client's adapters onto agent connect (v2 plan §6 P6): what L1 (`crate::hcp`, self-contained)
//! needs from this crate and from a real mediator. Behind the `hcp` feature.
//!
//! - [`link`]: the HCP connect link, written through [`super::pairing::encode_from`], and a port of Keyring's reader.
//! - [`identity`]: the HCP identity (its own `did:key`, session key `hcp:<vta_did>`) and its one owner's lock.
//! - [`tsp`]: L1's transport over `vta-sdk`'s `TspSession`, rebuilt on failure.
//! - [`events`]: the `hcp-events.jsonl` file other processes read, and L1's notice log over it.
//! - [`directives`]: the host's directive hook: the person's directives applied in code, never shown (P7).
//! - [`plugin`]: what the MCP tool `context_query` does, and its one-owner front-end for `serve` (P7).
//! - [`answers`]: "Answers on" as the room hook applies it (B8).

pub mod answers;
pub mod directives;
pub mod events;
pub mod identity;
pub mod link;
pub mod plugin;
pub mod tsp;
