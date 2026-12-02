//! The HCP Context Client: the protocol core by which this agent asks a person's VTA for access to their context,
//! reads it under that grant, and stops when the person revokes it. Behind the `hcp` feature, off by default
//! (agent-connect plan D43), so with the feature off nothing here is built.
//!
//! The design is track B of the Keyring wallet's agent-connect plan (B1-B7, steps 7.27 and 7.29), held to VTI's V0
//! HCP contract: VTI's A9 demo transcript is vendored under `tests/fixtures/hcp/vta-a9/` and every wire type here is
//! checked against it.
//!
//! **The layer rule.** This module is self-contained: it uses vta-sdk and the general-purpose crates this crate
//! already depends on, and nothing else of this crate — not `crate::connect`, `crate::config` or `crate::server`.
//! The socket, the CLI, the MCP tool and the host contract are adapters over it, outside it.
//! `tests/hcp_core_is_self_contained.rs` fails on an import that breaks the rule.
//!
//! - [`uris`]: the type URIs, as the transcript spells them.
//! - [`wire`]: the documents and payloads as serde types; no I/O.
//! - [`discovery`]: asking the VTA which `hcp/*` tasks it serves, and refusing locally one it does not list.
//! - [`document`]: building a document, signing it for `authentication`, and verifying a received one's proof.
//! - [`transport`]: the [`transport::HcpTransport`] trait the core is written against (a request returns its
//!   reply, matched on the thread by vta-sdk 0.98, VTI #2906), and an in-memory pair that mirrors that matching.
//! - [`correlate`]: what arrives and what an exchange fails with; routing what no request took (pushes to the
//!   handler, stale replies dropped). Matching a reply to its request is the SDK's, not this crate's.
//! - [`clock`]: the injected clock: now, and waiting.
//! - [`reply`]: the checks a reply passes before it is used (sender, thread, freshness, replay, proof, shape).
//! - [`agent`]: one HCP identity and its provider, over one transport.
//! - [`grant`]: asking for a grant and waiting through the hold.
//! - [`match_number`]: the four digits the person compares on the phone.
//! - [`wallet`]: the grants and tokens held, in memory only; views without tokens.
//! - [`query`]: querying the person's context under a grant, each copy's `useUntil` capped.
//! - [`own_grant`]: HCP V1's reads of the agent's own grant (hcp/grants/read-own) and its relinquishment
//!   (hcp/grants/relinquish), in the registry bundles' shapes until VTI serves them.
//! - [`notice`]: the revocation notice (checked, handled once, acknowledged every time; [`notice::NoticeLog`]) and
//!   the advisory consent notice.
//! - [`results`]: what a model sees of a query (directives applied in code, a last guard against any token), and
//!   token digests for logs.

pub mod agent;
pub mod clock;
pub mod correlate;
pub mod discovery;
pub mod document;
pub mod grant;
pub mod match_number;
pub mod notice;
pub mod own_grant;
pub mod query;
pub mod reply;
pub mod results;
pub mod transport;
pub mod uris;
pub mod wallet;
pub mod wire;
