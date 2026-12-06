//! The pairing protocol of D63: sign-in style pairing with a number check (keyring-wallet's agent-connect plan,
//! `2026-12-01-bam-4.md` findings 2, 5 and 6, and `2026-12-02-bam-5.md`, rules R1 to R12). This is PR A of the plan's
//! split: the protocol alone, as a self-contained module. The command (`pair`), the pin on disk, the mediator
//! sign-in with its two forwarded flags (R4), `--notice-file` and the terminal lines are PR B; nothing here reads a
//! file, opens a socket or prints.
//!
//! - [`wire`]: the three signed messages `pair-claim`, `pair-number` and `pair-verdict`: schemas, strict parsing at
//!   `1.0` (R6), builders, and the checks on a message's envelope (proof, issuer, recipient, version).
//! - [`number`]: the six-digit number: the draw, how it is shown and typed (R8), the constant-time comparison.
//! - [`registry`]: the `_m` registry (`wm`) and the mediator forms (R10, R11).
//! - [`names`]: how a DID is named on both screens (bam-4 finding 8).
//! - [`agent`]: the agent's half, one request's state machine: one claim, one attempt, a stored verdict resent
//!   (R1, R2, R7, R12's `pinMismatch`).
//! - [`phone`]: a reference phone half for the loopback tests, to the phone's rules (R3, R6, R8, R9, R12). Keyring's
//!   phone is TypeScript and is the real one; this is the other party to the same vectors and rules.
//!
//! Time is always passed in (`now`), never read, so every wait below is testable and the agent's expiry is decided on
//! the agent's clock at receipt (R3).

pub mod agent;
pub mod names;
pub mod number;
pub mod phone;
pub mod pin;
pub mod registry;
pub mod terminal;
pub mod wire;

#[cfg(test)]
mod vectors;

use std::time::Duration;

/// How long a code lives from its QR (bam-4 finding 3): claim, number and message all fall inside it.
pub const CODE_LIFETIME: Duration = Duration::from_secs(300);

/// The agent keeps a request, and its verdict for resending, this long after the code's deadline (R2): the moment it
/// stops waiting for the grant, `graceEndsAt` (R3). It is the plugin's existing `GRANT_GRACE_SECS`.
pub const GRACE: Duration = Duration::from_secs(120);

/// The most times a stored message is resent for a request (R2); after that, nothing.
pub const MAX_RESENDS: u8 = 5;

/// R3, the phone's waits. Assumptions not measured on a phone.
///
/// The wait for the answer to a claim, and for the verdict after the number: after this, "Could not reach your
/// terminal. Run `pair` again." and the request ends on the phone.
pub const ANSWER_WAIT: Duration = Duration::from_secs(20);
/// The identical message is sent once more this long after it was first sent.
pub const RESEND_AFTER: Duration = Duration::from_secs(10);
/// The phone does not start Approve with less than this left of the grace countdown.
pub const MIN_APPROVE_LEFT: Duration = Duration::from_secs(10);
