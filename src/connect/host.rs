//! The host contract (agent connect plan §3.18): what a front-end must do for the core, and nothing about which
//! model or product the host is.
//!
//! The core owns the parts that decide trust — the sender gate (only the owner's chat DID and the owner's persona
//! are acted on), the inbox and the reply — and a front-end exposes them. What only a host can do is in
//! [`HostContract`]: hand an accepted event to its model, and, where the host can, deny tools while a stranger's
//! text is being handled. A host that cannot deny tools leaves "Answers other people" off (the plan's D23).

use std::fmt;

/// Who an inbound event is from, as the core's sender gate decided it. Nothing else reaches a host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SenderRole {
    /// The owner: their chat DID, or a room record authored by their persona.
    Owner,
    /// Someone the owner let the agent answer ("Answers other people" on): fenced, and answered from its text alone.
    Other,
}

impl SenderRole {
    /// The value a front-end puts in an event's metadata (`sender_role`).
    pub fn as_str(self) -> &'static str {
        match self {
            SenderRole::Owner => "owner",
            SenderRole::Other => "other",
        }
    }
}

/// An event the sender gate accepted, as the core hands it to a host: already fenced, sized and attributed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundEvent {
    /// The text for the model, fenced by the core where it is data rather than the owner's own words.
    pub text: String,
    /// Who it is from.
    pub sender_role: SenderRole,
    /// The authenticated sender: the owner's chat DID, or a record's author.
    pub from_did: String,
    /// The room it came from, for a room record; absent for the owner's chat.
    pub room: Option<String>,
    /// What it is (`chat`, `mention`, ...): an identifier, never free text.
    pub kind: String,
}

/// Whether the turn a host is running may use tools beyond the core's `reply` (plan §3.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnTrust {
    /// The owner's turn: the host's own rules apply.
    Owner,
    /// A stranger's text is being handled: every tool but `reply` is denied, where the host can.
    Other,
}

/// What a host could not do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostError {
    /// This host has no way to do it (for example, it cannot deny tools).
    Unsupported(&'static str),
    /// It tried and failed: said, never retried in a way that could repeat an event.
    Failed(String),
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostError::Unsupported(what) => write!(f, "this host cannot {what}"),
            HostError::Failed(why) => write!(f, "the host failed: {why}"),
        }
    }
}

impl std::error::Error for HostError {}

/// What every front-end implements. The core calls it; nothing in it names a model, a vendor or a product.
pub trait HostContract {
    /// Hands an accepted event to the host's model. A host that drops events silently (a channel that was not
    /// registered) must still return `Ok` only when it handed the event on; the core keeps it in the inbox either way.
    fn deliver(&self, event: &InboundEvent) -> Result<(), HostError>;

    /// Whether this host can deny tools for a turn. Without it, "Answers other people" stays off.
    fn can_deny_tools(&self) -> bool {
        false
    }

    /// Marks the turn the host is running, so a host that can denies every tool but `reply` on a stranger's turn.
    fn set_turn_trust(&self, trust: TurnTrust) -> Result<(), HostError> {
        match trust {
            TurnTrust::Owner => Ok(()),
            TurnTrust::Other => Err(HostError::Unsupported("deny tools")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// A host that can do nothing but deliver: the least a front-end implements.
    struct Minimal(RefCell<Vec<InboundEvent>>);
    impl HostContract for Minimal {
        fn deliver(&self, event: &InboundEvent) -> Result<(), HostError> {
            self.0.borrow_mut().push(event.clone());
            Ok(())
        }
    }

    fn event(role: SenderRole) -> InboundEvent {
        InboundEvent {
            text: "hello".into(),
            sender_role: role,
            from_did: "did:key:z6MkOwner".into(),
            room: None,
            kind: "chat".into(),
        }
    }

    #[test]
    fn a_host_that_only_delivers_cannot_deny_tools_and_says_so_for_a_strangers_turn() {
        let host = Minimal(RefCell::new(vec![]));
        host.deliver(&event(SenderRole::Owner)).unwrap();
        assert_eq!(host.0.borrow().len(), 1);
        assert!(!host.can_deny_tools());
        // An owner's turn needs nothing from it; a stranger's turn is refused, so the core keeps the setting off.
        assert_eq!(host.set_turn_trust(TurnTrust::Owner), Ok(()));
        assert_eq!(
            host.set_turn_trust(TurnTrust::Other),
            Err(HostError::Unsupported("deny tools"))
        );
    }

    #[test]
    fn sender_roles_are_the_metadata_values_front_ends_send() {
        assert_eq!(SenderRole::Owner.as_str(), "owner");
        assert_eq!(SenderRole::Other.as_str(), "other");
    }
}
