//! What `pair` says on the terminal (bam-4 findings 2, 5 and 8; bam-5 R1, R7, R12), as text. Nothing here prints: the
//! caller writes a [`Line`] to the right place, so the number never reaches standard output a host's tool captures
//! (finding 5 item 7).

use std::io::Write;

use super::agent::{Event, Pin};
use super::names::name_of;
use super::number::display;

/// The refusal when there is no terminal the person can see and no `--notice-file` (finding 5 item 7). `pair` says
/// it before it mints a key or shows a QR code.
pub const NO_TERMINAL_LINE: &str =
    "`pair` needs a terminal you can see; run it in a terminal window yourself.";

/// One line for the terminal. A `secret` line carries the number: it goes to the controlling terminal
/// (`/dev/tty`) or the notice file, never to standard output or a log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub text: String,
    pub secret: bool,
}

fn plain(text: impl Into<String>) -> Line {
    Line {
        text: text.into(),
        secret: false,
    }
}

/// What the machine offers `pair` for showing the number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Surface {
    /// Standard output is a terminal.
    pub stdout_is_terminal: bool,
    /// `/dev/tty` can be opened for writing: there is a controlling terminal.
    pub controlling_terminal: bool,
    /// `--notice-file` was given.
    pub notice_file: bool,
}

/// Whether `pair` may start: a terminal the person can see (both the standard output and a controlling terminal, so
/// a host's piped tool does not count), or else a notice file the owner reads on the host.
pub fn require_terminal(s: Surface) -> Result<(), &'static str> {
    if (s.stdout_is_terminal && s.controlling_terminal) || s.notice_file {
        Ok(())
    } else {
        Err(NO_TERMINAL_LINE)
    }
}

/// Writes `text` and a newline to the controlling terminal. `Err` when there is none.
pub fn write_to_tty(text: &str) -> std::io::Result<()> {
    let mut tty = std::fs::OpenOptions::new().write(true).open("/dev/tty")?;
    writeln!(tty, "{text}")
}

/// Whether a controlling terminal can be written to.
pub fn controlling_terminal() -> bool {
    std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/tty")
        .is_ok()
}

/// The lines for one outcome of the state machine. `recorded` is the pin held on this machine, named on a
/// `pinMismatch` (finding 7, R12: only the terminal names it, only after the number matched).
pub fn lines(event: &Event, recorded: &Pin) -> Vec<Line> {
    match event {
        Event::Scanned { number } => vec![
            plain("A phone scanned this code. If that wasn't you, press Ctrl-C."),
            Line {
                text: format!(
                    "Type this number on your phone: {}",
                    display(number.reveal())
                ),
                secret: true,
            },
        ],
        Event::SecondClaimIgnored => vec![plain("A second scan was ignored.")],
        Event::Expired => vec![plain("This code expired. Run `pair` again.")],
        Event::NumberMismatch => vec![plain(
            "That wasn't the number. Nothing was connected. Run `pair` again.",
        )],
        Event::PinMismatch {
            vta_did,
            granter_did,
        } => {
            let mut v = vec![plain(super::pin::PIN_MISMATCH_LINE)];
            v.push(plain(format!(
                "Your phone says the VTA is {} and the grant is made by {}.",
                name_of(vta_did),
                name_of(granter_did)
            )));
            let held =
                |d: &Option<String>| d.as_deref().map(name_of).unwrap_or_else(|| "any".into());
            v.push(plain(format!(
                "This machine holds VTA {} and granter {}.",
                held(&recorded.vta_did),
                held(&recorded.granter_did)
            )));
            v
        }
        Event::Proceed {
            vta_did,
            granter_did,
            ..
        } => vec![plain(format!(
            "Your phone says this agent's VTA is `{}` and the grant is made by `{}`. Approve it on your phone if \
             that is right.",
            name_of(vta_did),
            name_of(granter_did)
        ))],
        Event::Dropped(why) => vec![plain(format!(
            "A message was dropped ({why:?}); nothing was spent."
        ))],
        // A repeat, a resend, or an ignored message tells the owner nothing they can act on.
        Event::ClaimRepeated | Event::VerdictResent | Event::Ignored(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connect::pair_protocol::agent::Secret;

    #[test]
    fn a_terminal_you_can_see_or_a_notice_file_is_needed() {
        let s = |a, b, c| Surface {
            stdout_is_terminal: a,
            controlling_terminal: b,
            notice_file: c,
        };
        assert!(require_terminal(s(true, true, false)).is_ok());
        assert_eq!(
            require_terminal(s(false, true, false)),
            Err(NO_TERMINAL_LINE)
        );
        assert_eq!(
            require_terminal(s(true, false, false)),
            Err(NO_TERMINAL_LINE)
        );
        assert!(require_terminal(s(false, false, true)).is_ok());
    }

    #[test]
    fn only_the_number_line_is_secret_and_it_is_grouped() {
        let ls = lines(
            &Event::Scanned {
                number: Secret::new("004217".into()),
            },
            &Pin::default(),
        );
        assert_eq!(ls.len(), 2);
        assert!(!ls[0].secret && ls[0].text.contains("press Ctrl-C"));
        assert!(ls[1].secret && ls[1].text.ends_with("004 217"));
        for event in [
            Event::SecondClaimIgnored,
            Event::Expired,
            Event::NumberMismatch,
        ] {
            assert!(lines(&event, &Pin::default()).iter().all(|l| !l.secret));
        }
    }

    #[test]
    fn a_pin_mismatch_names_both_sides_only_here() {
        let ls = lines(
            &Event::PinMismatch {
                vta_did: "did:web:other.example".into(),
                granter_did: "did:web:g.example".into(),
            },
            &Pin {
                vta_did: Some("did:web:mine.example".into()),
                granter_did: None,
            },
        );
        let text: Vec<_> = ls.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(text[0], super::super::pin::PIN_MISMATCH_LINE);
        assert!(text[1].contains("other.example") && text[2].contains("mine.example"));
    }

    #[test]
    fn a_long_host_is_shown_shortened_on_the_terminal_and_whole_in_the_event() {
        let host = format!("{}.example.org", "v".repeat(45));
        let vta = format!("did:web:{host}");
        let event = Event::Proceed {
            vta_did: vta.clone(),
            granter_did: "did:web:g.example".into(),
            grace_ends_at: "2026-12-02T10:07:00Z".parse().unwrap(),
        };
        let text = lines(&event, &Pin::default())[0].text.clone();
        assert!(!text.contains(&host), "{text}");
        assert!(text.contains("vvvvvvvvvvvv…"), "{text}");
        assert!(text.contains(&crate::connect::pair_protocol::names::shorten_host(&host)));
        // The event keeps the whole DID.
        assert!(matches!(event, Event::Proceed { vta_did, .. } if vta_did == vta));
    }
}
