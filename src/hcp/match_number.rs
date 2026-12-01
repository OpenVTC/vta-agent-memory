//! The match number: four digits the agent shows next to the QR, and Keyring shows on the consent screen, so the
//! person can tell the request on the phone is the one this agent made.
//!
//! Keyring's `matchNumber.ts` is the authority: the first four bytes of `SHA-256(threadId ‖ 0x00 ‖ vid)`, read
//! big-endian, mod 10000, written as four digits with leading zeros. The vectors are the TS client's
//! (`tests/fixtures/hcp/vectors/match-number.json`).

use sha2::{Digest, Sha256};

/// The match number for a grant request on `thread_id` by the agent `vid`: four decimal digits.
pub fn match_number(thread_id: &str, vid: &str) -> String {
    let mut h = Sha256::new();
    h.update(thread_id.as_bytes());
    h.update([0u8]);
    h.update(vid.as_bytes());
    let d = h.finalize();
    let n = u32::from_be_bytes([d[0], d[1], d[2], d[3]]) % 10_000;
    format!("{n:04}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_four_digits_and_depends_on_both_the_thread_and_the_vid() {
        let a = match_number(
            "urn:uuid:7c2a9e41-5b3d-4f6a-8e1c-0a9b8d7c6e51",
            "did:key:z6MkA",
        );
        assert_eq!(a.len(), 4);
        assert!(a.bytes().all(|b| b.is_ascii_digit()));
        // The separator keeps a shifted boundary from colliding: ("ab", "c") is not ("a", "bc").
        assert_ne!(match_number("ab", "c"), match_number("a", "bc"));
    }
}
