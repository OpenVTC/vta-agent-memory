//! The six-digit number (bam-4 finding 5, bam-5 R8): drawn uniformly from the operating system's random source,
//! shown as `004 217`, typed on the phone with spaces and hyphens allowed, sent as a six-character string with its
//! leading zeros, and compared in constant time.

/// How many digits a number has.
pub const DIGITS: usize = 6;
const SPACE: u32 = 1_000_000;

/// A number drawn uniformly from `000000` to `999999`, rejecting values that would bias it. A failing random source
/// is an error, never a number of zeros.
pub fn draw() -> anyhow::Result<String> {
    draw_from(|buf| {
        getrandom::fill(buf)
            .map_err(|e| anyhow::anyhow!("the system's random source failed, so no number: {e}"))
    })
}

/// [`draw`] with the source of random bytes given, for tests. Rejection sampling: of the `2^32` values of four
/// bytes, those at or above the largest multiple of 10^6 are drawn again.
pub(crate) fn draw_from(
    mut fill: impl FnMut(&mut [u8; 4]) -> anyhow::Result<()>,
) -> anyhow::Result<String> {
    let limit = u32::MAX - (u32::MAX % SPACE);
    for _ in 0..64 {
        let mut b = [0u8; 4];
        fill(&mut b)?;
        let v = u32::from_be_bytes(b);
        if v < limit {
            return Ok(format!("{:06}", v % SPACE));
        }
    }
    anyhow::bail!("the random source gave no usable number in 64 draws")
}

/// What the terminal prints: two groups of three, `004 217`.
pub fn display(number: &str) -> String {
    if number.len() == DIGITS && number.is_ascii() {
        format!("{} {}", &number[..3], &number[3..])
    } else {
        number.to_string()
    }
}

/// What the phone's entry makes of the typed or pasted text: spaces and hyphens are removed and nothing else is
/// accepted. `Some` only for exactly six digits; a non-number or one of another length is never sent (R8).
pub fn from_typed(typed: &str) -> Option<String> {
    let mut digits = String::with_capacity(DIGITS);
    for c in typed.chars() {
        match c {
            ' ' | '-' => {}
            '0'..='9' => digits.push(c),
            _ => return None,
        }
    }
    (digits.len() == DIGITS).then_some(digits)
}

/// Whether two byte strings are equal, taking the same time for every pair of the same length (a length difference
/// is not secret here: both numbers are six characters or the schema refused them).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_drawn_number_is_six_digits_and_leading_zeros_are_kept() {
        for _ in 0..200 {
            let n = draw().unwrap();
            assert_eq!(n.len(), 6);
            assert!(n.bytes().all(|b| b.is_ascii_digit()), "{n}");
        }
        assert_eq!(
            draw_from(|b| {
                *b = [0, 0, 0, 7];
                Ok(())
            })
            .unwrap(),
            "000007"
        );
        assert_eq!(
            draw_from(|b| {
                *b = 4217u32.to_be_bytes();
                Ok(())
            })
            .unwrap(),
            "004217"
        );
    }

    #[test]
    fn values_that_would_bias_the_draw_are_drawn_again() {
        let limit = u32::MAX - (u32::MAX % SPACE);
        let mut calls = 0;
        let n = draw_from(|b| {
            calls += 1;
            *b = if calls < 3 { u32::MAX } else { limit - 1 }.to_be_bytes();
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, 3);
        assert_eq!(n, format!("{:06}", (limit - 1) % SPACE));
        // A source that only ever gives unusable values fails, never gives a number.
        assert!(
            draw_from(|b| {
                *b = u32::MAX.to_be_bytes();
                Ok(())
            })
            .is_err()
        );
        assert!(draw_from(|_| anyhow::bail!("no source")).is_err());
    }

    #[test]
    fn the_terminal_groups_by_three_and_the_phone_takes_that_back() {
        assert_eq!(display("004217"), "004 217");
        assert_eq!(from_typed(&display("004217")).as_deref(), Some("004217"));
    }

    #[test]
    fn typed_spaces_and_hyphens_go_and_anything_else_is_not_a_number() {
        // bam-5 R8's test.
        assert_eq!(from_typed("004 217").as_deref(), Some("004217"));
        assert_eq!(from_typed("004-217").as_deref(), Some("004217"));
        assert_eq!(from_typed(" 0 0 4-2 1 7 ").as_deref(), Some("004217"));
        for bad in [
            "4217",
            "00421",
            "00421a",
            "0042177",
            "",
            "٠٠٤٢١٧",
            "004.217",
        ] {
            assert_eq!(from_typed(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn comparison_is_exact_and_length_checked() {
        assert!(ct_eq(b"004217", b"004217"));
        assert!(!ct_eq(b"004217", b"004218"));
        assert!(!ct_eq(b"004217", b"04217"));
        assert!(!ct_eq(b"", b"0"));
        assert!(ct_eq(b"", b""));
    }
}
