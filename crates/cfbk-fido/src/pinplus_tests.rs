// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

/// Token2's published examples, then one representative per rule. Compiled in every
/// build, so the rule is held even where `pinplus` does not select it.
#[test]
fn refuses_every_pinplus_family() {
    for (weak, why) in [
        (&b"123456654321"[..], "Token2's example: a mirrored run"),
        (
            b"111123990000",
            "Token2's example: a digit four times in a row",
        ),
        (b"111111", "one repeated digit is a zero step"),
        (b"123456", "an ascending run"),
        (b"654321", "a descending run"),
        (
            b"1357",
            "a constant step of two, which strong-pin lets through",
        ),
        (b"1221", "an even-length palindrome"),
        (b"12321", "an odd-length palindrome"),
        (b"5", "one digit has no step to judge"),
        (b"", "nothing at all"),
        (b"abcdefghij", "one group, however long"),
        (b"ABCDEFGHIJKL", "one group, upper case"),
        (b"!@#$%^&*()", "one group, symbols"),
        (b"Abcdefgh1", "two groups but nine code points"),
        (b"Abcdefgh1\x07", "a control character"),
        (b"Abcdefgh1\x7f", "DEL is not printable"),
        (
            &[0xff, 0xfe, 0x41, 0x31, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66],
            "not UTF-8",
        ),
    ] {
        assert!(refuses(weak), "should be refused: {why}");
    }
}

/// The accepting half: a rule that refused everything would pass the table above.
#[test]
fn accepts_what_pinplus_allows() {
    for (ok, why) in [
        (&b"852544837942"[..], "Token2's numeric example"),
        (
            b"Correct-Horse7Summer2024!",
            "Token2's alphanumeric example",
        ),
        (b"481629", "the shared test PIN"),
        (b"135791", "the step is in code points, not modulo ten"),
        (b"111234", "three in a row is still allowed"),
        (
            b"121212",
            "a period with a changing step is not a PIN+ pattern",
        ),
        // Token2's page lists this as refused, but `IsNonMirrored` in the applet
        // checks the whole PIN only, and only its two halves mirror.
        (
            b"32112369233296",
            "mirrored halves, not a whole-PIN palindrome",
        ),
        (
            b"abcdefghi1",
            "a letter run is fine once a second group joins it",
        ),
        (b"abcdefghij ", "space counts as a symbol"),
        (
            "pässwörter".as_bytes(),
            "non-ASCII counts as a symbol group",
        ),
        (b"ABCDEFGHI!", "upper case and symbols are separate groups"),
    ] {
        assert!(!refuses(ok), "should be allowed: {why}");
    }
}

/// The mixed floor counts code points: ten two-byte letters plus a digit are eleven
/// code points but twenty-one bytes, and nine of them plus a digit are exactly ten.
#[test]
fn mixed_floor_counts_code_points() {
    assert!(!refuses("ääääääääää1".as_bytes()));
    assert!(refuses("äääääääa1".as_bytes()));
    assert!(!refuses("äääääääab1".as_bytes()));
}
