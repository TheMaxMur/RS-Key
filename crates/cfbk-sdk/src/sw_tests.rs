// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

#[test]
fn status_words_preserve_both_bytes_on_the_wire() {
    let status = Sw(0x6282);
    assert_eq!(status.sw1(), 0x62);
    assert_eq!(status.sw2(), 0x82);
    assert_eq!(status.to_bytes(), [0x62, 0x82]);
}

/// `63Cx` carries the remaining attempts in SW2's low nibble, so a count that does
/// not fit must saturate rather than overflow into SW1's neighbours: unclamped,
/// 0x10 reports "0 left" and 0x40 IS `63C0`, which every host reads as blocked —
/// the device would claim a PIN is dead while it still has 64 attempts.
#[test]
fn retries_saturate_at_the_nibble() {
    assert_eq!(Sw::retries(0), Sw::new(0x63, 0xC0));
    assert_eq!(Sw::retries(3), Sw::new(0x63, 0xC3));
    assert_eq!(Sw::retries(RETRIES_REPORTED_MAX), Sw::new(0x63, 0xCF));
    // Past the nibble every count reports the ceiling, never a lower one.
    for left in RETRIES_REPORTED_MAX + 1..=u8::MAX {
        assert_eq!(
            Sw::retries(left),
            Sw::new(0x63, 0xCF),
            "retries({left}) escaped the nibble"
        );
    }
}
