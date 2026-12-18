// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

#[test]
fn stored_slots_keep_their_original_suites() {
    for (slot, alg) in [
        (0x2f, -54),
        (0x30, -55),
        (0x31, -56),
        (0x32, -57),
        (0x33, -58),
    ] {
        assert_eq!(lookup(slot).unwrap().alg, alg);
        assert!(crate::ec::supports_curve(slot));
    }
}

#[test]
fn the_longest_suite_fills_the_representative_and_signature_budgets() {
    let longest = SUITES.iter().map(|s| s.label.len()).max().unwrap();
    assert_eq!(
        MAX_REPRESENTATIVE,
        DOMAIN.len() + longest + 1 + rsk_crypto::sha512(b"").len()
    );
    assert_eq!(crate::ec::MAX_SIG_LEN, rsk_crypto::MLDSA87_SIG_LEN + 104);
}
