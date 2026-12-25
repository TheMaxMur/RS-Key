// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

#[cfg(feature = "pqc-self-attestation")]
#[test]
fn self_attestation_reserves_the_largest_signature_of_each_suite() {
    for suite in SUITES {
        let expected = match suite.alg {
            -54 => 2420 + 72,
            -55 => 3309 + 72,
            -56 => 3309 + 104,
            -57 => 4627 + 104,
            -58 => 2420 + 64,
            _ => panic!("missing composite attestation budget"),
        };
        assert_eq!(suite.signature_capacity(), expected);
    }
}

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
        DOMAIN.len() + longest + 1 + cfbk_crypto::sha512(b"").len()
    );
    assert_eq!(crate::ec::MAX_SIG_LEN, cfbk_crypto::MLDSA87_SIG_LEN + 104);
}
