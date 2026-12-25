// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use crate::RSA_PUB_EXP_BE;
use crate::fixtures::{N_HEX, P_HEX, Q_HEX, SeqRng, hex};

#[test]
fn an_accepted_prime_requires_a_fresh_random_search() {
    let prime = BigUint::from_bytes_be(&hex(P_HEX));
    let seed = (&prime - BigUint::from(2u8)).to_bytes_le();
    let mut sieve = IncrementalSieve::new();
    sieve.reseed(128, &seed);
    let mut rng = SeqRng(7);
    assert_eq!(
        RsaKeygen::try_candidate(&mut sieve, &mut rng, 128),
        Some(prime)
    );
    assert!(
        sieve.needs_seed(),
        "the next prime must start from fresh entropy"
    );
    assert!(sieve.candidate().iter().all(|&byte| byte == 0));
    let before = rng.0;
    assert!(RsaKeygen::try_candidate(&mut sieve, &mut rng, 128).is_none());
    assert_ne!(
        rng.0, before,
        "the next search reused the accepted prime's window"
    );
}

#[test]
fn the_prime_pool_rejects_the_distance_boundary_in_either_order() {
    let p = BigUint::from_bytes_be(&hex(P_HEX));
    // FIPS 186-5 A.1.3: a 2048-bit modulus requires |p-q| > 2^924.
    let boundary = BigUint::from(1u8) << 924;
    for delta in [BigUint::from(2u8), &boundary - BigUint::from(1u8), boundary] {
        let close = &p + &delta;
        for (first, second) in [(p.clone(), close.clone()), (close, p.clone())] {
            let mut generator = RsaKeygen::new(2048);
            assert!(matches!(generator.offer(first.clone()), RsaStep::More));
            assert!(
                matches!(generator.offer(second), RsaStep::More),
                "close primes completed a key"
            );
            assert_eq!(generator.p.as_ref(), Some(&first));
        }
    }
}

#[test]
fn the_prime_distance_gate_accepts_only_values_above_the_boundary() {
    for (half, exponent) in [(64, 412), (128, 924), (192, 1436), (256, 1948)] {
        let p = BigUint::from(3u8) << (half * 8 - 2);
        let boundary = BigUint::from(1u8) << exponent;
        for delta in [&boundary - BigUint::from(1u8), boundary.clone()] {
            assert!(!primes_separated(&p, &(&p + delta), half));
        }
        let above = &p + boundary + BigUint::from(1u8);
        assert!(primes_separated(&p, &above, half));
        assert!(primes_separated(&above, &p, half));
    }
}

#[test]
fn generated_moduli_do_not_factor_at_the_first_fermat_step() {
    for seed in [7, 42] {
        let key = generate_rsa(&mut SeqRng(seed), 2048).unwrap();
        let n = BigUint::from_bytes_be(&key.n_be());
        let a = n.sqrt() + BigUint::from(1u8);
        let difference = &a * &a - &n;
        let b = difference.sqrt();
        assert_ne!(
            &b * &b,
            difference,
            "the public modulus yielded both primes in one Fermat step"
        );
    }
}

#[test]
fn importing_an_existing_close_prime_key_remains_supported() {
    let p = BigUint::from_bytes_be(&hex(P_HEX));
    let q = num_bigint_dig::prime::next_prime(&p);
    let key = rsa_from_pqe(RSA_PUB_EXP_BE, &p.to_bytes_be(), &q.to_bytes_be()).unwrap();
    assert_eq!(BigUint::from_bytes_be(&key.n_be()), p * q);
}

#[test]
fn a_cancelled_candidate_never_reaches_the_prime_transport() {
    let mut prime = hex(P_HEX);
    prime.reverse();
    let seed = (BigUint::from_bytes_le(&prime) - BigUint::from(2u8)).to_bytes_le();
    for cancel_at in [1, 2, 4, 32] {
        let mut sieve = IncrementalSieve::new();
        sieve.reseed(prime.len(), &seed);
        let mut polls = 0;
        let mut output = [0xa5; 128];
        let result = RsaKeygen::try_candidate_le_with_cancel(
            &mut sieve,
            &mut SeqRng(7),
            prime.len(),
            &mut output,
            &mut || {
                polls += 1;
                polls >= cancel_at
            },
        );
        assert!(
            result.is_none(),
            "cancelled Lucas search exported a prime at poll {cancel_at}"
        );
        assert_eq!(
            output, [0xa5; 128],
            "cancelled search changed prime transport"
        );
    }
}

#[test]
fn uncancelled_candidate_retains_the_exact_prime() {
    let mut prime = hex(P_HEX);
    prime.reverse();
    let seed = (BigUint::from_bytes_le(&prime) - BigUint::from(2u8)).to_bytes_le();
    let mut sieve = IncrementalSieve::new();
    sieve.reseed(prime.len(), &seed);
    let mut output = [0; 128];
    assert_eq!(
        RsaKeygen::try_candidate_le_with_cancel(
            &mut sieve,
            &mut SeqRng(7),
            prime.len(),
            &mut output,
            &mut || false,
        ),
        Some(prime.len())
    );
    assert_eq!(output.as_slice(), prime);
}

#[test]
fn import_rejects_degenerate_primes() {
    // A zero-valued prime MPI must be rejected, not panic num-bigint's unsigned
    // subtraction inside from_p_q (a device-halt on import). The applet's
    // is_empty() guard misses a non-empty `00`, so rsa_from_pqe fails closed itself.
    let e = [0x01, 0x00, 0x01];
    assert!(rsa_from_pqe(&e, &[], &hex(Q_HEX)).is_none());
    assert!(rsa_from_pqe(&e, &hex(P_HEX), &[]).is_none());
    assert!(rsa_from_pqe(&e, &[0x00], &hex(Q_HEX)).is_none());
    assert!(rsa_from_pqe(&e, &hex(P_HEX), &[0x00]).is_none());
    assert!(rsa_from_pqe(&e, &[0x01], &hex(Q_HEX)).is_none()); // p = 1 rejected too
}

#[test]
fn rsa_pub_exp_be_is_65537() {
    // The PIV metadata path hardcodes RSA_PUB_EXP_BE; it must serialize the same
    // 65537 the keygen puts in every key it assembles.
    assert_eq!(
        RSA_PUB_EXP_BE,
        BigUint::from(RSA_E).to_bytes_be().as_slice()
    );
}

#[test]
fn a_sieve_survivor_congruent_to_one_modulo_e_is_not_a_keygen_prime() {
    let seed = hex("39c13a00000000000000000000000000000000000000000000000000000000c1");
    let mut sieve = IncrementalSieve::new();
    sieve.reseed(32, &seed);
    let mut control = IncrementalSieve::new();
    control.reseed(32, &seed);
    assert_eq!(control.step(), Some(true));
    assert_eq!(mod_small(control.candidate(), RSA_E), 1);
    let mut rng = SeqRng(7);
    assert!(RsaKeygen::try_candidate(&mut sieve, &mut rng, 32).is_none());
    assert_eq!(sieve.candidate(), control.candidate());
    assert_eq!(rng.0, 7);
}

#[test]
fn the_lucas_gate_rejects_a_composite_after_the_sieve_and_strong_mr() {
    let seed = hex("13abee7a14ae47e17a14ae47e17a146e722585eb51b81e85eb51b81e85eb51d8");
    let mut control = IncrementalSieve::new();
    control.reseed(32, &seed);
    assert_eq!(control.step(), Some(true));
    let n = BigUint::from_bytes_le(control.candidate());
    let p = BigUint::parse_bytes(b"221183538498610001251193494830649338109", 10).unwrap();
    assert_eq!(n, &p * (&p * BigUint::from(2u8) - BigUint::from(1u8)));
    assert_ne!(mod_small(control.candidate(), RSA_E), 1);
    assert!(passes_strong_mr_base2(control.candidate()));
    assert!(!crate::lucas::passes_lucas(&n, &mut || false));
    let mut sieve = IncrementalSieve::new();
    sieve.reseed(32, &seed);
    let mut rng = SeqRng(7);
    assert!(RsaKeygen::try_candidate(&mut sieve, &mut rng, 32).is_none());
    assert_eq!(sieve.candidate(), control.candidate());
    assert_eq!(rng.0, 7);
}

#[test]
fn keygen_pool_assembles_in_either_order() {
    // The dual-core search feeds primes through `offer` in whatever order the
    // cores find them — both orders must assemble the same modulus.
    let p = BigUint::from_bytes_be(&hex(P_HEX));
    let q = BigUint::from_bytes_be(&hex(Q_HEX));
    for (first, second) in [(p.clone(), q.clone()), (q, p)] {
        let mut kg = RsaKeygen::new(2048);
        assert!(kg.usable());
        assert_eq!(kg.half_bytes(), 128);
        assert!(matches!(kg.offer(first), RsaStep::More));
        match kg.offer(second) {
            RsaStep::Done(k) => assert_eq!(k.n_be(), hex(N_HEX)),
            _ => panic!("two distinct primes must complete the key"),
        }
    }
}

#[test]
fn keygen_pool_le_transport() {
    // The inter-core transport: primes as little-endian bytes, scrubbed on use.
    let (mut p_le, mut q_le) = (hex(P_HEX), hex(Q_HEX));
    p_le.reverse();
    q_le.reverse();
    let mut kg = RsaKeygen::new(2048);
    assert!(matches!(kg.offer_le(&mut p_le), RsaStep::More));
    assert!(
        p_le.iter().all(|&b| b == 0),
        "transport buffer not scrubbed"
    );
    match kg.offer_le(&mut q_le) {
        RsaStep::Done(k) => assert_eq!(k.n_be(), hex(N_HEX)),
        _ => panic!("two distinct primes must complete the key"),
    }
}

#[test]
fn try_candidate_le_finds_exact_half() {
    // Smallest supported half (32 bytes = RSA-512) so the host search is
    // quick; a find must fill the half exactly, odd and with the top bits set.
    let mut rng = SeqRng(42);
    let mut sieve = IncrementalSieve::new();
    let mut out = [0u8; 32];
    let mut tries = 0;
    let len = loop {
        tries += 1;
        assert!(tries < 200_000, "prime search did not converge");
        if let Some(n) = RsaKeygen::try_candidate_le(&mut sieve, &mut rng, 32, &mut out) {
            break n;
        }
    };
    assert_eq!(len, 32);
    assert_eq!(out[31] & 0xC0, 0xC0);
    assert_eq!(out[0] & 1, 1);
}

#[test]
fn keygen_bpsw_split_matches_library() {
    // try_candidate's accept = strong-MR + strong-Lucas. Any prime it
    // produces must satisfy the library's own one-call Baillie-PSW — the
    // split changed backends, not the test.
    use num_bigint_dig::prime::probably_prime;
    let mut rng = SeqRng(7);
    let mut sieve = IncrementalSieve::new();
    let (mut found, mut tries) = (0, 0);
    while found < 2 {
        tries += 1;
        assert!(tries < 200_000, "prime search did not converge");
        if let Some(p) = RsaKeygen::try_candidate(&mut sieve, &mut rng, 32) {
            assert!(
                probably_prime(&p, 0),
                "split BPSW accepted what the library rejects"
            );
            found += 1;
        }
    }
}

#[test]
fn keygen_pool_le_rejects_wrong_size_prime() {
    // Belt-and-suspenders: a wrong-length byte-transport find (a stale prime from
    // a prior different-size job) must be dropped and scrubbed, leaving the pool
    // intact — feeding it would corrupt the modulus.
    let mut kg = RsaKeygen::new(2048); // half = 128 bytes
    assert_eq!(kg.half_bytes(), 128);
    let mut under = hex(P_HEX);
    under.truncate(64); // 64 < 128: an under-size stale prime
    assert!(matches!(kg.offer_le(&mut under), RsaStep::More));
    assert!(
        under.iter().all(|&b| b == 0),
        "rejected buffer not scrubbed"
    );
    // …and an over-size stale prime — pins the guard at `!=`, not `<`.
    let mut over = hex(P_HEX);
    over.extend_from_slice(&hex(Q_HEX)[..64]); // 192 > 128
    assert!(matches!(kg.offer_le(&mut over), RsaStep::More));
    assert!(over.iter().all(|&b| b == 0), "rejected buffer not scrubbed");
    // Pool untouched: a correct-size pair still assembles the exact modulus. (Were
    // either wrong prime pooled, this first offer would already return Done.)
    let (mut p_le, mut q_le) = (hex(P_HEX), hex(Q_HEX));
    p_le.reverse();
    q_le.reverse();
    assert!(matches!(kg.offer_le(&mut p_le), RsaStep::More));
    match kg.offer_le(&mut q_le) {
        RsaStep::Done(k) => assert_eq!(k.n_be(), hex(N_HEX)),
        _ => panic!("correct-size primes must complete the key after a reject"),
    }
}

#[test]
fn keygen_pool_rejects_duplicate_prime() {
    let p = BigUint::from_bytes_be(&hex(P_HEX));
    let mut kg = RsaKeygen::new(2048);
    assert!(matches!(kg.offer(p.clone()), RsaStep::More));
    // The same prime again must not assemble a broken p == q key…
    assert!(matches!(kg.offer(p), RsaStep::More));
    // …and the held prime survives: a distinct second one completes the key.
    let q = BigUint::from_bytes_be(&hex(Q_HEX));
    assert!(matches!(kg.offer(q), RsaStep::Done(_)));
}

#[test]
fn generate_rsa_refuses_an_unusable_size() {
    // A half-width the fixed-width CRT core cannot take never reaches a prime search —
    // it returns `Failed`, which the applets answer `EXEC_ERROR` to.
    assert_eq!(
        generate_rsa(&mut SeqRng(1), 1000).err(),
        Some(RsaError::Failed)
    );
}

#[test]
fn invalid_half_widths_are_refused_before_entropy_is_requested() {
    for nbits in [0, MAX_RSA_BYTES * 8 + 512, 1000] {
        let mut rng = SeqRng(9);
        assert!(!RsaKeygen::new(nbits).usable());
        assert_eq!(generate_rsa(&mut rng, nbits).err(), Some(RsaError::Failed));
        assert_eq!(rng.0, 9);
    }
}

#[test]
fn abandoning_a_one_prime_search_does_not_complete_the_next_search() {
    let first = BigUint::from_bytes_be(&hex(P_HEX));
    let second = BigUint::from_bytes_be(&hex(Q_HEX));
    {
        let mut interrupted = RsaKeygen::new(2048);
        assert!(matches!(interrupted.offer(first.clone()), RsaStep::More));
        assert_eq!(interrupted.p.as_ref(), Some(&first));
    }
    let mut restarted = RsaKeygen::new(2048);
    assert!(matches!(restarted.offer(second), RsaStep::More));
    let RsaStep::Done(key) = restarted.offer(first) else {
        panic!("two new offers must complete the restarted search")
    };
    assert_eq!(key.n_be(), hex(N_HEX));
}

#[test]
fn a_failed_modexp_self_test_latch_disables_an_otherwise_supported_keygen() {
    let mut keygen = RsaKeygen::new(2048);
    assert!(keygen.usable());
    keygen.modexp_ok = false;
    assert!(!keygen.usable());
    assert_eq!(keygen.half_bytes(), 128);
}

#[test]
fn offered_primes_that_cannot_support_the_public_exponent_fail_assembly() {
    let mut generator = RsaKeygen::new(2048);
    assert!(generator.usable());
    let p = BigUint::from_bytes_be(&hex(P_HEX));
    assert!(matches!(generator.offer(p), RsaStep::More));
    assert!(matches!(
        generator.offer(BigUint::from(RSA_E + 1)),
        RsaStep::Failed
    ));
}
