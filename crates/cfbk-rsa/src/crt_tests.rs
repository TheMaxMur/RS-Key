// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use crate::fixtures::{
    P_HEX, Q_HEX, SeqRng, crt_of, hex, modulus, test_key, test_key_640, test_key_1024,
};
use crate::vectors::SIGN_SHA256;

#[test]
fn crt_plaintext_refuses_short_output_and_degenerate_collision_without_panicking() {
    let key = test_key();
    let mut out = [0xa5; 640];
    assert_eq!(
        crt_plaintext(&key, &mut out[..639]),
        Err(RsaError::BadWidth)
    );
    assert_eq!(out, [0xa5; 640]);
    for value in [0, 1] {
        let mut ambiguous = [0; 320];
        ambiguous[63] = value;
        assert_eq!(parse_rsa_blob(&ambiguous), Ok((160, false)));
    }
}

#[test]
fn an_exact_crt_buffer_accepts_each_five_field_blob() {
    for key in [test_key_1024(), test_key()] {
        let length = key.size() / 2 * 5;
        let mut output = vec![0; length + 1];
        output[length] = 0xa5;
        assert_eq!(crt_plaintext(&key, &mut output[..length]), Ok(length));
        assert_eq!(output[length], 0xa5);
        let crt = crt_from_plain(&output[..length]).unwrap();
        assert_eq!(crt.modulus_len(), key.size());
    }
}

#[test]
fn the_layout_discriminator_accepts_the_smallest_modulus_with_an_inverse() {
    let mut record = [0; 320];
    record[63] = 2;
    record[127] = 3;
    record[319] = 1;
    assert_eq!(parse_rsa_blob(&record), Ok((64, true)));
}

// A 256-byte PKCS#1-shaped block guaranteed < n (leads 00 01), so the raw private
// op is well-defined and the fault check passes.
fn sample_block() -> [u8; 256] {
    let mut b = [0xffu8; 256];
    b[0] = 0x00;
    b[1] = 0x01;
    b[254] = 0x00;
    b[255] = 0x2a;
    b
}

#[test]
fn parse_rsa_blob_discriminates_layouts() {
    // These lengths are unambiguous (only one arm is in range), so content does
    // not matter: RSA-2048 half=128 (2-field 256, 5-field 640), RSA-4096 half=256.
    assert_eq!(parse_rsa_blob(&[0u8; 256]).unwrap(), (128, false));
    assert_eq!(parse_rsa_blob(&[0u8; 640]).unwrap(), (128, true));
    assert_eq!(parse_rsa_blob(&[0u8; 512]).unwrap(), (256, false));
    assert_eq!(parse_rsa_blob(&[0u8; 1280]).unwrap(), (256, true));
    // A non-standard even width (RSA-1600, half=100) reads as 2-field so it can
    // still DECIPHER on num-bigint; the CRT sign path rejects it separately.
    assert_eq!(parse_rsa_blob(&[0u8; 200]).unwrap(), (100, false));
    // Out of range fails closed — as `BadBlob`, which the applets answer
    // `MEMORY_FAILURE` to. The variant is the wire surface: pin it, not `is_err`.
    assert_eq!(parse_rsa_blob(&[0u8; 0]), Err(RsaError::BadBlob));
    assert_eq!(parse_rsa_blob(&[0u8; 5 * 257]), Err(RsaError::BadBlob)); // half > CRT_FIELD
}

#[test]
fn crt_plaintext_is_five_fields_and_reloads() {
    let key = test_key();
    let mut plain = [0u8; MAX_CRT_PLAIN];
    let n = crt_plaintext(&key, &mut plain).unwrap();
    assert_eq!(n, 5 * 128); // P‖Q‖dP‖dQ‖qInv, half = 128
    // First two fields are the primes, big-endian, right-aligned.
    assert_eq!(&plain[..128], hex(P_HEX).as_slice());
    assert_eq!(&plain[128..256], hex(Q_HEX).as_slice());
    // The CRT form must parse back and carry cached params (is_crt = true).
    assert_eq!(parse_rsa_blob(&plain[..n]).unwrap(), (128, true));
    let crt = crt_from_plain(&plain[..n]).unwrap();
    assert_eq!(crt.modulus_len(), 256);
    assert_eq!(crt.p(), hex(P_HEX).as_slice());
    assert_eq!(crt.q(), hex(Q_HEX).as_slice());
}

#[test]
fn private_op_five_field_satisfies_bellcore() {
    // crt_plaintext (cached CRT) → private_op → sigᵉ ≡ c (mod n): the same
    // invariant the in-op Bellcore check enforces, verified independently here.
    let key = test_key();
    let mut plain = [0u8; MAX_CRT_PLAIN];
    let n = crt_plaintext(&key, &mut plain).unwrap();
    let crt = crt_from_plain(&plain[..n]).unwrap();
    let c = sample_block();
    let mut sig = [0u8; MAX_RSA_BYTES];
    let sn = private_op(&crt, &c, &mut SeqRng(1), &mut sig).unwrap();
    assert_eq!(sn, 256);
    let m = BigUint::from_bytes_be(&c);
    let s = BigUint::from_bytes_be(&sig[..sn]);
    assert_eq!(s.modpow(&rsa_e(), &modulus()), m);
}

#[test]
fn private_op_refuses_a_faulted_crt_intermediate() {
    // The Bellcore attack itself, driven: one CRT field computed under a glitch
    // leaves `sig ≡ cᵈ` modulo ONE prime, and `gcd(sigᵉ − c, n)` hands the
    // attacker the other. `private_op`'s `sigᵉ ≡ c` check is the only thing
    // between that and the host, and every other test here feeds it a correct
    // signature — so none of them can fall if the check is deleted.
    let key = test_key();
    let mut plain = [0u8; MAX_CRT_PLAIN];
    let n = crt_plaintext(&key, &mut plain).unwrap();
    let c = sample_block();
    let mut sig = [0u8; MAX_RSA_BYTES];

    // Control: the same blob unfaulted still signs, so a refusal below is the
    // fault and not the fixture drifting out from under the assertions.
    let good = crt_from_plain(&plain[..n]).unwrap();
    assert_eq!(private_op(&good, &c, &mut SeqRng(1), &mut sig), Ok(256));

    // One bit in the low byte of each CRT field in turn: `dP`/`dQ` fault a half
    // of the exponentiation, `qInv` faults Garner's recombination. A 640-byte
    // blob has no 2-field reading, so `qInv·Q ≡ 1 (mod P)` is not consulted and
    // all three reload as CRT — the fault reaches `sign_crt`, not the parser.
    for (field, what) in [(2usize, "dP"), (3, "dQ"), (4, "qInv")] {
        let mut faulted = plain;
        faulted[(field + 1) * 128 - 1] ^= 0x01;
        assert_eq!(parse_rsa_blob(&faulted[..n]).unwrap(), (128, true));
        let crt = crt_from_plain(&faulted[..n]).unwrap();
        sig.fill(0xa5);
        assert_eq!(
            private_op(&crt, &c, &mut SeqRng(1), &mut sig),
            Err(RsaError::Failed),
            "a signature over a faulted {what} left private_op"
        );
        assert_eq!(
            sig, [0xa5; MAX_RSA_BYTES],
            "faulted {what} published output"
        );
    }
}

#[test]
fn private_op_legacy_two_field_recomputes_and_matches() {
    // An old `P‖Q` blob (no cached dP/dQ/qInv) must recompute them and produce a
    // byte-identical signature to the 5-field path.
    let mut two = [0u8; 256];
    two[..128].copy_from_slice(&hex(P_HEX));
    two[128..].copy_from_slice(&hex(Q_HEX));
    assert_eq!(parse_rsa_blob(&two).unwrap(), (128, false));
    let crt_legacy = crt_from_plain(&two).unwrap();

    let key = test_key();
    let mut plain = [0u8; MAX_CRT_PLAIN];
    let n = crt_plaintext(&key, &mut plain).unwrap();
    let crt_cached = crt_from_plain(&plain[..n]).unwrap();

    let c = sample_block();
    let (mut a, mut b) = ([0u8; MAX_RSA_BYTES], [0u8; MAX_RSA_BYTES]);
    let an = private_op(&crt_legacy, &c, &mut SeqRng(9), &mut a).unwrap();
    let bn = private_op(&crt_cached, &c, &mut SeqRng(9), &mut b).unwrap();
    assert_eq!(&a[..an], &b[..bn]);
    // And it verifies under the public exponent.
    let s = BigUint::from_bytes_be(&a[..an]);
    assert_eq!(s.modpow(&rsa_e(), &modulus()), BigUint::from_bytes_be(&c));
}

#[test]
fn private_op_reproduces_an_openssl_signature() {
    // The fixed-width CRT core, driven exactly as PSO:CDS drives it, against OpenSSL's
    // own PKCS#1 v1.5 signatures over the same key. Byte-for-byte, not
    // "verifies": a signer that is merely self-consistent passes the latter.
    let key = test_key();
    let mut plain = [0u8; MAX_CRT_PLAIN];
    let n = crt_plaintext(&key, &mut plain).unwrap();
    let crt = crt_from_plain(&plain[..n]).unwrap();

    for (i, (digest, want)) in SIGN_SHA256.iter().enumerate() {
        let hash = hex(digest);
        let dlen = crate::fixtures::DI_SHA256.len() + hash.len();
        let mlen = 256;
        let mut em = [0xffu8; MAX_RSA_BYTES];
        em[0] = 0x00;
        em[1] = 0x01;
        em[mlen - dlen - 1] = 0x00;
        em[mlen - dlen..mlen - hash.len()].copy_from_slice(crate::fixtures::DI_SHA256);
        em[mlen - hash.len()..mlen].copy_from_slice(&hash);

        let mut sig = [0u8; MAX_RSA_BYTES];
        let sn = private_op(&crt, &em[..mlen], &mut SeqRng(3 + i as u64), &mut sig).unwrap();
        assert_eq!(&sig[..sn], hex(want).as_slice(), "signature {i}");
    }
}

#[test]
fn private_op_refuses_a_block_of_the_wrong_width() {
    // Not the modulus width — `BadBlock`, which the applets answer `WRONG_DATA`
    // to. PIV's GENERAL AUTHENTICATE relies on that word for a short challenge.
    let key = test_key();
    let crt = crt_of(&key);
    let mut out = [0u8; MAX_RSA_BYTES];
    let short = [0u8; 255];
    assert_eq!(
        private_op(&crt, &short, &mut SeqRng(4), &mut out),
        Err(RsaError::BadBlock)
    );
}

#[test]
fn parse_disambiguates_320_byte_collision() {
    // n=320 reads as both 5·64 (RSA-1024 CRT) and 2·160 (RSA-2560 P‖Q). A genuine
    // 5-field blob is recognised via qInv·Q ≡ 1 mod P; a legacy P‖Q blob is not,
    // so an already-provisioned RSA-2560 key still loads as 2-field after upgrade.
    let k = test_key_1024();
    let mut five = [0u8; MAX_CRT_PLAIN];
    let fl = crt_plaintext(&k, &mut five).unwrap();
    assert_eq!(fl, 320);
    assert_eq!(parse_rsa_blob(&five[..fl]).unwrap(), (64, true));
    // A 320-byte P‖Q blob (varied bytes, top bit set so P ≥ 2) reads as 2-field.
    let mut two = [0u8; 320];
    for (i, b) in two.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(7).wrapping_add(3);
    }
    two[0] |= 0x80;
    assert_eq!(parse_rsa_blob(&two).unwrap(), (160, false));
}

#[test]
fn crt_plaintext_rejects_non_mult32_width() {
    // A non-32-multiple prime width (RSA-640 → 40-byte primes) has no fixed-width CRT
    // path; sealing must fail loud, not seal a blob the loader would refuse.
    let k = test_key_640();
    let mut buf = [0u8; MAX_CRT_PLAIN];
    assert_eq!(crt_plaintext(&k, &mut buf), Err(RsaError::BadWidth));
}

#[test]
fn crt_from_plain_rejects_non_mult32_width() {
    // The loader half of the same rule, and the one PSO:CDS reports: a legacy
    // `P‖Q` blob of a width the CRT signer refuses answers `WRONG_LENGTH`.
    assert_eq!(crt_from_plain(&[0u8; 200]).err(), Some(RsaError::BadWidth));
}

#[test]
fn a_key_on_composite_factors_fails_the_pairwise_test() {
    // A 1024-bit product of two primes as `p`, beside a real prime: the pair
    // assembles -- `d` exists modulo lcm(p - 1, q - 1) -- and cannot sign.
    let composite = hex(crate::vectors::N1024_HEX);
    let key = crate::rsa_from_pqe(crate::RSA_PUB_EXP_BE, &composite, &hex(P_HEX))
        .expect("the pair assembles, so only the trial signature can refuse it");
    let mut rng = SeqRng(1);
    assert_eq!(pairwise_consistent(&key, &mut rng), Err(RsaError::Failed));
    assert_eq!(pairwise_consistent(&test_key(), &mut rng), Ok(()));
    assert_eq!(pairwise_consistent(&test_key_1024(), &mut rng), Ok(()));
}

#[test]
fn a_direct_crt_field_copy_refuses_a_short_destination_without_writing() {
    let mut output = [0xa5; 4];
    assert_eq!(
        put_field(&mut output[..1], &[0x12, 0x34]),
        Err(RsaError::BadWidth)
    );
    assert_eq!(output, [0xa5; 4]);
    assert_eq!(put_field(&mut output, &[0x12, 0x34]), Ok(()));
    assert_eq!(output, [0xa5, 0xa5, 0x12, 0x34]);
}
