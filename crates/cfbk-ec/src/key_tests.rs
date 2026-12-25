// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

fn hex_bytes<const N: usize>(value: &str) -> [u8; N] {
    assert_eq!(value.len(), N * 2);
    core::array::from_fn(|i| u8::from_str_radix(&value[2 * i..2 * i + 2], 16).unwrap())
}

#[test]
fn ed25519_rfc8032_seed_keeps_its_public_key_and_signature() {
    let seed = hex_bytes::<32>("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let public =
        hex_bytes::<32>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let signature = hex_bytes::<64>(concat!(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    ));
    let key = PrivKey::from_scalar(Curve::Ed25519, &seed).unwrap();
    let mut point = [0; MAX_EC_POINT];
    let n = key.public_point(&mut point).unwrap();
    assert_eq!(&point[..n], public);
    let mut output = [0; MAX_EC_SIG];
    let n = key.sign(b"", &mut output).unwrap();
    assert_eq!(&output[..n], signature);
}

#[test]
fn x25519_rfc7748_keeps_mpi_byte_order_and_rejects_small_order_peers() {
    let mut scalar =
        hex_bytes::<32>("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    scalar.reverse();
    let key = PrivKey::from_scalar(Curve::X25519, &scalar).unwrap();
    let public =
        hex_bytes::<32>("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let peer = hex_bytes::<32>("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let shared =
        hex_bytes::<32>("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    let mut point = [0; MAX_EC_POINT];
    let n = key.public_point(&mut point).unwrap();
    assert_eq!(&point[..n], public);
    let mut output = [0x55; 32];
    assert_eq!(key.ecdh(&peer, &mut output), Ok(32));
    assert_eq!(output, shared);
    for peer in [[0; 32], core::array::from_fn(|i| u8::from(i == 0))] {
        output.fill(0x55);
        assert_eq!(key.ecdh(&peer, &mut output), Err(EcError::RejectedPoint));
        assert_eq!(output, [0x55; 32]);
    }
}

std::thread_local! {
    static DROP_WIPED: core::cell::Cell<Option<bool>> = const { core::cell::Cell::new(None) };
}

pub(super) fn observe_drop(scalar: &[u8]) {
    DROP_WIPED.with(|observed| {
        if observed.get().is_some() {
            observed.set(Some(scalar.iter().all(|&byte| byte == 0)));
        }
    });
}

#[test]
fn dropping_each_private_key_variant_wipes_its_live_scalar() {
    for key in [
        PrivKey::P256([0x5a; 32]),
        PrivKey::P384([0x5a; 48]),
        PrivKey::P521([0x5a; 66]),
        PrivKey::K256([0x5a; 32]),
        PrivKey::Bp256([0x5a; 32]),
        PrivKey::Bp384([0x5a; 48]),
        PrivKey::Ed25519([0x5a; 32]),
        PrivKey::X25519([0x5a; 32]),
    ] {
        let curve = key.curve();
        assert!(key.scalar().iter().all(|&byte| byte == 0x5a));
        DROP_WIPED.with(|observed| observed.set(Some(false)));
        drop(key);
        DROP_WIPED.with(|observed| {
            assert_eq!(
                observed.replace(None),
                Some(true),
                "{curve:?} survived Drop"
            );
        });
    }
}

#[test]
fn imported_scalars_cannot_exceed_any_curves_field_width() {
    for (curve, width) in [
        (Curve::P256, 32),
        (Curve::P384, 48),
        (Curve::P521, 66),
        (Curve::K256, 32),
        (Curve::Bp256, 32),
        (Curve::Bp384, 48),
        (Curve::Ed25519, 32),
        (Curve::X25519, 32),
    ] {
        assert!(PrivKey::from_scalar(curve, &vec![1; width + 1]).is_none());
        let key = PrivKey::from_scalar(curve, &[1]).unwrap();
        assert_eq!(key.scalar().len(), width);
        assert!(key.scalar()[..width - 1].iter().all(|&byte| byte == 0));
        assert_eq!(key.scalar()[width - 1], 1);
    }
}

#[test]
fn weierstrass_generation_retries_a_zero_sample_before_accepting_one() {
    struct Samples(usize);
    impl Rng for Samples {
        fn fill(&mut self, out: &mut [u8]) {
            out.fill(0);
            if self.0 != 0 {
                *out.last_mut().unwrap() = 1;
            }
            self.0 += 1;
        }
    }
    for curve in [Curve::P256, Curve::P384, Curve::P521, Curve::K256] {
        let mut rng = Samples(0);
        let key = PrivKey::generate(curve, &mut rng).unwrap();
        assert_eq!(rng.0, 2, "{curve:?}");
        assert_eq!(key.curve(), curve);
        let mut expected = vec![0; key.scalar().len()];
        *expected.last_mut().unwrap() = 1;
        assert_eq!(key.scalar(), expected);
    }
}

#[test]
fn edwards_and_montgomery_keys_refuse_the_other_private_operation() {
    let mut out = [0x55; MAX_EC_SIG];
    let x25519 = PrivKey::from_scalar(Curve::X25519, &[1; 32]).unwrap();
    assert_eq!(x25519.sign(&[0; 32], &mut out), Err(EcError::Unsupported));
    assert_eq!(out, [0x55; MAX_EC_SIG]);
    let ed25519 = PrivKey::from_scalar(Curve::Ed25519, &[1; 32]).unwrap();
    assert_eq!(ed25519.ecdh(&[1; 32], &mut out), Err(EcError::Unsupported));
    assert_eq!(out, [0x55; MAX_EC_SIG]);
}

// These check the raw `r ‖ s` output and the public-point round-trip for the
// heavier Weierstrass curves; P-256 and Ed25519 are covered end-to-end by the
// two applets' own suites.
fn sign_and_verify(curve: Curve, scalar: &[u8], expect_sig_len: usize) {
    let key = PrivKey::from_scalar(curve, scalar).unwrap();
    // A 64-byte (SHA-512-sized) prehash: ≥ half the field for every curve
    // here (`bits2field` rejects anything shorter than that for P-521).
    let digest = [0x42u8; 64];
    let mut sig = [0u8; MAX_EC_SIG];
    let n = key.sign(&digest, &mut sig).unwrap();
    assert_eq!(n, expect_sig_len, "raw r‖s width");
    let mut pt = [0u8; MAX_EC_POINT];
    let pn = key.public_point(&mut pt).unwrap();
    let (point, sig) = (&pt[..pn], &sig[..n]);
    match curve {
        Curve::P384 => {
            use p384::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
            let vk = VerifyingKey::from_sec1_bytes(point).unwrap();
            vk.verify_prehash(&digest, &Signature::from_slice(sig).unwrap())
                .unwrap();
        }
        Curve::K256 => {
            use k256::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
            let vk = VerifyingKey::from_sec1_bytes(point).unwrap();
            vk.verify_prehash(&digest, &Signature::from_slice(sig).unwrap())
                .unwrap();
        }
        Curve::P521 => {
            use p521::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
            let vk = VerifyingKey::from_sec1_bytes(point).unwrap();
            vk.verify_prehash(&digest, &Signature::from_slice(sig).unwrap())
                .unwrap();
        }
        _ => unreachable!(),
    }
}

#[test]
fn p384_raw_sign_verifies() {
    sign_and_verify(Curve::P384, &[0x11u8; 48], 96);
}

#[test]
fn k256_raw_sign_verifies() {
    sign_and_verify(Curve::K256, &[0x11u8; 32], 64);
}

#[test]
fn p521_raw_sign_verifies() {
    // Top byte 0 keeps the scalar < n (a P-521 scalar is 521 bits).
    let mut scalar = [0x11u8; 66];
    scalar[0] = 0x00;
    sign_and_verify(Curve::P521, &scalar, 132);
}

/// ECDH Diffie-Hellman symmetry: `ECDH(a, B_pub) == ECDH(b, A_pub)` proves the
/// new Weierstrass agreements (P-384/P-521/secp256k1) compute the right shared
/// x-coordinate of the field width. P-256 + X25519 have their own vectors.
fn ecdh_symmetry(curve: Curve, sa: &[u8], sb: &[u8], zlen: usize) {
    let a = PrivKey::from_scalar(curve, sa).unwrap();
    let b = PrivKey::from_scalar(curve, sb).unwrap();
    let mut pa = [0u8; MAX_EC_POINT];
    let na = a.public_point(&mut pa).unwrap();
    let mut pb = [0u8; MAX_EC_POINT];
    let nb = b.public_point(&mut pb).unwrap();
    let mut z1 = [0u8; 66];
    let n1 = a.ecdh(&pb[..nb], &mut z1).unwrap();
    let mut z2 = [0u8; 66];
    let n2 = b.ecdh(&pa[..na], &mut z2).unwrap();
    assert_eq!(n1, zlen, "shared x-coordinate width");
    assert_eq!(
        &z1[..n1],
        &z2[..n2],
        "DH shared secret must match both ways"
    );
}

#[test]
fn ecdh_weierstrass_dh_symmetry() {
    ecdh_symmetry(Curve::P384, &[0x11; 48], &[0x22; 48], 48);
    ecdh_symmetry(Curve::K256, &[0x11; 32], &[0x22; 32], 32);
    // P-521 scalars need the top byte clear to stay below n.
    let (mut a, mut b) = ([0x11u8; 66], [0x22u8; 66]);
    a[0] = 0;
    b[0] = 0;
    ecdh_symmetry(Curve::P521, &a, &b, 66);
}

#[test]
fn weierstrass_ecdh_tells_undecodable_from_off_curve() {
    // A YubiKey 5.8.0's OpenPGP answers these apart on every curve it has: 6A80
    // for bytes the curve cannot decode, 6581 for a decoded point off the curve.
    let curves = [
        Curve::P256,
        Curve::P384,
        Curve::P521,
        Curve::K256,
        Curve::Bp256,
        Curve::Bp384,
    ];
    for curve in curves {
        let key = PrivKey::from_scalar(curve, &[0x11; 31]).unwrap();
        let mut point = [0u8; MAX_EC_POINT];
        let n = key.public_point(&mut point).unwrap();
        let valid = &point[..n];
        let flen = (n - 1) / 2;
        let mut off_curve = valid.to_vec();
        *off_curve.last_mut().unwrap() ^= 1;
        // x at or past p: a coordinate that decodes but is no field element.
        let mut past_p = valid.to_vec();
        past_p[1..1 + flen].fill(0xFF);
        // The same good point, compressed (`02|03 ‖ x`, y's parity in the tag) and
        // compact (`05 ‖ x`, y left to the reader).
        let mut compressed = vec![0x02 | (valid[n - 1] & 1)];
        compressed.extend_from_slice(&valid[1..1 + flen]);
        let mut compact = compressed.clone();
        compact[0] = 0x05;
        let mut out = [0u8; 66];
        assert!(key.ecdh(valid, &mut out).is_ok(), "{curve:?}: the control");
        for refused in [&off_curve, &past_p] {
            assert_eq!(
                key.ecdh(refused, &mut out),
                Err(EcError::RejectedPoint),
                "{curve:?}: {refused:02x?}"
            );
        }
        let undecodable = [
            &valid[1..],
            compressed.as_slice(),
            compact.as_slice(),
            &[0x00][..],
            &[][..],
        ];
        for bad in undecodable {
            assert_eq!(
                key.ecdh(bad, &mut out),
                Err(EcError::BadPoint),
                "{curve:?}: {bad:02x?}"
            );
        }
    }
}

#[test]
fn ecdh_over_a_stored_scalar_the_curve_refuses_is_a_failure() {
    // The peer is not at fault, so not BadPoint: the agreement fails the way
    // signing with the same key does, whatever point arrives.
    let curves = [
        Curve::P256,
        Curve::P384,
        Curve::P521,
        Curve::K256,
        Curve::Bp256,
        Curve::Bp384,
    ];
    for curve in curves {
        let peer = PrivKey::from_scalar(curve, &[0x11; 31]).unwrap();
        let mut point = [0u8; MAX_EC_POINT];
        let n = peer.public_point(&mut point).unwrap();
        let zero = PrivKey::from_scalar(curve, &[0x00]).unwrap();
        let mut out = [0u8; 66];
        assert_eq!(
            zero.ecdh(&point[..n], &mut out),
            Err(EcError::Failed),
            "{curve:?}"
        );
    }
}

#[test]
fn empty_p521_and_brainpool_inputs_fail_without_changing_other_curves() {
    for curve in [Curve::P521, Curve::Bp256, Curve::Bp384] {
        let key = PrivKey::from_scalar(curve, &[1]).unwrap();
        let mut output = [0xa5; MAX_EC_SIG];
        assert_eq!(key.sign(&[], &mut output), Err(EcError::Failed));
        assert_eq!(output, [0xa5; MAX_EC_SIG]);
    }
    for (curve, len) in [(Curve::P256, 64), (Curve::P384, 96), (Curve::K256, 64)] {
        let key = PrivKey::from_scalar(curve, &[1]).unwrap();
        assert_eq!(key.sign(&[], &mut [0; MAX_EC_SIG]), Ok(len));
    }
}
