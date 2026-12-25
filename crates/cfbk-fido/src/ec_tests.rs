// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use p256::Sec1Point;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};

std::thread_local! {
    static DROP_WIPED: core::cell::Cell<Option<bool>> = const { core::cell::Cell::new(None) };
}

pub(super) fn observe_drop(key: &CredKey) {
    DROP_WIPED.with(|observed| {
        if observed.get().is_none() {
            return;
        }
        // NonZeroScalar::zeroize finishes at ONE to preserve its type invariant.
        let wiped = match key {
            CredKey::P256(s) => **s == p256::Scalar::ONE,
            CredKey::P384(s) => **s == p384::Scalar::ONE,
            CredKey::P521(s) => **s == p521::Scalar::ONE,
            CredKey::K256(s) => **s == k256::Scalar::ONE,
            #[cfg(feature = "composite-pqc")]
            CredKey::Composite(_) => return,
            CredKey::Ed25519(_)
            | CredKey::MlDsa44(_)
            | CredKey::MlDsa65(_)
            | CredKey::MlDsa87(_) => {
                return;
            }
        };
        observed.set(Some(wiped));
    });
}

#[test]
fn dropping_each_weierstrass_credential_key_clears_its_live_scalar() {
    for curve in [1, 2, 3, 8] {
        {
            let key = CredKey::from_raw(curve, &[0x5a; 66]).unwrap();
            DROP_WIPED.with(|observed| observed.set(Some(false)));
            observe_drop(&key);
            DROP_WIPED.with(|observed| assert_eq!(observed.get(), Some(false)));
        }
        DROP_WIPED.with(|observed| {
            assert_eq!(
                observed.replace(None),
                Some(true),
                "curve {curve} survived Drop"
            );
        });
    }
}

#[test]
fn an_ed25519_credential_keeps_the_existing_seed_mask() {
    let mut raw = [0x11; 32];
    raw[0] = 0x80;
    let key = CredKey::from_raw(6, &raw).unwrap();
    let mut expected = [0x11; 32];
    expected[0] = 0x40;
    let expected = ed25519_dalek::SigningKey::from_bytes(&expected);
    let mut point = [0; 32];
    assert_eq!(key.public_point(&mut point), Some(32));
    assert_eq!(point, expected.verifying_key().to_bytes());
}

#[test]
fn sign_is_deterministic_and_verifies() {
    let scalar = [0x11u8; 32];
    let key = P256Key::from_scalar(&scalar).unwrap();
    let msg = b"authData||clientDataHash";

    let mut a = [0u8; MAX_DER_SIG];
    let mut b = [0u8; MAX_DER_SIG];
    let na = key.sign_der(msg, &mut a);
    let nb = key.sign_der(msg, &mut b);
    assert_eq!(&a[..na], &b[..nb], "RFC 6979 nonce → identical signatures");

    // Reconstruct the public key from the COSE coords and verify.
    let (x, y) = key.public_xy();
    let pt = Sec1Point::from_bytes(&sec1_uncompressed(x, y)).unwrap();
    let vk = VerifyingKey::from_sec1_point(&pt).unwrap();
    let sig = Signature::from_der(&a[..na]).unwrap();
    assert!(vk.verify(msg, &sig).is_ok());
}

#[test]
fn out_of_range_scalar_rejected() {
    use p256::elliptic_curve::PrimeField;
    let mut order: [u8; 32] = (-p256::Scalar::ONE).to_repr().into();
    for byte in order.iter_mut().rev() {
        let (next, carry) = byte.overflowing_add(1);
        *byte = next;
        if !carry {
            break;
        }
    }
    assert!(P256Key::from_scalar(&order).is_none());
    // n < this < 2^256: the group order's high bytes are 0xFFFF…, so all-FF
    // is above n and must be rejected.
    assert!(P256Key::from_scalar(&[0xFFu8; 32]).is_none());
    // Zero is not a valid private scalar either.
    assert!(P256Key::from_scalar(&[0u8; 32]).is_none());
}

#[test]
fn p256_lazy_public_and_signature_match_upstream() {
    use p256::ecdsa::signature::Signer;
    use p256::elliptic_curve::PrimeField;
    let order_minus_one: [u8; 32] = (-p256::Scalar::ONE).to_repr().into();
    let one: [u8; 32] = p256::Scalar::ONE.to_repr().into();
    for scalar in [one, [1; 32], [0x7f; 32], order_minus_one] {
        let expected = p256::ecdsa::SigningKey::from_bytes(&scalar.into()).unwrap();
        let key = P256Key::from_scalar(&scalar).unwrap();
        let message = b"lazy P-256 signing and public-point derivation";
        let signature: Signature = expected.sign(message);
        let mut actual = [0; MAX_DER_SIG];
        let length = key.sign_der(message, &mut actual);
        assert_eq!(&actual[..length], signature.to_der().as_bytes());
        let point = expected.verifying_key().to_sec1_point(false);
        let (x, y) = key.public_xy();
        assert_eq!(&x, point.x().unwrap().as_slice());
        assert_eq!(&y, point.y().unwrap().as_slice());
    }
}

#[test]
fn distinct_scalars_give_distinct_keys() {
    let k1 = P256Key::from_scalar(&[0x11u8; 32]).unwrap();
    let k2 = P256Key::from_scalar(&[0x22u8; 32]).unwrap();
    assert_ne!(k1.public_xy(), k2.public_xy());
}

use crate::consts::{
    ALG_EDDSA, ALG_ES256K, ALG_ES384, ALG_ES512, CURVE_ED25519, CURVE_P256K1, CURVE_P384,
    CURVE_P521,
};
use minicbor::encode::write::Cursor;
use minicbor::{Decoder, Encoder};

const MSG: &[u8] = b"authData||clientDataHash";

#[test]
fn an_akp_public_key_uses_the_negative_public_bytes_label() {
    let mut out = [0; 32];
    let mut encoder = Encoder::new(Cursor::new(&mut out[..]));
    crate::cose::cose_key_akp(&mut encoder, -48, b"public").unwrap();
    let n = encoder.writer().position();
    let mut decoder = Decoder::new(&out[..n]);
    assert_eq!(decoder.map().unwrap(), Some(3));
    assert_eq!(decoder.i8().unwrap(), 1);
    assert_eq!(decoder.u8().unwrap(), 7);
    assert_eq!(decoder.i8().unwrap(), 3);
    assert_eq!(decoder.i64().unwrap(), -48);
    assert_eq!(decoder.i8().unwrap(), -1);
    assert_eq!(decoder.bytes().unwrap(), b"public");
    assert_eq!(decoder.position(), n);
}

#[test]
fn p521_comb_matches_mul_by_generator() {
    use p521::Scalar;
    use p521::elliptic_curve::PrimeField;
    use p521::elliptic_curve::group::Group;
    use p521::elliptic_curve::sec1::ToSec1Point;

    // Keep the original sparse regression scalars alongside a dense scalar.
    let mut reprs: std::vec::Vec<[u8; 66]> = std::vec::Vec::new();
    reprs.push([0u8; 66]); // 0 → identity
    let mut one = [0u8; 66];
    one[65] = 1;
    reprs.push(one); // 1 → G
    for bitpos in [131usize, 262, 393, 520] {
        let mut r = [0u8; 66];
        r[65 - bitpos / 8] = 1 << (bitpos % 8);
        reprs.push(r);
    }
    let mut spread = [0u8; 66];
    for (b, byte) in spread.iter_mut().enumerate() {
        *byte = (b as u8).wrapping_mul(37).wrapping_add(1);
    }
    spread[0] = 0; // keep < 2^520 < n so from_repr accepts
    reprs.push(spread);

    for r in reprs {
        let fb = p521::FieldBytes::from(r);
        let k = Option::<Scalar>::from(Scalar::from_repr(fb)).expect("scalar in range");
        let got = cfbk_ec::comb_mul_p521(&k).to_affine().to_sec1_point(false);
        let want = p521::ProjectivePoint::mul_by_generator(&k)
            .to_affine()
            .to_sec1_point(false);
        assert_eq!(got, want, "comb mismatch for scalar {r:?}");
    }
}

#[test]
fn p256_comb_matches_mul_by_generator() {
    use p256::Scalar;
    use p256::elliptic_curve::PrimeField;
    use p256::elliptic_curve::group::Group;
    use p256::elliptic_curve::sec1::ToSec1Point;

    // Scalars exercising each 64-bit comb block, its start, the top bit, and a spread.
    let mut reprs: std::vec::Vec<[u8; 32]> = std::vec::Vec::new();
    reprs.push([0u8; 32]); // 0 → identity
    let mut one = [0u8; 32];
    one[31] = 1;
    reprs.push(one); // 1 → G
    for bitpos in [64usize, 128, 192, 255] {
        let mut r = [0u8; 32];
        r[31 - bitpos / 8] = 1 << (bitpos % 8);
        reprs.push(r); // 2^bitpos → a comb base point / block boundary
    }
    let mut spread = [0u8; 32];
    for (b, byte) in spread.iter_mut().enumerate() {
        *byte = (b as u8).wrapping_mul(37).wrapping_add(1);
    }
    spread[0] = 0; // keep well below n so from_repr accepts
    reprs.push(spread);

    for r in reprs {
        let fb = p256::FieldBytes::from(r);
        let k = Option::<Scalar>::from(Scalar::from_repr(fb)).expect("scalar in range");
        let got = cfbk_ec::comb_mul_p256(&k).to_affine().to_sec1_point(false);
        let want = p256::ProjectivePoint::mul_by_generator(&k)
            .to_affine()
            .to_sec1_point(false);
        assert_eq!(got, want, "comb mismatch for scalar {r:?}");
    }
}

#[test]
fn p256_comb_sign_matches_crate() {
    // The comb signer MUST be byte-for-byte the crate's RFC 6979 signature: same
    // deterministic k, and comb_mul_p256 == mul_by_generator. A mismatch means a
    // wrong k (bad order/z derivation) or a comb bug — either would be a silent
    // wire-format regression for every P-256 credential.
    use p256::ecdsa::{SigningKey, signature::Signer};

    let msgs: &[&[u8]] = &[b"", b"authData||clientDataHash", &[0xABu8; 200]];
    for seed in [0x01u8, 0x11, 0x7F, 0xC3, 0xFE] {
        let scalar = [seed; 32];
        let signing = match SigningKey::from_bytes(&p256::FieldBytes::from(scalar)) {
            Ok(s) => s,
            Err(_) => continue, // out-of-range scalar
        };
        for msg in msgs {
            // 0.17 only impls `Signer<Signature>`; DER via `to_der()`.
            let want: Signature = signing.sign(msg);
            let mut got = [0u8; MAX_DER_SIG];
            let n = sign_p256_comb(signing.as_nonzero_scalar(), msg, &mut got);
            assert_eq!(
                &got[..n],
                want.to_der().as_bytes(),
                "seed={seed:#x} msg_len={}",
                msg.len()
            );
        }
    }
}

#[test]
fn p384_comb_matches_mul_by_generator() {
    use p384::Scalar;
    use p384::elliptic_curve::PrimeField;
    use p384::elliptic_curve::group::Group;
    use p384::elliptic_curve::sec1::ToSec1Point;
    let mut reprs: std::vec::Vec<[u8; 48]> = std::vec::Vec::new();
    reprs.push([0u8; 48]);
    let mut one = [0u8; 48];
    one[47] = 1;
    reprs.push(one);
    for bitpos in [96usize, 192, 288, 383] {
        let mut r = [0u8; 48];
        r[47 - bitpos / 8] = 1 << (bitpos % 8);
        reprs.push(r);
    }
    let mut spread = [0u8; 48];
    for (b, byte) in spread.iter_mut().enumerate() {
        *byte = (b as u8).wrapping_mul(37).wrapping_add(1);
    }
    spread[0] = 0;
    reprs.push(spread);
    for r in reprs {
        let fb = p384::FieldBytes::from(r);
        let k = Option::<Scalar>::from(Scalar::from_repr(fb)).expect("scalar in range");
        let got = cfbk_ec::comb_mul_p384(&k).to_affine().to_sec1_point(false);
        let want = p384::ProjectivePoint::mul_by_generator(&k)
            .to_affine()
            .to_sec1_point(false);
        assert_eq!(got, want, "p384 comb mismatch for {r:?}");
    }
}

#[test]
fn k256_comb_matches_mul_by_generator() {
    use k256::Scalar;
    use k256::elliptic_curve::PrimeField;
    use k256::elliptic_curve::sec1::ToSec1Point;
    let mut reprs: std::vec::Vec<[u8; 32]> = std::vec::Vec::new();
    reprs.push([0u8; 32]);
    let mut one = [0u8; 32];
    one[31] = 1;
    reprs.push(one);
    for bitpos in [64usize, 128, 192, 255] {
        let mut r = [0u8; 32];
        r[31 - bitpos / 8] = 1 << (bitpos % 8);
        reprs.push(r);
    }
    let mut spread = [0u8; 32];
    for (b, byte) in spread.iter_mut().enumerate() {
        *byte = (b as u8).wrapping_mul(37).wrapping_add(1);
    }
    spread[0] = 0;
    reprs.push(spread);
    for r in reprs {
        let fb = k256::FieldBytes::from(r);
        let k = Option::<Scalar>::from(Scalar::from_repr(fb)).expect("scalar in range");
        let got = cfbk_ec::comb_mul_k256(&k).to_affine().to_sec1_point(false);
        let want = k256::ProjectivePoint::mul_by_generator(&k)
            .to_affine()
            .to_sec1_point(false);
        assert_eq!(got, want, "k256 comb mismatch for {r:?}");
    }
}

#[test]
fn p384_sign_matches_crate() {
    use p384::ecdsa::{SigningKey, signature::Signer};
    let msgs: &[&[u8]] = &[b"", b"authData||clientDataHash", &[0xABu8; 200]];
    for seed in [0x01u8, 0x11, 0x7F, 0xC3, 0xFE] {
        let signing = match SigningKey::from_bytes(&p384::FieldBytes::from([seed; 48])) {
            Ok(s) => s,
            Err(_) => continue,
        };
        for msg in msgs {
            let want: p384::ecdsa::Signature = signing.sign(msg);
            let mut got = [0u8; MAX_SIG_LEN];
            let n = sign_p384_comb(signing.as_nonzero_scalar(), msg, &mut got);
            assert_eq!(&got[..n], want.to_der().as_bytes(), "p384 seed={seed:#x}");
        }
    }
}

#[test]
fn k256_sign_matches_crate() {
    // secp256k1 mandates low-S; the crate signer normalizes, so must our comb.
    use k256::ecdsa::{SigningKey, signature::Signer};
    let msgs: &[&[u8]] = &[b"", b"authData||clientDataHash", &[0xABu8; 200]];
    for seed in [0x01u8, 0x11, 0x7F, 0xC3, 0xFE] {
        let signing = match SigningKey::from_bytes(&k256::FieldBytes::from([seed; 32])) {
            Ok(s) => s,
            Err(_) => continue,
        };
        for msg in msgs {
            let want: k256::ecdsa::Signature = signing.sign(msg);
            let mut got = [0u8; MAX_SIG_LEN];
            let n = sign_k256_comb(signing.as_nonzero_scalar(), msg, &mut got);
            assert_eq!(&got[..n], want.to_der().as_bytes(), "k256 seed={seed:#x}");
        }
    }
}

struct SeqRng(u64);
impl crate::Rng for SeqRng {
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (self.0 >> 33) as u8;
        }
    }
}

// Encode cose_public and pull the (x, y) byte strings (curve-agnostic shape).
fn cose_xy(key: &CredKey) -> (std::vec::Vec<u8>, std::vec::Vec<u8>) {
    let mut buf = [0u8; 256];
    let n = {
        let mut e = Encoder::new(Cursor::new(&mut buf[..]));
        key.cose_public(key.alg(), &mut e).unwrap();
        e.writer().position()
    };
    let mut d = Decoder::new(&buf[..n]);
    assert_eq!(d.map().unwrap().unwrap(), 5);
    d.u8().unwrap();
    d.u8().unwrap(); // 1: kty 2
    d.u8().unwrap();
    d.i64().unwrap(); // 3: alg
    d.i8().unwrap();
    d.u8().unwrap(); // -1: crv
    d.i8().unwrap();
    let x = d.bytes().unwrap().to_vec(); // -2
    d.i8().unwrap();
    let y = d.bytes().unwrap().to_vec(); // -3
    (x, y)
}

#[test]
fn p384_sign_verifies_under_cose_key() {
    use p384::ecdsa::{Signature, VerifyingKey, signature::Verifier};
    let key = CredKey::from_raw(CURVE_P384 as i64, &[0x11u8; RATCHET_LEN]).unwrap();
    assert_eq!(key.alg(), ALG_ES384);
    let mut sig = [0u8; MAX_SIG_LEN];
    let n = key.sign(MSG, &mut SeqRng(1), &mut sig);
    let (x, y) = cose_xy(&key);
    assert_eq!(x.len(), 48);
    let pt = p384::Sec1Point::from_bytes(&sec1_uncompressed(x, y)).unwrap();
    let vk = VerifyingKey::from_sec1_point(&pt).unwrap();
    vk.verify(MSG, &Signature::from_der(&sig[..n]).unwrap())
        .unwrap();
}

#[test]
fn p521_sign_verifies_under_cose_key() {
    use p521::ecdsa::{Signature, VerifyingKey, signature::Verifier};
    let key = CredKey::from_raw(CURVE_P521 as i64, &[0x11u8; RATCHET_LEN]).unwrap();
    assert_eq!(key.alg(), ALG_ES512);
    let mut sig = [0u8; MAX_SIG_LEN];
    let n = key.sign(MSG, &mut SeqRng(1), &mut sig);
    let (x, y) = cose_xy(&key);
    assert_eq!(x.len(), 66);
    let pt = p521::Sec1Point::from_bytes(&sec1_uncompressed(x, y)).unwrap();
    let vk = VerifyingKey::from_sec1_point(&pt).unwrap();
    vk.verify(MSG, &Signature::from_der(&sig[..n]).unwrap())
        .unwrap();
}

#[test]
fn k256_sign_verifies_under_cose_key() {
    use k256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
    let key = CredKey::from_raw(CURVE_P256K1 as i64, &[0x11u8; RATCHET_LEN]).unwrap();
    assert_eq!(key.alg(), ALG_ES256K);
    let mut sig = [0u8; MAX_SIG_LEN];
    let n = key.sign(MSG, &mut SeqRng(1), &mut sig);
    let (x, y) = cose_xy(&key);
    assert_eq!(x.len(), 32);
    let pt = k256::Sec1Point::from_bytes(&sec1_uncompressed(x, y)).unwrap();
    let vk = VerifyingKey::from_sec1_point(&pt).unwrap();
    vk.verify(MSG, &Signature::from_der(&sig[..n]).unwrap())
        .unwrap();
}

#[test]
fn ed25519_sign_verifies_under_cose_key() {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let key = CredKey::from_raw(CURVE_ED25519 as i64, &[0x11u8; RATCHET_LEN]).unwrap();
    assert_eq!(key.alg(), ALG_EDDSA);
    let mut sig = [0u8; MAX_SIG_LEN];
    let n = key.sign(MSG, &mut SeqRng(1), &mut sig);
    assert_eq!(n, 64, "EdDSA signatures are raw 64 bytes");

    // OKP COSE key: {1: 1, 3: EdDSA, -1: 6, -2: pubkey(32)}.
    let mut buf = [0u8; 128];
    let cn = {
        let mut e = Encoder::new(Cursor::new(&mut buf[..]));
        key.cose_public(key.alg(), &mut e).unwrap();
        e.writer().position()
    };
    let mut d = Decoder::new(&buf[..cn]);
    assert_eq!(d.map().unwrap().unwrap(), 4);
    d.u8().unwrap();
    assert_eq!(d.u8().unwrap(), 1); // kty OKP
    d.u8().unwrap();
    assert_eq!(d.i64().unwrap(), ALG_EDDSA);
    d.i8().unwrap();
    assert_eq!(d.u8().unwrap(), CURVE_ED25519);
    d.i8().unwrap();
    let pk: [u8; 32] = d.bytes().unwrap().try_into().unwrap();

    let vk = VerifyingKey::from_bytes(&pk).unwrap();
    vk.verify(MSG, &Signature::from_slice(&sig[..n]).unwrap())
        .unwrap();
}

// Rough timing of the makeCredential crypto (from_raw + cose_public + sign)
// per curve. Ignored by default; run with `--release` and
// `--ignored --nocapture` to compare opt-levels (set CARGO_PROFILE_RELEASE_OPT_LEVEL).
#[test]
#[ignore]
fn bench_register_crypto() {
    use std::time::Instant;
    let raw = [0x11u8; RATCHET_LEN];
    for (name, curve) in [
        ("P256", CURVE_P256),
        ("P384", CURVE_P384),
        ("P521", CURVE_P521),
        ("K256", CURVE_P256K1),
        ("Ed25519", CURVE_ED25519),
    ] {
        let iters = 50u32;
        let mut rng = SeqRng(1);
        let mut sig = [0u8; MAX_SIG_LEN];
        let mut buf = [0u8; 256];
        let t = Instant::now();
        for _ in 0..iters {
            let key = CredKey::from_raw(curve as i64, &raw).unwrap();
            let mut e = Encoder::new(Cursor::new(&mut buf[..]));
            key.cose_public(key.alg(), &mut e).unwrap();
            key.sign(MSG, &mut rng, &mut sig);
        }
        let per = t.elapsed() / iters;
        std::eprintln!("{name}: {per:?}/register-crypto");
    }
}

#[test]
fn p256_credkey_matches_p256key() {
    // CredKey::P256 and P256Key derive the same public point from one scalar.
    let raw = [0x11u8; RATCHET_LEN];
    let ck = CredKey::from_raw(CURVE_P256 as i64, &raw).unwrap();
    assert_eq!(ck.alg(), ALG_ES256);
    let (x, y) = cose_xy(&ck);
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&raw[..32]);
    let (px, py) = P256Key::from_scalar(&scalar).unwrap().public_xy();
    assert_eq!(x, px);
    assert_eq!(y, py);
}

#[test]
fn credkey_stays_compact_so_mldsa_key_is_off_the_stack() {
    // The ML-DSA-44 keypair is ~13 KB of `cfbk-mldsa` expanded-key state. Held
    // inline in `CredKey` it rode the worker stack into `sign`, which already
    // nearly fills the RP2350's ~222 KiB stack — the 13 KB tipped getAssertion
    // into overflow → a hard device wedge. It MUST stay `Box`-ed (heap, idle
    // during a FIDO request). This guard fails loudly if the key regresses back
    // inline: the boxed enum is a few hundred bytes (largest inline variant is
    // Ed25519's expanded `SigningKey`), an inline keypair would be ~13 KB.
    let size = core::mem::size_of::<CredKey>();
    assert!(
        size <= 512,
        "CredKey is {size} bytes — is the ML-DSA-44 keypair still Box-ed? \
         An inline cfbk-mldsa keypair (~13 KB) overflows the worker stack in sign()."
    );
}

#[test]
fn cached_point_encodes_identically_to_derived() {
    // The whole passkey-enumerate speedup rests on this: the COSE public key
    // emitted from a cached point (`cose_public_from_point`) must be BYTE-for-byte
    // the one the derive path (`cose_public`) produces, for every cacheable curve.
    // A drift here would serve a wrong key in the enumeration response.
    use crate::consts::{CURVE_MLDSA44, CURVE_P256};
    use crate::credential::CRED_PUBKEY_MAX;

    let raw = [0x11u8; RATCHET_LEN];
    for curve in [
        CURVE_P256 as i64,
        CURVE_P384 as i64,
        CURVE_P521 as i64,
        CURVE_P256K1 as i64,
        CURVE_ED25519 as i64,
    ] {
        let key = CredKey::from_raw(curve, &raw).unwrap();

        let mut derived = [0u8; 256];
        let dn = {
            let mut enc = Encoder::new(Cursor::new(&mut derived[..]));
            key.cose_public(key.alg(), &mut enc).unwrap();
            enc.writer().position()
        };

        let mut pt = [0u8; CRED_PUBKEY_MAX];
        let pn = key.public_point(&mut pt).unwrap();
        assert_eq!(
            Some(pn),
            cached_point_len(curve),
            "point length for curve {curve}"
        );

        let mut cached = [0u8; 256];
        let cn = {
            let mut enc = Encoder::new(Cursor::new(&mut cached[..]));
            cose_public_from_point(curve, key.alg(), &pt[..pn], &mut enc).unwrap();
            enc.writer().position()
        };

        assert_eq!(
            &derived[..dn],
            &cached[..cn],
            "curve {curve}: cache != derive"
        );
    }

    // The lattice schemes are not cached (their public keys exceed the record).
    for (curve, alg) in [
        (CURVE_MLDSA44, ALG_MLDSA44),
        (CURVE_MLDSA65, ALG_MLDSA65),
        (CURVE_MLDSA87, ALG_MLDSA87),
    ] {
        let mldsa = CredKey::from_raw(i64::from(curve), &raw).unwrap();
        assert_eq!(mldsa.alg(), alg);
        assert!(mldsa.public_point(&mut [0u8; CRED_PUBKEY_MAX]).is_none());
        assert_eq!(cached_point_len(i64::from(curve)), None);
    }
}

#[test]
fn unknown_and_wrong_width_cached_points_do_not_emit_cose_bytes() {
    for (curve, point) in [
        (CURVE_ED25519 as i64, &[][..]),
        (CURVE_ED25519 as i64, &[0; 31][..]),
        (CURVE_ED25519 as i64, &[0; 33][..]),
        (i64::MAX, &[0; 32][..]),
    ] {
        let mut output = [0xa5; 128];
        let mut encoder = Encoder::new(&mut output[..]);
        assert!(cose_public_from_point(curve, ALG_EDDSA, point, &mut encoder).is_err());
        assert_eq!(output, [0xa5; 128]);
    }
    assert!(CredKey::from_raw(i64::MAX, &[1; 32]).is_none());
}

#[test]
fn a_cached_ec_point_with_a_valid_prefix_still_requires_both_coordinates() {
    for length in [64, 66] {
        let mut point = [0; 66];
        point[0] = 0x04;
        let mut output = [0xa5; 128];
        let mut encoder = Encoder::new(&mut output[..]);
        let error = cose_public_from_point(
            i64::from(CURVE_P256),
            ALG_ES256,
            &point[..length],
            &mut encoder,
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "bad cached point");
        assert_eq!(output, [0xa5; 128]);
    }
}
