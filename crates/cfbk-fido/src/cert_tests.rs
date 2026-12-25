// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use p256::Sec1Point;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};

fn framed_sequence(total: usize) -> Vec<u8> {
    let body = u16::try_from(total - 4).unwrap();
    let mut der = vec![0x30, 0x82];
    der.extend_from_slice(&body.to_be_bytes());
    der.resize(total, 0x55);
    der
}

#[test]
fn the_mac_ceiling_chain_fills_the_four_certificate_record() {
    let ceiling = crate::vendor::MAX_RAW_SUBPARA - crate::vendor::ATT_SUBPARA_OVERHEAD;
    let cert = framed_sequence(ceiling / 4);
    let chain = cert.repeat(4);
    assert_eq!(chain.len(), ceiling);
    let mut packed = vec![0; ATT_CHAIN_REC_MAX];
    let n = att_chain_pack(&chain, &mut packed).unwrap();
    assert_eq!(n, 1 + 4 * 2 + ceiling);
    assert_eq!(att_chain_count(&packed[..n]), 4);
    for index in 0..4 {
        assert_eq!(att_chain_cert(&packed[..n], index), Some(cert.as_slice()));
    }
    assert!(att_chain_intact(&packed[..n]));
}

#[test]
fn a_framed_chain_past_the_mac_ceiling_is_refused_with_ample_output() {
    let ceiling = crate::vendor::MAX_RAW_SUBPARA - crate::vendor::ATT_SUBPARA_OVERHEAD;
    let chain = framed_sequence(ceiling + 1);
    let mut packed = vec![0x55; ceiling + 32];
    assert_eq!(att_chain_pack(&chain, &mut packed), None);
    assert!(packed.iter().all(|byte| *byte == 0x55));
}

#[test]
fn the_framing_codec_accepts_an_empty_der_sequence() {
    let mut packed = [0; 5];
    assert_eq!(att_chain_pack(&[0x30, 0], &mut packed), Some(5));
    assert_eq!(packed, [1, 2, 0, 0x30, 0]);
    assert!(att_chain_intact(&packed));
    assert_eq!(att_chain_cert(&packed, 0), Some(&[0x30, 0][..]));
}

#[test]
fn certificate_template_rejects_each_independent_binding_change() {
    let key = P256Key::from_scalar(&[0x33; 32]).unwrap();
    let mut cert = [0; 512];
    let n = build_attestation_cert(&key, &[0x11; 16], &mut cert).unwrap();
    for offset in [4, SPKI_POINT_OFF, SPKI_POINT_OFF + 1, SPKI_POINT_OFF + 33] {
        let mut corrupt = cert;
        corrupt[offset] ^= 1;
        assert!(!matches_template(&corrupt[..n], &key), "offset {offset}");
        assert!(matches_template(&cert[..n], &key));
    }
}

#[test]
fn certificate_builder_refuses_negative_serial_and_short_output() {
    let key = P256Key::from_scalar(&[0x33; 32]).unwrap();
    let mut out = [0xa5; 512];
    assert_eq!(build_attestation_cert(&key, &[0x80; 16], &mut out), None);
    assert_eq!(out, [0xa5; 512]);
    let n = build_attestation_cert(&key, &[0x11; 16], &mut out).unwrap();
    for room in [0, n - 1] {
        out.fill(0xa5);
        assert_eq!(
            build_attestation_cert(&key, &[0x11; 16], &mut out[..room]),
            None
        );
        assert_eq!(out, [0xa5; 512]);
    }
    assert_eq!(
        build_attestation_cert(&key, &[0x11; 16], &mut out[..n]),
        Some(n)
    );
}

#[test]
fn attestation_chain_refuses_each_framing_and_capacity_boundary() {
    let cert = [0x30, 1, 0];
    let mut out = [0xa5; ATT_CHAIN_REC_MAX];
    for chain in [
        vec![],
        vec![0; ATT_CHAIN_MAX + 1],
        vec![0x30, 2, 0],
        cert.repeat(ATT_CHAIN_MAX_CERTS + 1),
    ] {
        assert_eq!(att_chain_pack(&chain, &mut out), None);
    }
    assert_eq!(att_chain_pack(&cert, &mut out[..5]), None);
    assert_eq!(att_chain_pack(&cert, &mut out[..6]), Some(6));
    assert_eq!(&out[..6], &[1, 3, 0, 0x30, 1, 0]);
    assert!(att_chain_intact(&out[..6]));
    assert!(!att_chain_intact(&[]));
    assert!(!att_chain_intact(&[0]));
    assert!(!att_chain_intact(&out[..5]));
}

#[test]
fn cert_is_well_formed_and_self_signed() {
    let key = P256Key::from_scalar(&[0x33; 32]).unwrap();
    let serial = [0x7F; 16];
    let mut out = [0u8; 512];
    let n = build_attestation_cert(&key, &serial, &mut out).unwrap();
    let cert = &out[..n];

    // Outer SEQUENCE with a 2-byte length covering the rest.
    assert_eq!(cert[0], 0x30);
    assert_eq!(cert[1], 0x82);
    let content = ((cert[2] as usize) << 8) | cert[3] as usize;
    assert_eq!(content + 4, n);

    // TBS is the next TBS_LEN bytes; the signature covers it.
    let tbs = &cert[4..4 + TBS_LEN];
    assert_eq!(tbs[0], 0x30);

    // The signature BIT STRING is the tail; verify it under the embedded key.
    let sig_off = 4 + TBS_LEN + SIG_ALG.len();
    assert_eq!(cert[sig_off], 0x03); // BIT STRING
    let bit_len = cert[sig_off + 1] as usize;
    assert_eq!(cert[sig_off + 2], 0x00); // 0 unused bits
    let sig_der = &cert[sig_off + 3..sig_off + 2 + bit_len];

    let (x, y) = key.public_xy();
    let pt = Sec1Point::from_bytes(&crate::ec::sec1_uncompressed(x, y)).unwrap();
    let vk = VerifyingKey::from_sec1_point(&pt).unwrap();
    let sig = Signature::from_der(sig_der).unwrap();
    vk.verify(tbs, &sig).expect("cert is validly self-signed");

    // The subject public key is embedded uncompressed (0x04 ‖ x ‖ y), followed by
    // the extensions block.
    let ext_len = EXT_PREFIX.len() + AAGUID.len();
    let spki_key_off = 4 + TBS_LEN - ext_len - 65;
    assert_eq!(cert[spki_key_off], 0x04);
    assert_eq!(&cert[spki_key_off + 1..spki_key_off + 33], &x);
    assert_eq!(&cert[spki_key_off + 33..spki_key_off + 65], &y);
}

/// WebAuthn §8.2.1 — RP libraries reject a packed x5c leaf that misses any of
/// these, so the template carries them verbatim.
#[test]
fn cert_meets_packed_x5c_certificate_requirements() {
    let key = P256Key::from_scalar(&[0x44; 32]).unwrap();
    let mut out = [0u8; 512];
    let n = build_attestation_cert(&key, &[0x11; 16], &mut out).unwrap();
    let cert = &out[..n];

    let contains = |needle: &[u8]| cert.windows(needle.len()).any(|w| w == needle);
    // Subject-OU is the literal string, Subject-C is a two-character code, and
    // Subject-O / Subject-CN are non-empty.
    assert!(contains(b"Authenticator Attestation"));
    assert!(contains(&[
        0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, b'X', b'X'
    ])); // C=XX
    assert!(contains(b"cfb-Key"));
    assert!(contains(b"cfb-Key FIDO2"));
    // basicConstraints, critical, with cA absent (= false).
    assert!(contains(&[
        0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x02, 0x30, 0x00
    ]));
    // id-fido-gen-ce-aaguid carrying this build's AAGUID.
    assert!(contains(&[
        0x06, 0x0B, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xE5, 0x1C, 0x01, 0x01, 0x04
    ]));
    assert_eq!(&cert[4 + TBS_LEN - 16..4 + TBS_LEN], &AAGUID);

    // A device provisioned before this template is detected and rebuilt.
    assert!(matches_template(cert, &key));
    assert!(!matches_template(&cert[..4 + TBS_LEN - 20], &key));
    let mut stale = out;
    stale[4 + TBS_LEN - 1] ^= 0xFF; // AAGUID no longer this build's
    assert!(!matches_template(&stale[..n], &key));
}

/// The freshness check is a key binding, not just a shape check: a cert built over
/// a superseded seed must be rebuilt, or every attestation ships a leaf that does
/// not certify the key that signed it.
#[test]
fn template_check_binds_the_certified_key() {
    let old = P256Key::from_scalar(&[0x55; 32]).unwrap();
    let new = P256Key::from_scalar(&[0x66; 32]).unwrap();
    let mut out = [0u8; 512];
    let n = build_attestation_cert(&old, &[0x11; 16], &mut out).unwrap();
    assert!(matches_template(&out[..n], &old));
    assert!(!matches_template(&out[..n], &new));
}

/// X.690 §8.3.2: the fixed-width INTEGER cannot shorten, so a leading 0x00 with a
/// clear high bit in the next octet is non-minimal and strict parsers (Go
/// crypto/x509, OpenSSL, rust-asn1) reject the whole certificate.
#[test]
fn non_minimal_serial_is_refused_and_never_accepted_as_fresh() {
    let key = P256Key::from_scalar(&[0x77; 32]).unwrap();
    let mut out = [0u8; 512];
    let mut serial = [0x11u8; 16];
    serial[0] = 0x00;
    serial[1] = 0x7F; // 00 7F… — the rejected shape
    assert!(build_attestation_cert(&key, &serial, &mut out).is_none());
    serial[1] = 0x80; // 00 80… — minimal, the leading zero is load-bearing
    let n = build_attestation_cert(&key, &serial, &mut out).unwrap();
    assert!(matches_template(&out[..n], &key));

    // A device that already drew a bad serial self-heals: splice one in and the
    // freshness check must reject it.
    let good = build_attestation_cert(&key, &[0x11; 16], &mut out).unwrap();
    let mut bad = out;
    bad[SERIAL_OFF] = 0x00;
    bad[SERIAL_OFF + 1] = 0x7F;
    assert!(!matches_template(&bad[..good], &key));
}

#[test]
fn att_chain_pack_and_iterate() {
    // Two fake TLVs (framing is all that is validated).
    let c1 = [0x30, 0x03, 1, 2, 3];
    let c2 = [0x30, 0x81, 0x02, 9, 8]; // long-form length
    let mut chain = std::vec::Vec::new();
    chain.extend_from_slice(&c1);
    chain.extend_from_slice(&c2);
    let mut out = [0u8; 64];
    let n = att_chain_pack(&chain, &mut out).unwrap();
    assert_eq!(att_chain_count(&out[..n]), 2);
    assert_eq!(att_chain_cert(&out[..n], 0).unwrap(), &c1);
    assert_eq!(att_chain_cert(&out[..n], 1).unwrap(), &c2);
    assert!(att_chain_cert(&out[..n], 2).is_none());
    // Truncation and a non-SEQUENCE head are refused.
    assert!(att_chain_pack(&chain[..6], &mut out).is_none());
    assert!(att_chain_pack(&[0x31, 0x01, 0], &mut out).is_none());
}

/// A record written under an older, larger cap reads back truncated into today's
/// buffer with its count byte intact — so the count alone cannot tell a whole
/// chain from a cut one, and the caller needs [`att_chain_intact`] to know whether
/// falling back to device attestation is required.
#[test]
fn a_truncated_chain_is_not_intact_though_its_count_survives() {
    let mut packed = [0u8; 64];
    let der = [0x30, 0x03, 1, 2, 3, 0x30, 0x02, 7, 7];
    let n = att_chain_pack(&der, &mut packed).unwrap();
    assert!(att_chain_intact(&packed[..n]));
    assert_eq!(att_chain_count(&packed[..n]), 2);

    // Cut mid-record, exactly as a short read would.
    let cut = &packed[..n - 3];
    assert_eq!(
        att_chain_count(cut),
        2,
        "the count byte survives truncation"
    );
    assert!(
        !att_chain_intact(cut),
        "but the certificates no longer resolve"
    );
}

#[test]
fn chain_length_framing_accepts_a_two_octet_length_and_refuses_its_truncations() {
    assert_eq!(der_seq_len(&[0x30, 0x82, 1, 0]), Some(260));
    for body in [
        &[0x30, 0x82][..],
        &[0x30, 0x82, 1][..],
        &[0x30, 0x83, 0, 0, 0][..],
    ] {
        assert_eq!(der_seq_len(body), None);
    }
    for (a, b, c) in [(1, 2, 3), (3, 1, 2), (3, 2, 1), (1, 1, 1)] {
        assert_eq!(min3(std::hint::black_box(a), b, c), 1);
    }
}
