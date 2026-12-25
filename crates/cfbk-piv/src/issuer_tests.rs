// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![0; value.len() + 4];
    let mut res = ResBuf::new(&mut out);
    push_tlv(&mut res, tag, value).unwrap();
    res.as_slice().to_vec()
}

fn name(n: usize) -> Vec<u8> {
    let attr = tlv(
        0x30,
        &[tlv(6, &[0x55, 4, 3]), tlv(12, &vec![b'A'; n])].concat(),
    );
    tlv(0x30, &tlv(0x31, &attr))
}

// Only the ASN.1 framing is under test here. The CLI suite uses a real CA.
fn object(version: u8, subject: &[u8], extra: &[u8], sig_len: usize) -> Vec<u8> {
    let alg = tlv(
        0x30,
        &[
            tlv(6, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11]),
            tlv(5, &[]),
        ]
        .concat(),
    );
    let validity = tlv(
        0x30,
        &[tlv(0x17, b"240101000000Z"), tlv(0x18, b"20500101000000Z")].concat(),
    );
    let spki = tlv(
        0x30,
        &[
            tlv(0x30, &tlv(6, &[0x2b, 0x65, 0x70])),
            tlv(3, &[0, 1, 2, 3]),
        ]
        .concat(),
    );
    let tbs = tlv(
        0x30,
        &[
            tlv(0xa0, &tlv(2, &[version])),
            tlv(2, &[1]),
            alg.clone(),
            name(10),
            validity,
            subject.to_vec(),
            spki,
            extra.to_vec(),
        ]
        .concat(),
    );
    tlv(
        0x70,
        &tlv(0x30, &[tbs, alg, tlv(3, &vec![0; sig_len + 1])].concat()),
    )
}

#[test]
fn issuer_profile_sizes_and_optional_fields_are_exact() {
    let subject = name(1007);
    assert_eq!(subject.len(), 1028);
    let ids = [tlv(0x81, &[0, 1]), tlv(0x82, &[0, 2])].concat();
    let extra = 3051 - (object(1, &subject, &ids, 512).len() - 4);
    let limit = object(1, &subject, &ids, 512 + extra);
    assert_eq!(limit.len(), 3051 + 4);
    let parsed = x509::issuer(&limit).unwrap();
    assert_eq!(parsed.subject, subject);
    assert_eq!(parsed.public, [1, 2, 3]);
    assert_eq!(parsed.ski, None);
    for (uid, expected) in [
        (&[0][..], true),
        (&[1, 0x82], true),
        (&[1, 0x81], false),
        (&[7, 0x80], true),
        (&[7, 0x40], false),
        (&[3], false),
    ] {
        let obj = object(1, &subject, &tlv(0x81, uid), 64);
        assert_eq!(x509::issuer(&obj).is_some(), expected);
    }
    for suffix in [&[0xfe, 0][..], &[0x71, 1, 0], &[0x71, 1, 0, 0xfe, 0]] {
        assert!(x509::issuer(&[&limit[..], suffix].concat()).is_some());
    }
    for bad in [
        object(1, &subject, &ids, 513 + extra),
        object(2, &name(1008), &[], 64),
        object(0, &subject, &[], 64),
        object(3, &subject, &[], 64),
        object(2, &subject, &tlv(0x81, &[8, 1]), 64),
        object(2, &subject, &tlv(0x82, &[]), 64),
        object(2, &subject, &tlv(0xa3, &tlv(0x30, &[])), 64),
        object(2, &tlv(0x30, &[]), &[], 64),
        object(2, &tlv(0x30, &tlv(0x31, &[])), &[], 64),
        object(2, &subject, &[0, 0], 64),
    ] {
        assert!(x509::issuer(&bad).is_none());
    }
}

#[test]
fn malformed_fields_cannot_spill_into_the_next_sequence() {
    let subject = name(8);
    let original = object(2, &subject, &[], 64);
    let mut der = original.as_slice();
    let (_, mut cert) = x509::take(&mut der).unwrap();
    let (_, mut fields) = x509::take(&mut cert).unwrap();
    let (_, mut tbs) = x509::take(&mut fields).unwrap();
    let mut parts = Vec::new();
    while !tbs.is_empty() {
        let (tag, body) = x509::take(&mut tbs).unwrap();
        parts.push(tlv(tag, body));
    }
    let replace = |idx: usize, part: Vec<u8>, tail: &[u8]| {
        let mut changed = parts.clone();
        changed[idx] = part;
        let tbs = tlv(0x30, &changed.concat());
        tlv(0x70, &tlv(0x30, &[&tbs[..], fields, tail].concat()))
    };
    let oid = tlv(6, &[0x2b, 0x65, 0x70]);
    let spki = |algorithm: &[u8], extra: &[u8]| {
        tlv(
            0x30,
            &[tlv(0x30, algorithm), tlv(3, &[0, 1, 2, 3]), extra.to_vec()].concat(),
        )
    };
    let utc = tlv(0x17, b"240101000000Z");
    for bad in [
        replace(0, parts[0].clone(), &[0]),
        replace(1, tlv(2, &[]), &[]),
        replace(1, tlv(2, &[0x80]), &[]),
        replace(1, tlv(2, &[0, 1]), &[]),
        replace(4, tlv(0x30, &[utc.clone(), utc.clone(), utc].concat()), &[]),
        replace(6, spki(&oid, &[0]), &[]),
        replace(6, spki(&[6, 0], &[]), &[]),
        replace(6, spki(&[6, 1, 0x81], &[]), &[]),
        replace(6, spki(&[6, 3, 42, 0x81, 0x80], &[]), &[]),
        replace(6, spki(&[6, 1, 42, 0, 0], &[]), &[]),
        replace(6, spki(&[6, 1, 42, 5, 1, 0], &[]), &[]),
        replace(6, spki(&[6, 1, 42, 6, 1, 0x80], &[]), &[]),
    ] {
        assert!(x509::issuer(&bad).is_none());
    }
    for param in [
        &[5, 0][..],
        &[6, 1, 42],
        &[6, 3, 42, 0x81, 0],
        &[6, 4, 42, 0x81, 0x80, 0],
    ] {
        let valid = replace(6, spki(&[oid.as_slice(), param].concat(), &[]), &[]);
        assert!(x509::issuer(&valid).is_some());
    }
    assert!(x509::issuer(&replace(1, tlv(2, &[0, 0x80]), &[])).is_some());
}

#[test]
fn extension_syntax_and_signing_algorithm_must_be_unambiguous() {
    let ski = |id: &[u8], flags: &[u8]| {
        tlv(
            0x30,
            &[
                tlv(6, &[0x55, 0x1d, 14]),
                flags.to_vec(),
                tlv(4, &tlv(4, id)),
            ]
            .concat(),
        )
    };
    let with_ext = |version, ext: &[u8]| object(version, &name(8), &tlv(0xa3, &tlv(0x30, ext)), 64);
    let ext = ski(b"unusual identifier", &[1, 1, 0xff]);
    let good = with_ext(2, &ext);
    let equal = {
        let mut same = good.clone();
        let pos = same
            .windows(15)
            .position(|w| w == b"20500101000000Z")
            .unwrap();
        same[pos..pos + 4].copy_from_slice(b"2024");
        same
    };
    assert!(x509::issuer(&equal).is_some());
    let malformed_name = |value: &[u8]| {
        tlv(
            0x30,
            &tlv(
                0x31,
                &tlv(0x30, &[tlv(6, &[0x55, 4, 3]), value.to_vec()].concat()),
            ),
        )
    };
    assert_eq!(
        x509::issuer(&good).unwrap().ski.unwrap(),
        b"unusual identifier"
    );
    for bad in [
        object(2, &malformed_name(&[0, 0]), &[], 64),
        object(2, &malformed_name(&[12, 1, b'A', 5, 0]), &[], 64),
        object(2, &name(8), &[], 0),
        with_ext(1, &ext),
        with_ext(2, &[ext.as_slice(), &ext].concat()),
        with_ext(2, &ski(b"", &[])),
        with_ext(2, &ski(b"ski", &[1, 1, 0])),
        with_ext(2, &ski(b"ski", &[1, 1, 1])),
        with_ext(2, &[ext.as_slice(), &[0]].concat()),
    ] {
        assert!(x509::issuer(&bad).is_none());
    }
    for (needle, value) in [
        (&b"240101000000Z"[..], b'X'),
        (&b"AAAAAAAA"[..], 0xff),
        (&[0x2a, 0x86, 0x48][..], 0x2b),
        (&[3, 4, 0, 1, 2, 3][..], 4),
        (&[0x1d, 14, 1, 1][..], 0x80),
    ] {
        let mut bad = good.clone();
        let pos = bad.windows(needle.len()).position(|w| w == needle).unwrap();
        bad[pos] = value;
        assert!(
            x509::issuer(&bad).is_none(),
            "accepted change to {needle:x?}"
        );
    }
}

#[test]
fn validity_uses_the_x509_century_and_calendar_boundaries() {
    let template = object(2, &name(8), &[], 64);
    let pos = template
        .windows(13)
        .position(|w| w == b"240101000000Z")
        .unwrap();
    let check = |start: &[u8; 13], end: &[u8; 15], expected| {
        let mut cert = template.clone();
        cert[pos..pos + 13].copy_from_slice(start);
        cert[pos + 15..pos + 30].copy_from_slice(end);
        assert_eq!(x509::issuer(&cert).is_some(), expected, "{start:?} {end:?}");
    };
    let end = b"20500101000000Z";
    check(b"500101000000Z", b"19500101000000Z", true);
    check(b"491231235959Z", b"20491231235958Z", false);
    check(b"991231235959Z", b"20000229235959Z", true);
    check(b"240229235959Z", end, true);
    check(b"240229235959Z", b"21000229235959Z", false);
    for bad in [
        b"230229000000Z",
        b"240230000000Z",
        b"240431000000Z",
        b"240100000000Z",
        b"241301000000Z",
        b"240101240000Z",
        b"240101126000Z",
        b"240101000060Z",
        b"2X0101000000Z",
        b"240101000000+",
    ] {
        check(bad, end, false);
    }
}

#[test]
fn statement_serial_is_positive_and_keeps_sixteen_octets_even_at_rng_extremes() {
    struct Fill(u8);
    impl Rng for Fill {
        fn fill(&mut self, out: &mut [u8]) {
            out.fill(self.0);
        }
    }
    let rng = RefCell::new(TestRng(7));
    let presence = RefCell::new(AlwaysConfirm);
    let mut app = PivApplet::new(SERIAL, HASH, None, &rng, &presence);
    let mut fs = new_fs();
    select(&mut app, &mut fs);
    auth_mgm(&mut app, &mut fs);
    let slot = SLOT_SIGNATURE;
    assert_eq!(
        run(
            &mut app,
            &mut fs,
            INS_ASYM_KEYGEN,
            0,
            slot,
            &gen_template(ALGO_ECCP256)
        )
        .0,
        Sw::OK
    );
    for (byte, first) in [(0, 0x40), (0xff, 0x7f)] {
        let source = RefCell::new(Fill(byte));
        let mut app = PivApplet::new(SERIAL, HASH, None, &source, &presence);
        select(&mut app, &mut fs);
        let (sw, leaf) = run(&mut app, &mut fs, INS_ATTESTATION, slot, 0, &[]);
        assert_eq!(sw, Sw::OK);
        let (_, cert) = x509_parser::parse_x509_certificate(&leaf).unwrap();
        let mut expected = [byte; 16];
        expected[0] = first;
        assert_eq!(cert.raw_serial(), expected);
    }
}

#[test]
fn issuer_without_ski_uses_the_bit_string_and_preserves_a_long_name() {
    let rng = RefCell::new(TestRng(7));
    let presence = RefCell::new(AlwaysConfirm);
    let mut app = PivApplet::new(SERIAL, HASH, None, &rng, &presence);
    let mut fs = new_fs();
    select(&mut app, &mut fs);
    auth_mgm(&mut app, &mut fs);
    let subject = name(1007);
    let issuer = object(1, &subject, &[], 64);
    assert_eq!(put_object(&mut app, &mut fs, CERT, &issuer), Sw::OK);
    assert_eq!(certificate(&mut app, &mut fs), issuer);
    let slot = SLOT_SIGNATURE;
    assert_eq!(
        run(
            &mut app,
            &mut fs,
            INS_ASYM_KEYGEN,
            0,
            slot,
            &gen_template(ALGO_ECCP384)
        )
        .0,
        Sw::OK
    );
    let (sw, leaf) = run(&mut app, &mut fs, INS_ATTESTATION, slot, 0, &[]);
    assert_eq!(sw, Sw::OK);
    let (tail, cert) = x509_parser::parse_x509_certificate(&leaf).unwrap();
    assert!(tail.is_empty());
    assert_eq!(cert.issuer().as_raw(), subject);
    assert_eq!(cert.raw_serial().len(), 16);
    let aki = cert
        .extensions()
        .iter()
        .find(|e| e.oid.to_id_string() == "2.5.29.35")
        .unwrap();
    assert_eq!(
        aki.value,
        tlv(0x30, &tlv(0x80, &cfbk_crypto::sha1(&[1, 2, 3])))
    );
}
