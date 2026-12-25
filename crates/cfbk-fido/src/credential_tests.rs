// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use cfbk_fs::storage::faults::{Cut, RemoveStuck};
use cfbk_fs::storage::ram::RamStorage;

fn dev() -> Device<'static> {
    Device {
        serial_hash: &[0xAB; 32],
        serial_id: &[1, 2, 3, 4, 5, 6, 7, 8],
        otp_key: None,
        latched: false,
    }
}

const SEED: [u8; 32] = [0x42; 32];
const IV: [u8; 12] = [0x11; 12];

#[path = "credential_record_tests.rs"]
mod records;

#[test]
fn a_small_credential_fits_its_exact_output_and_refuses_each_shorter_window() {
    let d = dev();
    let rp_hash = sha256(b"example.com");
    let mut large = [0; 512];
    let n = credential_create(&SEED, &d, &input(), &rp_hash, &IV, &mut large).unwrap();
    let mut exact = vec![0; n];
    assert_eq!(
        credential_create(&SEED, &d, &input(), &rp_hash, &IV, &mut exact),
        Ok(n)
    );
    assert_eq!(exact, large[..n]);
    for room in 0..n {
        let mut short = vec![0x55; room];
        assert_eq!(
            credential_create(&SEED, &d, &input(), &rp_hash, &IV, &mut short),
            Err(Error::NoMemory),
            "output capacity {room}"
        );
    }
}

pub(crate) fn legacy_box_at_limit(seed: &[u8; 32], d: &Device) -> [u8; 748] {
    let rp_hash = sha256(b"example.com");
    let mut plain = [0; 700];
    let mut encoder = Encoder::new(Cursor::new(&mut plain[..]));
    encode_body(&mut encoder, &input()).unwrap();
    let n = encoder.writer().position();
    plain[0] += 1;
    let mut tail = Encoder::new(Cursor::new(&mut plain[n..]));
    tail.u8(12)
        .unwrap()
        .bytes(&vec![0x55; 700 - n - 4])
        .unwrap();
    assert_eq!(n + tail.writer().position(), 700);
    let mut boxed = [0; 748];
    boxed[..4].copy_from_slice(&[0xf1, 0xd0, 2, 2]);
    boxed[4..16].copy_from_slice(&IV);
    boxed[16..716].copy_from_slice(&plain);
    let mut key = derive_chacha_key(seed, CRED_PROTO);
    let tag = chacha20poly1305_encrypt(key.expose(), &IV, &rp_hash, &mut boxed[16..716]);
    key.wipe();
    boxed[716..732].copy_from_slice(&tag);
    let silent = silent_tag(d, &boxed[..732], &rp_hash).unwrap();
    boxed[732..].copy_from_slice(&silent);
    boxed
}

#[test]
fn an_authenticated_legacy_box_at_the_advertised_limit_still_loads() {
    let rp_hash = sha256(b"example.com");
    let boxed = legacy_box_at_limit(&SEED, &dev());
    let mut scratch = [0; CRED_BOX_MAX];
    let loaded = credential_load(&SEED, &boxed, &rp_hash, &mut scratch).unwrap();
    assert_eq!(loaded.rp_id, "example.com");
    assert_eq!(loaded.user_id, input().user_id);
    assert_eq!(loaded.user_name, "alice");
    assert_eq!(loaded.alg, ALG_ES256);
}

#[test]
fn unknown_nested_credential_fields_preserve_the_following_owner_and_policy() {
    let mut buffer = [0; 128];
    let mut e = Encoder::new(Cursor::new(&mut buffer[..]));
    e.map(4)
        .unwrap()
        .u8(12)
        .unwrap()
        .array(2)
        .unwrap()
        .map(0)
        .unwrap()
        .null()
        .unwrap();
    e.u8(1)
        .unwrap()
        .str("example.com")
        .unwrap()
        .u8(3)
        .unwrap()
        .bytes(b"user")
        .unwrap();
    e.u8(7)
        .unwrap()
        .map(2)
        .unwrap()
        .str("future")
        .unwrap()
        .array(2)
        .unwrap()
        .map(0)
        .unwrap()
        .null()
        .unwrap();
    e.str("credProtect").unwrap().u8(3).unwrap();
    let n = e.writer().position();
    let req = parse_body(&buffer[..n]).unwrap();
    assert_eq!(req.rp_id, "example.com");
    assert_eq!(req.user_id, b"user");
    assert_eq!(req.ext.cred_protect, 3);
    assert!(parse_body(&[0xa1, 12, 0x82, 0xf6]).is_none());
    assert!(parse_body(&[0xa1, 7, 0xa1, 0x61, b'x', 0x82, 0xf6]).is_none());
}

#[test]
fn empty_short_and_foreign_slots_cannot_replace_the_new_account() {
    let hash = sha256(b"example.com");
    let mut boxed = [0; 512];
    let n = credential_create(&SEED, &dev(), &input(), &hash, &IV, &mut boxed).unwrap();
    for old in [vec![], vec![0; RECORD_PREFIX - 1], vec![0; RECORD_PREFIX]] {
        let mut fs = Fs::new(RamStorage::new());
        fs.put(EF_CRED, &old).unwrap();
        credential_store(
            &SEED,
            &dev(),
            &mut fs,
            &mut SeqRng(1),
            &boxed[..n],
            &hash,
            "example.com",
            input().user_id,
            &[],
        )
        .unwrap();
        let mut saved = [0; CRED_REC_MAX];
        let written = fs.read(EF_CRED + 1, &mut saved).unwrap();
        let mut scratch = [0; CRED_REC_MAX];
        let loaded = credential_load(
            &SEED,
            cred_record_box(&saved[..written]),
            &hash,
            &mut scratch,
        )
        .unwrap();
        assert_eq!(loaded.rp_id, "example.com");
        assert_eq!(loaded.user_id, input().user_id);
        assert_eq!(rp_count(&mut fs, &hash), Ok(1));
        let mut medium = fs.into_storage();
        let mut retained = vec![0; old.len()];
        assert_eq!(medium.read(EF_CRED, &mut retained), Some(old.len()));
        assert_eq!(retained, old);
    }
}

#[test]
fn relying_party_count_distinguishes_foreign_short_and_unread_records() {
    let hash = sha256(b"example.com");
    let foreign = sha256(b"other.com");
    let mut record = vec![1];
    record.extend_from_slice(&foreign);
    for value in [&record[..], &[1][..]] {
        let mut fs = Fs::new(RamStorage::new());
        fs.put(EF_RP, value).unwrap();
        let generation = fs.write_gen();
        assert_eq!(rp_count(&mut fs, &hash), Ok(0));
        assert_eq!(fs.write_gen(), generation);
    }
    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    fs.scan();
    fs.put(EF_RP, &record).unwrap();
    let generation = fs.write_gen();
    medium.stick(Some(EF_RP));
    assert_eq!(rp_count(&mut fs, &hash), Err(Error::MemoryFatal));
    assert_eq!(fs.write_gen(), generation);
    medium.stick(None);
    assert_eq!(rp_count(&mut fs, &foreign), Ok(1));
}

#[test]
fn an_unauthentic_stored_box_is_not_mistaken_for_the_account_being_replaced() {
    let hash = sha256(b"example.com");
    let mut fs = Fs::new(RamStorage::new());
    let mut rng = SeqRng(1);
    let mut boxed = [0; 512];
    let n = credential_create(&SEED, &dev(), &input(), &hash, &IV, &mut boxed).unwrap();
    credential_store(
        &SEED,
        &dev(),
        &mut fs,
        &mut rng,
        &boxed[..n],
        &hash,
        "example.com",
        input().user_id,
        &[],
    )
    .unwrap();
    let mut old = [0; CRED_REC_MAX];
    let size = fs.read(EF_CRED, &mut old).unwrap();
    let cipher = size - cred_record_box(&old[..size]).len() + IV_LEN;
    old[cipher] ^= 1;
    fs.put(EF_CRED, &old[..size]).unwrap();
    let n = credential_create(&SEED, &dev(), &input(), &hash, &[0x22; 12], &mut boxed).unwrap();
    credential_store(
        &SEED,
        &dev(),
        &mut fs,
        &mut rng,
        &boxed[..n],
        &hash,
        "example.com",
        input().user_id,
        &[],
    )
    .unwrap();
    let mut retained = [0; CRED_REC_MAX];
    assert_eq!(fs.read(EF_CRED, &mut retained), Some(size));
    assert_eq!(retained, old);
    let mut added = [0; CRED_REC_MAX];
    let size = fs.read(EF_CRED + 1, &mut added).unwrap();
    let mut scratch = [0; CRED_REC_MAX];
    let loaded =
        credential_load(&SEED, cred_record_box(&added[..size]), &hash, &mut scratch).unwrap();
    assert_eq!(loaded.user_id, input().user_id);
    assert_eq!(rp_count(&mut fs, &hash), Ok(2));
}

#[test]
fn resident_id_escapes_a_reproducible_legacy_marker_collision() {
    let input = 6_760_416_248u64.to_le_bytes();
    let digest = hmac_sha512(dev().serial_id, &input);
    assert_eq!(&digest[4..8], CRED_PROTO_RESIDENT);
    let id = derive_resident(&input, &dev());
    assert!(!is_resident(&id));
    let mut expected = [0; CRED_RESIDENT_LEN];
    expected.copy_from_slice(&digest[..CRED_RESIDENT_LEN]);
    expected[4] ^= 1;
    assert_eq!(id, expected);
    assert_eq!(derive_resident(&input, &dev()), id);
    assert_eq!(resident_key_input(b"resealed box", Some(&id)), id);
}

#[test]
fn legacy_resident_records_keep_their_box_without_a_public_cache() {
    let hash = sha256(b"example.com");
    for version in [0, RESIDENT_VERSION_V2, RESIDENT_VERSION_V3] {
        let id = legacy_resident_id(b"old credential", &dev(), version);
        let mut out = [0; 512];
        let n = compose_cred_record(&hash, &id, &[4; 65], b"box", &mut out).unwrap();
        assert_eq!(cred_record_box(&out[..n]), b"box");
        if version == RESIDENT_VERSION_V3 {
            assert_eq!(cred_record_pubkey(&out[..n]), Some(&[4; 65][..]));
        } else {
            assert_eq!(n, RECORD_PREFIX + 3);
            assert_eq!(cred_record_pubkey(&out[..n]), None);
        }
    }
}

#[test]
fn a_p521_public_point_fits_the_resident_record_trailer() {
    let key = crate::ec::CredKey::from_raw(crate::consts::CURVE_P521 as i64, &[1; 66]).unwrap();
    let mut point = [0; 133];
    assert_eq!(key.public_point(&mut point), Some(133));
    let hash = sha256(b"example.com");
    let id = legacy_resident_id(b"old credential", &dev(), RESIDENT_VERSION_V3);
    let mut out = [0; 512];
    let n = compose_cred_record(&hash, &id, &point, b"box", &mut out).unwrap();
    assert_eq!(cred_record_pubkey(&out[..n]), Some(&point[..]));
    assert_eq!(cred_record_box(&out[..n]), b"box");
}

#[test]
fn short_rp_and_nickname_outputs_refuse_without_partial_writes() {
    let hash = sha256(b"example.com");
    for room in [0, IV_LEN + TAG_LEN - 1, IV_LEN + TAG_LEN + 2] {
        let mut out = [0xa5; NICK_BOX_MAX];
        assert!(seal_rp_id(&SEED, "example.com", &hash, &mut out[..room]).is_err());
        assert_eq!(out, [0xa5; NICK_BOX_MAX]);
        assert!(seal_nick(&SEED, &hash, "Work", &mut out[..room]).is_err());
        assert_eq!(out, [0xa5; NICK_BOX_MAX]);
    }
}

#[test]
fn rp_migration_keeps_unopenable_or_unboxable_records_unchanged() {
    let hash = sha256(b"example.com");
    let mut fs = Fs::new(RamStorage::new());
    migrate_rp_seal(&dev(), &mut fs);
    fs.put(EF_RP, &[1]).unwrap();
    let generation = fs.write_gen();
    migrate_rp_seal(&dev(), &mut fs);
    assert_eq!(fs.write_gen(), generation);
    crate::seed::ensure_seed(&dev(), &mut fs, &mut SeqRng(7)).unwrap();
    for record in [
        vec![1],
        [&[1][..], &hash, &[0xff; 28][..]].concat(),
        [&[1][..], &hash, &[b'x'; RP_ID_MAX + 1][..]].concat(),
    ] {
        fs.put(EF_RP, &record).unwrap();
        let generation = fs.write_gen();
        migrate_rp_seal(&dev(), &mut fs);
        let mut after = [0; RP_REC_MAX];
        assert_eq!(fs.read(EF_RP, &mut after), Some(record.len()));
        assert_eq!(&after[..record.len()], &record);
        assert_eq!(fs.write_gen(), generation);
    }
}

fn input() -> CredInput<'static> {
    CredInput {
        rp_id: "example.com",
        user_id: &[0xDE, 0xAD, 0xBE, 0xEF],
        user_name: "alice",
        user_display_name: "Alice Smith",
        use_sign_count: true,
        rk: false,
        created_ms: 12345,
        alg: ALG_ES256,
        curve: CURVE_P256 as i64,
        ext: CredExt::default(),
    }
}

#[test]
fn create_load_roundtrip() {
    let d = dev();
    let rp_hash = sha256(b"example.com");
    let mut out = [0u8; 512];
    let len = credential_create(&SEED, &d, &input(), &rp_hash, &IV, &mut out).unwrap();
    // Prefix-free: the box now opens with the iv and carries no cleartext marker.
    assert_eq!(&out[..IV_LEN], &IV);
    assert_ne!(&out[..PROTO_LEN], CRED_PROTO);

    let mut scratch = [0u8; 512];
    let c = credential_load(&SEED, &out[..len], &rp_hash, &mut scratch).unwrap();
    assert_eq!(c.rp_id, "example.com");
    assert_eq!(c.user_id, &[0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(c.user_name, "alice");
    assert_eq!(c.user_display_name, "Alice Smith");
    assert!(c.use_sign_count);
    assert_eq!(c.alg, ALG_ES256);
    assert_eq!(c.curve, CURVE_P256 as i64);
}

#[test]
fn non_p256_alg_curve_roundtrip() {
    use crate::consts::{ALG_ES512, CURVE_P521};
    let d = dev();
    let rp_hash = sha256(b"example.com");
    let mut inp = input();
    inp.alg = ALG_ES512;
    inp.curve = CURVE_P521 as i64;
    let mut out = [0u8; 512];
    let len = credential_create(&SEED, &d, &inp, &rp_hash, &IV, &mut out).unwrap();
    let mut scratch = [0u8; 512];
    let c = credential_load(&SEED, &out[..len], &rp_hash, &mut scratch).unwrap();
    assert_eq!(c.alg, ALG_ES512);
    assert_eq!(c.curve, CURVE_P521 as i64);
}

#[test]
fn curve_explicit_alg_on_p256_survives_the_box() {
    use crate::consts::{ALG_ES256, ALG_ESP256, CURVE_P256};
    let d = dev();
    let rp_hash = sha256(b"example.com");
    let mut out = [0u8; 512];
    let mut scratch = [0u8; 512];

    // P-256 is the default curve, so the alg used to be dropped on the way in and
    // reconstructed as ES256 — which is right for -7 and wrong for -9. credMgmt
    // re-emits the COSE key from the record, so a dropped -9 would come back as -7
    // long after the RP was told otherwise.
    let mut inp = input();
    inp.alg = ALG_ESP256;
    inp.curve = CURVE_P256 as i64;
    let len = credential_create(&SEED, &d, &inp, &rp_hash, &IV, &mut out).unwrap();
    let c = credential_load(&SEED, &out[..len], &rp_hash, &mut scratch).unwrap();
    assert_eq!(c.alg, ALG_ESP256);
    assert_eq!(c.curve, CURVE_P256 as i64);

    // And the classic spelling still writes no alg at all, so a box an older build
    // wrote — which carries no key 9 — keeps decoding as ES256/P-256.
    let mut plain = input();
    plain.alg = ALG_ES256;
    plain.curve = CURVE_P256 as i64;
    let plen = credential_create(&SEED, &d, &plain, &rp_hash, &IV, &mut out).unwrap();
    let p = credential_load(&SEED, &out[..plen], &rp_hash, &mut scratch).unwrap();
    assert_eq!(p.alg, ALG_ES256);
    assert!(
        plen < len,
        "the default pair must still cost no record bytes"
    );
}

#[test]
fn extensions_roundtrip_through_box() {
    let d = dev();
    let rp_hash = sha256(b"example.com");
    let mut inp = input();
    inp.rk = true;
    inp.ext = CredExt {
        cred_protect: 2,
        cred_blob: &[0xBE, 0xEF, 0x42],
        hmac_secret: true,
        large_blob_key: true,
        third_party_payment: true,
    };
    let mut out = [0u8; 512];
    let len = credential_create(&SEED, &d, &inp, &rp_hash, &IV, &mut out).unwrap();

    let mut scratch = [0u8; 512];
    let c = credential_load(&SEED, &out[..len], &rp_hash, &mut scratch).unwrap();
    assert_eq!(c.ext.cred_protect, 2);
    assert_eq!(c.ext.cred_blob, &[0xBE, 0xEF, 0x42]);
    assert!(c.ext.hmac_secret);
    assert!(c.ext.large_blob_key);
    assert!(c.ext.third_party_payment);
    assert!(c.rk);
}

#[test]
fn oversized_cred_blob_is_dropped() {
    let d = dev();
    let rp_hash = sha256(b"example.com");
    let big = [0u8; MAX_CREDBLOB_LENGTH + 1];
    let mut inp = input();
    inp.ext.cred_blob = &big;
    let mut out = [0u8; 512];
    let len = credential_create(&SEED, &d, &inp, &rp_hash, &IV, &mut out).unwrap();
    let mut scratch = [0u8; 512];
    let c = credential_load(&SEED, &out[..len], &rp_hash, &mut scratch).unwrap();
    assert!(
        c.ext.cred_blob.is_empty(),
        "oversized credBlob is not sealed"
    );
}

#[test]
fn wrong_rp_hash_fails_to_decrypt() {
    let d = dev();
    let rp_hash = sha256(b"example.com");
    let mut out = [0u8; 512];
    let len = credential_create(&SEED, &d, &input(), &rp_hash, &IV, &mut out).unwrap();
    let other = sha256(b"evil.com");
    let mut scratch = [0u8; 512];
    assert!(credential_load(&SEED, &out[..len], &other, &mut scratch).is_none());
}

#[test]
fn tampered_box_fails() {
    let d = dev();
    let rp_hash = sha256(b"example.com");
    let mut out = [0u8; 512];
    let len = credential_create(&SEED, &d, &input(), &rp_hash, &IV, &mut out).unwrap();
    out[IV_LEN] ^= 0x01; // flip the first ciphertext byte
    let mut scratch = [0u8; 512];
    assert!(credential_load(&SEED, &out[..len], &rp_hash, &mut scratch).is_none());
}

#[test]
fn box_has_no_cleartext_fingerprint() {
    // The point of the format: two credentials for the SAME rp+user share no fixed
    // prefix — the id is indistinguishable from random, like a YubiKey's. A flash
    // dump or a colluding RP can't fingerprint the model/device off a leading marker.
    let d = dev();
    let rp_hash = sha256(b"example.com");
    let mut a = [0u8; 512];
    let mut b = [0u8; 512];
    let la = credential_create(&SEED, &d, &input(), &rp_hash, &[0x11; 12], &mut a).unwrap();
    let lb = credential_create(&SEED, &d, &input(), &rp_hash, &[0x22; 12], &mut b).unwrap();
    assert_ne!(&a[..PROTO_LEN], CRED_PROTO, "no f1d00202 marker");
    assert_ne!(&b[..PROTO_LEN], CRED_PROTO);
    assert_ne!(&a[..4], &b[..4], "different ivs → different leading bytes");
    // A non-rk box must not look like a resident id either.
    assert!(!is_resident(&a[..la]));
    assert!(!is_resident(&b[..lb]));
}

#[test]
fn legacy_is22_box_still_loads() {
    // A credential a relying party registered before the prefix-free format: the
    // f1d00202-prefixed, silent-tagged proto-0x02 box. Its ciphertext + poly tag
    // are byte-identical to the new format (same key label, iv, AAD, plaintext) —
    // only the 4-byte prefix and the silent tag (over the longer prefix) differ.
    let d = dev();
    let rp_hash = sha256(b"example.com");
    let mut newbox = [0u8; 512];
    let nlen = credential_create(&SEED, &d, &input(), &rp_hash, &IV, &mut newbox).unwrap();
    let core = nlen - SILENT_TAG_LEN; // iv ‖ ct ‖ poly
    let mut old = [0u8; 512];
    old[..PROTO_LEN].copy_from_slice(CRED_PROTO);
    old[PROTO_LEN..PROTO_LEN + core].copy_from_slice(&newbox[..core]);
    let st = silent_tag(&d, &old[..PROTO_LEN + core], &rp_hash).unwrap();
    old[PROTO_LEN + core..PROTO_LEN + core + SILENT_TAG_LEN].copy_from_slice(&st);
    let olen = PROTO_LEN + core + SILENT_TAG_LEN;
    assert_eq!(&old[..PROTO_LEN], CRED_PROTO); // it IS the legacy framing

    let mut scratch = [0u8; 512];
    let c = credential_load(&SEED, &old[..olen], &rp_hash, &mut scratch).unwrap();
    assert_eq!(c.rp_id, "example.com");
    assert_eq!(c.user_id, &[0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(c.user_name, "alice");
}

#[test]
fn legacy_non_silent_box_still_loads() {
    // The oldest framing: proto ‖ iv ‖ ct ‖ poly, no silent tag, key from the
    // on-wire proto. Confirm the fallback trial still opens it.
    let rp_hash = sha256(b"example.com");
    let older_proto = b"\xf1\xd0\x02\x01";
    let mut boxbuf = [0u8; 512];
    boxbuf[..PROTO_LEN].copy_from_slice(older_proto);
    boxbuf[PROTO_LEN..HEAD_LEN].copy_from_slice(&IV);
    let rs = {
        let mut enc = Encoder::new(Cursor::new(&mut boxbuf[HEAD_LEN..512 - TAG_LEN]));
        encode_body(&mut enc, &input()).unwrap();
        enc.writer().position()
    };
    let mut key = derive_chacha_key(&SEED, older_proto);
    let tag = chacha20poly1305_encrypt(
        key.expose(),
        &IV,
        &rp_hash,
        &mut boxbuf[HEAD_LEN..HEAD_LEN + rs],
    );
    key.wipe();
    boxbuf[HEAD_LEN + rs..HEAD_LEN + rs + TAG_LEN].copy_from_slice(&tag);
    let blen = HEAD_LEN + rs + TAG_LEN;

    let mut scratch = [0u8; 512];
    let c = credential_load(&SEED, &boxbuf[..blen], &rp_hash, &mut scratch).unwrap();
    assert_eq!(c.rp_id, "example.com");
    assert_eq!(c.user_name, "alice");
}

#[test]
fn hmac_key_deterministic_uv_halves_differ() {
    let box1 = [0x55u8; 80];
    let mut box2 = box1;
    box2[40] ^= 0xFF;
    let k1 = derive_hmac_key(&SEED, &box1);
    assert_eq!(
        crate::bare(&k1),
        crate::bare(derive_hmac_key(&SEED, &box1)),
        "deterministic"
    );
    // The CredRandomWithUV ([32..64]) and CredRandomWithoutUV ([0..32]) differ.
    assert_ne!(&k1.expose()[..32], &k1.expose()[32..]);
    // A different box yields a different cred_random.
    assert_ne!(crate::bare(&k1), crate::bare(derive_hmac_key(&SEED, &box2)));
    // The proto prefix (first 4 bytes) is folded in, so it is path-sensitive.
    assert_ne!(
        crate::bare(derive_hmac_key(&SEED, &box1)),
        crate::bare(derive_hmac_key(&[0x43; 32], &box1))
    );
}

#[test]
fn large_blob_key_deterministic_and_box_sensitive() {
    let box1 = [0x55u8; 80];
    let mut box2 = box1;
    box2[10] ^= 0xFF;
    let k1 = derive_large_blob_key(&SEED, &box1);
    assert_eq!(k1, derive_large_blob_key(&SEED, &box1));
    assert_ne!(k1, derive_large_blob_key(&SEED, &box2));
    assert_ne!(k1, derive_hmac_key(&SEED, &box1).expose()[..32]);
}

/// A pre-v4 (v1/v2/v3) resident id, as older firmware wrote it:
/// `serial-derived(4) ‖ f1d00203 ‖ version ‖ 00 ‖ HMAC-chain(32)`. Used to prove
/// the v4 dispatch keeps those already-provisioned ids working.
fn legacy_resident_id(cred_id: &[u8], d: &Device, version: u8) -> [u8; CRED_RESIDENT_LEN] {
    const HEADER: usize = 10; // serial(4) ‖ f1d00203(4) ‖ version(1) ‖ 00
    let mut outk = [0u8; CRED_RESIDENT_LEN];
    let h0 = hmac_sha256(&[0u8; 32], d.serial_id);
    outk[..32].copy_from_slice(&h0);
    outk[4..8].copy_from_slice(CRED_PROTO_RESIDENT);
    outk[RESIDENT_VERSION_IDX] = version;
    outk[9] = 0;
    let mut chain = [0u8; 32];
    chain.copy_from_slice(&outk[HEADER..]);
    chain = hmac_sha256(&chain, b"SLIP-0022");
    chain = hmac_sha256(&chain, &cred_id[..PROTO_LEN]);
    chain = hmac_sha256(&chain, b"resident");
    chain = hmac_sha256(&chain, cred_id);
    outk[HEADER..].copy_from_slice(&chain);
    outk
}

#[test]
fn resident_id_is_random_and_carries_no_fingerprint() {
    let d = dev();
    let r1 = derive_resident(&[0x55u8; 80], &d);
    let r2 = derive_resident(&[0xAAu8; 80], &d);
    // Deterministic per box, 42 bytes.
    assert_eq!(r1, derive_resident(&[0x55u8; 80], &d));
    assert_eq!(r1.len(), CRED_RESIDENT_LEN);
    // No legacy model marker, and never mistakable for a legacy id.
    assert_ne!(&r1[4..8], CRED_PROTO_RESIDENT);
    assert!(!is_resident(&r1));
    // No device-constant header: the old scheme put HMAC(0,serial)[..4] at [0..4],
    // shared by every id on the device (a cross-RP correlation handle). Gone now.
    let old_header = hmac_sha256(&[0u8; 32], d.serial_id);
    assert_ne!(&r1[..4], &old_header[..4]);
    // Two credentials on the SAME device share no fixed prefix — like a YubiKey's.
    assert_ne!(&r1[..10], &r2[..10]);
    // ...and share nothing ANYWHERE, not just in the prefix this test used to check.
    assert!(
        r1.iter().zip(r2.iter()).filter(|(a, b)| a == b).count() < CRED_RESIDENT_LEN / 2,
        "two ids from one device must not correlate"
    );

    // run-26: no byte may be recomputable from the others. The previous scheme set
    // id[32..42] = HMAC(id[0..32], "resident-id")[..10] — keyed by the *published*
    // half — so any RP holding an id could verify that relation offline and
    // fingerprint the model. Every byte must be keyed by a secret the RP never sees.
    for id in [&r1, &r2] {
        let head: [u8; 32] = id[..32].try_into().unwrap();
        let derived = hmac_sha256(&head, b"resident-id");
        assert_ne!(
            &id[32..],
            &derived[..CRED_RESIDENT_LEN - 32],
            "the tail must not be a public function of the head"
        );
    }
}

/// The id must change if the device secret does — otherwise it is keyed by
/// something an attacker could supply, not by the device.
#[test]
fn resident_id_is_bound_to_the_device_secret() {
    let mut other = dev();
    other.serial_id = &[0x99u8; 8];
    let same_box = [0x55u8; 80];
    assert_ne!(
        derive_resident(&same_box, &dev()),
        derive_resident(&same_box, &other)
    );
}

#[test]
fn legacy_resident_ids_still_dispatch_correctly() {
    let d = dev();
    let box1 = [0x55u8; 80];
    // v3 legacy id: marker present, version ≥ v2 → keys off the stable id.
    let v3 = legacy_resident_id(&box1, &d, RESIDENT_VERSION_V3);
    assert!(is_resident(&v3));
    assert_eq!(resident_key_input(&box1, Some(&v3[..])), &v3[..]);
    // v1 legacy id: marker present, version 0 → keys off the BOX (old pubkey verifies).
    let v1 = legacy_resident_id(&box1, &d, 0);
    assert!(is_resident(&v1));
    assert_eq!(resident_key_input(&box1, Some(&v1[..])), &box1[..]);
    // v4 id: no marker → keys off the id, never mistaken for v1-off-box.
    let v4 = derive_resident(&box1, &d);
    assert!(!is_resident(&v4));
    assert_eq!(resident_key_input(&box1, Some(&v4[..])), &v4[..]);
}

// A v4 resident id is the key input regardless of the (resealed) box, so the
// signing / hmac-secret / largeBlobKey derivations are identical across an
// updateUserInformation box swap; a legacy v1 id still follows the box; a
// non-resident box has no id. Also pins per-credential key uniqueness.
#[test]
fn resident_key_input_reseal_stable_and_v1_follows_box() {
    use crate::keyderiv::fido_load_key;
    let d = dev();
    // Two DIFFERENT boxes, as an updateUserInformation reseal (fresh IV) yields.
    let box1 = [0x55u8; 80];
    let box2 = [0xAAu8; 80];

    let rid = derive_resident(&box1, &d);
    assert!(!is_resident(&rid)); // v4, prefix-free

    // v4: the key input is the STABLE id, independent of the box.
    let ki1 = resident_key_input(&box1, Some(&rid[..]));
    let ki2 = resident_key_input(&box2, Some(&rid[..]));
    assert_eq!(ki1, &rid[..]);
    assert_eq!(ki2, &rid[..]);
    assert_eq!(
        crate::bare(fido_load_key(&SEED, ki1)),
        crate::bare(fido_load_key(&SEED, ki2)),
        "signing key stable across reseal"
    );
    assert_eq!(
        crate::bare(derive_hmac_key(&SEED, ki1)),
        crate::bare(derive_hmac_key(&SEED, ki2)),
        "hmac-secret stable across reseal"
    );
    assert_eq!(
        derive_large_blob_key(&SEED, ki1),
        derive_large_blob_key(&SEED, ki2),
        "largeBlobKey stable across reseal"
    );

    // Legacy v1 (marker, version 0): the key input is the box, so an older
    // credential's RP-stored pubkey keeps verifying — no regression.
    let v1 = legacy_resident_id(&box1, &d, 0);
    assert_eq!(resident_key_input(&box1, Some(&v1[..])), &box1[..]);
    assert_eq!(resident_key_input(&box2, Some(&v1[..])), &box2[..]);

    // Non-resident credential: no resident id → the box.
    assert_eq!(resident_key_input(&box1, None), &box1[..]);

    // Uniqueness: two distinct credentials get distinct ids → distinct keys.
    let rid_other = derive_resident(&box2, &d);
    assert_ne!(rid, rid_other);
    assert_ne!(
        crate::bare(fido_load_key(&SEED, &rid[..])),
        crate::bare(fido_load_key(&SEED, &rid_other[..]))
    );
}

#[test]
fn store_then_dedup_and_rp_count() {
    let d = dev();
    let mut fs: Fs<RamStorage> = Fs::new(RamStorage::new());
    let rp_hash = sha256(b"example.com");

    let mut out = [0u8; 512];
    let len = credential_create(&SEED, &d, &input(), &rp_hash, &IV, &mut out).unwrap();
    credential_store(
        &SEED,
        &d,
        &mut fs,
        &mut SeqRng(7),
        &out[..len],
        &rp_hash,
        "example.com",
        &[0xDE, 0xAD, 0xBE, 0xEF],
        &[],
    )
    .unwrap();

    // Stored in the first EF_CRED slot: rp_hash ‖ resident(v3) ‖ len(=0) ‖ box.
    assert!(fs.has_data(EF_CRED));
    let mut rec = [0u8; 1024];
    let n = fs.read(EF_CRED, &mut rec).unwrap();
    assert_eq!(&rec[..32], &rp_hash[..]);
    assert_eq!(n, RECORD_PREFIX + 1 + len);
    // EF_RP created with count 1.
    let mut rp = [0u8; 256];
    let m = fs.read(EF_RP, &mut rp).unwrap();
    assert_eq!(rp[0], 1);
    assert_eq!(&rp[1..33], &rp_hash[..]);
    // The rpId domain tail is boxed under the seed: not cleartext on flash,
    // but it un-boxes back to the original domain.
    assert_ne!(&rp[RP_PREFIX..m], b"example.com");
    let mut scratch = [0u8; 256];
    let (domain, was_boxed) =
        unseal_rp_id(&SEED, &rp_hash, &rp[RP_PREFIX..m], &mut scratch).unwrap();
    assert_eq!(domain, "example.com");
    assert!(was_boxed);

    // Re-registering the SAME user reuses the slot (no new RP record / count bump).
    let iv2 = [0x22u8; 12];
    let len2 = credential_create(&SEED, &d, &input(), &rp_hash, &iv2, &mut out).unwrap();
    credential_store(
        &SEED,
        &d,
        &mut fs,
        &mut SeqRng(7),
        &out[..len2],
        &rp_hash,
        "example.com",
        &[0xDE, 0xAD, 0xBE, 0xEF],
        &[],
    )
    .unwrap();
    assert!(!fs.has_data(EF_CRED + 1)); // still one credential slot used
    let m2 = fs.read(EF_RP, &mut rp).unwrap();
    assert_eq!(rp[0], 1, "same user must not bump the rp count");
    assert_eq!(m2, m);
}

#[test]
fn v3_record_roundtrips_box_and_cached_pubkey() {
    let d = dev();
    let rp_hash = sha256(b"example.com");
    let mut boxbuf = [0u8; 512];
    let box_len = credential_create(&SEED, &d, &input(), &rp_hash, &IV, &mut boxbuf).unwrap();

    // Store with a cached point (a 65-byte stand-in): the record must carry the
    // length-prefixed trailer, and both the box and the point must read back.
    let point = [0x04u8; 65];
    let mut fs: Fs<RamStorage> = Fs::new(RamStorage::new());
    credential_store(
        &SEED,
        &d,
        &mut fs,
        &mut SeqRng(7),
        &boxbuf[..box_len],
        &rp_hash,
        "example.com",
        &[1, 2, 3],
        &point,
    )
    .unwrap();

    let mut rec = [0u8; 1024];
    let n = fs.read(EF_CRED, &mut rec).unwrap();
    assert_eq!(n, RECORD_PREFIX + 1 + point.len() + box_len);
    assert_eq!(cred_record_pubkey(&rec[..n]), Some(&point[..]));
    // The box after the trailer still decrypts to the stored credential.
    let mut scratch = [0u8; 1024];
    assert!(credential_load(&SEED, cred_record_box(&rec[..n]), &rp_hash, &mut scratch).is_some());
}

#[test]
fn nick_seal_roundtrip_and_binds_to_rp() {
    let rp_hash = sha256(b"github.com");
    let mut out = [0u8; NICK_BOX_MAX];
    let len = seal_nick(&SEED, &rp_hash, "Work GitHub", &mut out).unwrap();
    // Not cleartext on flash.
    assert!(!out[..len].windows(11).any(|w| w == b"Work GitHub"));

    let mut plain = [0u8; RP_NICK_MAX_LEN];
    let got = unseal_nick(&SEED, &rp_hash, &out[..len], &mut plain).unwrap();
    assert_eq!(got, "Work GitHub");

    // The rpIdHash is the AEAD's AAD, so the box won't open under another RP — this
    // is the slot-reuse guard a stale leftover hits.
    let other = sha256(b"evil.com");
    let mut p2 = [0u8; RP_NICK_MAX_LEN];
    assert!(unseal_nick(&SEED, &other, &out[..len], &mut p2).is_none());
}

#[test]
fn nick_rename_draws_a_fresh_iv() {
    // The synthetic IV is plaintext-bound, so renaming to a different value uses a
    // different IV — never reusing a nonce against a changed plaintext.
    let rp_hash = sha256(b"github.com");
    let mut a = [0u8; NICK_BOX_MAX];
    let mut b = [0u8; NICK_BOX_MAX];
    seal_nick(&SEED, &rp_hash, "first", &mut a).unwrap();
    seal_nick(&SEED, &rp_hash, "secnd", &mut b).unwrap();
    assert_ne!(
        a[..IV_LEN],
        b[..IV_LEN],
        "different plaintext → different IV"
    );
}

#[test]
fn nick_too_long_is_rejected_by_seal() {
    let rp_hash = sha256(b"github.com");
    let mut out = [0u8; NICK_BOX_MAX + 64];
    let long = [b'a'; RP_NICK_MAX_LEN + 1];
    let long = core::str::from_utf8(&long).unwrap();
    assert!(seal_nick(&SEED, &rp_hash, long, &mut out).is_err());
}

// `truncate_utf8` must never panic and must return a char-boundary byte-prefix
// no longer than `max`. The function's domain is small, so prove it by
// EXHAUSTION over a stress alphabet spanning every UTF-8 length class (1..4
// bytes), for every string of up to 3 such chars and every cap 0..=input len.
#[test]
fn truncate_utf8_is_exhaustively_safe() {
    // ASCII 'a' (1B), 'é' (2B), '€' (3B), '𝔸' (4B) — one representative per class.
    let alphabet = ['a', 'é', '€', '𝔸'];
    let mut corpus = std::vec::Vec::new();
    corpus.push(std::string::String::new());
    for &a in &alphabet {
        corpus.push(a.to_string());
        for &b in &alphabet {
            corpus.push(std::format!("{a}{b}"));
            for &c in &alphabet {
                corpus.push(std::format!("{a}{b}{c}"));
            }
        }
    }
    for s in &corpus {
        for max in 0..=s.len() + 1 {
            let t = truncate_utf8(s, max);
            assert!(t.len() <= max, "{s:?} @ {max}: len {} > cap", t.len());
            assert!(
                s.as_bytes().starts_with(t.as_bytes()),
                "{s:?} @ {max}: not a prefix"
            );
            // The cut is a real char boundary: `t` re-parses as the char prefix
            // that fits, and dropping one more char would exceed `max`.
            assert!(s.starts_with(t));
            if t.len() < s.len() {
                let next = s[..].chars().nth(t.chars().count()).unwrap();
                assert!(
                    t.len() + next.len_utf8() > max,
                    "{s:?} @ {max}: truncated too early"
                );
            }
        }
    }
}

#[test]
fn remaining_rk_clamps_by_shared_file_budget() {
    let mut fs: Fs<RamStorage> = Fs::new(RamStorage::new());
    // Plenty of free files → the EF_CRED headroom (256 − used) binds, as before.
    assert_eq!(remaining_rk(&mut fs, 10), MAX_RESIDENT_CREDENTIALS - 10);

    // Drain the shared dynamic-file budget down to 40 free — a stand-in for a device
    // whose PIV keys / OATH creds have eaten the shared store. Now free/2 = 20 < 256,
    // so the honest estimate clamps to the file budget, not the EF_CRED headroom
    // (this is exactly the getInfo-0x14 over-report the HW stress test exposed).
    for i in 0..(cfbk_fs::MAX_DYNAMIC_FILES as u16 - 40) {
        fs.put(0xD000 + i, b"x").unwrap();
    }
    assert_eq!(fs.free_dynamic(), 40);
    assert_eq!(remaining_rk(&mut fs, 0), 20);
}

/// `Storage` whose `write` starts failing after `budget` successes — a store that
/// fills, or a power cut, part-way through a non-transactional registration.
#[derive(Clone, Default)]
struct FailWriteAfter {
    inner: RamStorage,
    budget: usize,
}

impl cfbk_fs::Storage for FailWriteAfter {
    fn read(&mut self, fid: u16, buf: &mut [u8]) -> Option<usize> {
        self.inner.read(fid, buf)
    }
    fn write(&mut self, fid: u16, data: &[u8]) -> cfbk_sdk::error::Result<()> {
        if self.budget == 0 {
            return Err(cfbk_sdk::error::Error::NoMemory);
        }
        self.budget -= 1;
        self.inner.write(fid, data)
    }
    fn remove(&mut self, fid: u16) -> cfbk_sdk::error::Result<()> {
        self.inner.remove(fid)
    }
    fn size(&mut self, fid: u16) -> Option<usize> {
        self.inner.size(fid)
    }
    fn for_each_key(&mut self, f: &mut dyn FnMut(u16)) -> bool {
        self.inner.for_each_key(f)
    }
}

/// Audit run-35: a registration that fails part-way must never leave a credential
/// record without its EF_RP entry.
///
/// `credential_store` is three sequential flash writes and reports failure of the
/// last as failure of the whole. With EF_CRED committed first, a failure at the
/// EF_RP write left a live discoverable passkey that `enumerateRPs` and the
/// trusted-display Passkeys view — both EF_RP walks — can neither list nor delete,
/// while `getAssertion` (an EF_CRED scan) authenticates with it. The dedup makes it
/// permanent. Asserted for EVERY failure point, not just the one that reproduces.
#[test]
fn a_failed_registration_never_leaves_a_credential_without_its_rp() {
    let d = dev();
    let rp_hash = sha256(b"example.com");
    let mut out = [0u8; 512];
    let len = credential_create(&SEED, &d, &input(), &rp_hash, &IV, &mut out).unwrap();

    let mut saw_partial = false;
    for budget in 0..6 {
        let mut fs: Fs<FailWriteAfter> = Fs::new(FailWriteAfter {
            inner: RamStorage::new(),
            budget,
        });
        let r = credential_store(
            &SEED,
            &d,
            &mut fs,
            &mut SeqRng(7),
            &out[..len],
            &rp_hash,
            "example.com",
            &[0xDE, 0xAD, 0xBE, 0xEF],
            &[],
        );
        if r.is_ok() {
            continue;
        }
        saw_partial = true;
        // The invariant: a stored credential implies a stored RP entry for it.
        if fs.has_data(EF_CRED) {
            assert!(
                fs.has_data(EF_RP),
                "write budget {budget} left a credential with no EF_RP record — \
                 invisible to every enumeration and revocation surface"
            );
        }
    }
    assert!(
        saw_partial,
        "vacuous: no write budget produced a partial registration"
    );
}

/// The mirror of the case above, and the half it does not assert. A registration
/// that fails must leave NOTHING — not the credential the host was told it did
/// not get, and not an EF_RP entry over one that never landed. `decrement_rp`
/// deletes the record at count 0 alone and the count is bumped once per credential
/// that lands, so an entry left over one that never landed floors at 1: the slot
/// is unreusable short of `authenticatorReset` while `enumerateRPs` and the
/// Passkeys view both keep listing an RP with nothing in it.
///
/// Asserted UNCONDITIONALLY at every failing budget, not inside an
/// `if has_data(EF_RP)`. The conditional shape passes when the branch is never
/// entered, and with the rollbacks in place the branch is never entered — the
/// rule that matters would then be carried rather than checked.
#[test]
fn a_failed_registration_leaves_neither_the_credential_nor_its_rp_entry() {
    let d = dev();
    let rp_hash = sha256(b"example.com");
    let mut out = [0u8; 512];
    let len = credential_create(&SEED, &d, &input(), &rp_hash, &IV, &mut out).unwrap();

    let mut saw_partial = false;
    for budget in 0..8 {
        let mut fs: Fs<FailWriteAfter> = Fs::new(FailWriteAfter {
            inner: RamStorage::new(),
            budget,
        });
        let r = credential_store(
            &SEED,
            &d,
            &mut fs,
            &mut SeqRng(7),
            &out[..len],
            &rp_hash,
            "example.com",
            &[0xDE, 0xAD, 0xBE, 0xEF],
            &[],
        );
        if r.is_ok() {
            continue;
        }
        saw_partial = true;
        assert!(
            !fs.has_data(EF_CRED),
            "write budget {budget} answered an error over a credential that is live"
        );
        assert!(
            !fs.has_data(EF_RP),
            "write budget {budget} left an EF_RP record with no credential — \
             the count floors at 1 and the slot never comes back"
        );
    }
    assert!(
        saw_partial,
        "vacuous: no write budget produced a partial registration"
    );
}

/// The rollback's GUARD, which the case above cannot reach: on a RE-registration
/// of an (rp, user) the store already holds, `bump_rp` raises an existing count
/// from n to n+1 and creates nothing, so a failure must return it to n and must
/// NOT delete the record. Dropping `if new_record` entirely left the suite green
/// and recreated audit run-35's defect — a live discoverable credential with no
/// EF_RP entry, invisible to `enumerateRPs` and to the Passkeys view while
/// `getAssertion` authenticates with it happily.
#[test]
fn a_failed_re_registration_does_not_delete_the_rp_the_first_one_created() {
    let d = dev();
    let rp_hash = sha256(b"example.com");
    let mut out = [0u8; 512];
    let len = credential_create(&SEED, &d, &input(), &rp_hash, &IV, &mut out).unwrap();

    // One landed registration, then the same (rp, user) again on a store that
    // runs out of writes part-way. `new_record` is false on the second call.
    let mut saw_partial = false;
    for budget in 0..8 {
        let mut warm: Fs<FailWriteAfter> = Fs::new(FailWriteAfter {
            inner: RamStorage::new(),
            budget: usize::MAX,
        });
        credential_store(
            &SEED,
            &d,
            &mut warm,
            &mut SeqRng(7),
            &out[..len],
            &rp_hash,
            "example.com",
            &[0xDE, 0xAD, 0xBE, 0xEF],
            &[],
        )
        .unwrap();
        assert!(warm.has_data(EF_RP) && warm.has_data(EF_CRED));
        // The budget belongs to the SECOND call, so the backend is carried over
        // rather than the `Fs`: `into_storage` is the only way across.
        let mut fs: Fs<FailWriteAfter> = Fs::new(FailWriteAfter {
            inner: warm.into_storage().inner,
            budget,
        });
        // A fresh `Fs` has an empty present/decided bitmap, and `credential_store`
        // reads it to decide `new_record`. Without the scan the second call is a
        // FIRST registration over a store that already holds one, which is a
        // different case than the one this test is about — measured: it deleted
        // the record and the assertion below fired for the wrong reason.
        fs.scan();
        if credential_store(
            &SEED,
            &d,
            &mut fs,
            &mut SeqRng(7),
            &out[..len],
            &rp_hash,
            "example.com",
            &[0xDE, 0xAD, 0xBE, 0xEF],
            &[],
        )
        .is_ok()
        {
            continue;
        }
        saw_partial = true;
        assert!(
            fs.has_data(EF_RP),
            "write budget {budget} deleted the RP record the FIRST registration \
             created — the credential still there is then unlistable and \
             undeletable, which is audit run-35"
        );
    }
    assert!(
        saw_partial,
        "vacuous: no write budget produced a partial re-registration"
    );
}

/// The consequence `Fs::present_slots` answers for: `credential_store` writes the
/// first slot the bitmap calls free without re-reading it, so after a boot scan a
/// read fault cut short it minted straight over a live discoverable credential.
/// KEY_STORE_FULL is the honest answer on a store it cannot enumerate.
#[test]
fn a_truncated_scan_does_not_let_a_new_credential_land_on_a_live_one() {
    use cfbk_fs::storage::faults::TruncatedWalk;
    let d = dev();
    let rp_hash = sha256(b"example.com");
    let mut fs = Fs::new(TruncatedWalk::new());
    let mut out = [0u8; 512];
    let len = credential_create(&SEED, &d, &input(), &rp_hash, &IV, &mut out).unwrap();
    credential_store(
        &SEED,
        &d,
        &mut fs,
        &mut SeqRng(7),
        &out[..len],
        &rp_hash,
        "example.com",
        &[0xDE, 0xAD, 0xBE, 0xEF],
        &[],
    )
    .unwrap();
    let mut first = [0u8; 1024];
    let n = fs.read(EF_CRED, &mut first).unwrap();

    // A reboot whose enumeration faults: slot 0 holds a live credential the walk
    // never yielded.
    let mut fs = Fs::new(fs.into_storage());
    fs.scan();
    let other = sha256(b"other.example");
    let len2 = credential_create(&SEED, &d, &input(), &other, &IV, &mut out).unwrap();
    assert_eq!(
        credential_store(
            &SEED,
            &d,
            &mut fs,
            &mut SeqRng(7),
            &out[..len2],
            &other,
            "other.example",
            &[0x01, 0x02],
            &[],
        ),
        Err(Error::NoMemory),
        "a store that cannot enumerate itself must refuse, not pick slot 0"
    );
    let mut still = [0u8; 1024];
    assert_eq!(fs.read(EF_CRED, &mut still), Some(n));
    assert_eq!(
        still[..n],
        first[..n],
        "the live credential was overwritten"
    );
}

/// A store change renews the tag without reading it, so a probe the flash cannot
/// serve has nothing to replay and nothing to refuse: the change goes ahead under a
/// fresh random tag, none of those the platform was served before (CTAP 2.3 §6.1.2).
#[test]
fn a_faulted_cred_state_probe_does_not_replay_the_store_tag() {
    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    fs.scan();
    let mut rng = SeqRng(11);
    // Three store changes, each a tag the platform has been served.
    let mut seen = Vec::new();
    for _ in 0..3 {
        renew_store_state(&mut fs, &mut rng).unwrap();
        seen.push(medium.value(EF_CRED_STATE).unwrap());
    }

    medium.stick_once(EF_CRED_STATE);
    let renewed = renew_store_state(&mut fs, &mut rng);
    medium.stick(None);

    assert_eq!(
        renewed,
        Ok(()),
        "a stuck probe must not stop a store change"
    );
    let after = medium.value(EF_CRED_STATE).unwrap();
    // Zero and one too: a probe collapsed into "absent" once restarted a count there.
    seen.extend([0u128.to_le_bytes().to_vec(), 1u128.to_le_bytes().to_vec()]);
    assert!(
        !seen.contains(&after),
        "a faulted probe replayed tag {} — a platform holding it is told nothing changed",
        u128::from_le_bytes(after[..].try_into().unwrap())
    );
}

/// `bump_rp` finds the rp's existing EF_RP record with the collapsing `Fs::read`,
/// whose `None` covers "this slot is a different rp" and "the flash could not serve
/// this slot" alike — and the absent arm falls through to the free-slot path. So one
/// faulted probe of the record that DOES hold this rpIdHash files a SECOND record
/// for the same rp. Nothing merges them again: `decrement_rp` `break`s at its first
/// match, so it only ever drains one of the pair, and while both stand
/// `enumerateRPs` counts the rp twice. Worse, when the first record reaches zero it
/// deletes EF_RPNICK at ITS slot — destroying the rp's nickname while the rp is
/// still live under the duplicate.
#[test]
fn a_faulted_rp_probe_does_not_file_a_second_record_for_the_same_rp() {
    let d = dev();
    let rp_hash = sha256(b"example.com");
    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    fs.scan();
    let mut out = [0u8; 512];
    let store = |fs: &mut Fs<_>, out: &[u8], user: &[u8]| {
        credential_store(
            &SEED,
            &d,
            fs,
            &mut SeqRng(7),
            out,
            &rp_hash,
            "example.com",
            user,
            &[],
        )
    };
    let records_for_rp = |medium: &cfbk_fs::storage::faults::ProbeMedium| {
        (0..MAX_RESIDENT_CREDENTIALS)
            .filter(|i| {
                medium
                    .value(EF_RP + i)
                    .is_some_and(|v| v.len() >= RP_PREFIX && v[1..RP_PREFIX] == rp_hash[..])
            })
            .collect::<Vec<u16>>()
    };

    let mut first = input();
    first.user_id = &[0x01];
    let len = credential_create(&SEED, &d, &first, &rp_hash, &IV, &mut out).unwrap();
    store(&mut fs, &out[..len], first.user_id).unwrap();
    assert_eq!(
        records_for_rp(&medium),
        vec![0],
        "control: one registration, one EF_RP record"
    );

    // A second user at the same rp: `bump_rp` must land on EF_RP+0, whose read faults.
    let mut second = input();
    second.user_id = &[0x02];
    let len2 = credential_create(&SEED, &d, &second, &rp_hash, &IV, &mut out).unwrap();
    medium.stick(Some(EF_RP));
    let stored = store(&mut fs, &out[..len2], second.user_id);
    medium.stick(None);

    assert_eq!(
        records_for_rp(&medium),
        vec![0],
        "a faulted probe filed a SECOND EF_RP record for one rpIdHash — enumerateRPs \
         lists the rp twice and no decrement_rp ever merges the pair"
    );
    assert_eq!(
        stored,
        Err(Error::MemoryFatal),
        "a registration that could not read the rp index must refuse, not duplicate it"
    );
}

/// …and the refusal reaches no further than the slot that could have been this rp.
///
/// The first shape of the fix returned on the faulted probe where it happened, which
/// made ONE unreadable EF_RP record deny every resident registration on the device —
/// for every relying party, including ones whose own record reads perfectly. Measured
/// that way before it was narrowed: registering at `other.example` with `example.com`'s
/// slot stuck answered `Err(MemoryFatal)`, and `makeCredential` reported that to the
/// platform as `KeyStoreFull` — "delete some passkeys", which cannot help a flash
/// fault and destroys data to no end.
#[test]
fn a_faulted_probe_of_another_rps_slot_does_not_deny_this_registration() {
    let d = dev();
    let mine = sha256(b"example.com");
    let other = sha256(b"other.example");
    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    fs.scan();
    let mut out = [0u8; 512];

    // Slot 0 goes to `other.example`, slot 1 to `example.com`: the fault lands on a
    // record that belongs to somebody else.
    for (hash, id, user) in [
        (&other, "other.example", 0x01u8),
        (&mine, "example.com", 0x02),
    ] {
        let mut req = input();
        req.user_id = core::slice::from_ref(&user);
        let len = credential_create(&SEED, &d, &req, hash, &IV, &mut out).unwrap();
        credential_store(
            &SEED,
            &d,
            &mut fs,
            &mut SeqRng(7),
            &out[..len],
            hash,
            id,
            &[user],
            &[],
        )
        .unwrap();
    }
    let before = medium
        .value(EF_RP + 1)
        .expect("example.com's record is on the medium");
    assert_eq!(
        before[0], 1,
        "control: one credential for example.com so far"
    );

    let mut third = input();
    third.user_id = &[0x03];
    let len = credential_create(&SEED, &d, &third, &mine, &IV, &mut out).unwrap();
    medium.stick(Some(EF_RP)); // other.example's slot, not this rp's
    let stored = credential_store(
        &SEED,
        &d,
        &mut fs,
        &mut SeqRng(7),
        &out[..len],
        &mine,
        "example.com",
        &[0x03],
        &[],
    );
    medium.stick(None);

    assert_eq!(
        stored,
        Ok(()),
        "a slot belonging to another rp cannot hide this one, so it must not refuse"
    );
    assert_eq!(
        medium.value(EF_RP + 1).map(|v| v[0]),
        Some(2),
        "the second credential for example.com must be counted on its own record"
    );
}

#[test]
fn the_boot_pass_re_arms_the_lap_before_it_boxes_a_cleartext_rp_id() {
    // This pass converges over boots BY DESIGN: it returns whole while the seed is
    // PIN-wrapped or the device soft-locked, and skips a record whose read faulted.
    // So the boot that boxes an rpId is routinely NOT the boot that latched the
    // marker, and what the box supersedes is the domain in the clear.
    const OTP: [u8; 32] = [0x77; 32];
    let otp_dev = Device {
        otp_key: Some(&OTP),
        ..dev()
    };
    let rp_hash = sha256(b"example.com");
    let mut rec = [0u8; RP_REC_MAX];
    rec[0] = 1;
    rec[1..RP_PREFIX].copy_from_slice(&rp_hash);
    rec[RP_PREFIX..RP_PREFIX + 11].copy_from_slice(b"example.com");
    let legacy = rec[..RP_PREFIX + 11].to_vec();
    let mut buf = [0u8; RP_REC_MAX];
    let mut scratch = [0u8; RP_REC_MAX];

    // The ORDER, on the one medium that can tell the two orderings apart.
    let (cut, medium) = Cut::new();
    let mut fs = Fs::new(cut);
    fs.scan();
    crate::seed::encrypt_keydev_f1(&otp_dev, &mut fs, &SEED).unwrap();
    fs.put(EF_RP, &legacy).unwrap();
    fs.put(cfbk_fs::EF_HARDENED, &[1]).unwrap();
    assert!(
        fs.has_data(cfbk_fs::EF_HARDENED),
        "fixture: an earlier boot latched the marker"
    );
    medium.clear_ops();
    migrate_rp_seal(&otp_dev, &mut fs);
    medium.assert_re_armed_before(EF_RP, |_| false, "migrate_rp_seal");
    assert!(
        !fs.has_data(cfbk_fs::EF_HARDENED),
        "the box superseded a cleartext rpId, so the lap must run again"
    );
    let n = fs.read(EF_RP, &mut buf).unwrap();
    assert_eq!(
        unseal_rp_id(&SEED, &rp_hash, &buf[RP_PREFIX..n], &mut scratch),
        Some(("example.com", true)),
        "fixture: the record really is boxed now"
    );

    // The GATE. A medium refusing only `remove(EF_HARDENED)` reaches that same end
    // state with no reset in it, so the box must not go ahead at all.
    let (stuck, medium) = RemoveStuck::new();
    let mut fs = Fs::new(stuck);
    fs.scan();
    crate::seed::encrypt_keydev_f1(&otp_dev, &mut fs, &SEED).unwrap();
    fs.put(EF_RP, &legacy).unwrap();
    fs.put(cfbk_fs::EF_HARDENED, &[1]).unwrap();
    medium.refuse(Some(cfbk_fs::EF_HARDENED));
    migrate_rp_seal(&otp_dev, &mut fs);
    let n = fs.read(EF_RP, &mut buf).unwrap();
    assert_eq!(
        unseal_rp_id(&SEED, &rp_hash, &buf[RP_PREFIX..n], &mut scratch),
        Some(("example.com", false)),
        "the re-arm never landed, so the cleartext record must stay in force instead \
         of being superseded under a marker nothing will clear"
    );
    assert!(
        medium.live(cfbk_fs::EF_HARDENED),
        "fixture: the refusal really left the marker on the medium"
    );

    // The control, same medium, fault cleared: the box DOES happen, so the assertion
    // above is about the gate and not about a pass that never fires.
    medium.refuse(None);
    migrate_rp_seal(&otp_dev, &mut fs);
    let n = fs.read(EF_RP, &mut buf).unwrap();
    assert_eq!(
        unseal_rp_id(&SEED, &rp_hash, &buf[RP_PREFIX..n], &mut scratch),
        Some(("example.com", true))
    );
    assert!(!medium.live(cfbk_fs::EF_HARDENED));
}

/// `credential_store` refuses a NEW account while a credential slot is unreadable
/// only when that slot could be this account: when its RP counts more credentials
/// than the search read. A record belonging to another RP, or a brand-new RP, is
/// no reason to refuse, and an account found in a readable slot is replaced there.
#[test]
fn an_unread_credential_refuses_only_a_new_account_its_own_rp_could_hide() {
    let d = dev();
    let mine = sha256(b"example.com");
    let other = sha256(b"other.example");
    let fresh = sha256(b"new.example");
    let store = |fs: &mut Fs<_>, hash: &[u8; 32], id: &str, user: u8| {
        let mut req = input();
        let user = [user];
        req.user_id = &user;
        let mut out = [0u8; 512];
        let len = credential_create(&SEED, &d, &req, hash, &IV, &mut out).unwrap();
        credential_store(
            &SEED,
            &d,
            fs,
            &mut SeqRng(7),
            &out[..len],
            hash,
            id,
            &user,
            &[],
        )
    };
    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    fs.scan();
    // Slot 0 other.example's user 1, slot 1 example.com's user 2.
    store(&mut fs, &other, "other.example", 1).unwrap();
    store(&mut fs, &mine, "example.com", 2).unwrap();

    medium.stick(Some(EF_CRED));
    assert_eq!(
        store(&mut fs, &mine, "example.com", 3),
        Ok(()),
        "another RP's unread credential cannot be this account"
    );
    assert_eq!(
        store(&mut fs, &fresh, "new.example", 4),
        Ok(()),
        "an RP with no record has no credential to hide"
    );
    assert_eq!(
        store(&mut fs, &mine, "example.com", 2),
        Ok(()),
        "an account found in a readable slot is replaced there"
    );
    assert_eq!(
        medium.value(EF_CRED + 4),
        None,
        "in place: slots 0-3 hold the four accounts, and no fifth was filed"
    );
    medium.stick(None);

    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    fs.scan();
    store(&mut fs, &mine, "example.com", 2).unwrap();
    medium.stick(Some(EF_CRED));
    assert_eq!(
        store(&mut fs, &mine, "example.com", 5),
        Err(Error::MemoryFatal),
        "example.com counts one credential and none was read: it may be this account"
    );
    medium.stick(None);
    assert!(!fs.has_data(EF_CRED + 1), "the refusal wrote no credential");
    assert_eq!(
        medium.value(EF_RP).map(|v| v[0]),
        Some(1),
        "nor counted one"
    );

    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    fs.scan();
    store(&mut fs, &other, "other.example", 1).unwrap();
    store(&mut fs, &mine, "example.com", 2).unwrap();
    let foreign = medium.value(EF_CRED).unwrap();
    let generation = fs.write_gen();
    medium.stick(Some(EF_CRED + 1));
    assert_eq!(
        store(&mut fs, &mine, "example.com", 5),
        Err(Error::MemoryFatal),
        "a readable foreign account cannot account for this RP's unread credential"
    );
    assert_eq!(fs.write_gen(), generation);
    medium.stick(None);
    assert_eq!(medium.value(EF_CRED), Some(foreign));
    assert!(!fs.has_data(EF_CRED + 2));
    assert_eq!(rp_count(&mut fs, &mine), Ok(1));

    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    fs.scan();
    store(&mut fs, &mine, "example.com", 1).unwrap();
    store(&mut fs, &mine, "example.com", 2).unwrap();
    let first = medium.value(EF_CRED).unwrap();
    fs.put(EF_CRED, &first[..32]).unwrap();
    crate::credmgmt::settle_rp_records(&mut fs).unwrap();
    assert_eq!(rp_count(&mut fs, &mine), Ok(1));
    let generation = fs.write_gen();
    medium.stick(Some(EF_CRED + 1));
    assert_eq!(
        store(&mut fs, &mine, "example.com", 5),
        Err(Error::MemoryFatal),
        "a truncated matching prefix cannot account for the unread credential"
    );
    assert_eq!(fs.write_gen(), generation);
    medium.stick(None);
    assert!(!fs.has_data(EF_CRED + 2));
}

/// Deterministic RNG (copied per test file, matching the repo convention).
struct SeqRng(u64);
impl crate::Rng for SeqRng {
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (self.0 >> 33) as u8;
        }
    }
}

/// Every store change draws a fresh random tag (CTAP 2.3 §6.1.2 step 17), not the next
/// number: a platform holding one tag learns nothing about the next from it.
#[test]
fn a_store_change_draws_a_random_tag_not_the_next_number() {
    let mut fs: Fs<RamStorage> = Fs::new(RamStorage::new());
    let mut rng = SeqRng(13);
    renew_store_state(&mut fs, &mut rng).unwrap();
    let first = u128::from_le_bytes(cred_store_state(&mut fs).unwrap());
    renew_store_state(&mut fs, &mut rng).unwrap();
    let second = u128::from_le_bytes(cred_store_state(&mut fs).unwrap());
    assert_ne!(second, first, "a store change must move the tag");
    assert_ne!(
        second,
        first.wrapping_add(1),
        "the tag must not count the changes"
    );
}

#[test]
fn provisioning_otp_changes_only_the_write_only_silent_tag() {
    let otp = [0x77; 32];
    let fused = Device {
        otp_key: Some(&otp),
        ..dev()
    };
    let rp_hash = sha256(b"example.com");
    let mut before = [0; 512];
    let mut after = [0; 512];
    let before_len =
        credential_create(&SEED, &dev(), &input(), &rp_hash, &IV, &mut before).unwrap();
    let after_len = credential_create(&SEED, &fused, &input(), &rp_hash, &IV, &mut after).unwrap();
    assert_eq!(before_len, after_len);
    let prefix_len = after_len - SILENT_TAG_LEN;
    assert_eq!(&before[..prefix_len], &after[..prefix_len]);
    assert_ne!(
        &before[prefix_len..before_len],
        &after[prefix_len..after_len]
    );
    let key = sha256(&[otp.as_slice(), &rp_hash].concat());
    let expected = hmac_sha256(&key, &after[..prefix_len]);
    assert_eq!(&after[prefix_len..after_len], &expected[..SILENT_TAG_LEN]);
    for boxed in [&before[..before_len], &after[..after_len]] {
        let mut scratch = [0; 512];
        let loaded = credential_load(&SEED, boxed, &rp_hash, &mut scratch).unwrap();
        assert_eq!(loaded.rp_id, input().rp_id);
        assert_eq!(loaded.user_id, input().user_id);
        assert_eq!(loaded.alg, input().alg);
    }
}

#[path = "credential_decisions_tests.rs"]
mod decisions;

#[test]
fn an_occupied_rp_snapshot_does_not_turn_a_missing_or_short_read_into_a_match() {
    use cfbk_fs::read_change::ChangingRead;
    let hash = sha256(b"example.com");
    for replacement in [None, Some(&[1][..])] {
        let (backend, control) = ChangingRead::new();
        let mut fs = Fs::new(backend);
        fs.scan();
        bump_rp(&mut fs, &SEED, &hash, "example.com").unwrap();
        let mut old = [0; RP_REC_MAX];
        let n = fs.read(EF_RP, &mut old).unwrap();
        control.replace_on_read(EF_RP, 0, replacement);
        bump_rp(&mut fs, &SEED, &hash, "example.com").unwrap();
        assert!(control.served());
        let mut new = [0; RP_REC_MAX];
        assert!(fs.read(EF_RP + 1, &mut new).unwrap() >= RP_PREFIX);
        assert_eq!(&new[..RP_PREFIX], &old[..RP_PREFIX]);
        let mut retained = [0; RP_REC_MAX];
        assert_eq!(fs.into_storage().value(EF_RP, &mut retained), Some(n));
        assert_eq!(retained, old);
    }
}

#[test]
fn an_unauthentic_legacy_is22_box_cannot_fall_back_to_another_framing() {
    let hash = sha256(b"example.com");
    let mut boxed = [0; 512];
    let n = credential_create(&SEED, &dev(), &input(), &hash, &IV, &mut boxed).unwrap();
    let core = n - SILENT_TAG_LEN;
    let mut legacy = CRED_PROTO.to_vec();
    legacy.extend_from_slice(&boxed[..core]);
    let tag = silent_tag(&dev(), &legacy, &hash).unwrap();
    legacy.extend_from_slice(&tag);
    legacy[PROTO_LEN + IV_LEN] ^= 1;
    let mut scratch = [0; 512];
    assert!(verify_decrypt(&SEED, &legacy, &hash, &mut scratch).is_none());
    assert!(credential_load(&SEED, &legacy, &hash, &mut scratch).is_none());
}
