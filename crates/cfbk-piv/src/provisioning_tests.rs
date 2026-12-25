// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

const CERT: u16 = 0xff01;

#[path = "issuer_tests.rs"]
mod issuer;

fn scalar() -> Vec<u8> {
    [&[6, 32][..], &[0x11; 32]].concat()
}

fn certificate<S: Storage>(app: &mut PivApplet, fs: &mut Fs<S>) -> Vec<u8> {
    let (sw, object) = get_object(app, fs, CERT);
    assert_eq!(sw, Sw::OK);
    find_tag(&object, 0x53).unwrap().to_vec()
}

#[test]
fn firmware_rsa_generation_and_crt_import_use_the_actual_f9_key() {
    use cfbk_rsa::vectors::{N_HEX, P_HEX, Q_HEX, hex};
    let rng = RefCell::new(TestRng(7));
    let presence = RefCell::new(AlwaysConfirm);
    let mut app = PivApplet::new(SERIAL, HASH, None, &rng, &presence);
    let mut fs = new_fs();
    select(&mut app, &mut fs);
    let slot = SLOT_ATTESTATION;
    let template = gen_template(ALGO_RSA2048);
    assert_eq!(app.rsa_generate_params(&mut fs, 0, slot, &template), None);
    assert_eq!(
        run(&mut app, &mut fs, INS_ASYM_KEYGEN, 0, slot, &template).0,
        Sw::SECURITY_STATUS_NOT_SATISFIED
    );
    auth_mgm(&mut app, &mut fs);
    assert_eq!(
        app.rsa_generate_params(&mut fs, 0, slot, &gen_template(ALGO_RSA1024)),
        None
    );
    assert_eq!(
        app.rsa_generate_params(&mut fs, 0, slot, &[&template[..], &[0]].concat()),
        None
    );
    assert_eq!(
        app.rsa_generate_params(&mut fs, 0, slot, &template),
        Some((slot, 2048, [PINPOLICY_ONCE, TOUCHPOLICY_NEVER]))
    );
    let key = cfbk_rsa::rsa_from_pqe(RSA_PUB_EXP_BE, &hex(P_HEX), &hex(Q_HEX)).unwrap();
    let mut plain = Secret::<[u8; cfbk_rsa::MAX_CRT_PLAIN]>::zeroed();
    let n = cfbk_rsa::crt::crt_plaintext(&key, plain.expose_mut()).unwrap();
    let mut data = vec![0xaa, 1, PINPOLICY_ALWAYS, 0xab, 1, TOUCHPOLICY_CACHED];
    for (tag, component) in (1..=5).zip(plain.expose()[..n].as_chunks::<128>().0) {
        data.extend([tag, 0x81, 128]);
        data.extend(component);
    }
    let user = SLOT_AUTHENTICATION;
    assert_eq!(
        run(
            &mut app,
            &mut fs,
            INS_ASYM_KEYGEN,
            0,
            user,
            &gen_template(ALGO_ECCP256)
        )
        .0,
        Sw::OK
    );
    let original = certificate(&mut app, &mut fs);
    for origin in [ORIGIN_GENERATED, ORIGIN_IMPORTED] {
        let policy = if origin == ORIGIN_GENERATED {
            let policy = [PINPOLICY_ONCE, TOUCHPOLICY_NEVER];
            let mut out = [0; MAX_RSA_PUBDO];
            let (n, sw) =
                app.rsa_generate_finish(&mut fs, &mut TestRng(8), slot, policy, &key, &mut out);
            assert_eq!(sw, Sw::OK);
            assert_eq!(
                find_tag(find_tag(&out[..n], 0x7f49).unwrap(), 0x81).unwrap(),
                hex(N_HEX)
            );
            policy
        } else {
            assert_eq!(
                run(
                    &mut app,
                    &mut fs,
                    INS_IMPORT_ASYM,
                    ALGO_RSA2048,
                    slot,
                    &data
                )
                .0,
                Sw::OK
            );
            [PINPOLICY_ALWAYS, TOUCHPOLICY_CACHED]
        };
        assert_eq!(certificate(&mut app, &mut fs), original);
        let (sw, md) = run(&mut app, &mut fs, INS_GET_METADATA, 0, slot, &[]);
        assert_eq!(sw, Sw::OK);
        assert_eq!(find_tag(&md, 1).unwrap(), [ALGO_RSA2048]);
        assert_eq!(find_tag(&md, 2).unwrap(), policy);
        assert_eq!(find_tag(&md, 3).unwrap(), [origin]);
        let public = find_tag(&md, 4).unwrap();
        assert_eq!(find_tag(public, 0x81).unwrap(), hex(N_HEX));
        assert_eq!(find_tag(public, 0x82).unwrap(), RSA_PUB_EXP_BE);
        let (sw, leaf) = run(&mut app, &mut fs, INS_ATTESTATION, user, 0, &[]);
        assert_eq!(sw, Sw::OK);
        let (tail, cert) = x509_parser::parse_x509_certificate(&leaf).unwrap();
        assert!(tail.is_empty());
        assert_eq!(cert.signature_algorithm, cert.tbs_certificate.signature);
        assert_eq!(
            cert.signature_algorithm.algorithm.to_id_string(),
            "1.2.840.113549.1.1.11"
        );
        let mut digest_info = hex("3031300d060960864801650304020105000420");
        digest_info.extend(sha2::Sha256::digest(cert.tbs_certificate.as_ref()));
        assert!(cfbk_rsa::verify::verify_pkcs1v15(
            &hex(N_HEX),
            RSA_PUB_EXP_BE,
            &digest_info,
            &cert.signature_value.data
        ));
    }
}

#[test]
fn generating_f9_does_not_make_it_an_ordinary_slot() {
    let rng = RefCell::new(TestRng(7));
    let presence = RefCell::new(AlwaysConfirm);
    let mut app = PivApplet::new(SERIAL, HASH, None, &rng, &presence);
    let mut fs = new_fs();
    select(&mut app, &mut fs);
    auth_mgm(&mut app, &mut fs);
    verify_pin(&mut app, &mut fs);
    let slot = SLOT_ATTESTATION;
    let original = certificate(&mut app, &mut fs);
    for algo in [ALGO_ECCP384, ALGO_ECCP256] {
        let mut bad = gen_template(algo);
        bad.extend([0xaa, 1, PINPOLICY_NEVER]);
        assert_eq!(
            run(&mut app, &mut fs, INS_ASYM_KEYGEN, 0, slot, &bad).0,
            Sw::WRONG_DATA
        );
        let (sw, generated) = run(
            &mut app,
            &mut fs,
            INS_ASYM_KEYGEN,
            0,
            slot,
            &gen_template(algo),
        );
        assert_eq!(sw, Sw::OK);
        let (sw, md) = run(&mut app, &mut fs, INS_GET_METADATA, 0, slot, &[]);
        assert_eq!(sw, Sw::OK);
        assert_eq!(find_tag(&md, 1).unwrap(), [algo]);
        assert_eq!(find_tag(&md, 3).unwrap(), [ORIGIN_GENERATED]);
        assert_eq!(
            find_tag(&md, 4).unwrap(),
            find_tag(&generated, 0x7f49).unwrap()
        );
        assert_eq!(certificate(&mut app, &mut fs), original);
    }
    fs.meta_add(
        key_fid(slot).get(),
        &[
            ALGO_ECCP256,
            PINPOLICY_NEVER,
            TOUCHPOLICY_NEVER,
            ORIGIN_GENERATED,
        ],
    )
    .unwrap();
    assert_eq!(sign_p256(&mut app, &mut fs, slot), Sw::REFERENCE_NOT_FOUND);
    assert_eq!(
        run(&mut app, &mut fs, INS_ATTESTATION, slot, 0, &[]).0,
        Sw::REFERENCE_NOT_FOUND
    );
    for dest in [0xff, SLOT_SIGNATURE] {
        assert_eq!(
            run(&mut app, &mut fs, INS_MOVE_KEY, dest, slot, &[]).0,
            Sw::REFERENCE_NOT_FOUND
        );
    }
    assert_eq!(
        run(
            &mut app,
            &mut fs,
            INS_IMPORT_ASYM,
            ALGO_ECCP256,
            SLOT_SIGNATURE,
            &scalar()
        )
        .0,
        Sw::OK
    );
    assert_eq!(
        run(&mut app, &mut fs, INS_MOVE_KEY, slot, SLOT_SIGNATURE, &[]).0,
        Sw::WRONG_DATA
    );
    assert_eq!(
        run(&mut app, &mut fs, INS_ATTESTATION, SLOT_SIGNATURE, 0, &[]),
        (Sw::WRONG_DATA, vec![])
    );
}

#[test]
fn management_can_replace_each_half_independently() {
    let rng = RefCell::new(TestRng(7));
    let presence = RefCell::new(AlwaysConfirm);
    let mut app = PivApplet::new(SERIAL, HASH, None, &rng, &presence);
    let mut fs = new_fs();
    select(&mut app, &mut fs);
    let original = certificate(&mut app, &mut fs);
    let import = |app: &mut PivApplet, fs: &mut Fs<RamStorage>| {
        run(
            app,
            fs,
            INS_IMPORT_ASYM,
            ALGO_ECCP256,
            SLOT_ATTESTATION,
            &scalar(),
        )
        .0
    };
    verify_pin(&mut app, &mut fs);
    let generation = fs.write_gen();
    assert_eq!(import(&mut app, &mut fs), Sw::SECURITY_STATUS_NOT_SATISFIED);
    assert_eq!(
        put_object(&mut app, &mut fs, CERT, &original),
        Sw::SECURITY_STATUS_NOT_SATISFIED
    );
    assert_eq!(fs.write_gen(), generation);
    auth_mgm(&mut app, &mut fs);
    assert_eq!(import(&mut app, &mut fs), Sw::OK);
    assert_eq!(certificate(&mut app, &mut fs), original);
    let (sw, md) = run(
        &mut app,
        &mut fs,
        INS_GET_METADATA,
        0,
        SLOT_ATTESTATION,
        &[],
    );
    assert_eq!(sw, Sw::OK);
    assert_eq!(find_tag(&md, 1), Some(&[ALGO_ECCP256][..]));
    assert_eq!(find_tag(&md, 3), Some(&[ORIGIN_IMPORTED][..]));
    let key = p256::ecdsa::SigningKey::from_slice(&[0x11; 32]).unwrap();
    let public = key.verifying_key().to_sec1_point(false);
    assert_eq!(
        find_tag(find_tag(&md, 4).unwrap(), 0x86),
        Some(public.as_bytes())
    );
    assert_ne!(sign_p256(&mut app, &mut fs, SLOT_ATTESTATION), Sw::OK);
    assert_eq!(put_object(&mut app, &mut fs, CERT, &original), Sw::OK);
    let mut fs = Fs::new(fs.into_storage());
    fs.scan();
    let mut app = PivApplet::new(SERIAL, HASH, None, &rng, &presence);
    select(&mut app, &mut fs);
    assert_eq!(certificate(&mut app, &mut fs), original);
    assert_eq!(
        run(
            &mut app,
            &mut fs,
            INS_GET_METADATA,
            0,
            SLOT_ATTESTATION,
            &[]
        ),
        (Sw::OK, md)
    );
}

#[test]
fn refused_provisioning_never_retires_the_existing_identity() {
    let rng = RefCell::new(TestRng(7));
    let presence = RefCell::new(AlwaysConfirm);
    let mut app = PivApplet::new(SERIAL, HASH, None, &rng, &presence);
    let mut fs = new_fs();
    select(&mut app, &mut fs);
    auth_mgm(&mut app, &mut fs);
    let original = certificate(&mut app, &mut fs);
    let generation = fs.write_gen();
    for (algo, data) in [
        (ALGO_RSA2048, vec![6, 0]),
        (ALGO_RSA2048, [&[6, 48][..], &[0x11; 48]].concat()),
        (ALGO_ECCP256, vec![6, 1, 1]),
        (ALGO_ECCP256, vec![0x80, 1, ALGO_ECCP256]),
        (ALGO_ECCP256, vec![1, 0]),
        (ALGO_RSA2048, vec![3, 1, 1]),
    ] {
        assert!(!keygen::valid_f9_template(algo, &data, false));
    }
    for algo in [ALGO_RSA1024, ALGO_ED25519, ALGO_X25519, ALGO_AES192, 0xff] {
        assert_eq!(
            run(
                &mut app,
                &mut fs,
                INS_ASYM_KEYGEN,
                0,
                SLOT_ATTESTATION,
                &gen_template(algo)
            )
            .0,
            Sw::WRONG_DATA
        );
        assert_eq!(
            run(
                &mut app,
                &mut fs,
                INS_IMPORT_ASYM,
                algo,
                SLOT_ATTESTATION,
                &scalar()
            )
            .0,
            Sw::WRONG_DATA
        );
    }
    for tail in [
        &[6, 32][..],
        &[0xaa, 0],
        &[0xab, 0],
        &[0xab, 2, 1, 0],
        &[0x80, 1, ALGO_ECCP256],
        &[1, 0],
        &[0xab, 1, 0],
        &[0xaa, 1, 1, 0xaa, 1, 2],
        &scalar(),
    ] {
        let data = [&scalar()[..], tail].concat();
        assert_eq!(
            run(
                &mut app,
                &mut fs,
                INS_IMPORT_ASYM,
                ALGO_ECCP256,
                SLOT_ATTESTATION,
                &data
            )
            .0,
            Sw::WRONG_DATA
        );
    }
    for data in [
        vec![0xAC, 4, 0x80, 2, ALGO_ECCP256, 0],
        vec![0xAC, 5, 0x80, 1, ALGO_ECCP256, 6, 0],
        vec![0xAC, 5, 0x80, 1, ALGO_RSA2048, 1, 0],
        [&[0xac, 37, 0x80, 1, ALGO_ECCP256][..], &scalar()].concat(),
    ] {
        assert_eq!(
            run(
                &mut app,
                &mut fs,
                INS_ASYM_KEYGEN,
                0,
                SLOT_ATTESTATION,
                &data
            )
            .0,
            Sw::WRONG_DATA
        );
    }
    for n in 1..original.len() - 5 {
        assert_eq!(
            put_object(&mut app, &mut fs, CERT, &original[..n]),
            Sw::WRONG_DATA
        );
    }
    for (pos, value) in [
        (0, 0x71),
        (1, 0x80),
        (4, 0x31),
        (original.len() - 3, 1),
        (original.len() - 1, 1),
    ] {
        let mut malformed = original.clone();
        malformed[pos] = value;
        assert_eq!(
            put_object(&mut app, &mut fs, CERT, &malformed),
            Sw::WRONG_DATA
        );
    }
    assert_eq!(
        put_object(&mut app, &mut fs, CERT, &[0; MAX_OBJECT]),
        Sw::WRONG_DATA
    );
    assert_eq!(
        put_object(&mut app, &mut fs, CERT, &[0; MAX_OBJECT + 1]),
        Sw::WRONG_LENGTH
    );
    assert_eq!(fs.write_gen(), generation);
    assert_eq!(certificate(&mut app, &mut fs), original);
}

#[test]
fn malformed_sealed_heads_never_publish_metadata_or_trigger_regeneration() {
    let rng = RefCell::new(TestRng(7));
    let presence = RefCell::new(AlwaysConfirm);
    let dev = Device {
        serial_hash: &HASH,
        serial_id: &SERIAL,
        otp_key: None,
        latched: false,
    };
    let mut fs = new_fs();
    scan_files(&dev, &mut fs, &mut TestRng(13)).unwrap();
    let fid = key_fid(SLOT_ATTESTATION);
    for (curve, n) in [(Curve::P384, 47), (Curve::P256, 48)] {
        let mut bad = vec![curve.id()];
        bad.resize(n + 1, 0x11);
        seal::seal_put(&dev, &mut fs, &mut TestRng(23), fid, &bad).unwrap();
        let mut plain = Secret::<[u8; seal::MAX_PLAIN]>::zeroed();
        assert!(matches!(
            attestation::load(&dev, &mut fs, &mut plain),
            Err(Sw::MEMORY_FAILURE)
        ));
    }
    for (algo, pin, touch, origin, n) in [
        (ALGO_ECCP256, 1, 1, 1, 31),
        (ALGO_ECCP256, 0, 1, 1, 32),
        (ALGO_ECCP256, 1, 0, 1, 32),
        (ALGO_ECCP256, 1, 1, 3, 32),
        (ALGO_RSA1024, 1, 1, 1, 320),
        (ALGO_RSA2048, 1, 1, 2, 256),
    ] {
        let mut bad = vec![0xf9, algo, pin, touch, origin];
        bad.resize(n + 5, 0x11);
        seal::seal_put(&dev, &mut fs, &mut TestRng(22), fid, &bad).unwrap();
        let generation = fs.write_gen();
        assert_eq!(
            scan_files(&dev, &mut fs, &mut TestRng(23)),
            Err(Sw::MEMORY_FAILURE)
        );
        let mut app = PivApplet::new(SERIAL, HASH, None, &rng, &presence);
        assert_eq!(
            run(
                &mut app,
                &mut fs,
                INS_GET_METADATA,
                0,
                SLOT_ATTESTATION,
                &[]
            ),
            (Sw::MEMORY_FAILURE, vec![])
        );
        assert_eq!(fs.write_gen(), generation);
    }
}

#[test]
fn largest_f9_records_fit_and_the_seal_migrates_with_its_head() {
    let dev = Device {
        serial_hash: &HASH,
        serial_id: &SERIAL,
        otp_key: None,
        latched: false,
    };
    let mut fs = new_fs();
    let mut rng = TestRng(9);
    let fid = key_fid(SLOT_ATTESTATION);
    let mut plain = Secret::<[u8; 5 + cfbk_rsa::MAX_CRT_PLAIN]>::zeroed();
    plain.expose_mut()[..5].copy_from_slice(&[
        0xf9,
        ALGO_RSA4096,
        PINPOLICY_ONCE,
        TOUCHPOLICY_NEVER,
        ORIGIN_IMPORTED,
    ]);
    rng.fill(&mut plain.expose_mut()[5..]);
    seal::seal_put(&dev, &mut fs, &mut rng, fid, plain.expose()).unwrap();
    assert_eq!(
        seal::seal_put(
            &dev,
            &mut fs,
            &mut rng,
            fid,
            &[0; 6 + cfbk_rsa::MAX_CRT_PLAIN]
        ),
        Err(Sw::WRONG_LENGTH)
    );
    let fused = Device {
        otp_key: Some(&[0x11; 32]),
        ..dev
    };
    assert!(!migrate_kbase(&fused, &mut fs, &mut rng));
    let mut read = Secret::<[u8; seal::MAX_PLAIN]>::zeroed();
    assert_eq!(
        seal::seal_read(&dev, &mut fs, fid, &mut read),
        Err(Sw::MEMORY_FAILURE)
    );
    let n = seal::seal_read(&fused, &mut fs, fid, &mut read).unwrap();
    assert_eq!(&read.expose()[..n], plain.expose());
    // At the storage layer the marker and a full object must fit together,
    // even when the certificate profile would reject that object at PUT.
    let mut record = vec![0x70; MAX_OBJECT + 1];
    record[0] = 0xf9;
    fs.put(EF_ATTESTATION_CERT, &record).unwrap();
    let mut buf = [0; attestation::RECORD];
    assert_eq!(
        attestation::read(&mut fs, &mut buf),
        Ok((true, &record[1..]))
    );
}

#[test]
fn explicit_certificate_deletion_survives_reset_and_does_not_replace_the_key() {
    let rng = RefCell::new(TestRng(7));
    let presence = RefCell::new(AlwaysConfirm);
    let mut app = PivApplet::new(SERIAL, HASH, None, &rng, &presence);
    let mut fs = new_fs();
    select(&mut app, &mut fs);
    auth_mgm(&mut app, &mut fs);
    let original = certificate(&mut app, &mut fs);
    let md = run(
        &mut app,
        &mut fs,
        INS_GET_METADATA,
        0,
        SLOT_ATTESTATION,
        &[],
    );
    assert_eq!(put_object(&mut app, &mut fs, CERT, &[]), Sw::OK);
    let dev = Device {
        serial_hash: &HASH,
        serial_id: &SERIAL,
        otp_key: None,
        latched: false,
    };
    reset_files(&dev, &mut fs, &mut TestRng(9)).unwrap();
    let mut app = PivApplet::new(SERIAL, HASH, None, &rng, &presence);
    select(&mut app, &mut fs);
    assert_eq!(get_object(&mut app, &mut fs, CERT).0, Sw::FILE_NOT_FOUND);
    assert!(!info::read_slot(&mut fs, SLOT_ATTESTATION).cert);
    assert_eq!(
        run(
            &mut app,
            &mut fs,
            INS_GET_METADATA,
            0,
            SLOT_ATTESTATION,
            &[]
        ),
        md
    );
    auth_mgm(&mut app, &mut fs);
    assert_eq!(
        run(
            &mut app,
            &mut fs,
            INS_ASYM_KEYGEN,
            0,
            SLOT_SIGNATURE,
            &gen_template(ALGO_ECCP384)
        )
        .0,
        Sw::OK
    );
    assert_eq!(
        run(&mut app, &mut fs, INS_ATTESTATION, SLOT_SIGNATURE, 0, &[]),
        (Sw::CONDITIONS_NOT_SATISFIED, vec![])
    );
    assert_eq!(put_object(&mut app, &mut fs, CERT, &original), Sw::OK);
    assert_eq!(
        run(&mut app, &mut fs, INS_ATTESTATION, SLOT_SIGNATURE, 0, &[]).0,
        Sw::OK
    );
}

#[test]
fn a_cut_at_each_provisioning_write_leaves_whole_independent_records() {
    let rng = RefCell::new(TestRng(7));
    let presence = RefCell::new(AlwaysConfirm);
    let new_app = || PivApplet::new(SERIAL, HASH, None, &rng, &presence);
    let dev = Device {
        serial_hash: &HASH,
        serial_id: &SERIAL,
        otp_key: None,
        latched: false,
    };
    let setup = || {
        let (mut fs, medium) = new_cut_fs();
        scan_files(&dev, &mut fs, &mut TestRng(9)).unwrap();
        (fs, medium)
    };
    let original = certificate(&mut new_app(), &mut setup().0);
    let replacement = certificate(&mut new_app(), &mut {
        let mut fs = new_fs();
        scan_files(&dev, &mut fs, &mut TestRng(15)).unwrap();
        fs
    });
    assert_ne!(replacement, original);
    for write_key in [false, true] {
        cfbk_fs::cut::sweep(
            setup,
            |fs| {
                let mut app = new_app();
                select(&mut app, fs);
                auth_mgm(&mut app, fs);
                if write_key {
                    run(
                        &mut app,
                        fs,
                        INS_IMPORT_ASYM,
                        ALGO_ECCP256,
                        SLOT_ATTESTATION,
                        &scalar(),
                    )
                    .0 == Sw::OK
                } else {
                    put_object(&mut app, fs, CERT, &replacement) == Sw::OK
                }
            },
            |fs, _, complete, _| {
                let mut app = new_app();
                select(&mut app, fs);
                let cert = certificate(&mut app, fs);
                assert_eq!(
                    &cert,
                    if !write_key && complete {
                        &replacement
                    } else {
                        &original
                    }
                );
                let (sw, md) = run(&mut app, fs, INS_GET_METADATA, 0, SLOT_ATTESTATION, &[]);
                assert_eq!(sw, Sw::OK);
                let (algo, origin) = if write_key && complete {
                    (ALGO_ECCP256, ORIGIN_IMPORTED)
                } else {
                    (ALGO_ECCP384, ORIGIN_GENERATED)
                };
                assert_eq!(find_tag(&md, 1).unwrap(), [algo]);
                assert_eq!(find_tag(&md, 3).unwrap(), [origin]);
                if !write_key || !complete {
                    assert_eq!(
                        find_tag(find_tag(&md, 4).unwrap(), 0x86),
                        x509::attestation_point(&original)
                    );
                }
            },
        );
    }
}
