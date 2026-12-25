// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

#[test]
fn registration_preserves_the_largest_importable_org_leaf() {
    let mut fs = Fs::new(RamStorage::new());
    crate::tests::uv_optional(&mut fs);
    let mut rng = SeqRng(1);
    ensure_seed(&dev(), &mut fs, &mut rng).unwrap();
    let mut key = Secret::new([0x21; 32]);
    crate::seed::store_att_key(&dev(), &mut fs, key.expose()).unwrap();
    key.wipe();

    // ATT_IMPORT validates framing; certificate trust belongs to the provisioning org.
    let mut leaf = std::vec![0xA5; crate::cert::ATT_CHAIN_MAX];
    let [hi, lo] = u16::try_from(leaf.len().checked_sub(4).unwrap())
        .unwrap()
        .to_be_bytes();
    leaf.get_mut(..4)
        .unwrap()
        .copy_from_slice(&[0x30, 0x82, hi, lo]);
    let mut packed = [0; crate::cert::ATT_CHAIN_REC_MAX];
    let len = crate::cert::att_chain_pack(&leaf, &mut packed).unwrap();
    fs.put(EF_ATT_CHAIN, packed.get(..len).unwrap()).unwrap();

    let raw = ext_apdu(CTAP_REGISTER, 0, &[CHAL, APP].concat());
    let mut state = crate::FidoState::new();
    let mut presence = crate::AlwaysConfirm;
    let mut out = [0; crate::consts::MAX_MSG_SIZE as usize];
    let (sw, len) = process_u2f(
        &mut Ctx {
            dev: dev(),
            fs: &mut fs,
            rng: &mut rng,
            state: &mut state,
            now_ms: 0,
            presence: &mut presence,
        },
        &hid_apdu(&raw).unwrap(),
        &mut out,
    );
    assert_eq!(sw, Sw::OK);
    assert_eq!(
        registered_cert(out.get(..len).unwrap()),
        leaf,
        "registration must preserve the whole imported leaf"
    );
}

#[test]
fn a_short_declared_handle_is_wrong_data_even_when_the_seed_is_unavailable() {
    let mut fs = Fs::new(RamStorage::new());
    crate::tests::uv_optional(&mut fs);
    let mut rng = SeqRng(1);
    for declared in [0, 1, u8::try_from(KEY_HANDLE_LEN - 1).unwrap()] {
        let body = [
            CHAL.as_slice(),
            APP.as_slice(),
            &[declared],
            &[0; KEY_HANDLE_LEN],
        ]
        .concat();
        let raw = ext_apdu(CTAP_AUTHENTICATE, U2F_AUTH_ENFORCE, &body);
        let mut state = crate::FidoState::new();
        let mut presence = CountingPresence {
            verdict: crate::Presence::Confirmed,
            calls: 0,
        };
        let mut out = [0xA5; 256];
        let generation = fs.write_gen();
        assert_eq!(
            process_u2f(
                &mut Ctx {
                    dev: dev(),
                    fs: &mut fs,
                    rng: &mut rng,
                    state: &mut state,
                    now_ms: 0,
                    presence: &mut presence,
                },
                &hid_apdu(&raw).unwrap(),
                &mut out,
            ),
            (Sw::WRONG_DATA, 0),
            "a short declared handle must fail before the seed is needed"
        );
        assert_eq!(presence.calls, 0);
        assert_eq!(fs.write_gen(), generation);
        assert_eq!(out, [0xA5; 256]);
    }
}

#[test]
fn authentication_uses_the_declared_handle_window_when_more_body_bytes_follow() {
    let mut fs = Fs::new(RamStorage::new());
    crate::tests::uv_optional(&mut fs);
    let mut rng = SeqRng(1);
    ensure_seed(&dev(), &mut fs, &mut rng).unwrap();
    let mut seed = crate::seed::load_keydev(&dev(), &mut fs).unwrap();
    let (handle, mut scalar) = derive_new(seed.expose(), &APP, &mut rng);
    seed.wipe();
    let public = P256Key::from_scalar(scalar.expose()).unwrap().public_xy();
    scalar.wipe();
    let body = [
        CHAL.as_slice(),
        APP.as_slice(),
        &[u8::try_from(KEY_HANDLE_LEN).unwrap()],
        &handle,
        &[0xA5],
    ]
    .concat();
    let raw = ext_apdu(CTAP_AUTHENTICATE, U2F_AUTH_ENFORCE, &body);
    let mut state = crate::FidoState::new();
    let mut presence = CountingPresence {
        verdict: crate::Presence::Confirmed,
        calls: 0,
    };
    let mut out = [0; 256];
    let (sw, len) = process_u2f(
        &mut Ctx {
            dev: dev(),
            fs: &mut fs,
            rng: &mut rng,
            state: &mut state,
            now_ms: 0,
            presence: &mut presence,
        },
        &hid_apdu(&raw).unwrap(),
        &mut out,
    );
    assert_eq!(
        sw,
        Sw::OK,
        "the declared valid handle must still authenticate"
    );
    assert_eq!(presence.calls, 1);
    let response = out.get(..len).unwrap();
    let mut base = APP.to_vec();
    base.extend_from_slice(response.get(..5).unwrap());
    base.extend_from_slice(&CHAL);
    vkey(&public.0, &public.1)
        .verify(
            &base,
            &Signature::from_der(response.get(5..).unwrap()).unwrap(),
        )
        .unwrap();
}

#[test]
fn malformed_u2f_bodies_are_refused_before_presence_or_persistence() {
    let mut fs = Fs::new(RamStorage::new());
    crate::tests::uv_optional(&mut fs);
    let mut rng = SeqRng(1);
    ensure_seed(&dev(), &mut fs, &mut rng).unwrap();
    let mut state = crate::FidoState::new();
    let mut presence = CountingPresence {
        verdict: crate::Presence::Confirmed,
        calls: 0,
    };
    let mut cases = std::vec::Vec::new();
    for len in [0, 1, 63, 65, 128] {
        cases.push((CTAP_REGISTER, std::vec![0; len], Sw::WRONG_LENGTH));
    }
    for len in [0, 1, 32, 64, 65] {
        cases.push((CTAP_AUTHENTICATE, std::vec![0; len], Sw::WRONG_DATA));
    }
    for (len, handle_len) in [(129, 0), (129, 63), (129, 65)] {
        let mut body = std::vec![0; len];
        body[64] = handle_len;
        cases.push((CTAP_AUTHENTICATE, body, Sw::WRONG_DATA));
    }
    for (ins, body, expected) in cases {
        let raw = ext_apdu(ins, U2F_AUTH_ENFORCE, &body);
        let apdu = hid_apdu(&raw).unwrap();
        let generation = fs.write_gen();
        let mut out = [0xA5; 1024];
        let result = process_u2f(
            &mut Ctx {
                dev: dev(),
                fs: &mut fs,
                rng: &mut rng,
                state: &mut state,
                now_ms: 0,
                presence: &mut presence,
            },
            &apdu,
            &mut out,
        );
        assert_eq!(result, (expected, 0), "INS {ins:#x}, {} bytes", body.len());
        assert_eq!(out, [0xA5; 1024]);
        assert_eq!(presence.calls, 0);
        assert_eq!(fs.write_gen(), generation);
    }
}

#[test]
fn a_short_version_output_cannot_report_a_partial_version() {
    let mut fs = Fs::new(RamStorage::new());
    crate::tests::uv_optional(&mut fs);
    let mut rng = SeqRng(1);
    let mut state = crate::FidoState::new();
    let mut presence = CountingPresence {
        verdict: crate::Presence::Confirmed,
        calls: 0,
    };
    let apdu = hid_apdu(&[0, CTAP_VERSION, 0, 0]).unwrap();
    for len in 0..=crate::consts::U2F_VERSION.len() {
        let mut out = [0xA5; 16];
        let generation = fs.write_gen();
        let result = process_u2f(
            &mut Ctx {
                dev: dev(),
                fs: &mut fs,
                rng: &mut rng,
                state: &mut state,
                now_ms: 0,
                presence: &mut presence,
            },
            &apdu,
            &mut out[..len],
        );
        if len < crate::consts::U2F_VERSION.len() {
            assert_eq!(result, (Sw::EXEC_ERROR, 0));
            assert_eq!(out, [0xA5; 16]);
        } else {
            assert_eq!(result, (Sw::OK, len));
            assert_eq!(&out[..len], crate::consts::U2F_VERSION);
            assert!(out[len..].iter().all(|&byte| byte == 0xA5));
        }
        assert_eq!(presence.calls, 0);
        assert_eq!(fs.write_gen(), generation);
    }
}

#[test]
fn a_short_registration_output_returns_no_certificate_or_key_handle() {
    let mut fs = Fs::new(RamStorage::new());
    crate::tests::uv_optional(&mut fs);
    let mut rng = SeqRng(1);
    ensure_seed(&dev(), &mut fs, &mut rng).unwrap();
    let initial_rng = rng.0;
    let raw = ext_apdu(CTAP_REGISTER, 0, &[CHAL, APP].concat());
    let apdu = hid_apdu(&raw).unwrap();
    let mut lengths = std::vec![1024];
    let mut expected = None;
    while let Some(len) = lengths.pop() {
        let mut rng = SeqRng(initial_rng);
        let mut state = crate::FidoState::new();
        let mut presence = crate::AlwaysConfirm;
        let mut out = [0xA5; 1024];
        let generation = fs.write_gen();
        let result = process_u2f(
            &mut Ctx {
                dev: dev(),
                fs: &mut fs,
                rng: &mut rng,
                state: &mut state,
                now_ms: 0,
                presence: &mut presence,
            },
            &apdu,
            &mut out[..len],
        );
        if let Some(total) = expected {
            if len < total {
                assert_eq!(result, (Sw::EXEC_ERROR, 0), "capacity {len}");
                assert_eq!(out, [0xA5; 1024]);
            } else {
                assert_eq!(result, (Sw::OK, total));
                assert_eq!(out[0], U2F_REGISTER_ID);
                assert!(out[total..].iter().all(|&byte| byte == 0xA5));
            }
        } else {
            assert_eq!(result.0, Sw::OK);
            let total = result.1;
            expected = Some(total);
            lengths.extend([0, 1, 66, 1 + 65 + 1 + KEY_HANDLE_LEN, total - 1, total]);
        }
        assert_eq!(fs.write_gen(), generation);
    }
}

#[test]
fn a_short_authentication_output_spends_the_counter_without_emitting_a_signature() {
    let mut fs = Fs::new(RamStorage::new());
    crate::tests::uv_optional(&mut fs);
    let mut rng = SeqRng(1);
    ensure_seed(&dev(), &mut fs, &mut rng).unwrap();
    let seed = crate::seed::load_keydev(&dev(), &mut fs).unwrap();
    let (handle, scalar) = derive_new(seed.expose(), &APP, &mut rng);
    let public = P256Key::from_scalar(scalar.expose()).unwrap().public_xy();
    let raw = ext_apdu(
        CTAP_AUTHENTICATE,
        U2F_AUTH_ENFORCE,
        &[
            CHAL.as_slice(),
            APP.as_slice(),
            &[KEY_HANDLE_LEN as u8],
            &handle,
        ]
        .concat(),
    );
    let apdu = hid_apdu(&raw).unwrap();
    let mut state = crate::FidoState::new();
    let mut presence = crate::AlwaysConfirm;
    for len in [0, 1, 4, 5, 64, 1024] {
        let counter = crate::seed::global_sign_counter(&mut fs).unwrap();
        let mut out = [0xA5; 1024];
        let (sw, n) = process_u2f(
            &mut Ctx {
                dev: dev(),
                fs: &mut fs,
                rng: &mut rng,
                state: &mut state,
                now_ms: 0,
                presence: &mut presence,
            },
            &apdu,
            &mut out[..len],
        );
        assert_eq!(
            crate::seed::global_sign_counter(&mut fs).unwrap(),
            counter + 1
        );
        if len < 1024 {
            assert_eq!((sw, n), (Sw::EXEC_ERROR, 0), "capacity {len}");
            assert_eq!(out, [0xA5; 1024]);
        } else {
            assert_eq!(sw, Sw::OK);
            let signature = Signature::from_der(&out[5..n]).unwrap();
            let signed = [APP.as_slice(), &out[..5], CHAL.as_slice()].concat();
            vkey(&public.0, &public.1)
                .verify(&signed, &signature)
                .unwrap();
            assert!(out[n..].iter().all(|&byte| byte == 0xA5));
        }
    }
}
