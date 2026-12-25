// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use crate::test_pins::PIN;

#[test]
fn a_missing_load_blob_releases_mse_without_prompting_or_writing() {
    for cid in [0, 1] {
        let (mut fs, mut rng, mut state) = setup();
        let owner = handshake(&mut fs, &mut rng, &mut state);
        state.channel = cid;
        let generation = fs.write_gen();
        let mut presence = CountingPresence { calls: 0 };
        let mut request = [0; 8];
        let n = one_byte_req(&mut request, VENDOR_BACKUP_LOAD);
        assert_eq!(
            call(
                &mut fs,
                &mut rng,
                &mut state,
                &mut presence,
                &request[..n],
                &mut [0; 128]
            ),
            Err(CtapError::MissingParameter)
        );
        assert_eq!(presence.calls, 0);
        assert_eq!(fs.write_gen(), generation);
        assert!(!state.mse_live());
        let replacement = handshake(&mut fs, &mut rng, &mut state);
        assert_ne!(owner.aad, replacement.aad);
    }
}

#[test]
#[cfg(not(feature = "fips-profile"))]
fn export_authorization_is_bound_to_its_handshake_even_after_a_consumed_slot() {
    let (mut fs, mut rng, mut state) = setup();
    crate::clientpin::store_local_pin(&dev(), &mut fs, PIN).unwrap();
    let owner = handshake(&mut fs, &mut rng, &mut state);
    state.take_mse();
    let replacement = handshake(&mut fs, &mut rng, &mut state);
    arm_acfg(&mut state);
    let mut req = [0; 160];
    let mut message = [0; 99];
    let n = puat_subcommand_msg(&mut message, CTAP_VENDOR, VENDOR_BACKUP_EXPORT as u8, &[]);
    message[n..].copy_from_slice(&owner.aad);
    let mut mac = [0; 32];
    cfbk_crypto::pinproto::authenticate(PinProto::Two, &ACFG_TOKEN, &message, &mut mac).unwrap();
    let mut e = Encoder::new(Cursor::new(&mut req[..]));
    e.map(4)
        .unwrap()
        .u8(1)
        .unwrap()
        .u64(VENDOR_BACKUP_EXPORT)
        .unwrap()
        .u8(3)
        .unwrap()
        .u8(2)
        .unwrap()
        .u8(4)
        .unwrap()
        .bytes(&mac)
        .unwrap()
        .u8(5)
        .unwrap()
        .bytes(&replacement.aad)
        .unwrap();
    let n = e.writer().position();
    assert_ne!(owner.aad, replacement.aad);
    assert_eq!(
        call(
            &mut fs,
            &mut rng,
            &mut state,
            &mut AlwaysConfirm,
            &req[..n],
            &mut [0; 128]
        ),
        Err(CtapError::PinAuthInvalid)
    );

    let current = handshake(&mut fs, &mut rng, &mut state);
    arm_acfg(&mut state);
    message[34..].copy_from_slice(&current.aad);
    cfbk_crypto::pinproto::authenticate(PinProto::Two, &ACFG_TOKEN, &message, &mut mac).unwrap();
    let mut e = Encoder::new(Cursor::new(&mut req[..]));
    e.map(4)
        .unwrap()
        .u8(1)
        .unwrap()
        .u64(VENDOR_BACKUP_EXPORT)
        .unwrap()
        .u8(3)
        .unwrap()
        .u8(2)
        .unwrap()
        .u8(4)
        .unwrap()
        .bytes(&mac)
        .unwrap()
        .u8(5)
        .unwrap()
        .bytes(&current.aad)
        .unwrap();
    let n = e.writer().position();
    let mut output = [0; 128];
    let len = call(
        &mut fs,
        &mut rng,
        &mut state,
        &mut AlwaysConfirm,
        &req[..n],
        &mut output,
    )
    .unwrap();
    let mut d = Decoder::new(&output[..len]);
    assert_eq!(d.map().unwrap(), Some(1));
    assert_eq!(d.u8().unwrap(), 1);
    let blob = d.bytes().unwrap();
    let mut plain = [0; 32];
    plain.copy_from_slice(&blob[12..44]);
    chacha20poly1305_decrypt(
        &current.key,
        blob[..12].try_into().unwrap(),
        &current.aad,
        &mut plain,
        blob[44..].try_into().unwrap(),
    )
    .unwrap();
}

#[test]
#[cfg(not(feature = "fips-profile"))]
fn export_without_a_host_pin_requires_its_original_handshake() {
    for replacement in [false, true] {
        let (mut fs, mut rng, mut state) = setup();
        let owner = handshake(&mut fs, &mut rng, &mut state);
        let mut request = [0; 128];
        if replacement {
            let n = one_byte_req(&mut request, VENDOR_BACKUP_LOAD);
            assert_eq!(
                call(
                    &mut fs,
                    &mut rng,
                    &mut state,
                    &mut AlwaysConfirm,
                    &request[..n],
                    &mut [0; 128]
                ),
                Err(CtapError::MissingParameter)
            );
            handshake(&mut fs, &mut rng, &mut state);
        }
        let mut e = Encoder::new(Cursor::new(&mut request[..]));
        e.map(if replacement { 2 } else { 1 })
            .unwrap()
            .u8(1)
            .unwrap()
            .u64(VENDOR_BACKUP_EXPORT)
            .unwrap();
        if replacement {
            e.u8(5).unwrap().bytes(&owner.aad).unwrap();
        }
        let n = e.writer().position();
        let mut output = [0xa5; 128];
        assert_eq!(
            call(
                &mut fs,
                &mut rng,
                &mut state,
                &mut Decline,
                &request[..n],
                &mut output
            ),
            Err(if replacement {
                CtapError::PinAuthInvalid
            } else {
                CtapError::MissingParameter
            })
        );
        assert_eq!(output, [0xa5; 128]);
    }
}

#[test]
#[cfg(not(feature = "fips-profile"))]
fn an_export_mac_without_the_handshake_is_refused() {
    let (mut fs, mut rng, mut state) = setup();
    crate::clientpin::store_local_pin(&dev(), &mut fs, PIN).unwrap();
    let host = handshake(&mut fs, &mut rng, &mut state);
    arm_acfg(&mut state);
    let mut request = [0; 160];
    let n = authed_one_byte_req(&mut request, VENDOR_BACKUP_EXPORT, &ACFG_TOKEN);
    assert_eq!(request[0], 0xa3);
    request[0] += 1;
    let mut e = Encoder::new(Cursor::new(&mut request[n..]));
    e.u8(5).unwrap().bytes(&host.aad).unwrap();
    let n = n + e.writer().position();
    assert_eq!(
        call(
            &mut fs,
            &mut rng,
            &mut state,
            &mut AlwaysConfirm,
            &request[..n],
            &mut [0; 128]
        ),
        Err(CtapError::PinAuthInvalid)
    );
}

#[test]
#[cfg(not(feature = "fips-profile"))]
fn export_authenticates_the_full_raw_parameter_budget_and_handshake() {
    let (mut fs, mut rng, mut state) = setup();
    crate::clientpin::store_local_pin(&dev(), &mut fs, PIN).unwrap();
    let host = handshake(&mut fs, &mut rng, &mut state);
    arm_acfg(&mut state);
    let payload = [0; MAX_RAW_SUBPARA - 5];
    let mut raw = [0; MAX_RAW_SUBPARA];
    let mut e = Encoder::new(Cursor::new(&mut raw[..]));
    e.map(1).unwrap().u8(9).unwrap().bytes(&payload).unwrap();
    assert_eq!(e.writer().position(), MAX_RAW_SUBPARA);
    let mut message = [0; 34 + MAX_RAW_SUBPARA + 65];
    let n = puat_subcommand_msg(&mut message, CTAP_VENDOR, VENDOR_BACKUP_EXPORT as u8, &raw);
    message[n..].copy_from_slice(&host.aad);
    let mut mac = [0; 32];
    cfbk_crypto::pinproto::authenticate(PinProto::Two, &ACFG_TOKEN, &message, &mut mac).unwrap();
    let mut request = [0; MAX_RAW_SUBPARA + 256];
    let mut e = Encoder::new(Cursor::new(&mut request[..]));
    e.map(5)
        .unwrap()
        .u8(1)
        .unwrap()
        .u64(VENDOR_BACKUP_EXPORT)
        .unwrap()
        .u8(2)
        .unwrap()
        .map(1)
        .unwrap()
        .u8(9)
        .unwrap()
        .bytes(&payload)
        .unwrap()
        .u8(3)
        .unwrap()
        .u8(2)
        .unwrap()
        .u8(4)
        .unwrap()
        .bytes(&mac)
        .unwrap()
        .u8(5)
        .unwrap()
        .bytes(&host.aad)
        .unwrap();
    let n = e.writer().position();
    assert_eq!(
        parse(&request[..n]).unwrap().raw_subpara.len(),
        MAX_RAW_SUBPARA
    );
    assert_eq!(
        call(
            &mut fs,
            &mut rng,
            &mut state,
            &mut AlwaysConfirm,
            &request[..n],
            &mut [0; 128]
        ),
        Ok(64)
    );
}
