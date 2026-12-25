// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use crate::{consts::*, pq_attestation as pq};
use std::vec::Vec;

#[test]
fn pq_management_requires_a_pin_then_mse_before_asking_for_presence() {
    let (mut fs, mut rng, mut st) = setup();
    let mut up = CountingPresence { calls: 0 };
    let mut out = [0; 128];
    let clear = [0xa1, 1, VENDOR_PQ_CLEAR as u8];
    let status = [0xa1, 1, VENDOR_PQ_STATUS as u8];
    assert_eq!(
        call(&mut fs, &mut rng, &mut st, &mut up, &status, &mut out),
        Ok(3)
    );
    assert_eq!(&out[..3], &[0xa1, 1, 0xf4]);
    assert_eq!(
        call(&mut fs, &mut rng, &mut st, &mut up, &clear, &mut out),
        Err(CtapError::PuatRequired)
    );
    fs.put(EF_PIN, &[1; 32]).unwrap();
    assert_eq!(
        call(&mut fs, &mut rng, &mut st, &mut up, &clear, &mut out),
        Err(CtapError::NotAllowed)
    );
    assert_eq!(up.calls, 0);
}

#[test]
fn pq_clear_spends_the_channel_on_auth_failure_and_on_refused_presence() {
    let (mut fs, mut rng, mut st) = setup();
    fs.put(EF_PIN, &[1; 32]).unwrap();
    fs.put(EF_PQ_ATT_STAGE, &[5; 32]).unwrap();
    let mut raw = [0; 64];
    let n = authed_one_byte_req(&mut raw, VENDOR_PQ_CLEAR, &ACFG_TOKEN);
    let req = &raw[..n];
    let mut out = [0; 128];
    for attempt in 0..3 {
        handshake(&mut fs, &mut rng, &mut st);
        arm_acfg(&mut st);
        let mut up = CountingPresence { calls: 0 };
        let expected = match attempt {
            0 => {
                st.paut.permissions = crate::state::PERM_MC;
                Err(CtapError::PinAuthInvalid)
            }
            1 => Err(CtapError::OperationDenied),
            _ => Ok(0),
        };
        let presence: &mut dyn UserPresence = if attempt == 1 { &mut Decline } else { &mut up };
        assert_eq!(
            call(&mut fs, &mut rng, &mut st, presence, req, &mut out),
            expected
        );
        assert_eq!(fs.try_exists(EF_PQ_ATT_STAGE).unwrap(), attempt != 2);
        assert_eq!(
            call(&mut fs, &mut rng, &mut st, &mut up, req, &mut out),
            Err(CtapError::NotAllowed)
        );
        assert_eq!(up.calls, usize::from(attempt == 2));
    }
}

#[test]
fn malformed_enrollment_fields_never_request_presence() {
    let (mut fs, mut rng, mut st) = setup();
    let mut up = CountingPresence { calls: 0 };
    let mut out = [0; 128];
    let chain = [0; pq::FIRST + 1];
    for command in [VENDOR_PQ_GENERATE, VENDOR_PQ_STAGE, VENDOR_PQ_INSTALL] {
        let unknown = [0xa2, 1, command as u8, 2, 0xa1, 3, 0x40];
        assert!(matches!(parse(&unknown), Err(CtapError::InvalidParameter)));
    }
    for (command, len, bytes) in [
        (VENDOR_PQ_CLEAR, 0, 0),
        (VENDOR_PQ_GENERATE, 31, 0),
        (VENDOR_PQ_GENERATE, 32, 1),
        (VENDOR_PQ_STAGE, 31, pq::FIRST),
        (VENDOR_PQ_STAGE, 32, pq::FIRST - 1),
        (VENDOR_PQ_INSTALL, 31, 1),
        (VENDOR_PQ_INSTALL, 32, 0),
        (VENDOR_PQ_INSTALL, 32, pq::LAST + 1),
    ] {
        let mut req = [0; 2300];
        let mut enc = Encoder::new(Cursor::new(&mut req[..]));
        enc.map(2).unwrap().u8(1).unwrap().u64(command).unwrap();
        enc.u8(2)
            .unwrap()
            .map(2)
            .unwrap()
            .u8(1)
            .unwrap()
            .bytes(&[0; 32][..len])
            .unwrap();
        enc.u8(2).unwrap().bytes(&chain[..bytes]).unwrap();
        let n = enc.writer().position();
        assert_eq!(
            call(&mut fs, &mut rng, &mut st, &mut up, &req[..n], &mut out),
            Err(CtapError::InvalidParameter)
        );
    }
    assert_eq!(up.calls, 0);
}

fn authorized(command: u64, hash: &[u8], fragment: Option<&[u8]>) -> Vec<u8> {
    let mut raw = [0; crate::vendor::MAX_RAW_SUBPARA];
    let mut params = Encoder::new(Cursor::new(&mut raw[..]));
    params.map(if fragment.is_some() { 2 } else { 1 }).unwrap();
    params.u8(1).unwrap().bytes(hash).unwrap();
    if let Some(bytes) = fragment {
        params.u8(2).unwrap().bytes(bytes).unwrap();
    }
    let n = params.writer().position();
    let params = &raw[..n];
    let mut msg = [0; 34 + crate::vendor::MAX_RAW_SUBPARA];
    let len = crate::state::puat_subcommand_msg(&mut msg, CTAP_VENDOR, command as u8, params);
    let mut mac = [0; 32];
    let n = cfbk_crypto::pinproto::authenticate(PinProto::Two, &ACFG_TOKEN, &msg[..len], &mut mac)
        .unwrap();
    let mut data = std::vec![0xa4, 1, command as u8, 2];
    data.extend_from_slice(params);
    data.extend_from_slice(&[3, 2, 4, 0x58, n as u8]);
    data.extend_from_slice(&mac[..n]);
    data
}

#[test]
fn vendor_enrollment_authenticates_the_actual_certificate_bytes() {
    let (mut fs, mut rng, mut st) = setup();
    fs.put(EF_PIN, &[1; 32]).unwrap();
    let mut up = CountingPresence { calls: 0 };
    let mut dispatch = |req: &[u8], out: &mut [u8]| {
        handshake(&mut fs, &mut rng, &mut st);
        arm_acfg(&mut st);
        call(&mut fs, &mut rng, &mut st, &mut up, req, out)
    };
    let mut out = [0; pq::RECORD];
    let generate = authorized(VENDOR_PQ_GENERATE, &[0x42; 32], None);
    let n = dispatch(&generate, &mut out).unwrap();
    let mut d = minicbor::Decoder::new(&out[..n]);
    assert_eq!(d.map().unwrap(), Some(2));
    assert_eq!(d.u8().unwrap(), 1);
    let der = tlv(
        0x30,
        &leaf_body(
            d.bytes().unwrap(),
            &[5, 0],
            &[0; 1 + cfbk_crypto::MLDSA44_SIG_LEN],
        ),
    );
    let hash = cfbk_crypto::sha256(&der);
    let (prefix, suffix) = der.split_at(pq::FIRST);
    for (command, bytes) in [(VENDOR_PQ_STAGE, prefix), (VENDOR_PQ_INSTALL, suffix)] {
        let request = authorized(command, &hash, Some(bytes));
        let mut damaged = request.clone();
        let offset = damaged
            .windows(bytes.len())
            .position(|v| v == bytes)
            .unwrap();
        damaged[offset] ^= 1;
        assert_eq!(dispatch(&damaged, &mut out), Err(CtapError::PinAuthInvalid));
        assert_eq!(dispatch(&request, &mut out), Ok(0));
    }
    assert_eq!(up.calls, 3);
    let status = [0xa1, 1, VENDOR_PQ_STATUS as u8];
    assert_eq!(
        call(&mut fs, &mut rng, &mut st, &mut up, &status, &mut out),
        Ok(3)
    );
    assert_eq!(&out[..3], &[0xa1, 1, 0xf5]);
    assert_eq!(up.calls, 3);
}

// A structural fixture only. Invalid certificate signatures must be rejected independently by the RP.
fn tlv(tag: u8, payload: &[u8]) -> Vec<u8> {
    let n = payload.len();
    let mut buf = if n < 128 {
        std::vec![tag, n as u8]
    } else if n < 256 {
        std::vec![tag, 0x81, n as u8]
    } else {
        std::vec![tag, 0x82, (n >> 8) as u8, n as u8]
    };
    buf.extend_from_slice(payload);
    buf
}

fn pending<S: Storage>(ctx: &mut Ctx<S, SeqRng>, out: &mut [u8]) -> Vec<u8> {
    let n = pq::generate(ctx, &[3; 32], out).unwrap();
    let mut d = minicbor::Decoder::new(&out[..n]);
    assert_eq!(d.map().unwrap(), Some(2));
    assert_eq!(d.u8().unwrap(), 1);
    let pk = d.bytes().unwrap();
    assert_eq!(d.u8().unwrap(), 2);
    let proof = d.bytes().unwrap().try_into().unwrap();
    assert_eq!(d.position(), n);
    let mut challenge = b"\x52\x53\x2d\x4b\x65\x79 ML-DSA-44 enrollment v1\0".to_vec();
    challenge.extend([3; 32]);
    challenge.extend(cfbk_crypto::sha256(pk));
    let public = pk.try_into().unwrap();
    assert!(cfbk_crypto::mldsa44_verify(public, &challenge, proof));
    challenge.pop();
    assert!(!cfbk_crypto::mldsa44_verify(public, &challenge, proof));
    // Fill the leaf exactly to the 4,044-byte limit, including a long-form DER length.
    tlv(
        0x30,
        &leaf_body(pk, &[0; 228], &[0; 1 + cfbk_crypto::MLDSA44_SIG_LEN]),
    )
}

fn leaf_body(pk: &[u8], subject: &[u8], signature: &[u8]) -> Vec<u8> {
    let alg = tlv(0x30, &[0x06, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 17]);
    let mut spki = alg.clone();
    spki.extend(tlv(3, &[&[0], pk].concat()));
    let mut body = std::vec![0xa0, 3, 2, 1, 2, 2, 1, 1];
    body.extend_from_slice(&alg);
    body.extend(tlv(0x30, &[0x05, 0]));
    body.extend(tlv(0x30, &[0x05, 0]));
    body.extend(tlv(0x30, subject));
    body.extend(tlv(0x30, &spki));
    body.extend(tlv(0xa3, &[0x30, 0]));
    let mut cert = tlv(0x30, &body);
    cert.extend(alg);
    cert.extend(tlv(3, signature));
    cert
}

fn publish<S: Storage>(ctx: &mut Ctx<S, SeqRng>, der: &[u8], out: &mut [u8]) -> CtapResult {
    let hash = cfbk_crypto::sha256(der);
    pq::stage(ctx, &hash, &der[..pq::FIRST])?;
    pq::install(ctx, &hash, &der[pq::FIRST..], out)
}

#[test]
fn interrupted_enrollment_preserves_the_active_key_and_consumes_staging() {
    let (mut fs, mut rng, mut st) = setup();
    let mut ctx = Ctx {
        dev: dev(),
        fs: &mut fs,
        rng: &mut rng,
        state: &mut st,
        now_ms: 0,
        presence: &mut AlwaysConfirm,
    };
    let mut out = [0; pq::RECORD];
    let first = pending(&mut ctx, &mut out);
    publish(&mut ctx, &first, &mut out).unwrap();
    let mut sig = [0; cfbk_crypto::MLDSA44_SIG_LEN];
    let next = pending(&mut ctx, &mut out);
    assert_eq!(next.len(), 4044);
    let hash = cfbk_crypto::sha256(&next);
    let (prefix, suffix) = next.split_at(pq::FIRST);
    let denied = Err(CtapError::NotAllowed);
    for interruption in 0..4 {
        pq::stage(&mut ctx, &hash, prefix).unwrap();
        match interruption {
            0 => ctx.state.channel += 1,
            1 => ctx.now_ms += 120_001,
            2 => ctx.state.reset(),
            _ => {
                assert_eq!(pq::install(&mut ctx, &[1; 32], suffix, &mut out), denied);
            }
        }
        assert_eq!(pq::install(&mut ctx, &hash, suffix, &mut out), denied);
        pq::attest(&mut ctx, b"probe", &mut out, &mut sig).unwrap();
        assert_eq!(&out[3..3 + first.len()], first);
    }
    let invalid = Err(CtapError::InvalidParameter);
    pq::stage(&mut ctx, &hash, prefix).unwrap();
    assert_eq!(pq::install(&mut ctx, &[0; 32], suffix, &mut out), denied);
    pq::stage(&mut ctx, &hash, prefix).unwrap();
    let mut broken = prefix.to_vec();
    broken[0] ^= 1;
    ctx.fs.put(EF_PQ_ATT_STAGE, &broken).unwrap();
    assert_eq!(pq::install(&mut ctx, &hash, suffix, &mut out), invalid);
    assert_eq!(pq::stage(&mut ctx, &hash, &prefix[1..]), invalid);
    assert_eq!(pq::generate(&mut ctx, &[0; 31], &mut out), invalid);
    for bad in [&[][..], &[0; pq::LAST + 1][..]] {
        pq::stage(&mut ctx, &hash, prefix).unwrap();
        assert_eq!(pq::install(&mut ctx, &hash, bad, &mut out), invalid);
        assert_eq!(pq::install(&mut ctx, &hash, suffix, &mut out), denied);
    }
    pq::stage(&mut ctx, &hash, prefix).unwrap();
    ctx.now_ms += 120_000;
    assert_eq!(
        pq::install(&mut ctx, &hash, &suffix[1..], &mut out),
        invalid
    );
    assert_eq!(publish(&mut ctx, &first, &mut out), invalid);
    assert_eq!(
        publish(&mut ctx, &next[..next.len() - 1], &mut out),
        invalid
    );
    let oid = [6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 17];
    let offsets: Vec<_> = next
        .windows(oid.len())
        .enumerate()
        .filter_map(|(i, v)| (v == oid).then_some(i))
        .collect();
    assert_eq!(offsets.len(), 3);
    for position in [
        0,
        4,
        8,
        12,
        14,
        offsets[0] + 10,
        offsets[1] + 10,
        offsets[2] + 10,
        offsets[1] + oid.len() + 4,
        offsets[2] + oid.len() + 4,
    ] {
        let mut corrupt = next.clone();
        corrupt[position] ^= 1;
        assert_eq!(
            publish(&mut ctx, &corrupt, &mut out),
            invalid,
            "byte {position}"
        );
    }
    let [inner, public, outer] = offsets[..] else {
        unreachable!()
    };
    let signature = outer + oid.len();
    let spki = public - 6;
    let key = public + oid.len();
    let extensions = key + 5 + cfbk_crypto::MLDSA44_PK_LEN;
    // Isolate each boundary so a second length error cannot mask the first.
    let pk = &next[key + 5..extensions];
    let bits = [0; 1 + cfbk_crypto::MLDSA44_SIG_LEN];
    let mut body = leaf_body(pk, &[5, 0], &bits);
    let mut trailing = tlv(0x30, &body);
    trailing.push(0);
    body.push(0);
    let short = leaf_body(pk, &[5, 0], &bits[1..]);
    for der in [trailing, tlv(0x30, &body), tlv(0x30, &short)] {
        assert_eq!(publish(&mut ctx, &der, &mut out), invalid);
    }
    // Keep the outer lengths consistent when probing each inner DER boundary.
    for index in [signature + 3, spki + 3, key + 3, extensions + 1] {
        let mut shorter = next.clone();
        shorter[index] -= 1;
        assert_eq!(
            publish(&mut ctx, &shorter, &mut out),
            invalid,
            "byte {index}"
        );
    }
    for index in [inner + oid.len() + 1, 14] {
        let mut empty = next.clone();
        empty[index] = 0;
        assert_eq!(publish(&mut ctx, &empty, &mut out), invalid, "byte {index}");
    }
    let mut truncated = next.clone();
    truncated[1] = 0x80;
    assert_eq!(publish(&mut ctx, &truncated, &mut out), invalid);
    pq::stage(&mut ctx, &hash, prefix).unwrap();
    assert_eq!(
        pq::install(&mut ctx, &hash, &suffix[1..], &mut out),
        invalid
    );
    publish(&mut ctx, &next, &mut out).unwrap();
    assert!(!ctx.fs.try_exists(EF_PQ_ATT_A.get()).unwrap());
    assert!(ctx.fs.try_exists(EF_PQ_ATT_B.get()).unwrap());
    pq::stage(&mut ctx, &hash, prefix).unwrap();
    ctx.state.reset();
    ctx.now_ms = 0;
    crate::reset::reset(&mut ctx).unwrap();
    assert!(!ctx.fs.try_exists(EF_PQ_ATT_STAGE).unwrap());
    assert_eq!(
        pq::attest(&mut ctx, b"after reset", &mut out, &mut sig),
        Ok((cfbk_crypto::MLDSA44_SIG_LEN, 3 + next.len(), 1))
    );
    assert_eq!(out[0], 1);
    assert_eq!(
        usize::from(u16::from_le_bytes([out[1], out[2]])),
        next.len()
    );
    assert_eq!(&out[3..3 + next.len()], next);
    let n = ctx.fs.try_read(EF_PQ_ATT_CERT, &mut out).unwrap().unwrap();
    out[33] ^= 1;
    ctx.fs.put(EF_PQ_ATT_CERT, &out[..n]).unwrap();
    assert_eq!(
        pq::generate(&mut ctx, &[0; 32], &mut out),
        Err(CtapError::Other)
    );
    pq::clear(&mut ctx).unwrap();
    for fid in [
        EF_PQ_ATT_A.get(),
        EF_PQ_ATT_B.get(),
        EF_PQ_ATT_CERT,
        EF_PQ_ATT_STAGE,
    ] {
        assert!(!ctx.fs.try_exists(fid).unwrap());
    }
}

#[test]
fn every_interrupted_rotation_reboots_with_a_matching_signer_and_leaf() {
    use cfbk_fs::storage::faults::Cut;
    let (storage, medium) = Cut::new();
    let mut fs = Fs::new(storage);
    fs.scan();
    let mut rng = SeqRng(1);
    ensure_seed(&dev(), &mut fs, &mut rng).unwrap();
    let mut state = FidoState::new();
    let mut ctx = Ctx {
        dev: dev(),
        fs: &mut fs,
        rng: &mut rng,
        state: &mut state,
        presence: &mut AlwaysConfirm,
        now_ms: 0,
    };
    let mut out = [0; pq::RECORD];
    let first = pending(&mut ctx, &mut out);
    publish(&mut ctx, &first, &mut out).unwrap();
    let second = pending(&mut ctx, &mut out);
    assert_ne!(first, second);
    let mut old = false;
    let mut new = false;
    let mut complete = false;
    for budget in 0..=16 {
        let (storage, control) = medium.fork();
        let mut fs = Fs::new(storage);
        fs.scan();
        let mut state = FidoState::new();
        let mut ctx = Ctx {
            dev: dev(),
            fs: &mut fs,
            rng: &mut rng,
            state: &mut state,
            presence: &mut AlwaysConfirm,
            now_ms: 0,
        };
        control.arm(budget);
        let result = publish(&mut ctx, &second, &mut out);
        let (reboot, _) = control.fork();
        let mut fs = Fs::new(reboot);
        fs.scan();
        let mut state = FidoState::new();
        let mut ctx = Ctx {
            dev: dev(),
            fs: &mut fs,
            rng: &mut rng,
            state: &mut state,
            presence: &mut AlwaysConfirm,
            now_ms: 0,
        };
        let mut sig = [0; cfbk_crypto::MLDSA44_SIG_LEN];
        let (_, n, _) = pq::attest(&mut ctx, b"reboot", &mut out, &mut sig).unwrap();
        let active = &out[3..n];
        assert!(
            active == first || active == second,
            "mixed identity at cut {budget}"
        );
        old |= active == first;
        new |= active == second;
        if result.is_ok() {
            assert_eq!(active, second);
        }
        if !control.was_cut() {
            assert_eq!(result, Ok(0));
            complete = true;
            break;
        }
    }
    assert!(old && new && complete);
}
