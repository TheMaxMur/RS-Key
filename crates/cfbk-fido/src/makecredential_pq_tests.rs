// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

#[test]
fn standard_response_ceiling_counts_status_and_reserves_variable_signature_space() {
    let att = AttBufs::new();
    let capacity = cfbk_crypto::MLDSA87_SIG_LEN;
    let encode = |out: &mut [u8], ad: &[u8], len| {
        encode_mc_response(
            out,
            ad,
            &att,
            AttShape {
                sig_len: len,
                chain_len: 0,
                certs: 0,
                ea_performed: false,
                statement: Statement::SelfSigned {
                    alg: ALG_MLDSA87,
                    capacity: Some(capacity),
                },
            },
            None,
            false,
            #[cfg(feature = "preview-sign")]
            None,
        )
    };
    let mut out = [0; 8192];
    let ad = [0; AD_BUF];
    for total in [7608, 7609, 7610] {
        let data = &ad[..total - capacity - 29];
        let result = encode(&mut out, data, capacity);
        if total > 7609 {
            assert_eq!(result, Err(CtapError::LimitExceeded));
            assert_eq!(
                encode(&mut out, data, capacity - 1),
                Err(CtapError::LimitExceeded)
            );
        } else {
            assert_eq!(result, Ok(total - 1));
            assert_eq!(
                encode(&mut out[..total - 2], data, capacity),
                Err(CtapError::LimitExceeded)
            );
        }
    }
}

#[test]
fn rejected_registration_leaves_the_previous_resident_key_in_place() {
    let (mut fs, mut rng) = (Fs::new(RamStorage::new()), SeqRng(1));
    crate::tests::uv_optional(&mut fs);
    let dev = Device {
        serial_hash: &[0xAB; 32],
        serial_id: &[1, 2, 3, 4, 5, 6, 7, 8],
        otp_key: None,
        latched: false,
    };
    ensure_seed(&dev, &mut fs, &mut rng).unwrap();
    let mut presence = crate::AlwaysConfirm;
    let mut state = crate::FidoState::new();
    let mut ctx = Ctx {
        presence: &mut presence,
        dev,
        fs: &mut fs,
        rng: &mut rng,
        state: &mut state,
        now_ms: 1000,
    };
    let request = |alg| {
        mc_build(5, |e| {
            only_alg(e, alg);
            e.u8(7)
                .unwrap()
                .map(1)
                .unwrap()
                .str("rk")
                .unwrap()
                .bool(true)
                .unwrap();
        })
    };
    let mut out = [0; 7608];
    let first = request(ALG_ES256);
    make_credential(&mut ctx, &first, &mut out).unwrap();
    let before = ctx.fs.read(crate::consts::EF_CRED, &mut out).unwrap();
    let original = out[..before].to_vec();
    let pq = request(ALG_MLDSA87);
    assert_eq!(
        make_credential(&mut ctx, &pq, &mut out[..7353]),
        Err(CtapError::LimitExceeded)
    );
    let after = ctx.fs.read(crate::consts::EF_CRED, &mut out).unwrap();
    assert_eq!(&out[..after], original.as_slice());
    let hash = sha256(b"example.com");
    assert_eq!(crate::credential::rp_count(ctx.fs, &hash), Ok(1));
    assert_eq!(make_credential(&mut ctx, &pq, &mut out), Ok(7354));
    assert_eq!(crate::credential::rp_count(ctx.fs, &hash), Ok(1));
}

#[test]
fn self_signed_statements_reserve_the_selected_algorithm_size() {
    let check = |curve: u8, alg: i64, size| {
        let key = CredKey::from_raw(i64::from(curve), &[7; crate::ec::RATCHET_LEN]).unwrap();
        assert!(matches!(
            Statement::select(&AttFmtPref::Packed, false, false, alg, &key),
            Statement::SelfSigned { alg: chosen, capacity } if chosen == alg && capacity == Some(size)
        ));
    };
    check(CURVE_MLDSA44, ALG_MLDSA44, cfbk_crypto::MLDSA44_SIG_LEN);
    check(CURVE_MLDSA65, ALG_MLDSA65, cfbk_crypto::MLDSA65_SIG_LEN);
    check(CURVE_MLDSA87, ALG_MLDSA87, cfbk_crypto::MLDSA87_SIG_LEN);
    #[cfg(feature = "composite-pqc")]
    for suite in crate::composite::SUITES {
        check(suite.slot, suite.alg, suite.signature_capacity());
    }
}

#[test]
fn none_and_authorized_enterprise_keep_priority_for_pq_credentials() {
    let key = CredKey::from_raw(i64::from(CURVE_MLDSA44), &[7; crate::ec::RATCHET_LEN]).unwrap();
    for pref in [AttFmtPref::Packed, AttFmtPref::NoneOnly] {
        assert!(matches!(
            Statement::select(&pref, true, true, key.alg(), &key),
            Statement::Basic
        ));
    }
    assert!(matches!(
        Statement::select(&AttFmtPref::Packed, true, false, key.alg(), &key),
        Statement::Basic
    ));
    assert!(matches!(
        Statement::select(&AttFmtPref::NoneOnly, false, false, key.alg(), &key),
        Statement::None
    ));
    assert!(matches!(
        Statement::select(&AttFmtPref::Packed, false, false, key.alg(), &key),
        Statement::SelfSigned {
            alg: ALG_MLDSA44,
            ..
        }
    ));
}

#[cfg(feature = "pqc-attestation")]
#[test]
fn issued_response_reserves_the_status_and_uses_its_own_ceiling() {
    let mut att = AttBufs::new();
    let cert_len = 4000_u16;
    att.chain[0] = 1;
    att.chain[1..3].copy_from_slice(&cert_len.to_le_bytes());
    let mut out = [0; 10240];
    let encode = |out: &mut [u8], ad: &[u8]| {
        encode_mc_response(
            out,
            ad,
            &att,
            AttShape {
                sig_len: cfbk_crypto::MLDSA44_SIG_LEN,
                chain_len: 3 + usize::from(cert_len),
                certs: 1,
                ea_performed: true,
                statement: Statement::Issued,
            },
            None,
            false,
            #[cfg(feature = "preview-sign")]
            None,
        )
    };
    let max = if cfg!(feature = "pqc-long-attestation") {
        10240
    } else {
        7609
    };
    let ad = [0; AD_BUF];
    let fixed = encode(&mut out, &ad[..256]).unwrap() - 256;
    let last = max - 1 - fixed;
    assert_eq!(encode(&mut out[..max - 1], &ad[..last]), Ok(max - 1));
    out.fill(0x55);
    for (size, n) in [(max - 2, last), (max, last + 1)] {
        assert_eq!(
            encode(&mut out[..size], &ad[..n]),
            Err(CtapError::LimitExceeded)
        );
        assert!(out.iter().all(|b| *b == 0x55));
    }
}
