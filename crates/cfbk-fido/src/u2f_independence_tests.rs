// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

#[test]
#[cfg(not(feature = "fips-profile"))]
fn u2f_refuses_every_non_p256_ctap2_credential_without_touch_or_counter_write() {
    use crate::consts::*;
    use crate::credential::{CredExt, CredInput, credential_create};
    for (alg, curve) in [
        (ALG_ES256, CURVE_P256),
        (ALG_ES256, CURVE_P256K1),
        (ALG_ES256K, CURVE_P256),
        (ALG_ES256K, CURVE_P256K1),
        (ALG_ES384, CURVE_P384),
        (ALG_ES512, CURVE_P521),
        (ALG_EDDSA, CURVE_ED25519),
        (ALG_MLDSA44, CURVE_MLDSA44),
    ] {
        let mut fs = Fs::new(RamStorage::new());
        crate::tests::uv_optional(&mut fs);
        let mut rng = SeqRng(1);
        ensure_seed(&dev(), &mut fs, &mut rng).unwrap();
        let seed = crate::seed::load_keydev(&dev(), &mut fs).unwrap();
        let mut boxed = [0; CRED_REC_MAX];
        let n = credential_create(
            seed.expose(),
            &dev(),
            &CredInput {
                rp_id: "example.com",
                user_id: b"user",
                user_name: "",
                user_display_name: "",
                use_sign_count: false,
                rk: false,
                created_ms: 0,
                alg,
                curve: i64::from(curve),
                ext: CredExt::default(),
            },
            &APP,
            &[0x11; 12],
            &mut boxed,
        )
        .unwrap();
        for control in [U2F_AUTH_CHECK_ONLY, U2F_AUTH_ENFORCE, U2F_AUTH_NO_ENFORCE] {
            if cfg!(feature = "strict-up") && control == U2F_AUTH_NO_ENFORCE {
                continue;
            }
            let mut body = [CHAL.as_slice(), APP.as_slice()].concat();
            body.push(u8::try_from(n).unwrap());
            body.extend_from_slice(&boxed[..n]);
            let raw = ext_apdu(CTAP_AUTHENTICATE, control, &body);
            let mut output = [0xa5; 256];
            let mut state = crate::FidoState::new();
            let mut presence = CountingPresence {
                verdict: crate::Presence::Confirmed,
                calls: 0,
            };
            let generation = fs.write_gen();
            let (sw, len) = process_u2f(
                &mut Ctx {
                    dev: dev(),
                    fs: &mut fs,
                    rng: &mut rng,
                    state: &mut state,
                    now_ms: 0,
                    presence: &mut presence,
                },
                &Apdu::parse(&raw).unwrap(),
                &mut output,
            );
            if alg == ALG_ES256 && curve == CURVE_P256 {
                assert_eq!(
                    sw,
                    if control == U2F_AUTH_CHECK_ONLY {
                        Sw::CONDITIONS_NOT_SATISFIED
                    } else {
                        Sw::OK
                    }
                );
            } else {
                assert_eq!((sw, len), (Sw::WRONG_DATA, 0), "algorithm {alg}");
                assert_eq!(output, [0xa5; 256]);
                assert_eq!(fs.write_gen(), generation);
                assert_eq!(presence.calls, 0);
            }
        }
    }
}

struct PinOnly {
    entries: usize,
}

impl crate::UserPresence for PinOnly {
    fn request(&mut self, _: crate::Confirm<'_>) -> crate::Presence {
        panic!("built-in UV already supplies the gesture");
    }

    fn uv_available(&self) -> bool {
        true
    }

    fn collect_pin(&mut self, _: usize, out: &mut [u8]) -> crate::PinEntry {
        self.entries += 1;
        out[..PIN.len()].copy_from_slice(PIN);
        crate::PinEntry::Entered(PIN.len())
    }
}

#[test]
fn builtin_uv_without_a_confirmation_screen_registers_without_an_extra_touch() {
    let mut fs = Fs::new(RamStorage::new());
    let mut rng = SeqRng(1);
    ensure_seed(&dev(), &mut fs, &mut rng).unwrap();
    crate::clientpin::store_local_pin(&dev(), &mut fs, PIN).unwrap();
    fs.put(EF_ALWAYS_UV, &[1]).unwrap();
    let mut pad = PinOnly { entries: 0 };
    let mut state = crate::FidoState::new();
    let request = ext_apdu(CTAP_REGISTER, 0, &[CHAL, APP].concat());
    let mut out = [0xa5; 1024];
    let (sw, len) = process_u2f(
        &mut Ctx {
            dev: dev(),
            fs: &mut fs,
            rng: &mut rng,
            state: &mut state,
            now_ms: 0,
            presence: &mut pad,
        },
        &Apdu::parse(&request).unwrap(),
        &mut out,
    );
    assert_eq!(sw, Sw::OK);
    assert_eq!(pad.entries, 1);
    assert_eq!(out[0], 0x05);
    assert_eq!(usize::from(out[66]), KEY_HANDLE_LEN);
    let cert = registered_cert(&out[..len]);
    let signature = &out[67 + KEY_HANDLE_LEN + cert.len()..len];
    let mut base = vec![0];
    base.extend_from_slice(&APP);
    base.extend_from_slice(&CHAL);
    base.extend_from_slice(&out[67..67 + KEY_HANDLE_LEN]);
    base.extend_from_slice(&out[1..66]);
    let mut scalar = crate::seed::load_keydev(&dev(), &mut fs).unwrap();
    let public = crate::ec::P256Key::from_scalar(scalar.expose())
        .unwrap()
        .public_xy();
    scalar.wipe();
    vkey(&public.0, &public.1)
        .verify(&base, &Signature::from_der(signature).unwrap())
        .unwrap();
}
