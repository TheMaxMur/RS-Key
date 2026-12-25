// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

// =========================================================================
// Miri integration tests — exercises each fuzz target's logic under the
// Rust Miri interpreter to detect undefined behaviour. Each test mirrors a
// fuzz target from fuzz_targets/ using fixed representative inputs.
//
// Run with:
//   MIRIFLAGS="-Zmiri-many-seeds -Zdeduplicate-diagnostics \
//              -Zmiri-strict-provenance" \
//     cargo +nightly miri test --manifest-path fuzz/Cargo.toml
//
// Or (with Nix):
//   MIRIFLAGS="..." nix develop .#fuzz -c cargo miri test
//
// Filter to a single target: add `-- miri_apdu`
// =========================================================================

use cfbk_crypto::{Device, HmacDrbg, MlKem768Pair, base64url, chachapoly, sha256};
use cfbk_crypto::{kdf::PinKdf, mldsa44_verify, mlkem768_encapsulate, pinproto};
use cfbk_ec::{Curve, PrivKey};
use cfbk_fido::credential::{CredExt, CredInput, credential_create, credential_load};
use cfbk_fido::hmacsecret;
use cfbk_fido::seed::{ensure_seed, load_keydev};
use cfbk_fido::{Ctx, FidoState, Rng};
use cfbk_fs::Fs;
use cfbk_fs::storage::ram::RamStorage;
use cfbk_openpgp::consts::{PW1_DEFAULT, PW1_MODE81, PW1_MODE82, PW3_DEFAULT, PW3_MODE83};
use cfbk_openpgp::keys::curve_from_attr;
use cfbk_openpgp::pso::parse_ecdh_point;
use cfbk_openpgp::{OpenpgpApplet, scan_files};
use cfbk_phy::{PHY_MAX_SIZE, PhyData};
use cfbk_sdk::apdu::Apdu;
use cfbk_sdk::applet::RESP_BUILD;
use cfbk_sdk::tlv::{Tlv, find_tag};
use cfbk_sdk::{Applet, ResBuf, Sw};
use cfbk_usb::ctaphid::{CTAP_MAX_MESSAGE, HID_RPT_SIZE, Outcome, Reassembler, TxFrames};

use core::cell::RefCell;

#[path = "../fuzz_targets/ccid_frame.rs"]
mod ccid_frame;

#[path = "../fuzz_targets/otp_hid_oracle.rs"]
mod otp_hid_oracle;

#[path = "../fuzz_targets/fido_session.rs"]
mod fido_session;

#[path = "../fuzz_targets/power_cut.rs"]
mod power_cut;

#[path = "../fuzz_targets/kv_durability.rs"]
mod kv_durability;

#[path = "miri/config_recovery_cut_tests.rs"]
mod config_recovery_cuts;

#[path = "fixtures/fido_session.rs"]
mod fido_session_seeds;

#[path = "../fuzz_targets/cross_applet.rs"]
mod cross_applet;

#[path = "../fuzz_targets/fs_ops.rs"]
mod fs_ops;

#[path = "fixtures/cross_applet.rs"]
mod cross_applet_seeds;

#[path = "fixtures/fs_ops.rs"]
mod fs_ops_seeds;

// -------------------------------------------------------------------------
// Shared RNG and helpers
// -------------------------------------------------------------------------

struct SeqRng(u64);
impl Rng for SeqRng {
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (self.0 >> 33) as u8;
        }
    }
}

struct CountRng(u8);
impl cfbk_sdk::Rng for CountRng {
    fn fill(&mut self, b: &mut [u8]) {
        for x in b.iter_mut() {
            *x = self.0;
            self.0 = self.0.wrapping_add(1);
        }
    }
}
fn dev() -> Device<'static> {
    Device {
        serial_hash: &[0xAB; 32],
        serial_id: &[1, 2, 3, 4, 5, 6, 7, 8],
        otp_key: None,
        latched: false,
    }
}

// =========================================================================
// apdu
// =========================================================================

#[test]
fn miri_apdu() {
    for data in [
        &b""[..],
        b"\x00",
        b"\x00\xa4\x04\x00",
        b"\x00\xa4\x04\x00\x08\xa0\x00\x00\x05\x27\x21\x01\x01",
        b"\xff\xff\xff\xff\xff",
        b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a",
    ] {
        let _ = Apdu::parse(data);
    }
}

// =========================================================================
// tlv
// =========================================================================

#[test]
fn miri_tlv() {
    for data in [
        &b""[..],
        b"\x00\x01\xff",
        b"\x30\x04\x02\x01\x01\x02\x01\x02",
        b"\x5a\x02\xaa\xbb",
        b"\x80\x00",
        b"\x1f\xff",
        b"\xff\xff\xff\xff\xff",
    ] {
        for (_tag, _value) in Tlv::new(data) {}
        let _ = find_tag(data, 0x5A);
    }
}

// =========================================================================
// fs_meta
// =========================================================================

#[test]
fn miri_fs_meta() {
    use cfbk_fs::{Fs, Storage};
    use cfbk_sdk::error::Result;

    struct MetaBlob<'a>(&'a [u8]);
    impl Storage for MetaBlob<'_> {
        fn read(&mut self, fid: u16, buf: &mut [u8]) -> Option<usize> {
            if fid != cfbk_fs::EF_META {
                return None;
            }
            let n = self.0.len().min(buf.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            Some(self.0.len())
        }
        fn write(&mut self, _fid: u16, _data: &[u8]) -> Result<()> {
            Ok(())
        }
        fn remove(&mut self, _fid: u16) -> Result<()> {
            Ok(())
        }
        fn size(&mut self, fid: u16) -> Option<usize> {
            (fid == cfbk_fs::EF_META).then_some(self.0.len())
        }
        // Non-enumerating stub: report "incomplete" so `scan` keeps confirm-on-miss.
        fn for_each_key(&mut self, _f: &mut dyn FnMut(u16)) -> bool {
            false
        }
    }

    for data in [&b""[..], b"\x00\x00", b"\xcf\x01\x01\x42"] {
        let mut fs = Fs::new(MetaBlob(data));
        let mut out = [0u8; 256];
        for fid in [0x0000, 0xCF01, 0xE010, 0xFFFF] {
            let _ = fs.meta_find(fid, &mut out);
        }
    }
}

// =========================================================================
// ctaphid
// =========================================================================

#[test]
fn miri_ctaphid() {
    for data in [
        &b""[..],
        &[0x12; 64],
        &[0x12; 128],
        &[0x12; 200],
        &[
            0x00, 0x01, 0x02, 0x03, 0x81, 0x00, 0x07, 0x08, // init
            0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12,
            0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12,
            0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12,
            0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12,
            0x12, // cont
            0x00, 0x07, 0x00, 0x07, 0x00, 0x07, // seq 1
            0x00, 0x07, 0x00, 0x07, 0x00, 0x07, // seq 2
        ][..],
    ] {
        let mut asm = Reassembler::new();
        for chunk in data.chunks(HID_RPT_SIZE) {
            let mut frame = [0u8; HID_RPT_SIZE];
            frame[..chunk.len()].copy_from_slice(chunk);
            if let Outcome::Message(_cid, _cmd) = asm.feed(&frame) {
                assert!(asm.message().len() <= CTAP_MAX_MESSAGE);
            }
        }
    }
}

// =========================================================================
// ctaphid_roundtrip
// =========================================================================

#[test]
fn miri_ctaphid_roundtrip() {
    const CID: u32 = 0x0100_0000;
    const CMD: u8 = 0x80 | 0x01;
    for data in [
        &b""[..],
        b"\x00",
        b"\x01\x02\x03",
        &[0x55; 256],
        &[0x55; 1000],
    ] {
        if data.len() > CTAP_MAX_MESSAGE {
            continue;
        }
        let mut asm = Reassembler::new();
        let mut last = Outcome::None;
        for frame in TxFrames::new(CID, CMD, data) {
            last = asm.feed(&frame);
        }
        match last {
            Outcome::Message(cid, cmd) => {
                assert_eq!(cid, CID);
                assert_eq!(cmd, CMD);
                assert_eq!(asm.message(), data);
            }
            other => panic!("framed message did not reassemble: {other:?}"),
        }
    }
}

// =========================================================================
// base64url
// =========================================================================

#[test]
fn miri_base64url() {
    for data in [&b""[..], b"hello", b"aGVsbG8", &[0xFF; 64], &[0x41; 128]] {
        let mut dbuf = [0u8; 8192];
        let _ = base64url::decode(&mut dbuf, data);

        let src = &data[..data.len().min(1024)];
        let mut ebuf = [0u8; 1400];
        let en = base64url::encode(&mut ebuf, src).expect("dst large enough");
        let mut back = [0u8; 1024];
        let dn = base64url::decode(&mut back, &ebuf[..en]).expect("self-encoded is valid");
        assert_eq!(&back[..dn], src);
    }
}

// =========================================================================
// aes_gcm
// =========================================================================

#[test]
fn miri_aes_gcm() {
    for data in [&[0u8; 64], &[1u8; 64]] {
        if data.len() < 44 {
            continue;
        }
        let key: [u8; 32] = data[..32].try_into().unwrap();
        let nonce: [u8; 12] = data[32..44].try_into().unwrap();
        let msg = &data[44..];
        let n = msg.len().min(64);
        let aad_len = msg.len().min(16);

        let mut buf = [0u8; 128];
        buf[..n].copy_from_slice(&msg[..n]);
        let mut aad = [0u8; 16];
        aad[..aad_len].copy_from_slice(&msg[..aad_len]);
        let aad = &aad[..aad_len];

        let tag = cfbk_crypto::aes::aes256gcm_encrypt(&key, &nonce, aad, &mut buf[..n]);
        let mut dec = [0u8; 128];
        dec[..n].copy_from_slice(&buf[..n]);
        cfbk_crypto::aes::aes256gcm_decrypt(&key, &nonce, aad, &mut dec[..n], &tag)
            .expect("round-trip authenticates");
        assert_eq!(&dec[..n], &msg[..n]);

        let mut bad = tag;
        bad[0] ^= 0xff;
        let mut dec2 = [0u8; 128];
        dec2[..n].copy_from_slice(&buf[..n]);
        assert!(
            cfbk_crypto::aes::aes256gcm_decrypt(&key, &nonce, aad, &mut dec2[..n], &bad).is_err()
        );
    }
}

// =========================================================================
// chachapoly
// =========================================================================

#[test]
fn miri_chachapoly() {
    for data in [&[0u8; 64], &[2u8; 64]] {
        if data.len() < 44 {
            continue;
        }
        let key: [u8; 32] = data[..32].try_into().unwrap();
        let nonce: [u8; 12] = data[32..44].try_into().unwrap();
        let msg = &data[44..];
        let n = msg.len().min(64);
        let aad_len = msg.len().min(16);

        let mut buf = [0u8; 128];
        buf[..n].copy_from_slice(&msg[..n]);
        let mut aad = [0u8; 16];
        aad[..aad_len].copy_from_slice(&msg[..aad_len]);
        let aad = &aad[..aad_len];

        let tag = chachapoly::chacha20poly1305_encrypt(&key, &nonce, aad, &mut buf[..n]);
        let mut dec = [0u8; 128];
        dec[..n].copy_from_slice(&buf[..n]);
        chachapoly::chacha20poly1305_decrypt(&key, &nonce, aad, &mut dec[..n], &tag)
            .expect("round-trip authenticates");
        assert_eq!(&dec[..n], &msg[..n]);

        let mut bad = tag;
        bad[0] ^= 0xff;
        let mut dec2 = [0u8; 128];
        dec2[..n].copy_from_slice(&buf[..n]);
        assert!(
            chachapoly::chacha20poly1305_decrypt(&key, &nonce, aad, &mut dec2[..n], &bad).is_err()
        );
    }
}

// =========================================================================
// fido_cbor
// =========================================================================

#[test]
fn miri_fido_cbor() {
    for data in [
        &b"\x04\xa1\x01\xa5"[..], // getInfo
        &b"\xff"[..],
        b"\x01",
        &[],
    ] {
        let d = dev();
        let mut fs = Fs::new(RamStorage::new());
        let mut rng = SeqRng(1);
        let _ = ensure_seed(&d, &mut fs, &mut rng);
        let mut out = [0u8; 2048];
        let mut state = FidoState::new();
        let mut presence = cfbk_fido::AlwaysConfirm;
        let mut ctx = Ctx {
            presence: &mut presence,
            dev: d,
            fs: &mut fs,
            rng: &mut rng,
            state: &mut state,
            now_ms: 0,
        };
        let n = cfbk_fido::process_cbor(&mut ctx, data, &mut out);
        assert!(n >= 1 && n <= out.len());
    }
}

// =========================================================================
// fido_vendor
// =========================================================================

#[test]
fn miri_fido_vendor() {
    use cfbk_fido::seed::seal_seed_locked;
    use cfbk_fido::vendor::vendor;

    for (data, soft_lock) in [(&b"\x00"[..], false), (b"\x01", true)] {
        let d = dev();
        let mut fs = Fs::new(RamStorage::new());
        let mut rng = SeqRng(1);
        let _ = ensure_seed(&d, &mut fs, &mut rng);
        if soft_lock {
            let blob = seal_seed_locked(&mut rng, &[0x4D; 32], &[0x5A; 32]);
            let _ = fs.put(cfbk_fido::consts::EF_KEY_DEV_ENC.get(), &blob);
            let _ = fs.delete(cfbk_fido::consts::EF_KEY_DEV.get());
        }
        let mut state = FidoState::new();
        state.establish_mse_for_test([0x5A; 32], [0x04; 65]);
        let mut out = [0u8; 2048];
        let mut presence = cfbk_fido::AlwaysConfirm;
        let mut ctx = Ctx {
            presence: &mut presence,
            dev: d,
            fs: &mut fs,
            rng: &mut rng,
            state: &mut state,
            now_ms: 0,
        };
        let n = vendor(&mut ctx, data, &mut out);
        if let Ok(len) = n {
            assert!(len <= out.len());
        }
    }
}

// =========================================================================
// fido_cred
// =========================================================================

#[test]
fn miri_fido_cred() {
    for data in [&b""[..], b"\x00", b"\x00\x01\x02", &[0xFF; 128]] {
        let seed = [0x42u8; 32];
        let rp_hash = [0x99u8; 32];
        let mut scratch = [0u8; 2048];
        assert!(credential_load(&seed, data, &rp_hash, &mut scratch).is_none());
    }
}

// =========================================================================
// fido_cred_ext
// =========================================================================

#[test]
fn miri_fido_cred_ext() {
    use cfbk_fido::consts::MAX_CREDBLOB_LENGTH;
    for (flags, blob) in [(0u8, &b""[..]), (3, b"myblob"), (0x10, b""), (0xFF, b"x")] {
        let d = dev();
        let seed = [0x42u8; 32];
        let rp_hash = sha256(b"example.com");
        let iv = [0x11u8; 12];
        let ext = CredExt {
            cred_protect: (flags & 0x03) as u64,
            cred_blob: blob,
            hmac_secret: flags & 0x10 != 0,
            large_blob_key: flags & 0x20 != 0,
            third_party_payment: flags & 0x40 != 0,
        };
        let input = CredInput {
            rp_id: "example.com",
            user_id: &[1, 2, 3, 4],
            user_name: "u",
            user_display_name: "d",
            use_sign_count: true,
            rk: false,
            created_ms: 0,
            alg: -7,
            curve: 1,
            ext,
        };
        let mut out = [0u8; 1024];
        if let Ok(len) = credential_create(&seed, &d, &input, &rp_hash, &iv, &mut out) {
            let mut scratch = [0u8; 1024];
            let c = credential_load(&seed, &out[..len], &rp_hash, &mut scratch)
                .expect("a freshly sealed box must load");
            assert_eq!(c.ext.cred_protect, (flags & 0x03) as u64);
            assert_eq!(c.ext.hmac_secret, flags & 0x10 != 0);
            assert_eq!(c.ext.large_blob_key, flags & 0x20 != 0);
            assert_eq!(c.ext.third_party_payment, flags & 0x40 != 0);
            if !blob.is_empty() && blob.len() <= MAX_CREDBLOB_LENGTH {
                assert_eq!(c.ext.cred_blob, blob);
            } else {
                assert!(c.ext.cred_blob.is_empty());
            }
        }
    }
}

// =========================================================================
// fido_hmac_secret
// =========================================================================

#[test]
fn miri_fido_hmac_secret() {
    for data in [&b""[..], b"\x00", b"\xa1\x02\x58\x20\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"] {
        if let Ok(req) = hmacsecret::parse_bytes(data) {
            let mut rng = SeqRng(1);
            let ephemeral = [0x11u8; 32];
            let seed = [0x42u8; 32];
            let cred_id = [0x55u8; 80];
            let mut out = [0u8; 80];
            let _ = hmacsecret::eval(&req, &ephemeral, &seed, &cred_id, false, &mut rng, &mut out);
        }
    }
}

// =========================================================================
// fido_credmgmt
// =========================================================================

#[test]
fn miri_fido_credmgmt() {
    use cfbk_fido::credential::credential_store;
    use cfbk_fido::credmgmt::cred_mgmt;
    use cfbk_fido::state::PERM_CM;

    for data in [&b""[..], b"\x08\xa1\x02\xa1", b"\x05\xa1\x03\xa1\x05\xa1"] {
        let d = dev();
        let mut fs = Fs::new(RamStorage::new());
        let mut rng = SeqRng(1);
        let _ = ensure_seed(&d, &mut fs, &mut rng);
        let rp_hash = sha256(b"a.co");
        if let Some(seed) = load_keydev(&d, &mut fs) {
            let input = CredInput {
                rp_id: "a.co",
                user_id: &[1, 2],
                user_name: "u",
                user_display_name: "",
                use_sign_count: true,
                rk: true,
                created_ms: 1,
                alg: -7,
                curve: 1,
                ext: CredExt {
                    cred_protect: 0,
                    cred_blob: &[],
                    hmac_secret: false,
                    large_blob_key: false,
                    third_party_payment: false,
                },
            };
            let mut cred_box = [0u8; 512];
            if let Ok(len) = credential_create(
                seed.expose(),
                &d,
                &input,
                &rp_hash,
                &[0x11; 12],
                &mut cred_box,
            ) {
                let _ = credential_store(
                    seed.expose(),
                    &d,
                    &mut fs,
                    &mut SeqRng(3),
                    &cred_box[..len],
                    &rp_hash,
                    "a.co",
                    &[1, 2],
                    &[],
                );
            }
        }
        let mut state = FidoState::new();
        state.paut.token = [0x99; 32];
        state.paut.permissions = PERM_CM;
        state.begin_using_token(false, 0);
        let mut out = [0u8; 2048];
        let mut presence = cfbk_fido::AlwaysConfirm;
        let mut ctx = Ctx {
            presence: &mut presence,
            dev: d,
            fs: &mut fs,
            rng: &mut rng,
            state: &mut state,
            now_ms: 2,
        };
        if let Ok(n) = cred_mgmt(&mut ctx, data, &mut out) {
            assert!(n <= out.len());
        }
    }
}

// =========================================================================
// fido_u2f
// =========================================================================

#[test]
fn miri_fido_u2f() {
    for data in [
        &b"\x00\x03\x00\x00\x00\x00\x00"[..], // version
        b"\x00\x01\x00\x00\x00\x40\x00\x00",  // register-like
    ] {
        let Ok(apdu) = Apdu::parse(data) else {
            continue;
        };
        let d = dev();
        let mut fs = Fs::new(RamStorage::new());
        let mut rng = SeqRng(1);
        let _ = ensure_seed(&d, &mut fs, &mut rng);
        let mut out = [0u8; 2048];
        let mut state = FidoState::new();
        let mut presence = cfbk_fido::AlwaysConfirm;
        let mut ctx = Ctx {
            presence: &mut presence,
            dev: d,
            fs: &mut fs,
            rng: &mut rng,
            state: &mut state,
            now_ms: 0,
        };
        let (_sw, n) = cfbk_fido::u2f::process_u2f(&mut ctx, &apdu, &mut out);
        assert!(n <= out.len());
    }
}

// =========================================================================
// fido_largeblobs
// =========================================================================

#[test]
fn miri_fido_largeblobs() {
    use cfbk_fido::largeblobs::large_blobs;
    use cfbk_fido::state::PERM_LBW;

    for data in [&b""[..], b"\x01", b"\x00"] {
        let d = dev();
        let mut fs = Fs::new(RamStorage::new());
        let mut rng = SeqRng(1);
        let _ = ensure_seed(&d, &mut fs, &mut rng);
        let mut state = FidoState::new();
        state.paut.token = [0x99; 32];
        state.paut.permissions = PERM_LBW;
        state.begin_using_token(false, 0);
        let mut out = [0u8; 2048];
        let mut presence = cfbk_fido::AlwaysConfirm;
        let mut ctx = Ctx {
            presence: &mut presence,
            dev: d,
            fs: &mut fs,
            rng: &mut rng,
            state: &mut state,
            now_ms: 2,
        };
        if let Ok(n) = large_blobs(&mut ctx, data, &mut out) {
            assert!(n <= out.len());
        }
    }
}

// =========================================================================
// pin_kdf
// =========================================================================

#[test]
fn miri_pin_kdf() {
    for data in [&b""[..], b"short", b"123456", &[0xFF; 64]] {
        let d = dev();
        let _ = d.hash_multi(data);
        let _ = d.double_hash_pin(data);
        let _ = d.derive_kver(data);
        let _ = d.pin_derive_verifier(data);
        let _ = d.pin_derive_session(data);

        let token = [0x33u8; 32];
        let nonce = [0x44u8; 12];
        let pt = &data[..data.len().min(32)];
        let mut out = [0u8; 12 + 32 + 16];
        if let Ok(n) = d.encrypt_with_aad(&token, pt, PinKdf::V2, &nonce, &mut out) {
            let mut back = [0u8; 32];
            let m = d
                .decrypt_with_aad(&token, &out[..n], PinKdf::V2, &mut back)
                .expect("round-trip authenticates");
            assert_eq!(&back[..m], pt);
        }
    }
}

// =========================================================================
// pinproto
// =========================================================================

#[test]
fn miri_pinproto() {
    use cfbk_crypto::pinproto::PinProto;

    let shared = [0x5Au8; 64];
    for proto in [PinProto::One, PinProto::Two] {
        let scalar = [0x11u8; 32];
        let mut out = [0u8; 64];
        let _ = pinproto::ecdh(proto, &scalar, &[0x5A; 32], &[0xA5; 32], &mut out);

        for ct in [&b""[..], &[0u8; 32], &[0u8; 64]] {
            let mut pt = [0u8; 256];
            let _ = pinproto::decrypt(proto, &shared, ct, &mut pt);
        }

        let data = [0x42u8; 16];
        let iv = [0x77u8; 16];
        let mut ct = [0u8; 32 + 16];
        if let Ok(n) = pinproto::encrypt(proto, &shared, &iv, &data, &mut ct) {
            let mut back = [0u8; 32];
            let m = pinproto::decrypt(proto, &shared, &ct[..n], &mut back).expect("round-trip");
            assert_eq!(&back[..m], &data);
        }

        let _ = pinproto::verify(proto, &shared, &data, &data);
    }
}

// =========================================================================
// openpgp_apdu
// =========================================================================

#[test]
fn miri_openpgp_apdu() {
    const SERIAL_ID: [u8; 8] = [0xAA, 0xBB, 0xCC, 0xDD, 5, 6, 7, 8];
    const SERIAL_HASH: [u8; 32] = [0x22; 32];

    fn run(app: &mut OpenpgpApplet, fs: &mut Fs<RamStorage>, raw: &[u8]) {
        if let Ok(apdu) = Apdu::parse(raw) {
            let mut buf = [0u8; RESP_BUILD];
            let mut res = ResBuf::new(&mut buf);
            let _ = app.process(&apdu, fs, &mut res);
        }
    }

    let d = Device {
        serial_hash: &SERIAL_HASH,
        serial_id: &SERIAL_ID,
        otp_key: None,
        latched: false,
    };
    let mut fs = Fs::new(RamStorage::new());
    fs.scan();
    if scan_files(&d, &mut fs, &mut CountRng(0)).is_err() {
        return;
    }
    let rng = RefCell::new(CountRng(0));
    let presence = RefCell::new(cfbk_openpgp::AlwaysConfirm);
    let mut app = OpenpgpApplet::new(SERIAL_ID, SERIAL_HASH, None, &rng, &presence);

    for (mode, pin) in [
        (PW3_MODE83, PW3_DEFAULT),
        (PW1_MODE81, PW1_DEFAULT),
        (PW1_MODE82, PW1_DEFAULT),
    ] {
        let mut v = vec![
            0x00,
            cfbk_openpgp::consts::INS_VERIFY,
            0x00,
            mode,
            pin.len() as u8,
        ];
        v.extend_from_slice(pin);
        run(&mut app, &mut fs, &v);
    }

    for data in [
        &b"\x00\xa4\x04\x00"[..],
        b"\x00\xca\x00\x00",
        b"\x00\xc0\x00\x00",
        &[
            0x00, 0x20, 0x00, 0x81, 0x06, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
        ],
    ] {
        run(&mut app, &mut fs, data);
    }
}

// =========================================================================
// openpgp_import
// =========================================================================

#[test]
fn miri_openpgp_import() {
    use cfbk_openpgp::importdata::{parse_ehl_body, parse_ehl_head};
    for data in [
        &b""[..],
        b"\x00\x00\x00\x00\x00\x00\x00",
        b"\x4d\x00\x7f\x48\x00\x00\x00",
        b"\x00\x00\x7f\x48\x00\x00\x00\x00\x00\x00\x00",
    ] {
        if let Ok((_fid, pos)) = parse_ehl_head(data) {
            let _ = parse_ehl_body(data, pos);
        }
    }
}

// =========================================================================
// openpgp_ecdh
// =========================================================================

#[test]
fn miri_openpgp_ecdh() {
    let p256 = PrivKey::from_scalar(Curve::P256, &[0x11; 32]).unwrap();
    let x25519 = PrivKey::from_scalar(Curve::X25519, &[0x22; 32]).unwrap();
    let mut out = [0u8; 64];

    for data in [
        &b""[..],
        b"\x00",
        &[0x04u8; 65],
        b"\xa6\x0e\x7f\x49\x0c\x86\x0a\x41\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    ] {
        if let Some(point) = parse_ecdh_point(data) {
            let _ = p256.ecdh(point, &mut out);
            let _ = x25519.ecdh(point, &mut out);
        }
        let _ = p256.ecdh(data, &mut out);
        let _ = x25519.ecdh(data, &mut out);
    }
}

// =========================================================================
// openpgp_ec_key
// =========================================================================

#[test]
fn miri_openpgp_ec_key() {
    const CURVES: [Curve; 5] = [
        Curve::P256,
        Curve::P384,
        Curve::P521,
        Curve::K256,
        Curve::Ed25519,
    ];

    for data in [
        &b"\x00"[..],
        b"\x00\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07",
        b"\x00\x05\x2b\x81\x04\x00\x22",
        b"\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    ] {
        if data.is_empty() {
            continue;
        }
        let _ = curve_from_attr(data);
        let curve = CURVES[data[0] as usize % CURVES.len()];
        if let Some(key) = PrivKey::from_scalar(curve, &data[1..]) {
            let mut pt = [0u8; 200];
            let _ = key.public_point(&mut pt);
        }
    }
}

// =========================================================================
// ccid
// =========================================================================

#[test]
fn miri_ccid() {
    for data in [
        &b""[..],
        b"\x62\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        b"\x63\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        b"\x6f\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        &[
            0x6f, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa4, 0x04, 0x00,
            0x00,
        ],
    ] {
        let mut record = vec![u8::try_from(data.len()).unwrap()];
        record.extend_from_slice(data);
        ccid_frame::replay(&record);
    }
}

// =========================================================================
// drbg
// =========================================================================

#[test]
fn miri_drbg() {
    for (seed, len) in [
        (&b""[..], 0usize),
        (b"\x01\x02\x03\x04\x05\x06\x07\x08", 32),
        (b"\xff", 16),
        (&[0xAA; 64], 255),
    ] {
        let mut a = HmacDrbg::new(seed);
        let mut b = HmacDrbg::new(seed);
        let mut out_a = [0u8; 256];
        let mut out_b = [0u8; 256];
        a.fill(&mut out_a[..len]);
        b.fill(&mut out_b[..len]);
        assert_eq!(out_a[..len], out_b[..len]);

        a.reseed(seed);
        let mut more = [0u8; 64];
        a.fill(&mut more);
    }
}

// =========================================================================
// pqc
// =========================================================================

#[test]
fn miri_pqc() {
    use cfbk_crypto::mlkem::{MLKEM768_CT_LEN, MLKEM768_EK_LEN, MLKEM768_SEED_LEN};
    use cfbk_crypto::{MLDSA44_PK_LEN, MLDSA44_SIG_LEN};

    for data in [&[0u8; 16], &[0x42u8; 16]] {
        let mut pk = [0u8; MLDSA44_PK_LEN];
        let mut sig = [0u8; MLDSA44_SIG_LEN];
        let mut ek = [0u8; MLKEM768_EK_LEN];
        let mut ct = [0u8; MLKEM768_CT_LEN];

        for (dst, chunk) in [
            (&mut pk[..], 0),
            (&mut sig[..], 1),
            (&mut ek[..], 2),
            (&mut ct[..], 3),
        ] {
            for (i, b) in dst.iter_mut().enumerate() {
                *b = data
                    .get((i + chunk) % data.len().max(1))
                    .copied()
                    .unwrap_or(chunk as u8);
            }
        }

        let _ = mldsa44_verify(&pk, data, &sig);
        let _ = mlkem768_encapsulate(&ek, &[0u8; 32]);

        let mut seed = [0u8; MLKEM768_SEED_LEN];
        let n = data.len().min(MLKEM768_SEED_LEN);
        seed[..n].copy_from_slice(&data[..n]);
        let pair = MlKem768Pair::from_seed(&seed);
        let _ = pair.decapsulate(&ct);
    }
}

// =========================================================================
// mgmt_apdu
// =========================================================================

#[test]
fn miri_mgmt_apdu() {
    use cfbk_mgmt::{AlwaysConfirm, ManagementApplet};
    let presence = RefCell::new(AlwaysConfirm);
    for data in [
        &b"\x00\xa4\x04\x00"[..],
        b"\x00\xcb\x00\x00",
        b"\x00\xcc\x00\x00\x04\x01\x02\x03\x04",
        b"\x00\xcb\x00\x00",
    ] {
        let mut fs = Fs::new(RamStorage::new());
        fs.scan();
        let mut app = ManagementApplet::new([0x12, 0x34, 0x56, 0x78, 1, 2, 3, 4], &presence);
        if let Ok(apdu) = Apdu::parse(data) {
            let mut buf = [0u8; 256];
            let mut res = ResBuf::new(&mut buf);
            let _ = app.process(&apdu, &mut fs, &mut res);
        }
    }
}

// =========================================================================
// mgmt_config
// =========================================================================

#[test]
fn miri_mgmt_config() {
    use cfbk_mgmt::{AlwaysConfirm, ManagementApplet};

    fn run(app: &mut ManagementApplet<'_>, fs: &mut Fs<RamStorage>, raw: &[u8]) {
        if let Ok(apdu) = Apdu::parse(raw) {
            let mut buf = [0u8; 256];
            let mut res = ResBuf::new(&mut buf);
            let _ = app.process(&apdu, fs, &mut res);
        }
    }

    let mut fs = Fs::new(RamStorage::new());
    fs.scan();
    let presence = RefCell::new(AlwaysConfirm);
    let mut app = ManagementApplet::new([0x12, 0x34, 0x56, 0x78, 1, 2, 3, 4], &presence);
    // Write blobs of several lengths — including past the 64-byte read buffer,
    // the case that used to panic READ CONFIG — then read each back.
    for inner in [0usize, 4, 64, 65, 200] {
        let mut cmd = std::vec![0x00, 0x1C, 0, 0, (inner + 1) as u8, inner as u8];
        cmd.resize(cmd.len() + inner, 0xAB);
        run(&mut app, &mut fs, &cmd);
        run(&mut app, &mut fs, &[0x00, 0x1D, 0, 0, 0x00]);
    }
}

// =========================================================================
// cross_applet
// =========================================================================

#[test]
fn miri_cross_applet() {
    use core::cell::RefCell;
    use cfbk_mgmt::ManagementApplet;
    use cfbk_oath::OathApplet;
    use cfbk_openpgp::OpenpgpApplet;
    use cfbk_otp::OtpApplet;
    use cfbk_piv::PivApplet;
    use cfbk_sdk::Dispatcher;

    struct R(u64);
    impl cfbk_sdk::Rng for R {
        fn fill(&mut self, b: &mut [u8]) {
            for x in b.iter_mut() {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
                *x = (self.0 >> 33) as u8;
            }
        }
    }

    fn sel(aid: &[u8]) -> std::vec::Vec<u8> {
        let mut v = std::vec![0x00u8, 0xA4, 0x04, 0x00, aid.len() as u8];
        v.extend_from_slice(aid);
        v
    }

    const SID: [u8; 8] = [0x12, 0x34, 0x56, 0x78, 1, 2, 3, 4];
    const SH: [u8; 32] = [0x22; 32];

    let mut fs = Fs::new(RamStorage::new());
    fs.scan();
    let rng = RefCell::new(R(1));
    let pgp_pres = RefCell::new(cfbk_openpgp::AlwaysConfirm);
    let oath_pres = RefCell::new(cfbk_oath::AlwaysConfirm);
    let otp_pres = RefCell::new(cfbk_otp::AlwaysConfirm);
    let mgmt_pres = RefCell::new(cfbk_mgmt::AlwaysConfirm);
    let mut openpgp = OpenpgpApplet::new(SID, SH, None, &rng, &pgp_pres);
    let mut management = ManagementApplet::new(SID, &mgmt_pres);
    let mut oath = OathApplet::new(SID, SH, None, &rng, &oath_pres);
    let mut otp = OtpApplet::new(SID, SH, None, &rng, &otp_pres);
    let mut piv = PivApplet::new(SID, SH, None, &rng, &pgp_pres);
    let mut disp = Dispatcher::new();
    let mut applets: [&mut dyn Applet<Fs<RamStorage>>; 5] =
        [&mut openpgp, &mut management, &mut oath, &mut otp, &mut piv];

    // Switch through every applet, do a benign op on each, then exercise the
    // chaining seam (a chained segment followed by a SELECT — the dispatcher
    // absorbs the SELECT as the final chained command).
    let seq: std::vec::Vec<std::vec::Vec<u8>> = std::vec![
        sel(cfbk_openpgp::consts::OPENPGP_AID),
        std::vec![0x00, 0xCA, 0x00, 0x6E, 0x00], // openpgp GET DATA
        sel(cfbk_piv::PIV_AID),
        std::vec![0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x06], // piv GET DATA
        sel(cfbk_mgmt::MANAGEMENT_AID),
        std::vec![0x00, 0x1C, 0x00, 0x00, 0x05, 0x04, 0x03, 0x02, 0x02, 0x02], // write config
        std::vec![0x00, 0x1D, 0x00, 0x00, 0x00],                               // read config
        sel(cfbk_oath::OATH_AID),
        std::vec![0x00, 0xA1, 0x00, 0x00, 0x00], // oath list
        sel(cfbk_otp::OTP_AID),
        std::vec![0x10, 0x01, 0x00, 0x00, 0x03, 0xAA, 0xBB, 0xCC], // a chained segment …
        sel(cfbk_piv::PIV_AID),                                     // … then SELECT mid-chain
    ];
    let mut resp = [0u8; 2048];
    for raw in &seq {
        let mut res = ResBuf::new(&mut resp);
        let _ = disp.process(raw, &mut applets, &mut fs, &mut res);
    }
}

// =========================================================================
// oath_apdu
// =========================================================================

#[test]
fn miri_oath_apdu() {
    use cfbk_oath::OathApplet;

    fn run(app: &mut OathApplet, fs: &mut Fs<RamStorage>, raw: &[u8]) {
        if let Ok(apdu) = Apdu::parse(raw) {
            let mut buf = [0u8; 4096];
            let mut res = ResBuf::new(&mut buf);
            let _ = app.process(&apdu, fs, &mut res);
        }
    }

    let mut fs = Fs::new(RamStorage::new());
    fs.scan();
    let rng = RefCell::new(CountRng(0));
    let touch = RefCell::new(cfbk_oath::AlwaysConfirm);
    let mut app = OathApplet::new([1, 2, 3, 4, 5, 6, 7, 8], [0x22; 32], None, &rng, &touch);

    // Seed one TOTP credential.
    run(
        &mut app,
        &mut fs,
        &[
            0x00, 0x01, 0, 0, 0x1E, 0x71, 0x04, b't', b'o', b't', b'p', 0x73, 0x16, 0x21, 6, b'1',
            b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'0', b'1', b'2', b'3', b'4', b'5',
            b'6', b'7', b'8', b'9', b'0',
        ],
    );

    for data in [
        &b"\x00\xa4\x04\x00"[..],
        b"\x00\xa1\x00\x00",
        b"\x00\x02\x00\x00\x0a\x71\x04totp",
        b"\x00\xa2\x00\x00\x0a\x71\x04totp\x02",
    ] {
        run(&mut app, &mut fs, data);
    }
}

#[path = "../fuzz_targets/oath_apdu/flows.rs"]
mod oath_flows;

#[test]
fn miri_oath_mark_positions_cover_each_slot_without_changing_the_fault_mode() {
    for position in 0..3 {
        assert_eq!(
            oath_flows::mark_position(8, position),
            (3, u16::from(position))
        );
    }
    let mut reached = std::collections::BTreeSet::new();
    for selector in 0..=u8::MAX {
        for position in 0..3 {
            let ordinary = oath_flows::mark_position(selector, position);
            assert_eq!(
                oath_flows::mark_position(selector | 0x40, position),
                ordinary
            );
            reached.insert(ordinary);
        }
    }
    assert_eq!(
        reached,
        [(1, 0), (2, 0), (2, 1), (3, 0), (3, 1), (3, 2)].into()
    );
}

#[test]
fn miri_oath_mark_read_faults_and_recovery() {
    for selector in [0, 5, 10, 15] {
        let (count, _) = oath_flows::mark_position(selector, 0);
        for position in 0..count {
            let position = u8::try_from(position).unwrap();
            oath_flows::check(&[selector, position, 1]);
            oath_flows::check(&[selector | 0x40, position, 1]);
        }
    }
}

// =========================================================================
// otp_apdu
// =========================================================================

#[test]
fn miri_otp_apdu() {
    use cfbk_otp::{AlwaysConfirm, OtpApplet};

    fn crc16(data: &[u8]) -> u16 {
        let mut crc: u16 = 0xFFFF;
        for &b in data {
            crc ^= b as u16;
            for _ in 0..8 {
                let lsb = crc & 1;
                crc >>= 1;
                if lsb == 1 {
                    crc ^= 0x8408;
                }
            }
        }
        crc
    }

    fn run(app: &mut OtpApplet, fs: &mut Fs<RamStorage>, raw: &[u8]) {
        if let Ok(apdu) = Apdu::parse(raw) {
            let mut buf = [0u8; 1024];
            let mut res = ResBuf::new(&mut buf);
            let _ = app.process(&apdu, fs, &mut res);
        }
    }

    let mut fs = Fs::new(RamStorage::new());
    fs.scan();
    let rng = RefCell::new(CountRng(0));
    let presence = RefCell::new(AlwaysConfirm);
    let mut app = OtpApplet::new([1, 2, 3, 4, 5, 6, 7, 8], [0x22; 32], None, &rng, &presence);

    let mut cfg = [0u8; 52];
    cfg[22..38].copy_from_slice(&[0xAB; 16]);
    cfg[46] = 0x40;
    cfg[47] = 0x26;
    let crc = !crc16(&cfg[..50]);
    cfg[50..].copy_from_slice(&crc.to_le_bytes());
    let mut put = vec![0x00, 0x01, 0x01, 0x00, 58];
    put.extend_from_slice(&cfg);
    put.extend_from_slice(&[0; 6]);
    run(&mut app, &mut fs, &put);

    for data in [
        &b"\x00\xa4\x04\x00"[..],
        b"\x00\xa2\x02\x00\x08\x01\x02\x03\x04\x05\x06\x07\x08",
    ] {
        run(&mut app, &mut fs, data);
    }
}

// =========================================================================
// otp_hid
// =========================================================================

#[test]
fn miri_otp_hid() {
    for data in [
        &b""[..],
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
        &[0x12; 32],
        &[0x12; 64],
        &[0xFF; 16],
    ] {
        otp_hid_oracle::replay(data);
    }
}

// =========================================================================
// piv_apdu
// =========================================================================

#[test]
fn miri_piv_apdu() {
    use cfbk_piv::{AlwaysConfirm, PivApplet};

    fn run(app: &mut PivApplet, fs: &mut Fs<RamStorage>, raw: &[u8]) -> (Sw, Vec<u8>) {
        if let Ok(apdu) = Apdu::parse(raw) {
            let mut buf = [0u8; 4096];
            let mut res = ResBuf::new(&mut buf);
            let sw = app.process(&apdu, fs, &mut res);
            return (sw, res.as_slice().to_vec());
        }
        (Sw::WRONG_LENGTH, Vec::new())
    }

    const DEFAULT_PIN: [u8; 8] = [0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0xFF, 0xFF];
    const DEFAULT_MGM: [u8; 24] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, //
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, //
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    ];

    fn auth_mgm(app: &mut PivApplet, fs: &mut Fs<RamStorage>) -> Sw {
        use aes::cipher::generic_array::GenericArray;
        use aes::cipher::{BlockDecrypt, KeyInit};
        let (sw, wit) = run(
            app,
            fs,
            &[0x00, 0x87, 0x0A, 0x9B, 0x04, 0x7C, 0x02, 0x80, 0x00],
        );
        assert_eq!(sw, Sw::OK, "mutual auth step 1 (witness) must succeed");
        assert!(wit.len() >= 20, "witness response too short: {wit:02X?}");
        let cipher = aes::Aes192::new(GenericArray::from_slice(&DEFAULT_MGM));
        let mut w = [0u8; 16];
        w.copy_from_slice(&wit[4..20]);
        let mut blk = GenericArray::clone_from_slice(&w);
        cipher.decrypt_block(&mut blk);
        // Lc counts the whole 7C wrapper (2 + 36) and the 7C length both inner
        // objects (80 10 + 16, 81 10 + 16) — see the fuzz target's note.
        let mut msg = vec![0x00, 0x87, 0x0A, 0x9B, 0x26, 0x7C, 0x24, 0x80, 0x10];
        msg.extend_from_slice(&blk);
        msg.push(0x81);
        msg.push(0x10);
        msg.extend_from_slice(&[0xA5; 16]);
        run(app, fs, &msg).0
    }

    let rng = RefCell::new(CountRng(0));
    let pres = RefCell::new(AlwaysConfirm);
    let mut app = PivApplet::new([1, 2, 3, 4, 5, 6, 7, 8], [0x22; 32], None, &rng, &pres);
    let mut fs = Fs::new(RamStorage::new());
    fs.scan();

    {
        let mut buf = [0u8; 256];
        let mut res = ResBuf::new(&mut buf);
        let _ = Applet::select(&mut app, false, &mut fs, &mut res);
    }
    assert_eq!(
        auth_mgm(&mut app, &mut fs),
        Sw::OK,
        "mutual auth step 2 must succeed"
    );

    let mut verify = vec![0x00, 0x20, 0x00, 0x80, 0x08];
    verify.extend_from_slice(&DEFAULT_PIN);
    assert_eq!(
        run(&mut app, &mut fs, &verify).0,
        Sw::OK,
        "VERIFY of the default PIN must succeed"
    );

    for data in [
        &b"\x00\xa4\x04\x00"[..],
        b"\x00\xcb\x3f\xff\x05\x5c\x03\x5f\xc1\x06",
        b"\x00\xcb\x3f\xff\x05\x5c\x03\x5f\xc1\x09",
    ] {
        run(&mut app, &mut fs, data);
    }
}

// =========================================================================
// rescue_apdu
// =========================================================================

#[test]
fn miri_rescue_apdu() {
    use cfbk_rescue::rollback::{ROLLBACK_REQUIRED_BIT, RollbackRaw};
    use cfbk_rescue::{AlwaysConfirm, Platform, RescueApplet, SecureBootStatus};

    const SERIAL_ID: [u8; 8] = [0xAA, 0xBB, 0xCC, 0xDD, 5, 6, 7, 8];
    const SERIAL_HASH: [u8; 32] = [0x22; 32];

    struct FakePlatform {
        time: Option<u32>,
        flags0: [u32; 3],
    }
    impl Platform for FakePlatform {
        fn secure_boot_status(&self) -> SecureBootStatus {
            // enabled: true keeps the rollback-require arm's deepest path
            // reachable, mirroring the fuzz harness.
            SecureBootStatus {
                enabled: true,
                locked: false,
                bootkey: 0,
                policy: None,
            }
        }
        fn now(&self) -> Option<u32> {
            self.time
        }
        fn set_time(&mut self, epoch: u32) {
            self.time = Some(epoch);
        }
        fn request_reboot(&mut self, _bootsel: bool) {}
        fn read_page58_lock_raw(&self) -> Option<u32> {
            Some(0)
        }
        fn pre_otp_left(&self) -> Option<u16> {
            Some(0)
        }
        fn lock_page58(&mut self) -> bool {
            true
        }
        fn read_rollback_raw(&self) -> Option<RollbackRaw> {
            Some(RollbackRaw {
                flags0: self.flags0,
                version0: [0b111; 3],
                version1: [0; 3],
            })
        }
        fn set_rollback_required(&mut self) -> bool {
            for row in self.flags0.iter_mut() {
                *row |= ROLLBACK_REQUIRED_BIT;
            }
            true
        }
    }

    for data in [
        &b"\x00\xa4\x04\x00"[..],
        b"\x00\xcb\x00\x00",
        b"\x00\xcc\x00\x00\x04\x01\x02\x03\x04",
        b"\x80\x1b\x48\x00\x06ROLLBK\x00", // rollback-require, full burn path
        b"\x80\x1b\x48\x00\x06ROLLBX\x00", // bad magic
        b"\x80\x1e\x06\x00\x00",           // anti-rollback state read
        &[0x00; 10],
    ] {
        let mut fs = Fs::new(RamStorage::new());
        fs.scan();
        let rng = RefCell::new(CountRng(0));
        let platform = RefCell::new(FakePlatform {
            time: None,
            flags0: [0; 3],
        });
        let presence = RefCell::new(AlwaysConfirm);
        let mut app = RescueApplet::new(
            SERIAL_ID,
            SERIAL_HASH,
            None,
            None,
            &rng,
            &platform,
            &presence,
            64 * 1024,
            4 * 1024 * 1024,
        );
        if let Ok(apdu) = Apdu::parse(data) {
            let mut buf = [0u8; 2048];
            let mut res = ResBuf::new(&mut buf);
            let _ = app.process(&apdu, &mut fs, &mut res);
        }
    }
}

// =========================================================================
// phy_tlv
// =========================================================================

#[test]
fn miri_phy_tlv() {
    for data in [
        &b""[..],
        b"\x00",
        b"\x01\x01\x02",
        b"\x02\x02\xa5\xa5",
        b"\x03\x01\x00\x04\x01\x01\x05\x04\x00\x00\x00\x00",
    ] {
        let phy = PhyData::parse(data);
        let mut buf = [0u8; PHY_MAX_SIZE];
        let n = phy.serialize(&mut buf).expect("PHY_MAX_SIZE always fits");
        assert_eq!(PhyData::parse(&buf[..n]), phy);
    }
}

// =========================================================================
// seed_blob
// =========================================================================

#[test]
fn miri_seed_blob() {
    use cfbk_fido::seed::{load_keydev, migrate_keydev_boot, migrate_keydev_pin};

    const EF_KEY_DEV: u16 = 0xCC00;
    const OTP: [u8; 32] = [0x5A; 32];

    let dev_old = Device {
        serial_hash: &[0xAB; 32],
        serial_id: &[1, 2, 3, 4, 5, 6, 7, 8],
        otp_key: None,
        latched: false,
    };
    let dev_new = Device {
        otp_key: Some(&OTP),
        ..dev_old
    };

    for data in [
        &b"\x01"[..],
        b"\x03",
        b"\x11",
        b"\x13",
        &[0x01; 32],
        &[0x03; 48],
    ] {
        if data.is_empty() || data.len() > 64 {
            continue;
        }
        let mut fs = Fs::new(RamStorage::new());
        if fs.put(EF_KEY_DEV, data).is_err() {
            continue;
        }
        if matches!(data[0], 0x03 | 0x11 | 0x13) {
            assert!(load_keydev(&dev_old, &mut fs).is_none());
        }
        if data[0] == 0x13 {
            assert!(load_keydev(&dev_new, &mut fs).is_none());
        }
        let _ = load_keydev(&dev_old, &mut fs);
        let _ = load_keydev(&dev_new, &mut fs);
        let _ = migrate_keydev_pin(&dev_old, &mut fs, &[0x42; 16]);
        let _ = migrate_keydev_pin(&dev_new, &mut fs, &[0x42; 16]);
        let _ = migrate_keydev_boot(&dev_new, &mut fs);
        let after_one = load_keydev(&dev_new, &mut fs).map(|s| *s.expose());
        let _ = migrate_keydev_boot(&dev_new, &mut fs);
        assert_eq!(
            after_one,
            load_keydev(&dev_new, &mut fs).map(|s| *s.expose())
        );
    }
}

// =========================================================================
// fido_session
// =========================================================================

#[test]
fn miri_fido_session() {
    // Retain reset/query coverage, then run the fuzz target's actual state oracles.
    let queries: &[u8] = &[
        0, 0, 1, 4, 0, 1, 11, 0, 4, 6, 0xA1, 2, 1, 0, 4, 10, 0xA1, 1, 1, 0, 4, 12, 0xA1, 1, 0, 0,
        1, 7, 0, 1, 4,
    ];
    fido_session::exercise(queries);
    for index in 0..7 {
        fido_session::exercise(&fido_session_seeds::assertion_capacity(index));
    }
    // Three transitions cover the ECDH handshake, the spend, the expiry
    // boundary and a revocation. The remaining seeds are native replay: the
    // full set costs roughly an hour under the interpreter.
    let _full_roster = fido_session_seeds::TOKEN_SEEDS;
    for seed in [
        fido_session_seeds::TOKEN_SPEND_MC,
        fido_session_seeds::TOKEN_INACTIVITY_EXPIRY,
        fido_session_seeds::TOKEN_RESET_REVOCATION,
    ] {
        fido_session::exercise(seed);
    }
}

// =========================================================================
// fs_ops
// =========================================================================

#[test]
fn miri_fs_ops() {
    const F1: u16 = 0xB001;
    const F2: u16 = 0xB002;

    let mut fs = Fs::new(RamStorage::new());
    fs.scan();

    // put / clamped read: full length back, copy truncated to the view.
    let v1: Vec<u8> = (0..200u16).map(|j| j as u8).collect();
    fs.put(F1, &v1).unwrap();
    let mut small = [0u8; 16];
    assert_eq!(fs.read(F1, &mut small), Some(200));
    assert_eq!(&small[..], &v1[..16]);

    // meta: add, replace, the META_MAX NoMemory boundary, find, delete.
    fs.meta_add(F1, &[0x11; 8]).unwrap();
    fs.meta_add(F1, &[0x22; 8]).unwrap();
    assert!(fs.meta_add(F2, &[0x33; 1024]).is_err()); // 4 + 1024 + existing > META_MAX
    let mut out = [0u8; 4];
    assert_eq!(fs.meta_find(F1, &mut out), Some(8));
    assert_eq!(out, [0x22; 4]);
    assert_eq!(fs.meta_find(F2, &mut out), None);

    // Reboot: same image, fresh scan; data and meta survive.
    let storage = fs.into_storage();
    let mut fs = Fs::new(storage);
    fs.scan();
    assert_eq!(fs.size(F1), Some(200));
    assert_eq!(fs.meta_find(F1, &mut out), Some(8));

    // The live key set is exactly the files plus EF_META while meta lives.
    let mut live = std::collections::BTreeSet::new();
    fs.for_each_key(&mut |f| {
        live.insert(f);
    });
    assert_eq!(
        live,
        std::collections::BTreeSet::from([F1, cfbk_fs::EF_META])
    );

    // delete drops contents and metadata; EF_META clears once empty.
    fs.delete(F1).unwrap();
    assert_eq!(fs.read(F1, &mut small), None);
    assert_eq!(fs.meta_find(F1, &mut out), None);
    let mut live = std::collections::BTreeSet::new();
    fs.for_each_key(&mut |f| {
        live.insert(f);
    });
    assert!(live.is_empty());
}

// =========================================================================
// cross_applet / fs_ops seed replay
// =========================================================================

#[test]
fn miri_cross_applet_seeds() {
    for seed in cross_applet_seeds::SEEDS {
        cross_applet::exercise(seed);
    }
}

#[test]
fn miri_fs_ops_seeds() {
    for seed in fs_ops_seeds::SEEDS {
        fs_ops::exercise(seed);
    }
}

// =========================================================================
// power_cut

fn openpgp_cut(data: &[u8]) -> power_cut::openpgp::Outcome {
    match power_cut::run(data) {
        power_cut::Outcome::OpenPgp(out) => out,
        _ => panic!("OpenPGP input route"),
    }
}

fn journal_cut(data: &[u8]) -> power_cut::journal::Outcome {
    match power_cut::run(data) {
        power_cut::Outcome::Journal(out) => out,
        _ => panic!("journal input route"),
    }
}

fn backup_cut(data: &[u8]) -> power_cut::backup::Outcome {
    match power_cut::run(data) {
        power_cut::Outcome::Backup(out) => out,
        _ => panic!("backup input route"),
    }
}

#[cfg(not(miri))]
#[path = "miri/piv_attestation_cut_tests.rs"]
mod piv_attestation_cuts;
// =========================================================================

#[test]
fn miri_power_cut() {
    let mut put_cut_reboot = vec![0, 24];
    put_cut_reboot.extend_from_slice(&[0xA5; 24]);
    put_cut_reboot.extend_from_slice(&[0x28, 4, 1, 2, 3, 4, 0x40, 0, 10, 24]);
    put_cut_reboot.extend_from_slice(&[0x5A; 24]);
    put_cut_reboot.extend_from_slice(&[6, 1, 64, 0x29, 4]);
    for data in [&[][..], &[0, 1, 0x5A, 6, 1, 64], &put_cut_reboot] {
        let _ = power_cut::run(data);
    }
    let scrub = journal_cut(&[0xD1, 0, 0, 17, 0, 17]);
    assert!(scrub.interrupted && scrub.recovery_interrupted && !scrub.appended);
    let append = journal_cut(&[0xD0, 0, 255, 255, 255, 255]);
    assert!(!append.interrupted && !append.recovery_interrupted && append.appended);
    let torn = openpgp_cut(&[0xC0, 0, 0, 17, 0, 17, 0]);
    assert!(torn.interrupted && torn.recovery_interrupted);
    let healthy = openpgp_cut(&[0xC3, 4, 255, 255, 255, 255, 0]);
    assert!(!healthy.interrupted && !healthy.recovery_interrupted);
    assert!(healthy.operation_stats.bytes_written > 0);
    assert!(healthy.recovery_stats.bytes_written > 0);
    let revoke = openpgp_cut(&[0xC0, 5, 0, 17, 0, 17, 0]);
    assert!(revoke.interrupted && revoke.recovery_interrupted);
    let power_cut::Outcome::Piv(torn) = power_cut::run(&[0xB1, 7, 0, 17, 0, 17, 0]) else {
        panic!("PIV input route");
    };
    assert!(torn.interrupted && torn.recovery_interrupted);
    let power_cut::Outcome::Piv(healthy) = power_cut::run(&[0xB2, 7, 255, 255, 255, 255, 0]) else {
        panic!("PIV input route");
    };
    assert!(!healthy.interrupted && !healthy.recovery_interrupted);
    assert!(healthy.operation_stats.bytes_written > 0);
}

#[test]
#[cfg(not(miri))]
fn openpgp_commands_and_recovery_have_independent_byte_cut_selectors() {
    let mut reached = [false; 4];
    for mode in [0xC0, 0xC1, 0xC2, 0xC3] {
        for command in 0..6 {
            for churn in [0, 17] {
                for cut in [0u16, 17, 256, u16::MAX] {
                    for recovery in [0u16, 17, u16::MAX] {
                        let mut data = [mode, command, 0, 0, 0, 0, churn];
                        data[2..4].copy_from_slice(&cut.to_be_bytes());
                        data[4..6].copy_from_slice(&recovery.to_be_bytes());
                        let out = openpgp_cut(&data);
                        reached[0] |= out.interrupted;
                        reached[1] |= !out.interrupted;
                        reached[2] |= out.recovery_interrupted;
                        reached[3] |= !out.recovery_interrupted;
                    }
                }
            }
        }
    }
    assert_eq!(reached, [true; 4]);
}

#[test]
#[cfg(not(miri))]
fn openpgp_command_and_recovery_byte_boundaries_are_exhaustive_for_clean_traces() {
    for mode in [0xC0, 0xC3] {
        for command in 0..6 {
            let mut reached = [false; 4];
            let mut data = [mode, command, 255, 255, 255, 255, 0];
            let healthy = power_cut::openpgp::run(&data);
            assert!(!healthy.interrupted && !healthy.recovery_interrupted);
            let end = u16::try_from(
                healthy.operation_stats.bytes_written
                    + healthy.operation_stats.erases * power_cut::backup::ERASE_BYTES as u64,
            )
            .unwrap();
            assert!(end > 0, "each command must program the store");
            for cut in 0..=end {
                data[2..4].copy_from_slice(&cut.to_be_bytes());
                let out = power_cut::openpgp::run(&data);
                reached[0] |= out.interrupted;
                reached[1] |= !out.interrupted;
            }
            for first in [0, end / 2, end.saturating_sub(1)] {
                data[2..4].copy_from_slice(&first.to_be_bytes());
                data[4..6].copy_from_slice(&u16::MAX.to_be_bytes());
                let clean = power_cut::openpgp::run(&data);
                let recovery_end = u16::try_from(
                    clean.recovery_stats.bytes_written
                        + clean.recovery_stats.erases * power_cut::backup::ERASE_BYTES as u64,
                )
                .unwrap();
                assert!(
                    recovery_end > 0,
                    "each recovery trace must program the store"
                );
                for cut in 0..=recovery_end {
                    data[4..6].copy_from_slice(&cut.to_be_bytes());
                    let out = power_cut::openpgp::run(&data);
                    reached[2] |= out.recovery_interrupted;
                    reached[3] |= !out.recovery_interrupted;
                }
            }
            assert_eq!(reached, [true; 4], "mode {mode:02X}, command {command}");
        }
    }
}

#[test]
#[cfg(not(miri))]
fn audit_journal_operation_and_recovery_byte_cuts() {
    let mut reached = [false; 4];
    for (mode, settings) in [(0xD0, 0), (0xD0, 1), (0xD1, 0), (0xD1, 1)] {
        let mut data = [mode, settings, 255, 255, 255, 255];
        let healthy = power_cut::journal::run(&data);
        assert!(!healthy.interrupted && !healthy.recovery_interrupted);
        let end = u16::try_from(
            healthy.operation_stats.bytes_written
                + healthy.operation_stats.erases * power_cut::backup::ERASE_BYTES as u64,
        )
        .unwrap();
        for cut in 0..=end {
            data[2..4].copy_from_slice(&cut.to_be_bytes());
            let out = power_cut::journal::run(&data);
            reached[0] |= out.interrupted;
            reached[1] |= !out.interrupted;
        }
        data[2..4].copy_from_slice(&0u16.to_be_bytes());
        let recovery = power_cut::journal::run(&data);
        let recovery_end = u16::try_from(
            recovery.recovery_stats.bytes_written
                + recovery.recovery_stats.erases * power_cut::backup::ERASE_BYTES as u64,
        )
        .unwrap();
        for cut in 0..=recovery_end {
            data[4..6].copy_from_slice(&cut.to_be_bytes());
            let out = power_cut::journal::run(&data);
            reached[2] |= out.recovery_interrupted;
            reached[3] |= !out.recovery_interrupted;
        }
    }
    assert_eq!(
        reached, [true; 4],
        "a journal cut/recovery arm was not exercised"
    );
}

// =========================================================================
// mldsa_verify
// =========================================================================

#[test]
fn miri_mldsa_verify() {
    use cfbk_crypto::{
        MLDSA44_PK_LEN, MLDSA44_SIG_LEN, MLDSA65_PK_LEN, MLDSA65_SIG_LEN, mldsa65_verify,
    };
    // One input: the decoders (both param sets) reject early on garbage, so this
    // is the parse-path UB check, not the arithmetic (Miri interprets every byte).
    for data in [&[0x42u8; 8][..]] {
        let mut pk44 = [0u8; MLDSA44_PK_LEN];
        let mut sig44 = [0u8; MLDSA44_SIG_LEN];
        let mut pk65 = [0u8; MLDSA65_PK_LEN];
        let mut sig65 = [0u8; MLDSA65_SIG_LEN];
        for (i, b) in pk44.iter_mut().enumerate() {
            *b = data[i % data.len()];
        }
        for (i, b) in sig44.iter_mut().enumerate() {
            *b = data[(i + 1) % data.len()];
        }
        for (i, b) in pk65.iter_mut().enumerate() {
            *b = data[(i + 2) % data.len()];
        }
        for (i, b) in sig65.iter_mut().enumerate() {
            *b = data[(i + 3) % data.len()];
        }
        assert!(!mldsa44_verify(&pk44, data, &sig44));
        assert!(!mldsa65_verify(&pk65, data, &sig65));
    }
}

// =========================================================================
// mldsa_roundtrip
// =========================================================================

#[test]
fn miri_mldsa_roundtrip() {
    use cfbk_crypto::{MLDSA44_SIG_LEN, MlDsa44, MlDsa65};
    // ML-DSA keygen + the rejection-loop sign are far too slow under Miri (each
    // keygen streams matrix A via SHAKE; a full sign runs the loop several times).
    // `cfbk-mldsa` is `no unsafe`, so Miri adds nothing the fuzzer's ASAN/UBSAN
    // does not already cover on this exact path. Keep the body compiled by the
    // gate's `cargo check --tests`, but do not execute it under the interpreter.
    if cfg!(miri) {
        return;
    }
    let seed = [0x42u8; 32];
    let rnd = [0x11u8; 32];
    let msg = b"miri roundtrip";

    // Full -44 sign + verify + tamper (the sign→verify property), plus -65 keygen.
    let k44 = MlDsa44::from_seed(&seed);
    let pk44 = k44.public_key();
    let mut small = [0u8; MLDSA44_SIG_LEN - 1];
    assert!(k44.sign(msg, &rnd, &mut small).is_err());
    let mut sig44 = [0u8; MLDSA44_SIG_LEN];
    assert_eq!(k44.sign(msg, &rnd, &mut sig44).unwrap(), MLDSA44_SIG_LEN);
    assert!(mldsa44_verify(&pk44, msg, &sig44));
    sig44[0] ^= 1;
    assert!(!mldsa44_verify(&pk44, msg, &sig44));
    let _ = MlDsa65::from_seed(&seed).public_key();
}

// =========================================================================
// fido_cred_pqc
// =========================================================================

#[test]
fn miri_fido_cred_pqc() {
    use cfbk_crypto::sha256;
    use cfbk_fido::consts::{ALG_MLDSA44, ALG_MLDSA65, CURVE_MLDSA44, CURVE_MLDSA65};
    use cfbk_fido::credential::{CredExt, CredInput, credential_create, credential_load};
    use cfbk_fido::ec::CredKey;

    let d = dev();
    let seed = [0x42u8; 32];
    let rp_hash = sha256(b"example.com");
    let iv = [0x11u8; 12];
    let input = CredInput {
        rp_id: "example.com",
        user_id: &[1, 2, 3, 4],
        user_name: "u",
        user_display_name: "d",
        use_sign_count: true,
        rk: false,
        created_ms: 0,
        alg: ALG_MLDSA65,
        curve: CURVE_MLDSA65 as i64,
        ext: CredExt {
            cred_protect: 0,
            cred_blob: &[],
            hmac_secret: false,
            large_blob_key: false,
            third_party_payment: false,
        },
    };
    // Box round-trip for -65 (metadata alg/curve codec only — cheap under miri).
    let mut out = [0u8; 2048];
    if let Ok(len) = credential_create(&seed, &d, &input, &rp_hash, &iv, &mut out) {
        let mut scratch = [0u8; 2048];
        let c = credential_load(&seed, &out[..len], &rp_hash, &mut scratch).expect("loads");
        assert_eq!(c.alg, ALG_MLDSA65);
        assert_eq!(c.curve, CURVE_MLDSA65 as i64);
    }
    // from_raw(-44) + cose_public exercises an ML-DSA keygen + the AKP-encode;
    // skip it under Miri (keygen is far too slow there, `cfbk-mldsa` is `no unsafe`
    // and the fuzzer covers this), but keep it compiled by `cargo check --tests`.
    if !cfg!(miri) {
        let raw = [0x33u8; 66];
        if let Some(key) = CredKey::from_raw(CURVE_MLDSA44 as i64, &raw) {
            assert_eq!(key.alg(), ALG_MLDSA44);
            let mut cbor = [0u8; 4096];
            let mut enc =
                minicbor::Encoder::new(minicbor::encode::write::Cursor::new(&mut cbor[..]));
            let _ = key.cose_public(key.alg(), &mut enc);
        }
    }
}

// =========================================================================
// display_label
// =========================================================================

#[test]
fn miri_display_label() {
    use embedded_graphics::{
        Pixel,
        draw_target::DrawTarget,
        geometry::{OriginDimensions, Size},
        pixelcolor::Rgb565,
    };
    use cfbk_ui::{ConfirmPrompt, LABEL_MAX, Label, PANEL_H, PANEL_W, Screen};

    struct Sink;
    impl OriginDimensions for Sink {
        fn size(&self) -> Size {
            Size::new(PANEL_W as u32, PANEL_H as u32)
        }
    }
    impl cfbk_ui::theme::Themed for Sink {}
    impl DrawTarget for Sink {
        type Color = Rgb565;
        type Error = core::convert::Infallible;
        fn draw_iter<I>(&mut self, pixels: I) -> Result<(), Self::Error>
        where
            I: IntoIterator<Item = Pixel<Self::Color>>,
        {
            for _ in pixels {}
            Ok(())
        }
    }

    for data in [
        &b""[..],
        b"example.com",
        &[0xE2, 0x80, 0xAE, b'a'][..], // a bidi override + text
        &[0x1b; 60],                   // 60 ESC bytes → truncated + all '?'
    ] {
        let (primary, secondary) = data.split_at(data.len() / 2);
        for l in [Label::clamp(primary), Label::clamp_domain(primary)] {
            assert!(l.as_str().bytes().all(|b| (0x20..=0x7E).contains(&b)));
            assert!(l.as_str().len() <= LABEL_MAX);
        }
        let prompt = ConfirmPrompt::new("Approve?", primary, secondary);
        let mut sink = Sink;
        let _ = cfbk_ui::render::render(&mut sink, &Screen::Confirm(prompt));
    }
}

#[test]
fn miri_seed_load_and_recovery() {
    let torn = backup_cut(&[0xE0, 0, 0, 64, 0, 17, 0x33]);
    assert!(torn.interrupted && torn.recovery_interrupted);
    let settled = backup_cut(&[0xE0, 0, 255, 255, 2, 188, 0x33]);
    assert!(!settled.interrupted && !settled.recovery_interrupted && settled.replaced);

    let out = backup_cut(&[0xE0, 24, 1, 0, 0, 17, 0x33]);
    assert!(out.interrupted);
    assert_eq!(out.load_stats.erases, 1);
    assert!(out.load_stats.bytes_written < 256);
}

#[test]
#[cfg(not(miri))]
fn seed_load_and_recovery_byte_cuts() {
    let mut reached = [false; 4];
    for churn in [0, 31, 63] {
        for cut in 0u16..=700 {
            let mut data = [0xE0, churn, 0, 0, 0, 0, 0x33];
            data[2..4].copy_from_slice(&cut.to_be_bytes());
            let out = power_cut::backup::run(&data);
            reached[0] |= out.interrupted;
            reached[1] |= out.recovery_interrupted;
            reached[2] |= out.replaced;
            reached[3] |= !out.interrupted;
        }
    }
    for load_cut in [64u16, 256] {
        for recovery_cut in 0u16..=700 {
            let mut data = [0xE0, 0, 0, 0, 0, 0, 0x33];
            data[2..4].copy_from_slice(&load_cut.to_be_bytes());
            data[4..6].copy_from_slice(&recovery_cut.to_be_bytes());
            power_cut::backup::run(&data);
        }
    }
    assert_eq!(
        reached, [true; 4],
        "a byte-cut/recovery arm was not exercised"
    );
}

#[test]
#[cfg(not(miri))]
fn seed_load_during_erase_byte_cuts() {
    let page_bytes = u64::try_from(power_cut::backup::ERASE_BYTES).unwrap();
    for churn in [24, 45] {
        let mut data = [0xE0, churn, 255, 255, 255, 255, 0x33];
        let healthy = power_cut::backup::run(&data);
        assert!(healthy.replaced && !healthy.interrupted);
        assert_eq!(healthy.load_stats.erases, 1, "LOAD never reached erase");
        let end = u16::try_from(healthy.load_stats.bytes_written + page_bytes).unwrap();
        let mut partial_erases = 0;
        for cut in 0..=end {
            data[2..4].copy_from_slice(&cut.to_be_bytes());
            let out = power_cut::backup::run(&data);
            if out.interrupted && out.load_stats.erases == 1 {
                let erased = u64::from(cut)
                    .checked_sub(out.load_stats.bytes_written)
                    .unwrap();
                if erased > 0 && erased < page_bytes {
                    partial_erases += 1;
                }
            }
        }
        assert_eq!(
            partial_erases,
            page_bytes - 1,
            "a partial erase cut was missed"
        );
    }
}

// authenticated_store's own target IS Miri-clean — `run` passes under Miri — but
// `initialize_blank` over its 40-page flash costs ~54 min per seed, so the full
// mirror would sink the weekly shard. The write path it would cover (the bank's
// staged flash write) is driven directly and cheaply below instead. Re-check the
// full target by hand with:
//   cargo miri test --manifest-path fuzz/Cargo.toml -- --exact miri_authenticated_store

// =========================================================================
// raw bank flash write
// =========================================================================

#[test]
fn miri_raw_bank_stages_an_aligned_flash_buffer() {
    use sequential_storage::mock_flash::{MockFlashBase, WriteCountCheck};

    use cfbk_store::authenticated::RawBank;

    // `alignment_check = true`: the mock panics if the pointer handed to a flash
    // write is not 4-byte aligned, which is the RP2350 ROM's own requirement.
    // Before `FlashBuf` the scratch was an align-1 `[u8; _]`, so this is the row
    // that notices the staging buffer losing its alignment.
    type Flash = MockFlashBase<8, 4, 1024>;
    let flash = Flash::new(WriteCountCheck::Twice, None, true);
    let mut bank = RawBank::new(flash, 0..(8 * 4096)).unwrap();
    bank.erase().unwrap();
    let data = [0xA5u8; 64];
    bank.program(0, &data).unwrap();
    let mut out = [0u8; 64];
    bank.read(0, &mut out).unwrap();
    assert_eq!(out, data);
}

// =========================================================================
// kv_durability
// =========================================================================

#[test]
fn miri_kv_durability() {
    for data in [
        &b""[..],
        &[0x00, 4, 0x01, 8, 0x03],
        &[0x40, 0, 64, 0x80, 16, 0x82, 0x03],
        &[0x41, 0, 32, 0x09, 12, 0x0a],
    ] {
        kv_durability::run(data);
    }
}

// =========================================================================
// otp_slot_seal
// =========================================================================

#[test]
fn miri_otp_slot_seal() {
    use cfbk_fs::KeyFid;
    use cfbk_otp::SlotRecord;
    use cfbk_otp::seal::{seal_put, seal_read};
    use cfbk_secret::Secret;

    const SLOT_FID: u16 = 0xBB00;
    let dev_old = dev();
    let dev_new = Device {
        otp_key: Some(&[0x5A; 32]),
        ..dev_old
    };
    for data in [&b""[..], &[0u8; 60], &[0xA5; 60], &[0x03; 80]] {
        let mut rng = CountRng(1);
        let fid = KeyFid::new(SLOT_FID);
        let mut out = Secret::<[u8; 256]>::zeroed();
        if let Some(rec) = SlotRecord::from_bytes(data) {
            let mut fs = Fs::new(RamStorage::new());
            fs.scan();
            if seal_put(&dev_old, &mut fs, &mut rng, fid, &rec) {
                let n = seal_read(&dev_old, &mut fs, fid, &mut out).expect("fresh seal");
                assert_eq!(&out.expose()[..n], data);
                let _ = seal_read(&dev_new, &mut fs, fid, &mut out);
                cfbk_otp::migrate_seal(&dev_new, &mut fs, &mut rng);
                let m = seal_read(&dev_new, &mut fs, fid, &mut out).expect("migrated seal");
                assert_eq!(&out.expose()[..m], data);
                cfbk_otp::migrate_seal(&dev_new, &mut fs, &mut rng);
                let _ = seal_read(&dev_new, &mut fs, fid, &mut out);
            }
        }
        let mut fs = Fs::new(RamStorage::new());
        fs.scan();
        let _ = fs.put(SLOT_FID, data);
        cfbk_otp::migrate_seal(&dev_new, &mut fs, &mut rng);
        cfbk_otp::migrate_seal(&dev_old, &mut fs, &mut rng);
        let _ = seal_read(&dev_new, &mut fs, fid, &mut out);
    }
}

// =========================================================================
// keydev_seal
// =========================================================================

#[test]
fn miri_keydev_seal() {
    use cfbk_rescue::keydev::{EF_DEVCERT_KEY, load_or_generate, migrate_kbase};

    let dev_old = dev();
    let dev_new = Device {
        otp_key: Some(&[0x5A; 32]),
        ..dev_old
    };
    for data in [&b""[..], &[0u8; 16], &[0x03; 64], &[0xA5; 128]] {
        let mut fs = Fs::new(RamStorage::new());
        fs.scan();
        let mut rng = CountRng(1);
        if fs.put(EF_DEVCERT_KEY.get(), data).is_err() {
            continue;
        }
        let _ = load_or_generate(&dev_old, None, &mut fs, &mut rng);
        let _ = load_or_generate(&dev_new, None, &mut fs, &mut rng);
        migrate_kbase(&dev_new, &mut fs, &mut rng);
        let after = load_or_generate(&dev_new, None, &mut fs, &mut rng).map(|k| k.to_bytes());
        migrate_kbase(&dev_new, &mut fs, &mut rng);
        let again = load_or_generate(&dev_new, None, &mut fs, &mut rng).map(|k| k.to_bytes());
        assert_eq!(after, again);
    }
}

// =========================================================================
// oath_otp_pin
// =========================================================================

#[test]
fn miri_oath_otp_pin() {
    use cfbk_crypto::FusedKey;
    use cfbk_oath::OathApplet;

    const EF_OTP_PIN: u16 = 0x10A0;
    const INS_VERIFY_PIN: u8 = 0xB2;
    const INS_CHANGE_PIN: u8 = 0xB3;
    const TAG_PASSWORD: u8 = 0x80;
    const TAG_NEW_PASSWORD: u8 = 0x81;
    fn fused_mkek(out: &mut [u8; 32]) -> bool {
        *out = [0x5A; 32];
        true
    }
    fn tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut v = vec![tag, val.len() as u8];
        v.extend_from_slice(val);
        v
    }
    fn apdu(ins: u8, data: &[u8]) -> Vec<u8> {
        let mut v = vec![0x00, ins, 0x00, 0x00, data.len() as u8];
        v.extend_from_slice(data);
        v
    }
    fn drive(app: &mut OathApplet, fs: &mut Fs<RamStorage>, raw: &[u8]) {
        if let Ok(a) = Apdu::parse(raw) {
            let mut buf = [0u8; 512];
            let mut res = ResBuf::new(&mut buf);
            let _ = app.process(&a, fs, &mut res);
        }
    }

    for data in [
        &b"\0"[..],
        b"\x00password",
        &[4, 1, 2, 3, 4, b'p', b'i', b'n'],
        &[34, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5],
    ] {
        let Some((&rlen, rest)) = data.split_first() else {
            continue;
        };
        let rlen = (rlen as usize).min(rest.len()).min(40);
        let (rec, pw) = rest.split_at(rlen);
        let pw = &pw[..pw.len().min(64)];
        for otp in [None, Some(FusedKey::open(fused_mkek))] {
            let mut fs = Fs::new(RamStorage::new());
            fs.scan();
            if fs.put(EF_OTP_PIN, rec).is_err() {
                continue;
            }
            let rng = RefCell::new(CountRng(0));
            let touch = RefCell::new(cfbk_oath::AlwaysConfirm);
            let mut app = OathApplet::new([1, 2, 3, 4, 5, 6, 7, 8], [0x22; 32], otp, &rng, &touch);
            drive(
                &mut app,
                &mut fs,
                &apdu(INS_VERIFY_PIN, &tlv(TAG_PASSWORD, pw)),
            );
            let mut chg = tlv(TAG_PASSWORD, pw);
            chg.extend_from_slice(&tlv(TAG_NEW_PASSWORD, pw));
            drive(&mut app, &mut fs, &apdu(INS_CHANGE_PIN, &chg));
        }
    }
}

// =========================================================================
// sha512_diff
// =========================================================================

#[test]
fn miri_sha512_diff() {
    use sha2::Digest;

    for data in [&b""[..], b"abc", &[0xA5; 128], &[0x5A; 257]] {
        assert_eq!(
            cfbk_sha512::Sha512::digest(data)[..],
            sha2::Sha512::digest(data)[..],
        );
        assert_eq!(
            cfbk_sha512::Sha384::digest(data)[..],
            sha2::Sha384::digest(data)[..],
        );
        let mut ours = cfbk_sha512::Sha512::new();
        let mut reff = sha2::Sha512::new();
        let mut rest = data;
        let mut guard = 0u32;
        while !rest.is_empty() && guard < 8192 {
            let step = (1 + rest[0] as usize % 200).min(rest.len());
            ours.update(&rest[..step]);
            reff.update(&rest[..step]);
            rest = &rest[step..];
            guard += 1;
        }
        assert_eq!(ours.finalize()[..], reff.finalize()[..]);
    }
}

// =========================================================================
// ccid_secure_pin
// =========================================================================

#[test]
fn miri_ccid_secure_pin() {
    use cfbk_usb::secure_pin::{MAX_PIN, assemble_verify, parse_secure};

    for data in [&b""[..], b"\x00", b"\x041234\x00\x20\x00\x81", &[0x20; 80]] {
        let Some((&plen, abdata)) = data.split_first() else {
            continue;
        };
        let plen = (plen as usize).min(abdata.len()).min(MAX_PIN);
        let pin = &abdata[..plen];
        if let Some(req) = parse_secure(abdata) {
            assert!(req.apdu_template.len() >= 4);
            let out_cap = 5 + abdata.len() % 130;
            let mut out = [0u8; 5 + 129];
            if let Some(n) = assemble_verify(req.apdu_template, pin, &mut out[..out_cap]) {
                assert!(n <= out_cap);
                assert_eq!(n, out[4] as usize + 5);
                assert!(pin.len() <= out[4] as usize);
            }
        }
    }
}

// =========================================================================
// fido_audit_journal
// =========================================================================

#[test]
fn miri_fido_audit_journal() {
    use cfbk_fido::consts::{AUDIT_RING_SLOTS, EF_AUDIT_META, EF_AUDIT_RING};
    use cfbk_fido::journal::{ENTRY_LEN, chain_head, for_each_event, vendor_read};

    for data in [
        &[0u8; 8][..],
        &[1, 0, 0, 0, 0, 0, 0, 0, 1, 3, 5],
        &[0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 1],
        &[0xA5; 48],
    ] {
        if data.len() < 8 {
            continue;
        }
        let seq_next = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let start = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        let mut epoch = [0u8; 32];
        let esrc = &data[8..data.len().min(40)];
        epoch[..esrc.len()].copy_from_slice(esrc);
        let d = dev();
        let mut fs = Fs::new(RamStorage::new());
        fs.scan();
        let mut meta = [0u8; 41];
        meta[0] = 1;
        meta[1..5].copy_from_slice(&seq_next.to_le_bytes());
        meta[5..9].copy_from_slice(&start.to_le_bytes());
        meta[9..].copy_from_slice(&epoch);
        let _ = fs.put(EF_AUDIT_META, &meta);
        for i in 0..AUDIT_RING_SLOTS as u16 {
            if data.get(8 + i as usize).is_some_and(|b| b & 1 == 1) {
                let entry = [(i as u8).wrapping_add(1); ENTRY_LEN];
                let _ = fs.put(EF_AUDIT_RING + i, &entry);
            }
        }
        let raw_window = seq_next.wrapping_sub(start);
        let (_, m) = chain_head(&d, &mut fs).expect("RAM read");
        if raw_window > AUDIT_RING_SLOTS {
            assert_eq!((m.start, m.seq_next), (0, 0));
        } else {
            assert_eq!((m.start, m.seq_next), (start, seq_next));
        }
        let _ = for_each_event(&d, &mut fs, |_| true);
        let mut state = FidoState::new();
        let mut rng = SeqRng(1);
        let mut presence = cfbk_fido::AlwaysConfirm;
        let mut out = [0u8; AUDIT_RING_SLOTS as usize * ENTRY_LEN + 128];
        let mut ctx = Ctx {
            presence: &mut presence,
            dev: d,
            fs: &mut fs,
            rng: &mut rng,
            state: &mut state,
            now_ms: 0,
        };
        if let Ok(n) = vendor_read(&mut ctx, &mut out) {
            assert!(n <= out.len());
        }
    }
}

// =========================================================================
// openpgp_key_load
// =========================================================================

#[test]
fn miri_openpgp_key_load() {
    use num_bigint_dig::BigUint;
    use cfbk_rsa::rsa_from_pqe;

    for data in [
        &b""[..],
        b"\x00\x00\x03\x05\x07",
        &[0x01, 0x02, 0x01, 0x00, 0x11, 0x13, 0x17],
        &[0x07; 24],
    ] {
        if data.len() < 3 {
            continue;
        }
        let le = 1 + data[0] as usize % 8;
        let lp = data[1] as usize;
        let body = &data[2..];
        if body.len() < le {
            continue;
        }
        let e = &body[..le];
        let after_e = &body[le..];
        let lp = lp.min(after_e.len());
        let p = &after_e[..lp];
        let q = &after_e[lp..];
        if let Some(key) = rsa_from_pqe(e, p, q) {
            let n = BigUint::from_bytes_be(p) * BigUint::from_bytes_be(q);
            assert_eq!(key.n_be(), n.to_bytes_be());
            assert_eq!(key.e_be(), BigUint::from_bytes_be(e).to_bytes_be());
        }
    }
}

// =========================================================================
// piv_info_read
// =========================================================================

#[test]
fn miri_piv_info_read() {
    use cfbk_piv::files::{EF_RETRIES, cert_fid_for_slot, key_fid};
    use cfbk_piv::info::{
        MAX_EXTRA_SLOTS, PRIMARY_SLOTS, PivSlot, read_extra, read_info, read_slot,
    };

    for data in [
        &b""[..],
        &[0x9A, 0x07, 2, 1, 2],
        &[0x9C, 0x03, 8, 0xA5, 0x5A, 1, 2, 3, 4, 5],
        &[0xff, 0x07, 3, 7, 8, 9, 0x82, 1, 0],
    ] {
        let mut fs = Fs::new(RamStorage::new());
        fs.scan();
        let mut rest = data;
        while rest.len() >= 3 {
            let slot = rest[0];
            let flags = rest[1];
            let mlen = (rest[2] as usize).min(rest.len() - 3).min(8);
            let meta = &rest[3..3 + mlen];
            if flags & 1 == 1 {
                let _ = fs.put(key_fid(slot).get(), &[0xAB; 8]);
            }
            if flags & 2 == 2 {
                let _ = fs.meta_add(key_fid(slot).get(), meta);
            }
            if flags & 4 == 4
                && let Some(cf) = cert_fid_for_slot(slot)
            {
                let _ = fs.put(cf, &[0x30, 0x00]);
            }
            rest = &rest[3 + mlen..];
        }
        if let Some(&b) = data.first() {
            let _ = fs.put(EF_RETRIES, &[b, b, b, b]);
        }
        let info = read_info(&mut fs);
        assert!(info.populated() as usize <= PRIMARY_SLOTS.len());
        for &s in &PRIMARY_SLOTS {
            let _ = read_slot(&mut fs, s);
        }
        let mut extra = [PivSlot::default(); MAX_EXTRA_SLOTS];
        let n = read_extra(&mut fs, &mut extra);
        assert!(n <= MAX_EXTRA_SLOTS);
    }
}

// =========================================================================
// otp_ticket
// =========================================================================

#[test]
fn miri_otp_ticket() {
    use cfbk_fs::KeyFid;
    use cfbk_otp::seal::seal_put;
    use cfbk_otp::ticket::MAX_TICKET;
    use cfbk_otp::{AlwaysConfirm, OtpApplet, SlotRecord};

    const SLOT1_FID: u16 = 0xBB00;
    for data in [&b""[..], &[0; 62], &[0xA5; 96], &[0, 1, 2, 3, 4, 5, 6, 7]] {
        if data.len() < 3 {
            continue;
        }
        let rnd = [data[0], data[1]];
        let ts = data.len() as u32;
        let d = Device {
            serial_hash: &[0x22; 32],
            serial_id: &[1, 2, 3, 4, 5, 6, 7, 8],
            otp_key: None,
            latched: false,
        };
        let mut fs = Fs::new(RamStorage::new());
        fs.scan();
        let mut seed_rng = CountRng(1);
        let body = &data[2..];
        for slot in 0..4u16 {
            let mut rec = [0u8; 60];
            let off = (slot as usize * 7).min(body.len());
            let src = &body[off..];
            let n = src.len().min(60);
            rec[..n].copy_from_slice(&src[..n]);
            let _ = seal_put(
                &d,
                &mut fs,
                &mut seed_rng,
                KeyFid::new(SLOT1_FID + slot),
                &SlotRecord::from_bytes(&rec).expect("a full record"),
            );
        }
        let presence = RefCell::new(AlwaysConfirm);
        let rng = RefCell::new(CountRng(7));
        let mut out = [0u8; MAX_TICKET];
        for _boot in 0..2 {
            let mut app =
                OtpApplet::new([1, 2, 3, 4, 5, 6, 7, 8], [0x22; 32], None, &rng, &presence);
            for slot_no in 1..=4u8 {
                if let Some((len, _ascii)) = app.button_ticket(slot_no, ts, rnd, &mut fs, &mut out)
                {
                    assert!(len <= MAX_TICKET);
                }
            }
        }
    }
}

#[path = "miri/credential_cut_tests.rs"]
mod credential_cuts;

#[path = "miri/sha256_diff_tests.rs"]
mod sha256_diff;
