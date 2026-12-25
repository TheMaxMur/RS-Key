// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use cfbk_crypto::aes_encrypt;
use cfbk_fs::storage::faults::{Cut, RemoveStuck};
use cfbk_fs::storage::ram::RamStorage;

use super::*;

#[path = "keydev_restart_tests.rs"]
mod restarts;

struct LcgRng(u64);
impl Rng for LcgRng {
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (self.0 >> 33) as u8;
        }
    }
}

const OTP: [u8; 32] = [0x55; 32];

fn dev() -> Device<'static> {
    Device {
        serial_hash: &[0xAB; 32],
        serial_id: &[1, 2, 3, 4, 5, 6, 7, 8],
        otp_key: None,
        latched: false,
    }
}

fn otp_dev() -> Device<'static> {
    Device {
        otp_key: Some(&OTP),
        ..dev()
    }
}

fn fs() -> Fs<RamStorage> {
    Fs::new(RamStorage::new())
}

#[test]
fn key_generation_retries_an_invalid_scalar_and_refuses_an_unpersisted_key() {
    struct RejectFirst(usize);
    impl Rng for RejectFirst {
        fn fill(&mut self, out: &mut [u8]) {
            if out.len() == 32 {
                out.fill(if self.0 == 0 { 0xff } else { 1 });
                self.0 += 1;
            } else {
                out.fill(0x22);
            }
        }
    }
    let mut fs = fs();
    let mut rng = RejectFirst(0);
    let key = load_or_generate(&dev(), None, &mut fs, &mut rng).unwrap();
    assert_eq!(rng.0, 2);
    assert_eq!(key.to_bytes().as_slice(), &[1; 32]);
    let mut record = [0; GCM_LEN];
    assert_eq!(fs.read_key(EF_DEVCERT_KEY, &mut record), Some(GCM_LEN));
    assert_eq!(&record[1..13], &[0x22; 12]);
    assert_eq!(
        load_or_generate(&dev(), None, &mut fs, &mut rng)
            .unwrap()
            .to_bytes(),
        key.to_bytes()
    );
    assert_eq!(rng.0, 2);

    let (backend, medium) = Cut::new();
    let mut fs = Fs::new(backend);
    fs.scan();
    medium.arm(0);
    assert!(load_or_generate(&dev(), None, &mut fs, &mut LcgRng(7)).is_none());
    assert_eq!(medium.value(EF_DEVCERT_KEY.get()), None);
    assert_eq!(fs.write_gen(), 1);
    medium.arm(u32::MAX);
    assert!(load_or_generate(&dev(), None, &mut fs, &mut LcgRng(7)).is_some());
}

#[test]
fn otp_tagged_legacy_cbc_keeps_its_scalar_when_migrated_to_gcm() {
    let mut fs = fs();
    let mut iv = [0; 16];
    iv.copy_from_slice(&otp_dev().serial_hash[..16]);
    let key = otp_dev().derive_kbase();
    let mut cipher = cfbk_secret::Secret::new([0x11; 32]);
    aes_encrypt(key.expose(), &iv, Mode::Cbc, cipher.expose_mut()).unwrap();
    let mut legacy = [0; 33];
    legacy[0] = TAG_OTP;
    legacy[1..].copy_from_slice(cipher.expose());
    fs.put_key(EF_DEVCERT_KEY, Sealed::wrap(&legacy)).unwrap();
    let mut rng = LcgRng(7);
    let before = load_or_generate(&otp_dev(), None, &mut fs, &mut rng).unwrap();
    assert_eq!(before.to_bytes().as_slice(), &[0x11; 32]);
    legacy[0] = TAG_OTP + 1;
    fs.put_key(EF_DEVCERT_KEY, Sealed::wrap(&legacy)).unwrap();
    assert!(load_or_generate(&otp_dev(), None, &mut fs, &mut rng).is_none());
    legacy[0] = TAG_OTP;
    fs.put_key(EF_DEVCERT_KEY, Sealed::wrap(&legacy)).unwrap();
    fs.put(cfbk_fs::EF_HARDENED, &[1]).unwrap();
    assert!(!migrate_kbase(&otp_dev(), &mut fs, &mut rng));
    assert_eq!(fs.read(cfbk_fs::EF_HARDENED, &mut [0; 1]), Some(1));
    assert_eq!(fs.size(EF_DEVCERT_KEY.get()), Some(GCM_LEN));
    assert_eq!(
        load_or_generate(&otp_dev(), None, &mut fs, &mut rng)
            .unwrap()
            .to_bytes(),
        before.to_bytes()
    );
    let generation = fs.write_gen();
    assert!(!migrate_kbase(&otp_dev(), &mut fs, &mut rng));
    assert_eq!(fs.write_gen(), generation);
}

#[test]
fn an_empty_device_key_record_refuses_without_minting_or_panicking() {
    let mut fs = fs();
    fs.put_key(EF_DEVCERT_KEY, Sealed::wrap(&[])).unwrap();
    let generation = fs.write_gen();
    assert!(load_or_generate(&otp_dev(), None, &mut fs, &mut LcgRng(7)).is_none());
    assert_eq!(fs.write_gen(), generation);
    assert_eq!(fs.size(EF_DEVCERT_KEY.get()), Some(0));
}

/// Manually CBC-seal a scalar the pre-#16 way (fixed serial-hash IV, bare 32
/// bytes) so the migration path can be exercised without the old code.
fn write_legacy_cbc(dev: &Device, fs: &mut Fs<RamStorage>, scalar: &[u8; 32]) {
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&dev.serial_hash[..16]);
    let mut ct = *scalar;
    let mut kbase = dev.without_otp().derive_kbase();
    aes_encrypt(kbase.expose(), &iv, Mode::Cbc, &mut ct).unwrap();
    kbase.wipe();
    fs.put_key(EF_DEVCERT_KEY, Sealed::wrap(&ct)).unwrap();
}

#[test]
fn devk_wins_over_flash_and_is_the_scalar_itself() {
    let mut fs = fs();
    let mut rng = LcgRng(3);
    // Provision a flash key first; the DEVK must shadow it.
    let flash_key = load_or_generate(&dev(), None, &mut fs, &mut rng).unwrap();
    let devk = [0x42u8; 32];
    let key = load_or_generate(&dev(), Some(&devk), &mut fs, &mut rng).unwrap();
    assert_eq!(key.to_bytes().as_slice(), &devk);
    assert_ne!(key.to_bytes(), flash_key.to_bytes());
    // An invalid DEVK scalar fails outright (no flash fallback).
    assert!(load_or_generate(&dev(), Some(&[0u8; 32]), &mut fs, &mut rng).is_none());
}

#[test]
fn fresh_key_is_gcm_sealed_and_authenticated() {
    let mut fs = fs();
    let mut rng = LcgRng(7);
    let key = load_or_generate(&otp_dev(), None, &mut fs, &mut rng).unwrap();
    // A GCM record, not a bare/tagged CBC blob.
    assert_eq!(fs.size(EF_DEVCERT_KEY.get()), Some(GCM_LEN));
    let again = load_or_generate(&otp_dev(), None, &mut fs, &mut rng).unwrap();
    assert_eq!(key.to_bytes(), again.to_bytes());

    // A single flipped ciphertext byte fails authentication (no CBC
    // malleability): the GCM tag rejects it, so the key no longer loads.
    let mut blob = [0u8; GCM_LEN];
    assert_eq!(fs.read_key(EF_DEVCERT_KEY, &mut blob), Some(GCM_LEN));
    blob[0] ^= 1;
    fs.put_key(EF_DEVCERT_KEY, Sealed::wrap(&blob)).unwrap();
    assert!(load_or_generate(&otp_dev(), None, &mut fs, &mut rng).is_none());
    blob[0] ^= 1;
    blob[1 + NONCE_LEN] ^= 0x01;
    fs.put_key(EF_DEVCERT_KEY, Sealed::wrap(&blob)).unwrap();
    assert!(load_or_generate(&otp_dev(), None, &mut fs, &mut rng).is_none());
}

#[test]
fn gcm_keydev_migrates_from_preotp_to_otp_arm() {
    let mut fs = fs();
    let mut rng = LcgRng(5);
    let key = load_or_generate(&dev(), None, &mut fs, &mut rng).unwrap();
    assert_eq!(fs.size(EF_DEVCERT_KEY.get()), Some(GCM_LEN));

    // Boot pass re-seals under the OTP arm; idempotent, same size.
    migrate_kbase(&otp_dev(), &mut fs, &mut rng);
    assert_eq!(fs.size(EF_DEVCERT_KEY.get()), Some(GCM_LEN));
    migrate_kbase(&otp_dev(), &mut fs, &mut rng);
    assert_eq!(fs.size(EF_DEVCERT_KEY.get()), Some(GCM_LEN));

    // The OTP device loads the SAME key; a pre-OTP device can no longer.
    let migrated = load_or_generate(&otp_dev(), None, &mut fs, &mut rng).unwrap();
    assert_eq!(migrated.to_bytes(), key.to_bytes());
    assert!(load_or_generate(&dev(), None, &mut fs, &mut rng).is_none());
}

/// Past the fuse latch a device key only the pre-OTP arm opens was planted, GCM or
/// legacy CBC: it neither loads nor moves, and nothing mints over it.
#[test]
fn past_the_latch_no_pre_otp_keydev_opens_or_moves() {
    let latched = Device {
        latched: true,
        ..otp_dev()
    };
    type Plant = fn(&mut Fs<RamStorage>);
    let plants: [(&str, Plant); 2] = [
        ("GCM", |fs| {
            load_or_generate(&dev(), None, fs, &mut LcgRng(5)).unwrap();
        }),
        ("CBC", |fs| write_legacy_cbc(&dev(), fs, &[0x33; 32])),
    ];
    for (shape, plant) in plants {
        let mut fs = fs();
        let mut rng = LcgRng(7);
        plant(&mut fs);
        let mut before = [0u8; GCM_LEN];
        let n = fs.read(EF_DEVCERT_KEY.get(), &mut before).unwrap();
        assert!(
            load_or_generate(&latched, None, &mut fs, &mut rng).is_none(),
            "{shape}: a planted device key loaded past the latch"
        );
        assert!(!migrate_kbase(&latched, &mut fs, &mut rng), "{shape}");
        let mut after = [0u8; GCM_LEN];
        assert_eq!(fs.read(EF_DEVCERT_KEY.get(), &mut after), Some(n));
        assert_eq!(
            after, before,
            "{shape}: a planted device key moved past the latch"
        );
    }
}

#[test]
fn legacy_cbc_record_loads_and_upgrades_to_gcm() {
    // A device provisioned before #16 has a bare 32-byte CBC blob. It must
    // still load, and migrate_kbase upgrades it to authenticated GCM.
    let mut fs = fs();
    let mut rng = LcgRng(9);
    let scalar = [0x33u8; 32]; // a valid secp256k1 scalar
    let expect = SigningKey::from_bytes(&scalar.into()).unwrap();
    write_legacy_cbc(&dev(), &mut fs, &scalar);
    assert_eq!(fs.size(EF_DEVCERT_KEY.get()), Some(32));

    // Loads via the CBC path…
    let loaded = load_or_generate(&dev(), None, &mut fs, &mut rng).unwrap();
    assert_eq!(loaded.to_bytes(), expect.to_bytes());

    // …and the boot migration upgrades it to GCM, still the same key.
    migrate_kbase(&dev(), &mut fs, &mut rng);
    assert_eq!(fs.size(EF_DEVCERT_KEY.get()), Some(GCM_LEN));
    let after = load_or_generate(&dev(), None, &mut fs, &mut rng).unwrap();
    assert_eq!(after.to_bytes(), expect.to_bytes());
}

#[test]
fn the_boot_pass_re_arms_the_lap_before_it_supersedes_a_pre_otp_keydev() {
    // Standing before `run_at_rest_lap` in `firmware/src/main.rs` is not the same as
    // standing before every lap. A boot whose `read_key` here faulted skipped the
    // slot and latched the marker all the same, so the boot that finally re-seals it
    // supersedes a chip-serial-rooted copy under a marker the lap gates on.
    let mut rng = LcgRng(5);

    // The ORDER, on the one medium that can tell the two orderings apart.
    let (cut, medium) = Cut::new();
    let mut fs = Fs::new(cut);
    fs.scan();
    let key = load_or_generate(&dev(), None, &mut fs, &mut rng).unwrap();
    assert_eq!(
        fs.size(EF_DEVCERT_KEY.get()),
        Some(GCM_LEN),
        "fixture: a GCM record under the pre-OTP arm"
    );
    fs.put(cfbk_fs::EF_HARDENED, &[1]).unwrap();
    assert!(
        fs.has_data(cfbk_fs::EF_HARDENED),
        "fixture: an earlier boot latched the marker"
    );
    medium.clear_ops();
    assert!(
        !migrate_kbase(&otp_dev(), &mut fs, &mut rng),
        "the key it moved is not left"
    );
    medium.assert_re_armed_before(EF_DEVCERT_KEY.get(), |_| false, "migrate_kbase");
    assert!(
        !fs.has_data(cfbk_fs::EF_HARDENED),
        "the re-seal superseded a chip-serial-rooted copy, so the lap must run again"
    );
    assert_eq!(
        load_or_generate(&otp_dev(), None, &mut fs, &mut rng)
            .unwrap()
            .to_bytes(),
        key.to_bytes()
    );

    // The GATE. A medium refusing only `remove(EF_HARDENED)` reaches that same end
    // state with no reset in it, so the re-seal must not go ahead at all.
    let (stuck, medium) = RemoveStuck::new();
    let mut fs = Fs::new(stuck);
    fs.scan();
    let key = load_or_generate(&dev(), None, &mut fs, &mut rng).unwrap();
    fs.put(cfbk_fs::EF_HARDENED, &[1]).unwrap();
    medium.refuse(Some(cfbk_fs::EF_HARDENED));
    assert!(
        migrate_kbase(&otp_dev(), &mut fs, &mut rng),
        "a refused re-seal is left"
    );
    assert!(
        load_or_generate(&dev(), None, &mut fs, &mut rng).is_some(),
        "the re-arm never landed, so the pre-OTP record must stay in force instead \
         of being superseded under a marker nothing will clear"
    );
    assert!(
        medium.live(cfbk_fs::EF_HARDENED),
        "fixture: the refusal really left the marker on the medium"
    );

    // The control, same medium, fault cleared: the migration DOES happen, so the
    // assertion above is about the gate and not about a pass that never fires.
    medium.refuse(None);
    migrate_kbase(&otp_dev(), &mut fs, &mut rng);
    assert!(load_or_generate(&dev(), None, &mut fs, &mut rng).is_none());
    assert_eq!(
        load_or_generate(&otp_dev(), None, &mut fs, &mut rng)
            .unwrap()
            .to_bytes(),
        key.to_bytes()
    );
    assert!(!medium.live(cfbk_fs::EF_HARDENED));
}

/// The other two arms of the same probe, which only this function can tell apart.
/// A device with no `EF_DEVCERT_KEY` must still mint and persist one — that is the
/// documented first use, and the fix must not take it away. Both reachable spellings
/// of "absent" are driven: the boot walk that DECIDED the FID space (so `try_read`
/// answers from the cache and never touches the backend) and a walk one read fault
/// cut short (so the absence goes to the backend and comes back as a real `Ok(None)`).
#[test]
fn an_absent_devcert_key_is_still_minted_and_persisted() {
    for truncated in [false, true] {
        let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
        let mut fs = Fs::new(backend);
        medium.truncate_walk(truncated);
        fs.scan();
        medium.truncate_walk(false);
        let mut rng = LcgRng(13);
        assert!(fs.read_key(EF_DEVCERT_KEY, &mut [0u8; GCM_LEN]).is_none());

        let key = load_or_generate(&dev(), None, &mut fs, &mut rng).unwrap_or_else(|| {
            panic!("a device with no key mints one (truncated walk: {truncated})")
        });
        assert_eq!(
            medium.value(EF_DEVCERT_KEY.get()).map(|v| v.len()),
            Some(GCM_LEN),
            "the minted key is persisted GCM-sealed (truncated walk: {truncated})"
        );
        let again = load_or_generate(&dev(), None, &mut fs, &mut rng).unwrap();
        assert_eq!(
            key.to_bytes(),
            again.to_bytes(),
            "and the next call loads it rather than minting again"
        );
    }
}

/// A read the flash failed is not a key with nothing left in it: whichever read the
/// fault lands on, or every read, the pass moved the pre-OTP key or reports it.
#[test]
fn a_faulted_read_of_a_pre_otp_keydev_is_never_reported_clear() {
    for fault in [None, Some(0), Some(1), Some(2)] {
        let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
        let mut fs = Fs::new(backend);
        fs.scan();
        let mut rng = LcgRng(5);
        load_or_generate(&dev(), None, &mut fs, &mut rng).unwrap();
        let before = medium.value(EF_DEVCERT_KEY.get());
        match fault {
            None => medium.stick(Some(EF_DEVCERT_KEY.get())),
            Some(skip) => medium.stick_after(EF_DEVCERT_KEY.get(), skip),
        }
        let left = migrate_kbase(&otp_dev(), &mut fs, &mut rng);
        medium.stick(None);
        assert!(
            left || medium.value(EF_DEVCERT_KEY.get()) != before,
            "fault {fault:?}: reported clear over the pre-OTP key it never moved"
        );
    }
}

/// A GCM-length record neither arm opens (corrupt, or restored from another chip)
/// is not counted: no boot could ever move it, so counting it would refuse the
/// page-58 lock for good with a hint that cannot help.
#[test]
fn a_keydev_no_arm_opens_is_not_reported_left() {
    let mut fs = fs();
    fs.put_key(EF_DEVCERT_KEY, Sealed::wrap(&[0xEE; GCM_LEN]))
        .unwrap();
    assert!(!migrate_kbase(&otp_dev(), &mut fs, &mut LcgRng(5)));
}

#[test]
fn a_legacy_otp_width_with_an_unknown_tag_is_not_a_decryption_candidate() {
    assert!(cbc_open(&dev(), &[0; 33]).is_none());
}

#[test]
fn migrating_an_absent_device_certificate_key_is_a_noop() {
    let mut fs = fs();
    let mut rng = LcgRng(7);
    let generation = fs.write_gen();
    assert!(!migrate_kbase(&otp_dev(), &mut fs, &mut rng));
    assert_eq!(fs.write_gen(), generation);
    assert_eq!(rng.0, 7);
    assert!(!fs.has_key(EF_DEVCERT_KEY));
}
