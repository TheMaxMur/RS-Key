// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use cfbk_fs::Fs;
use cfbk_fs::storage::ram::RamStorage;

#[path = "bounds_tests.rs"]
mod bounds;

fn fs() -> Fs<RamStorage> {
    Fs::new(RamStorage::new())
}

/// The DeviceInfo serial every write here salts the lock's verifier with.
const SERIAL: [u8; 4] = [0x01, 0x23, 0x45, 0x67];

/// Walk a TLV blob, returning the value for `tag`.
fn tlv_get(blob: &[u8], tag: u8) -> Option<&[u8]> {
    let mut i = 0;
    while i + 2 <= blob.len() {
        let t = blob[i];
        let l = blob[i + 1] as usize;
        if i + 2 + l > blob.len() {
            return None;
        }
        if t == tag {
            return Some(&blob[i + 2..i + 2 + l]);
        }
        i += 2 + l;
    }
    None
}

#[test]
fn read_config_body_fits_the_smallest_transport_buffer() {
    let mut fs = fs();
    // Model an over-length blob from an older build (the writer refuses it now).
    fs.put(EF_DEV_CONF, &[0x03, 0x02, 0x02, 0x3B]).unwrap();
    let mut body = [0u8; MIN_CONFIG_RES_CAP];
    let mut res = ResBuf::new(&mut body);
    assert_eq!(config_tlv(&[0; 4], &mut fs, &mut res), Sw::OK);
    assert!(!res.as_slice().is_empty(), "empty body reported as success");
    assert_eq!(res.as_slice()[0] as usize, res.len() - 1);

    // The widest record the writer stores and the read side validates takes the echo
    // branch. The room is slack at 64 bytes, so the buffer then shrinks to one byte
    // short of the whole body, where the room binds and must cut whole entries.
    let widest = widest_storable_record();
    persist_touched(&SERIAL, &mut fs, &widest).unwrap();
    for cap in [MIN_CONFIG_RES_CAP, CONFIG_TLV_FIXED + widest.len() - 1] {
        let mut body = std::vec![0u8; cap];
        let mut res = ResBuf::new(&mut body);
        assert_eq!(
            config_tlv(&[0; 4], &mut fs, &mut res),
            Sw::OK,
            "cap {cap}: the body did not fit"
        );
        let body = res.as_slice();
        assert_eq!(body[0] as usize, body.len() - 1, "cap {cap}: length byte");
        assert!(tlv_whole(&body[1..]), "cap {cap}: an entry was cut in half");
        assert!(
            tlv_get(&body[1..], TAG_AUTO_EJECT_TIMEOUT).is_some(),
            "cap {cap}: the synthesised default was served, not the echo"
        );
        assert_eq!(
            tlv_get(&body[1..], TAG_CONFIG_LOCK),
            Some(&[0x00][..]),
            "cap {cap}: the trailing CONFIG_LOCK was lost"
        );
    }
}

/// Whether every byte of `blob` belongs to a complete TLV entry — what
/// `ykman`'s `Tlv.parse_dict` demands of a DeviceInfo body before it will parse at
/// all. A body with a half entry at the end hides the device from the tool for good.
fn tlv_whole(blob: &[u8]) -> bool {
    let mut i = 0;
    while i < blob.len() {
        let Some(&l) = blob.get(i + 1) else {
            return false;
        };
        i += 2 + l as usize;
    }
    i == blob.len()
}

#[test]
fn config_tlv_clamps_a_lying_over_read() {
    // The Storage::read contract returns the value's *full* length while the
    // copy is truncated to the buffer, so every caller must clamp the
    // returned length to its buffer. Model a backend that reports far more
    // than the 64-byte buffer: config_tlv must clamp, not slice out of
    // bounds. (RamStorage honours the contract via the real length; this
    // exercises the clamp against an even larger claim.)
    struct OverRead;
    impl Storage for OverRead {
        fn read(&mut self, fid: u16, buf: &mut [u8]) -> Option<usize> {
            (fid == EF_DEV_CONF).then(|| {
                buf.fill(0xAB);
                255 // claim far more than buf.len()
            })
        }
        fn write(&mut self, _: u16, _: &[u8]) -> cfbk_sdk::error::Result<()> {
            Ok(())
        }
        fn remove(&mut self, _: u16) -> cfbk_sdk::error::Result<()> {
            Ok(())
        }
        fn size(&mut self, fid: u16) -> Option<usize> {
            (fid == EF_DEV_CONF).then_some(255)
        }
        // A stub that yields no keys yet holds EF_DEV_CONF via read/size: report
        // "incomplete" so `scan` never fast-decides the held key absent.
        fn for_each_key(&mut self, _: &mut dyn FnMut(u16)) -> bool {
            false
        }
    }
    let mut fs = Fs::new(OverRead);
    let mut out = [0u8; 256];
    let mut res = ResBuf::new(&mut out);
    assert_eq!(config_tlv(&[0u8; 4], &mut fs, &mut res), Sw::OK);
    let body = res.as_slice();
    assert_eq!(body[0] as usize, body.len() - 1);
    // …and the clamp must not leave a half entry behind. 0xAB claims a 171-byte
    // value, so every echoed byte is the head of an entry that does not fit:
    // emitting any of it is the unparseable DeviceInfo the whole cap exists to
    // prevent, and the length byte agreeing does not make it parse.
    assert!(tlv_whole(&body[1..]), "body carries a truncated TLV entry");
}

#[test]
fn read_config_echoes_only_whole_entries_of_a_legacy_over_length_blob() {
    // Builds before `EF_DEV_CONF_MAX` shrank to what a response can carry stored up
    // to 64 bytes, and `EF_DEV_CONF` survives `authenticatorReset` — so an upgraded
    // device still holds one. Reading it through the smaller cap sliced it mid-entry
    // and produced exactly the DeviceInfo `ykman` refuses to parse.
    let mut fs = fs();
    // 12-byte entries, so the 42-byte cap falls *inside* one, then the capability
    // mask past it — the two things a narrowed read window each get wrong.
    let mut blob = std::vec![];
    while blob.len() + 4 < EF_DEV_CONF_READ_MAX {
        blob.push(TAG_DEVICE_FLAGS);
        blob.push(10);
        blob.extend_from_slice(&[0u8; 10]);
    }
    blob.extend_from_slice(&[TAG_USB_ENABLED, 2, 0x00, 0x3B]);
    assert!(blob.len() > EF_DEV_CONF_MAX && blob.len() <= EF_DEV_CONF_READ_MAX);
    fs.put(EF_DEV_CONF, &blob).unwrap();

    let mut body = [0u8; MIN_CONFIG_RES_CAP];
    let mut res = ResBuf::new(&mut body);
    assert_eq!(config_tlv(&[0; 4], &mut fs, &mut res), Sw::OK);
    let body = res.as_slice();
    assert_eq!(body[0] as usize, body.len() - 1);
    assert!(tlv_whole(&body[1..]), "body carries a truncated TLV entry");
    // The capability mask is read through the same widened window, or an applet the
    // owner disabled quietly comes back on the first boot after the upgrade.
    assert_eq!(read_enabled_caps(&mut fs), 0x3B & SUPPORTED_CAPS);
}

#[test]
fn enabled_from_conf_reads_usb_enabled_tag() {
    // ykman `config usb --disable PIV` persists USB_ENABLED = 0x022B (everything
    // supported minus PIV, 0x10). The parsed mask must have PIV cleared, the rest set.
    let conf = [TAG_USB_ENABLED, 0x02, 0x02, 0x2B];
    let mask = enabled_from_conf(&conf);
    assert_eq!(mask, 0x022B);
    assert!(!cap_enabled(mask, CAP_PIV));
    assert!(cap_enabled(mask, CAP_FIDO2));
    assert!(cap_enabled(mask, CAP_OPENPGP));
}

#[test]
fn enabled_from_conf_defaults_to_all_supported() {
    // No blob, or one without a USB_ENABLED tag → everything supported is enabled.
    assert_eq!(enabled_from_conf(&[]), SUPPORTED_CAPS);
    assert_eq!(enabled_from_conf(&[0x0C, 0x00]), SUPPORTED_CAPS);
}

#[test]
fn enabled_from_conf_clamps_to_supported() {
    // A mask wider than the firmware implements is clamped, mirroring READ CONFIG,
    // so a disabled applet can never be re-enabled into an unimplemented capability.
    let conf = [TAG_USB_ENABLED, 0x02, 0x3A, 0x3B];
    assert_eq!(enabled_from_conf(&conf), 0x3A3B & SUPPORTED_CAPS);
}

#[test]
fn enabled_from_conf_stops_on_malformed_length() {
    // A length running past the blob stops the walk (→ default), never slicing OOB.
    let conf = [TAG_USB_ENABLED, 0x05, 0x02];
    assert_eq!(enabled_from_conf(&conf), SUPPORTED_CAPS);
}

#[test]
fn cap_enabled_treats_zero_as_always_on() {
    // Management/vendor/rescue map to cap 0 — the re-enable path is never gated off.
    assert!(cap_enabled(0, 0));
    assert!(cap_enabled(CAP_FIDO2, 0));
    assert!(!cap_enabled(0, CAP_PIV));
    assert!(cap_enabled(CAP_PIV, CAP_PIV));
}

#[test]
fn read_enabled_caps_roundtrips_via_flash() {
    let mut fs = fs();
    assert_eq!(read_enabled_caps(&mut fs), SUPPORTED_CAPS); // absent → default
    persist_touched(&SERIAL, &mut fs, &[TAG_USB_ENABLED, 0x02, 0x02, 0x2B]).unwrap();
    assert_eq!(read_enabled_caps(&mut fs), 0x022B); // "disable PIV" round-trips
}

#[test]
fn persist_dev_conf_sets_dirty_latch() {
    // The firmware reloads its cached enabled mask when this fires. Only this test
    // reads the latch, so a concurrent sibling's persist (also a set) can't flip the
    // assert; the negative "take clears it" is left out to stay race-free.
    let mut fs = fs();
    let _ = take_dev_conf_dirty();
    persist_touched(&SERIAL, &mut fs, &[TAG_USB_ENABLED, 0x02, 0x02, 0x2B]).unwrap();
    assert!(
        take_dev_conf_dirty(),
        "a successful config write sets the latch"
    );
}

/// A stored record must never let the device and a host parser disagree about the
/// enabled mask. Duplicates split first-wins (this device) from last-wins (ykman's
/// `Tlv.parse_dict`), and a width other than two escapes both `enabled_from_conf`
/// and `clamp_usb_enabled` — the second permanently, since ykman then computes its
/// own writes from the unclamped value and re-emits a width the device ignores.
#[test]
fn write_config_refuses_a_record_two_parsers_would_read_differently() {
    // Length 1: the device ignores it, a host reads enabled = 0.
    assert!(!well_formed_writable(&[TAG_USB_ENABLED, 1, 0x00]));
    // Length 4: escapes the "enabled ⊆ supported" clamp.
    assert!(!well_formed_writable(&[
        TAG_USB_ENABLED,
        4,
        0xFF,
        0xFF,
        0xFF,
        0xFF
    ]));
    // Duplicate tag: first-wins vs last-wins.
    assert!(!well_formed_writable(&[
        TAG_USB_ENABLED,
        2,
        0x02,
        0x3B,
        TAG_USB_ENABLED,
        2,
        0x00,
        0x00
    ]));
    // What a real YubiKey sends still passes, including two distinct tags.
    assert!(well_formed_writable(&[TAG_USB_ENABLED, 2, 0x02, 0x3B]));
    assert!(well_formed_writable(&[
        TAG_USB_ENABLED,
        2,
        0x02,
        0x3B,
        TAG_DEVICE_FLAGS,
        1,
        0x00
    ]));
    assert!(well_formed_writable(&[]));
}

/// `dev_conf_unchanged` is the third reader of `EF_DEV_CONF`, and it was still
/// sized by the *write* cap while the other two moved to the read bound. A record
/// between the two limits — one an older, wider-writing build left behind — never
/// fitted its buffer, so every idempotent replay of it read as "changed" and
/// churned flash plus the audit ring, which is precisely what the function exists
/// to prevent (audit run-34 #35). Sweep the whole span, not one width.
#[test]
fn dev_conf_unchanged_recognises_a_record_wider_than_the_write_cap() {
    for len in [
        4usize,
        EF_DEV_CONF_MAX,
        EF_DEV_CONF_MAX + 1,
        EF_DEV_CONF_READ_MAX,
    ] {
        let mut fs = fs();
        // A well-formed TLV run of exactly `len` bytes: 0x03 0x02 <2 bytes>, padded
        // out with a repeated device-flags tag so the framing stays walkable.
        let mut blob = std::vec![TAG_USB_ENABLED, 0x02, 0x02, 0x3B];
        while blob.len() + 3 <= len {
            blob.extend_from_slice(&[TAG_DEVICE_FLAGS, 0x01, 0x00]);
        }
        while blob.len() < len {
            blob.push(0x00);
        }
        fs.put(EF_DEV_CONF, &blob).unwrap();
        assert!(
            dev_conf_unchanged(&SERIAL, &mut fs, &blob),
            "a stored {len}-byte record must be recognised as already present"
        );
    }
}

/// A record an older build accepted must never be echoed as authoritative
/// DeviceInfo. `well_formed_writable` only ever guarded the *write*, so a 1-byte
/// `USB_ENABLED` stored by a pre-`9171ccf` build survived the upgrade and went on
/// being echoed verbatim — which is how one permanently hid the device from ykman,
/// while `enabled_from_conf` skipped the same value and enforced the default: one
/// record, two answers (audit run-34 #25). The echo is now synthesised from the
/// mask actually enforced, so it is always parseable and always agrees.
#[test]
fn read_config_never_echoes_a_record_its_own_writer_would_refuse() {
    for poisoned in [
        std::vec![TAG_USB_ENABLED, 0x01, 0x00], // 1-byte value
        std::vec![TAG_USB_ENABLED, 0x04, 0xFF, 0xFF, 0xFF, 0xFF], // 4-byte value
        std::vec![
            TAG_USB_ENABLED,
            0x02,
            0x00,
            0x3B,
            TAG_USB_ENABLED,
            0x02,
            0x00,
            0x00
        ],
    ] {
        let mut fs = fs();
        fs.put(EF_DEV_CONF, &poisoned).unwrap();
        let mut body = [0u8; MIN_CONFIG_RES_CAP];
        let mut res = ResBuf::new(&mut body);
        assert_eq!(config_tlv(&[0; 4], &mut fs, &mut res), Sw::OK);
        let body = res.as_slice();
        assert_eq!(body[0] as usize, body.len() - 1, "{poisoned:02x?}");
        assert!(tlv_whole(&body[1..]), "unparseable echo of {poisoned:02x?}");
        // The echo reports exactly what the device enforces.
        assert_eq!(
            enabled_from_conf(&body[1..]),
            read_enabled_caps(&mut fs),
            "echo and enforcement disagree over {poisoned:02x?}"
        );
    }
}

/// Audit run-35: a DeviceConfig write is a delta, not a replacement.
///
/// `ykman config set-lock-code` sends only the 0x0A lock TLV. Stripping it left an
/// empty blob, storing that wholesale left an EMPTY record, and `read_enabled_caps`
/// reads empty as "no record" and returns SUPPORTED_CAPS — so the owner's
/// `ykman config usb --disable` was silently undone by an unrelated command that
/// reported success.
#[test]
fn a_partial_write_config_keeps_the_fields_it_does_not_mention() {
    let mut fs: Fs<RamStorage> = Fs::new(RamStorage::new());

    // The owner disables everything but FIDO2/U2F.
    persist_touched(&SERIAL, &mut fs, &[TAG_USB_ENABLED, 2, 0x02, 0x02]).unwrap();
    let hardened = read_enabled_caps(&mut fs);
    assert_ne!(
        hardened, SUPPORTED_CAPS,
        "precondition: caps really narrowed"
    );

    // …then sets a lock code, which sends the 0x0A TLV and nothing else.
    let mut lock = vec![TAG_CONFIG_LOCK, 16];
    lock.extend_from_slice(&[0xAB; 16]);
    persist_touched(&SERIAL, &mut fs, &lock).unwrap();

    assert_eq!(
        read_enabled_caps(&mut fs),
        hardened,
        "a lock-code write re-enabled applications the owner disabled"
    );
}

/// The same rule in the other direction: a write that DOES carry a field replaces
/// that field, and leaves the others alone.
#[test]
fn a_write_config_replaces_only_the_tags_it_carries() {
    let mut fs: Fs<RamStorage> = Fs::new(RamStorage::new());
    persist_touched(&SERIAL, &mut fs, &[TAG_USB_ENABLED, 2, 0x02, 0x02]).unwrap();
    persist_touched(&SERIAL, &mut fs, &[TAG_USB_ENABLED, 2, 0x00, 0x3B]).unwrap();
    let mut buf = [0u8; 64];
    let n = fs.read(EF_DEV_CONF, &mut buf).unwrap();
    assert_eq!(
        &buf[..n],
        &[TAG_USB_ENABLED, 2, 0x00, 0x3B],
        "a restated tag must win, and must not be duplicated"
    );
}

/// Audit run-36: only `USB_ENABLED` had its value width bounded, so an
/// unauthenticated 40-byte `AUTO_EJECT_TIMEOUT` stored fine and then made every
/// later *partial* write — which is the only kind ykman sends — exceed the 42-byte
/// post-merge cap. The owner could never enable or disable an application again.
/// ykman can express at most two bytes for this tag, so bound it.
#[test]
fn an_oversized_config_entry_is_refused_so_it_cannot_wedge_the_owner() {
    let mut fs: Fs<RamStorage> = Fs::new(RamStorage::new());
    let mut bloat = vec![TAG_AUTO_EJECT_TIMEOUT, 38];
    bloat.extend(core::iter::repeat_n(0u8, 38));
    assert!(
        persist_touched(&SERIAL, &mut fs, &bloat).is_err(),
        "a 38-byte value for a 2-byte tag must be refused, not stored"
    );
    // And the owner's own write still lands.
    persist_touched(&SERIAL, &mut fs, &[TAG_USB_ENABLED, 2, 0x02, 0x1B]).unwrap();
}

/// The same lockout with no attacker at all: released firmware bounded writes at
/// 64 bytes with no shape validation, so a field device may already carry a record
/// the 42-byte post-merge cap refuses. Stored bytes must never veto the owner's
/// write — the merge evicts the oldest un-restated entries instead of refusing.
#[test]
fn a_legacy_oversized_record_cannot_veto_the_owners_write() {
    let mut fs: Fs<RamStorage> = Fs::new(RamStorage::new());
    let mut legacy = vec![TAG_AUTO_EJECT_TIMEOUT, 42];
    legacy.extend(core::iter::repeat_n(0u8, 42));
    fs.put(EF_DEV_CONF, &legacy).unwrap();

    persist_touched(&SERIAL, &mut fs, &[TAG_USB_ENABLED, 2, 0x00, 0x01]).unwrap();

    assert_eq!(
        read_enabled_caps(&mut fs),
        0x0001,
        "the owner's write did not take effect"
    );
}

/// `dev_conf_unchanged` exists so an idempotent replay costs no flash write and no
/// audit-journal entry. It compared the REQUEST against the whole stored record
/// while the writer stores a MERGE, so after `e7de26f` a partial blob — the only
/// kind ykman sends — could never match and every replay churned flash.
#[test]
fn an_idempotent_partial_write_is_recognised_as_unchanged() {
    let mut fs: Fs<RamStorage> = Fs::new(RamStorage::new());
    persist_touched(&SERIAL, &mut fs, &[TAG_DEVICE_FLAGS, 1, 0x80]).unwrap();
    persist_touched(&SERIAL, &mut fs, &[TAG_USB_ENABLED, 2, 0x02, 0x1B]).unwrap();

    assert!(
        dev_conf_unchanged(&SERIAL, &mut fs, &[TAG_USB_ENABLED, 2, 0x02, 0x1B]),
        "a replay whose merge is byte-identical still read as changed"
    );
    assert!(
        !dev_conf_unchanged(&SERIAL, &mut fs, &[TAG_USB_ENABLED, 2, 0x00, 0x01]),
        "a genuine change must still be seen as a change"
    );
}

/// Audit run-37: run-36's own `trim_to_cap` evicted whole entries by POSITION and
/// never looked at the tag. Nothing canonicalises the stored order, so `USB_ENABLED`
/// leads any record whose writer emitted it first — and it is the one stored entry
/// this firmware enforces, with an absence that resolves to SUPPORTED_CAPS. Any
/// request that strips to nothing (`ykman config set-lock-code`, or a WRITE CONFIG
/// with an empty body) then answered 9000 having discarded the owner's policy.
#[test]
fn trimming_an_over_cap_record_never_evicts_the_enabled_applications_policy() {
    // A record only a pre-cap build could store: over the 42-byte cap, policy first.
    let mut legacy = vec![TAG_USB_ENABLED, 2];
    legacy.extend_from_slice(&CAP_OATH.to_be_bytes());
    legacy.push(TAG_AUTO_EJECT_TIMEOUT);
    legacy.push(42);
    legacy.extend(core::iter::repeat_n(0u8, 42));
    assert!(legacy.len() > EF_DEV_CONF_MAX && legacy.len() <= EF_DEV_CONF_READ_MAX);

    // `set-lock-code` sends a lone 0x0A TLV; both it and an empty body strip to a
    // zero-length request, which leaves the trim free to evict the whole record.
    let mut lock = vec![TAG_CONFIG_LOCK, 16];
    lock.extend_from_slice(&[0xAB; 16]);

    for request in [&lock[..], &[][..]] {
        let mut fs: Fs<RamStorage> = Fs::new(RamStorage::new());
        fs.put(EF_DEV_CONF, &legacy).unwrap();
        assert_eq!(read_enabled_caps(&mut fs), CAP_OATH, "precondition");

        persist_touched(&SERIAL, &mut fs, request).unwrap();
        assert_eq!(
            read_enabled_caps(&mut fs),
            CAP_OATH,
            "the trim dropped the owner's policy, silently re-enabling everything"
        );
    }
}

/// The companion defect in the same commit: `overlay_dev_conf` assembles the merge
/// in a buffer the caller sizes, and sizing it by the STORED cap made it answer
/// `TooLong` before `trim_to_cap` could shrink anything. On a full-width legacy
/// record every write adding a tag the record lacks was refused — the very lockout
/// the trim was introduced to end.
#[test]
fn a_full_width_legacy_record_still_accepts_a_write_that_adds_a_tag() {
    let mut fs: Fs<RamStorage> = Fs::new(RamStorage::new());
    let mut legacy = vec![TAG_AUTO_EJECT_TIMEOUT, (EF_DEV_CONF_READ_MAX - 2) as u8];
    legacy.extend(core::iter::repeat_n(0u8, EF_DEV_CONF_READ_MAX - 2));
    assert_eq!(legacy.len(), EF_DEV_CONF_READ_MAX);
    fs.put(EF_DEV_CONF, &legacy).unwrap();

    let mut want = vec![TAG_USB_ENABLED, 2];
    want.extend_from_slice(&CAP_OTP.to_be_bytes());
    persist_touched(&SERIAL, &mut fs, &want).unwrap();

    assert_eq!(
        read_enabled_caps(&mut fs),
        CAP_OTP,
        "a full-width stored record vetoed the owner's write"
    );
}

/// Every writable tag the writer keeps, once, at its widest. The tag set is scanned
/// rather than listed, so a new writable tag joins the record instead of ageing
/// beside it.
fn widest_storable_record() -> Vec<u8> {
    (0u8..=255)
        .filter(|&t| writable_tag(t))
        // The lock tags never reach flash (`strip_config_lock`), so they cannot
        // widen the stored record however wide the request is.
        .filter(|&t| t != TAG_CONFIG_LOCK && t != TAG_CONFIG_UNLOCK)
        .flat_map(|t| {
            let len = match max_value_len(t) {
                Some(max) => max,
                // `USB_ENABLED` carries its exact width at the call site instead of
                // in the table. Any *other* unbounded writable tag makes the stored
                // record as wide as a host cares to send, which is the one way the
                // cap becomes the binding constraint again.
                None if t == TAG_USB_ENABLED => 2,
                None => panic!("writable tag {t:#04x} has no width bound"),
            };
            let mut e = vec![t, len as u8];
            e.extend(core::iter::repeat_n(0u8, len));
            e
        })
        .collect()
}

/// `EF_DEV_CONF_MAX` is derived from the smallest response buffer so that "a stored
/// blob can never be one a consumer must silently drop" — a claim that only holds
/// while the cap is at or above the widest record the *writer's own validator*
/// accepts. That side was never checked, and it is the side that moves: since
/// `well_formed_writable` gained a per-tag width table (audit run-34 #25) the widest
/// storable record is 24 bytes against a 42-byte cap, so the cap's arithmetic can
/// drift 18 bytes in either direction unobserved.
#[test]
fn the_widest_record_the_validator_accepts_is_stored_and_echoed_whole() {
    let widest = widest_storable_record();
    assert!(well_formed_writable(&widest));
    assert!(
        widest.len() <= EF_DEV_CONF_MAX,
        "cap {EF_DEV_CONF_MAX} is below the {}-byte record the validator accepts",
        widest.len()
    );

    let mut fs = fs();
    persist_touched(&SERIAL, &mut fs, &widest).unwrap();
    let mut stored = [0u8; EF_DEV_CONF_READ_MAX];
    let n = fs.read(EF_DEV_CONF, &mut stored).unwrap();
    assert_eq!(
        &stored[..n],
        &widest[..],
        "the cap trimmed a record its own validator accepts"
    );

    // …and the smallest transport still echoes every entry of it.
    let mut body = [0u8; MIN_CONFIG_RES_CAP];
    let mut res = ResBuf::new(&mut body);
    assert_eq!(config_tlv(&[0; 4], &mut fs, &mut res), Sw::OK);
    let echoed = &res.as_slice()[1..];
    let mut i = 0;
    while i + 2 <= widest.len() {
        let (tag, len) = (widest[i], widest[i + 1] as usize);
        assert_eq!(
            tlv_get(echoed, tag).map(<[u8]>::len),
            Some(len),
            "the smallest response dropped tag {tag:#04x}"
        );
        i += 2 + len;
    }
}

/// `read_enabled_caps` IS the applet gate: every bit it returns makes the matching
/// applet selectable. Its unreadable arm resolved to `SUPPORTED_CAPS` — the
/// all-enabled mask — so one faulted probe re-enabled every application the owner
/// had disabled, for as long as the cached mask lived. That is the exact harm the
/// note under the match says the walk is deliberately ungated to prevent.
#[test]
fn a_faulted_dev_conf_probe_does_not_re_enable_disabled_applets() {
    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    fs.scan();
    // The owner's config: FIDO2 only — U2F, OTP, OpenPGP, PIV and OATH off.
    persist_touched(&SERIAL, &mut fs, &[TAG_USB_ENABLED, 2, 0x02, 0x00]).unwrap();
    assert_eq!(read_enabled_caps(&mut fs), CAP_FIDO2);

    medium.stick_once(EF_DEV_CONF);
    let got = read_enabled_caps(&mut fs);
    assert_eq!(
        got & !CAP_FIDO2,
        0,
        "a faulted probe re-enabled {:#06x}",
        got & !CAP_FIDO2
    );
    assert_eq!(
        got, NO_CAPS,
        "a mask it could not read must gate everything off"
    );
    // …everything the mask gates. The always-available applets are the way back.
    assert!(
        cap_enabled(got, 0),
        "management/vendor/rescue stay selectable"
    );
}

/// A DeviceConfig write is a DELTA — `ykman` sends the one field it is changing —
/// so the writer merges onto the stored record. The merge's own probe collapsed a
/// failed read into "nothing stored", which turns that delta into a REPLACEMENT
/// and discards every other field the owner had written.
#[test]
fn a_faulted_dev_conf_probe_does_not_replace_the_owners_record() {
    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    fs.scan();
    persist_touched(
        &SERIAL,
        &mut fs,
        &[
            TAG_USB_ENABLED,
            2,
            0x02,
            0x00,
            TAG_AUTO_EJECT_TIMEOUT,
            2,
            0x00,
            0x1E,
            TAG_CHALRESP_TIMEOUT,
            1,
            0x0F,
        ],
    )
    .unwrap();
    let before = medium.value(EF_DEV_CONF).expect("record written");
    assert_eq!(before.len(), 11);

    // `ykman config usb --enable OATH`: the one tag it changes, nothing else.
    medium.stick_once(EF_DEV_CONF);
    let r = persist_touched(&SERIAL, &mut fs, &[TAG_USB_ENABLED, 2, 0x02, 0x20]);
    assert_eq!(
        medium.value(EF_DEV_CONF).as_deref(),
        Some(&before[..]),
        "a faulted probe replaced the owner's record instead of merging onto it"
    );
    assert_eq!(
        r,
        Err(DevConfError::Store),
        "a write that could not read the record it merges onto must refuse"
    );
}

/// READ CONFIG must never report a capability set the dispatcher is not enforcing:
/// that divergence is what run-34 #25 was. The synthesised arm takes its
/// `USB_ENABLED` from `read_enabled_caps`, so the two move together — including
/// under a persistent read fault, where both are `NO_CAPS`.
#[test]
fn a_faulted_probe_reports_the_mask_it_enforces() {
    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    fs.scan();
    persist_touched(&SERIAL, &mut fs, &[TAG_USB_ENABLED, 2, 0x02, 0x00]).unwrap();

    medium.stick(Some(EF_DEV_CONF));
    let mut body = [0u8; MIN_CONFIG_RES_CAP];
    let mut res = ResBuf::new(&mut body);
    assert_eq!(config_tlv(&[0; 4], &mut fs, &mut res), Sw::OK);
    let reported = tlv_get(&res.as_slice()[1..], TAG_USB_ENABLED).expect("USB_ENABLED");
    let enforced = read_enabled_caps(&mut fs);
    medium.stick(None);
    assert_eq!(
        u16::from_be_bytes([reported[0], reported[1]]),
        enforced,
        "READ CONFIG reported a capability set the dispatcher does not enforce"
    );
    assert_eq!(enforced, NO_CAPS);
}

/// A factory YubiKey reports `DEVICE_FLAGS = 00`, and so must a store no host has
/// configured. The default was `80` (EJECT), a touch-eject mode cfb-Key never
/// implemented, which `ykman --diagnose` and any raw DeviceInfo reader saw set.
#[test]
fn an_unconfigured_device_reports_device_flags_00() {
    let mut fs = fs();
    let mut body = [0u8; MIN_CONFIG_RES_CAP];
    let mut res = ResBuf::new(&mut body);
    assert_eq!(config_tlv(&[0; 4], &mut fs, &mut res), Sw::OK);
    assert_eq!(
        tlv_get(&res.as_slice()[1..], TAG_DEVICE_FLAGS),
        Some(&[0x00][..])
    );
}

/// How many entries of `blob`'s TLV run carry `tag`.
fn tlv_count(blob: &[u8], tag: u8) -> usize {
    let mut i = 0;
    let mut n = 0;
    while i + 2 <= blob.len() {
        n += usize::from(blob[i] == tag);
        i += 2 + blob[i + 1] as usize;
    }
    n
}

/// A YubiKey reports `DEVICE_FLAGS` in every DeviceInfo, and `ykman config usb` stores
/// a record without it, which READ CONFIG then echoed with no `08` at all. It reads as
/// the factory `00` now, in the same bytes on every transport; the record is untouched.
#[test]
fn a_record_without_device_flags_reports_the_factory_flags() {
    let mut fs = fs();
    let record = [TAG_USB_ENABLED, 2, 0x02, 0x3B];
    persist_touched(&SERIAL, &mut fs, &record).unwrap();
    let mut small = [0u8; MIN_CONFIG_RES_CAP];
    let mut res = ResBuf::new(&mut small);
    assert_eq!(config_tlv(&[0; 4], &mut fs, &mut res), Sw::OK);
    let otp = res.as_slice().to_vec();
    assert_eq!(otp[0] as usize, otp.len() - 1);
    assert!(tlv_whole(&otp[1..]));
    assert_eq!(
        tlv_get(&otp[1..], TAG_DEVICE_FLAGS),
        Some(&[DEVICE_FLAGS_FACTORY][..]),
        "a host-written record without 08 read back without DEVICE_FLAGS"
    );
    assert_eq!(tlv_get(&otp[1..], TAG_USB_ENABLED), Some(&record[2..]));
    assert_eq!(tlv_get(&otp[1..], TAG_CONFIG_LOCK), Some(&[0x00][..]));
    let mut stored = [0u8; EF_DEV_CONF_READ_MAX];
    let n = fs.read(EF_DEV_CONF, &mut stored).unwrap();
    assert_eq!(&stored[..n], &record, "the flags reached the stored record");
    // A transport with more room answers the same bytes.
    let mut big = [0u8; 256];
    let mut res = ResBuf::new(&mut big);
    assert_eq!(config_tlv(&[0; 4], &mut fs, &mut res), Sw::OK);
    assert_eq!(res.as_slice(), &otp[..]);
    // So does a buffer of exactly its size…
    let mut exact = std::vec![0u8; otp.len()];
    let mut res = ResBuf::new(&mut exact);
    assert_eq!(config_tlv(&[0; 4], &mut fs, &mut res), Sw::OK);
    assert_eq!(res.as_slice(), &otp[..]);
    // …and one byte short, the flags are what gives way, not the lock state.
    let mut short = std::vec![0u8; otp.len() - 1];
    let mut res = ResBuf::new(&mut short);
    assert_eq!(config_tlv(&[0; 4], &mut fs, &mut res), Sw::OK);
    let body = res.as_slice();
    assert_eq!(body[0] as usize, body.len() - 1);
    assert!(tlv_whole(&body[1..]));
    assert_eq!(tlv_count(&body[1..], TAG_DEVICE_FLAGS), 0);
    assert_eq!(tlv_get(&body[1..], TAG_USB_ENABLED), Some(&record[2..]));
    assert_eq!(tlv_get(&body[1..], TAG_CONFIG_LOCK), Some(&[0x00][..]));

    // A record with flags of its own keeps them, once.
    persist_touched(&SERIAL, &mut fs, &[TAG_DEVICE_FLAGS, 1, 0x80]).unwrap();
    let mut body = [0u8; MIN_CONFIG_RES_CAP];
    let mut res = ResBuf::new(&mut body);
    assert_eq!(config_tlv(&[0; 4], &mut fs, &mut res), Sw::OK);
    assert_eq!(tlv_count(&res.as_slice()[1..], TAG_DEVICE_FLAGS), 1);
    assert_eq!(
        tlv_get(&res.as_slice()[1..], TAG_DEVICE_FLAGS),
        Some(&[0x80][..])
    );
}

/// A lock code a build before 0.4.5 stored, as it stored it: `0A 10 <code>` beside
/// the owner's other fields.
fn legacy_locked_record() -> Vec<u8> {
    let mut rec = std::vec![TAG_CONFIG_LOCK, 16];
    rec.extend_from_slice(&[0xAB; 16]);
    rec.extend_from_slice(&[TAG_USB_ENABLED, 2, 0x02, 0x3B]);
    rec
}

#[test]
fn the_boot_pass_drops_a_legacy_lock_code_and_re_arms_the_scrub() {
    let mut fs = fs();
    fs.put(cfbk_fs::EF_HARDENED, &[1]).unwrap();
    fs.put(EF_DEV_CONF, &legacy_locked_record()).unwrap();
    scrub_legacy_lock(&mut fs).unwrap();
    let mut rec = [0u8; EF_DEV_CONF_READ_MAX];
    let n = fs.read(EF_DEV_CONF, &mut rec).unwrap();
    assert_eq!(
        &rec[..n],
        &[TAG_USB_ENABLED, 2, 0x02, 0x3B],
        "the code or a field is wrong"
    );
    assert!(
        !fs.has_data(cfbk_fs::EF_HARDENED),
        "the superseded plaintext copy needs the lap re-armed"
    );
}

#[test]
fn the_boot_pass_leaves_a_record_without_a_lock_code_alone() {
    let mut fs = fs();
    fs.put(cfbk_fs::EF_HARDENED, &[1]).unwrap();
    fs.put(EF_DEV_CONF, &[TAG_USB_ENABLED, 2, 0x02, 0x3B])
        .unwrap();
    scrub_legacy_lock(&mut fs).unwrap();
    assert!(
        fs.has_data(cfbk_fs::EF_HARDENED),
        "a clean record re-armed the lap"
    );
    let mut empty = Fs::new(RamStorage::new());
    assert_eq!(scrub_legacy_lock(&mut empty), Ok(()));
    assert!(!empty.has_data(EF_DEV_CONF), "an absent record was written");
}

#[test]
fn a_faulted_probe_is_not_a_record_without_a_lock_code() {
    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    fs.scan();
    fs.put(EF_DEV_CONF, &legacy_locked_record()).unwrap();
    medium.stick_once(EF_DEV_CONF);
    assert_eq!(scrub_legacy_lock(&mut fs), Err(DevConfError::Store));
}

#[test]
fn a_write_config_does_not_carry_a_legacy_lock_code_forward() {
    let mut fs = fs();
    fs.put(EF_DEV_CONF, &legacy_locked_record()).unwrap();
    persist_touched(&SERIAL, &mut fs, &[TAG_CHALRESP_TIMEOUT, 1, 0x0F]).unwrap();
    let mut rec = [0u8; EF_DEV_CONF_READ_MAX];
    let n = fs.read(EF_DEV_CONF, &mut rec).unwrap();
    assert_eq!(
        tlv_get(&rec[..n], TAG_CONFIG_LOCK),
        None,
        "the legacy code rode the merge"
    );
    assert_eq!(tlv_get(&rec[..n], TAG_USB_ENABLED), Some(&[0x02, 0x3B][..]));
}

#[test]
fn a_legacy_unlock_tag_is_retired_by_both_boot_scrub_and_delta_write() {
    for scrub in [false, true] {
        let mut fs = fs();
        let mut stored = vec![TAG_CONFIG_UNLOCK, 16];
        stored.extend_from_slice(&[0xab; 16]);
        stored.extend_from_slice(&[TAG_USB_ENABLED, 2, 0x02, 0x3b]);
        fs.put(EF_DEV_CONF, &stored).unwrap();
        if scrub {
            scrub_legacy_lock(&mut fs).unwrap();
        } else {
            persist_touched(&SERIAL, &mut fs, &[TAG_CHALRESP_TIMEOUT, 1, 0x0f]).unwrap();
        }
        let mut out = [0; EF_DEV_CONF_READ_MAX];
        let n = fs.read(EF_DEV_CONF, &mut out).unwrap();
        assert_eq!(tlv_get(&out[..n], TAG_CONFIG_UNLOCK), None);
        assert_eq!(tlv_get(&out[..n], TAG_USB_ENABLED), Some(&[0x02, 0x3b][..]));
        assert_eq!(
            tlv_get(&out[..n], TAG_CHALRESP_TIMEOUT),
            if scrub { None } else { Some(&[0x0f][..]) }
        );
    }
}

#[test]
fn boot_scrub_preserves_an_unreadable_tail_of_an_overlong_legacy_record() {
    let mut fs = fs();
    let mut stored = legacy_locked_record();
    stored.resize(EF_DEV_CONF_READ_MAX + 1, 0x55);
    fs.put(EF_DEV_CONF, &stored).unwrap();
    let generation = fs.write_gen();
    assert_eq!(scrub_legacy_lock(&mut fs), Ok(()));
    assert_eq!(fs.write_gen(), generation);
    let mut out = vec![0; stored.len()];
    assert_eq!(fs.read(EF_DEV_CONF, &mut out), Some(stored.len()));
    assert_eq!(out, stored);
}

#[test]
fn a_direct_overlay_refuses_each_short_output_without_rewriting_the_record() {
    let mut store = fs();
    let stored = [TAG_USB_ENABLED, 2, 0x02, 0x3b];
    let incoming = [TAG_CHALRESP_TIMEOUT, 1, 0x0f];
    store.put(EF_DEV_CONF, &stored).unwrap();
    let generation = store.write_gen();
    let expected = [
        TAG_USB_ENABLED,
        2,
        0x02,
        0x3b,
        TAG_CHALRESP_TIMEOUT,
        1,
        0x0f,
    ];
    for room in 0..=expected.len() {
        let mut output = [0xa5; 16];
        let result = overlay_dev_conf(&mut store, &incoming, &mut output[..room]);
        assert_eq!(
            result,
            if room < expected.len() {
                Err(DevConfError::TooLong)
            } else {
                Ok(expected.len())
            }
        );
        if room == expected.len() {
            assert_eq!(&output[..room], &expected);
        }
        assert_eq!(&output[room..], &[0xa5; 16][room..]);
        assert_eq!(store.write_gen(), generation);
    }
    let mut retained = [0; 4];
    assert_eq!(store.read(EF_DEV_CONF, &mut retained), Some(stored.len()));
    assert_eq!(retained, stored);
}

#[test]
fn stripping_with_a_short_direct_output_never_writes_past_its_window() {
    for blob in [
        &[TAG_USB_ENABLED, 2, 0x02, 0x3b][..],
        &[TAG_USB_ENABLED, 4, 0x02, 0x3b][..],
    ] {
        for room in 0..=blob.len() {
            let mut output = [0xa5; 8];
            assert_eq!(strip_config_lock(blob, &mut output[..room]), blob.len());
            if room == blob.len() {
                assert_eq!(&output[..room], blob);
            } else {
                assert_eq!(output, [0xa5; 8]);
            }
            assert_eq!(&output[room..], &[0xa5; 8][room..]);
        }
    }
}

#[test]
fn clamping_skips_wrong_width_enabled_masks_and_keeps_the_following_tlv() {
    for width in [0, 1, 3] {
        let mut blob = vec![TAG_USB_ENABLED, width];
        blob.extend(core::iter::repeat_n(0xff, width as usize));
        blob.extend([TAG_USB_ENABLED, 2, 0xff, 0xff]);
        let prefix = blob[..width as usize + 2].to_vec();
        clamp_usb_enabled(&mut blob);
        assert_eq!(&blob[..prefix.len()], &prefix);
        assert_eq!(
            &blob[prefix.len()..],
            &[
                TAG_USB_ENABLED,
                2,
                SUPPORTED_CAPS.to_be_bytes()[0],
                SUPPORTED_CAPS.to_be_bytes()[1]
            ]
        );
    }
}

#[test]
fn a_tlv_append_refuses_an_overwide_value_or_short_window_without_advancing() {
    for (room, cursor, value) in [
        (16, 0, &vec![0x42; 256][..]),
        (2, 0, &b"x"[..]),
        (16, 17, &b"x"[..]),
    ] {
        let mut output = [0xa5; 16];
        let mut n = cursor;
        push_tlv(&mut output[..room], &mut n, TAG_DEVICE_FLAGS, value);
        assert_eq!(n, cursor);
        assert_eq!(output, [0xa5; 16]);
    }
    let mut output = [0xa5; 3];
    let mut n = 0;
    push_tlv(&mut output, &mut n, TAG_DEVICE_FLAGS, &[1]);
    assert_eq!(n, output.len());
    assert_eq!(output, [TAG_DEVICE_FLAGS, 1, 1]);
}

#[test]
fn every_device_config_error_has_its_distinct_status_word() {
    for (error, status) in [
        (DevConfError::TooLong, Sw::WRONG_DATA),
        (DevConfError::BadTlv, Sw::WRONG_DATA),
        (DevConfError::Store, Sw::MEMORY_FAILURE),
        (DevConfError::Locked, Sw::COMMAND_NOT_ALLOWED),
        (DevConfError::WrongCode, Sw::retries(0)),
        (DevConfError::NotConfirmed, Sw::CONDITIONS_NOT_SATISFIED),
    ] {
        assert_eq!(error.sw(), status);
    }
}
