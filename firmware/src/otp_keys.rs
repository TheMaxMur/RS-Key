// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! READ-ONLY view of the two provisioned OTP keys (all of page 58):
//!
//!   DEVK @ rows 0xE80..=0xE8F — the rescue keydev secp256k1 scalar
//!   MKEK @ rows 0xE90..=0xE9F — the kbase root (`Device.otp_key`)
//!   chaff complements @ 0xEA0 / 0xEB0, hard page lock = PAGE58_LOCK1
//!
//! Keys are provisioned by the host; boot validates them before storage migration.
//! After migration and a successful scrub, boot seals page 58 automatically.
//! ROLLBACK_REQUIRED remains an explicit rescue operation. Fake-key builds never
//! write real OTP fuses.

use core::sync::atomic::{AtomicBool, Ordering};
use embassy_rp::otp;
use cfbk_rescue::otp_lock::{
    KeyRows, PAGE58_LATCH_VALUE, PAGE58_LOCK_VALUE, PAGE58_LOCK1_ROW, key_rows,
};
use cfbk_rescue::rollback::{
    BOOT_FLAGS0_ROW, DEFAULT_BOOT_VERSION0_ROW, DEFAULT_BOOT_VERSION1_ROW, ROLLBACK_REQUIRED_BIT,
    RollbackRaw,
};
use cfbk_rescue::seal::{self, Otp};
use cfbk_rescue::seal::{DEVK_ROW, KEY_ROWS, MKEK_ROW};

static PROVISIONING_BLOCKED: AtomicBool = AtomicBool::new(false);
/// The OTP page holding both keys and their chaff (0xE80 >> 6).
const KEY_PAGE: usize = 58;

/// Read the provisioned MKEK into `out`. `false` when unprovisioned.
///
/// Handed to the applets as a `fn` and called per operation rather than held: the
/// root every sealed record hangs off had eight resident copies, and the derived
/// `kbase` never was one — it is recomputed and zeroized on each use. A read costs
/// 48 µs against the milliseconds of crypto it precedes. Reading it late is only
/// possible because [`sw_lock_key_page`] leaves the page's secure side open; see
/// the note there.
pub fn read_mkek(out: &mut [u8; 32]) -> bool {
    read_boot_mkek(out) == KeyRows::Fused
}

/// [`read_mkek`], and why there is no key when there is none: the boot runs its seal
/// passes only over a page it could read, since a blank one is a board never
/// provisioned and an unreadable one is not.
pub fn read_boot_mkek(out: &mut [u8; 32]) -> KeyRows {
    if PROVISIONING_BLOCKED.load(Ordering::Relaxed) {
        return KeyRows::Unreadable;
    }
    match option_env!("PK_FAKE_MKEK") {
        Some(hex) if parse_hex32(hex, out) => KeyRows::Fused,
        Some(_) => KeyRows::Blank,
        None => read_key(MKEK_ROW, out),
    }
}

pub struct Page58;

impl Otp for Page58 {
    fn test_keys(&self) -> bool {
        faked_keys()
    }
    fn read_raw(&mut self, row: usize) -> Option<u32> {
        otp::read_raw_word(row).ok()
    }
    fn read_ecc(&mut self, row: usize) -> Option<u16> {
        otp::read_ecc_word(row).ok()
    }
    fn burn_lock(&mut self, value: u32) -> bool {
        !faked_keys()
            && value & !PAGE58_LATCH_VALUE == 0
            && value & PAGE58_LOCK_VALUE == PAGE58_LOCK_VALUE
            && otp::write_raw_word(PAGE58_LOCK1_ROW, value).is_ok()
    }
}

/// A torn provisioning must not migrate flash under a partially written root.
pub fn check_boot_provisioning() -> Result<Option<u32>, seal::Status> {
    let result = seal::check_provisioning(&mut Page58);
    match result {
        Err(seal::Status::TestKeys) => Ok(None),
        Err(_) => {
            quarantine_provisioning();
            result
        }
        Ok(_) => result,
    }
}

/// An unreadable post-burn latch cannot leave the old open root usable.
pub fn quarantine_provisioning() {
    PROVISIONING_BLOCKED.store(true, Ordering::Relaxed);
}

/// Read the provisioned DEVK into `out`. `false` when unprovisioned.
///
/// Fetched per use rather than held: three rarely-run commands want it (the two
/// rescue keydev ones and the opt-in audit checkpoint), and it is the one secret
/// on the device that can never be rotated — it is fused. Passed around as this
/// `fn` so no caller has to keep a copy. Reading it late is only possible because
/// [`sw_lock_key_page`] leaves the page's secure side open; see the note there.
pub fn read_devk(out: &mut [u8; 32]) -> bool {
    match option_env!("PK_FAKE_DEVK") {
        Some(hex) => parse_hex32(hex, out),
        None => read_key(DEVK_ROW, out) == KeyRows::Fused,
    }
}

/// What one provisioned [`read_key`] costs, for the latency harness (`cfbk bench
/// otp`). Deliberately not [`read_mkek`]: that short-circuits on a blank page
/// after the presence loop, so an unprovisioned board would time half the work
/// and under-report. Doing both halves unconditionally makes the number the same
/// on any board. Returns a checksum for the caller to `black_box` — the reads
/// have no other effect and would otherwise be optimized away.
#[cfg(feature = "bench")]
pub fn bench_key_read() -> u32 {
    let mut acc = 0u32;
    for i in 0..KEY_ROWS {
        acc ^= otp::read_raw_word(MKEK_ROW + i).unwrap_or(0);
    }
    for i in 0..KEY_ROWS {
        acc ^= otp::read_ecc_word(MKEK_ROW + i).unwrap_or(0) as u32;
    }
    acc
}

/// The volatile, every-boot half of the key-page lock: block non-secure access
/// to the key page for this power cycle via SW_LOCK (secure access stays
/// read-write — this firmware runs entirely secure). The irreversible LOCK1
/// fuse below is the permanent counterpart.
///
/// Closing the *secure* side as well would deny a later code-execution bug any
/// read of the fuses. Do not: [`read_mkek`] and [`read_devk`] are now called per
/// operation, so it would break the running power cycle outright — every applet
/// would drop to the pre-OTP arm and lose its own sealed records — and not only
/// the next boot, which is how this read before the keys stopped being resident.
/// The next boot is lost too: SW_LOCK is documented to re-initialise from the OTP
/// lock pages "at reset", but measured on A4 it **survives `SCB::sys_reset`**
/// (only the bootrom path clears it), so the vendor warm reboot comes back to an
/// unreadable page. Making that reboot cold is not the way out either — the
/// clientPIN soft lock keys on a power-on (`pin_lock`, CTAP 2.1 §6.5.5.6).
pub fn sw_lock_key_page() {
    rp_pac::OTP.sw_lock(KEY_PAGE).write(|w| {
        w.set_nsec(rp_pac::otp::vals::SwLockNsec::Inaccessible);
    });
}

/// Raw 24-bit value of PAGE58_LOCK1, or `None` on a read error. Drives the
/// rescue applet's idempotency / refuse-foreign decision before any write.
pub fn read_page58_lock() -> Option<u32> {
    otp::read_raw_word(PAGE58_LOCK1_ROW)
        .ok()
        .map(|w| w & 0x00FF_FFFF)
}

/// Complete the checked page-58 access lock and final latch sequence. The caller
/// must first validate provisioning and finish migration with a fresh scrub.
/// Page 63 is BOOTSEL-read-only; secure firmware can burn these rows. Irreversible.
pub fn apply_page58_lock() -> bool {
    if faked_keys() {
        return false;
    }
    let outcome = seal::seal_at_boot(&mut Page58, Some(0), true, false);
    crate::rescue_platform::record_auto_seal(outcome.status);
    if outcome.quarantine {
        quarantine_provisioning();
    }
    if outcome.restart || outcome.quarantine {
        crate::vendor::request_reboot(false);
    }
    outcome.status == seal::Status::Sealed && !outcome.quarantine
}

/// Whether this image carries a baked test key instead of reading OTP.
///
/// The rescue applet's precondition for both irreversible burns is
/// `Device.otp_key`, which [`read_mkek`] populates from `PK_FAKE_MKEK` **without
/// touching OTP** — so on a test image the guard whose whole job is to say "the real
/// fuses are already written" is forged, and the page-58 lock could be burned on a
/// board whose page 58 is blank. That is unrecoverable: `cfbk otp burn`'s preflight
/// then dies on the unreadable row and the board can never be provisioned, leaving it
/// forever on the chip-serial-derivable pre-OTP key arm (audit run-36). `docs/build.md`
/// already promises a fake-key image writes no fuses; this makes that true.
fn faked_keys() -> bool {
    option_env!("PK_FAKE_MKEK").is_some() || option_env!("PK_FAKE_DEVK").is_some()
}

/// Raw RBIT-3 copies of the anti-rollback rows (BOOT_FLAGS0 + the two
/// DEFAULT_BOOT_VERSION thermometer words); `None` on any read error. Majority
/// and interpretation live in `cfbk_rescue::rollback` so they stay host-tested.
pub fn read_rollback_raw() -> Option<RollbackRaw> {
    fn triple(row: usize) -> Option<[u32; 3]> {
        let mut out = [0u32; 3];
        for (i, w) in out.iter_mut().enumerate() {
            *w = otp::read_raw_word(row + i).ok()? & 0x00FF_FFFF;
        }
        Some(out)
    }
    Some(RollbackRaw {
        flags0: triple(BOOT_FLAGS0_ROW)?,
        version0: triple(DEFAULT_BOOT_VERSION0_ROW)?,
        version1: triple(DEFAULT_BOOT_VERSION1_ROW)?,
    })
}

/// Burn ROLLBACK_REQUIRED into each RBIT-3 copy of BOOT_FLAGS0 that does not
/// already carry it — the half the host ritual cannot do once the fuse pages
/// are bootloader-read-only (page 1 `LOCK_S` = rw, so secure code can). Each
/// write programs ONLY our bit (OTP writes OR into the row, so the other boot
/// flags are untouched) and is read back before moving on. The rows and the
/// bit are fixed constants here, so this call can only ever set that one flag;
/// it is reached only through the rescue applet's triple guard. IRREVERSIBLE.
pub fn apply_rollback_required() -> bool {
    if faked_keys() {
        return false;
    }
    for i in 0..3 {
        let row = BOOT_FLAGS0_ROW + i;
        match otp::read_raw_word(row) {
            Ok(w) if w & ROLLBACK_REQUIRED_BIT != 0 => continue, // copy already fused
            Ok(_) => {}
            Err(_) => return false,
        }
        if otp::write_raw_word(row, ROLLBACK_REQUIRED_BIT).is_err() {
            return false;
        }
        match otp::read_raw_word(row) {
            Ok(w) if w & ROLLBACK_REQUIRED_BIT != 0 => {}
            _ => return false,
        }
    }
    true
}

/// One 32-byte key at `row`: presence test first (all 16 raw rows zero =
/// unprovisioned), then the ECC-corrected data, which lands in `key` only when the
/// answer is [`KeyRows::Fused`]. A row that does not read — a page locked away even
/// from secure reads — answers [`KeyRows::Unreadable`], never a panic at boot.
fn read_key(row: usize, key: &mut [u8; 32]) -> KeyRows {
    let rows = key_rows((0..KEY_ROWS).map(|i| otp::read_raw_word(row + i).ok()));
    if rows != KeyRows::Fused {
        return rows;
    }
    for i in 0..KEY_ROWS {
        let Ok(w) = otp::read_ecc_word(row + i) else {
            return KeyRows::Unreadable;
        };
        key[2 * i] = w as u8;
        key[2 * i + 1] = (w >> 8) as u8;
    }
    KeyRows::Fused
}

/// Decode a build.rs-validated 64-char hex string; build.rs rejects anything
/// else at compile time, so the panic arms are unreachable in a real image.
fn parse_hex32(hex: &str, out: &mut [u8; 32]) -> bool {
    fn nib(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => unreachable!(),
        }
    }
    let bytes = hex.as_bytes();
    for (i, o) in out.iter_mut().enumerate() {
        *o = (nib(bytes[2 * i]) << 4) | nib(bytes[2 * i + 1]);
    }
    true
}
