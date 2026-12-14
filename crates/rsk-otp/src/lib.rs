// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Yubico OTP applet — the YubiKey slot protocol over CCID: slot configure /
//! update / swap / delete, status, GET SERIAL / GET CONFIG, and HMAC-SHA1 /
//! Yubico-mode challenge-response. [`ticket`] and [`hid`] serve the keyboard side.

#![cfg_attr(not(test), no_std)]
// Host bytes: a panic here is a board that answers nothing until unplugged.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

use core::cell::RefCell;

use rsk_crypto::{Device, FusedKey, FusedRead, aes128_encrypt_block, ct_eq, hmac_sha1, read_fused};
use rsk_fs::{Fs, KeyFid, Storage};
// The at-rest seal nonces' randomness and the `CHAL_BTN_TRIG` touch check are
// `rsk-sdk`'s seams, shared with every sibling applet.
use rsk_sdk::error::Result;
pub use rsk_sdk::{AlwaysConfirm, Confirm, Presence, Rng, UserPresence};
use rsk_sdk::{Apdu, Applet, ResBuf, Sw};
use rsk_secret::Secret;

mod counter;
pub mod hid;
mod record;
pub mod seal;
pub mod ticket;

pub use record::SlotRecord;

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation,
    reason = "a test's fixture is its own bound, and a panic is its failure report"
)]
mod tests_support;

/// OTP instance AID, all 8 bytes: YubiKit selects by the whole of it, ykman by 7.
pub const OTP_AID: &[u8] = &[0xA0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01, 0x01];

/// Version reported in the status record — the shared
/// [`rsk_sdk::FIRMWARE_VERSION`].
pub const VERSION: (u8, u8, u8) = rsk_sdk::FIRMWARE_VERSION;

// FIDs: four contiguous slots — 1/2 (the classic short/long press) plus 3/4
// (0xBB02/0xBB03), addressed everywhere as `EF_OTP_SLOT1 + (slot - 1)`. Slots 3/4
// are reached over CCID via the P2 slot offset and typed by three/four BOOTSEL clicks.
pub(crate) const EF_OTP_SLOT1: u16 = 0xBB00;
const EF_OTP_SLOT2: u16 = 0xBB01;
/// Number of OTP slots (1/2 classic short/long press, 3/4 via CCID P2 offset).
pub(crate) const SLOT_COUNT: u8 = 4;
/// Highest addressable slot FID. Only slots 1..=4 (0xBB00..=0xBB03) are ever read
/// back (button_ticket, status, migrate_seal); every command that
/// derives a FID from a host offset must reject anything past this, or a slot can
/// be written/relocated to an FID no code ever reaches again.
pub(crate) const EF_OTP_SLOT_LAST: u16 = EF_OTP_SLOT1 + SLOT_COUNT as u16 - 1;

// ykman OTP-HID admin-slot storage (DEFAULT build only). Above the slot range
// (0xBB00..=0xBB03) and outside every applet-reset scope; read back
// forward-compatibly, so an already-provisioned device survives the upgrade.
#[cfg(not(feature = "strict-config"))]
const EF_OTP_SCANMAP: u16 = 0xBB10;
#[cfg(not(feature = "strict-config"))]
const EF_OTP_NDEF1: u16 = 0xBB11;
#[cfg(not(feature = "strict-config"))]
const EF_OTP_NDEF2: u16 = 0xBB12;
#[cfg(not(feature = "strict-config"))]
const EF_OTP_DEVCFG: u16 = 0xBB13;
#[cfg(not(feature = "strict-config"))]
const EF_OTP_NDEF_MAX: usize = 64;
#[cfg(not(feature = "strict-config"))]
const EF_OTP_DEVCFG_MAX: usize = 32;

/// Slot-config field offsets (packed, 52 bytes).
pub(crate) const FIXED_SIZE: usize = 16;
pub(crate) const UID_SIZE: usize = 6;
pub(crate) const KEY_SIZE: usize = 16;
const ACC_CODE_SIZE: usize = 6;
pub(crate) const OFF_UID: usize = FIXED_SIZE;
pub(crate) const OFF_AES_KEY: usize = OFF_UID + UID_SIZE;
const OFF_ACC_CODE: usize = OFF_AES_KEY + KEY_SIZE;
const OFF_FIXED_SIZE: usize = OFF_ACC_CODE + ACC_CODE_SIZE;
const OFF_EXT_FLAGS: usize = OFF_FIXED_SIZE + 1;
pub(crate) const OFF_TKT_FLAGS: usize = OFF_EXT_FLAGS + 1;
pub(crate) const OFF_CFG_FLAGS: usize = OFF_TKT_FLAGS + 1;
const OFF_RFU: usize = OFF_CFG_FLAGS + 1;
pub(crate) const CONFIG_SIZE: usize = OFF_RFU + 2 + 2; // rfu[2] + crc16 = 52

/// Slot files carry the 52-byte config plus an 8-byte counter tail (the dynamic
/// use counter for typed Yubico-OTP / the 64-bit HOTP moving factor).
pub(crate) const SLOT_SIZE: usize = CONFIG_SIZE + 8;

// Status `opts` bits.
const CONFIG1_VALID: u8 = 0x01;
const CONFIG2_VALID: u8 = 0x02;
const CONFIG1_TOUCH: u8 = 0x04;
const CONFIG2_TOUCH: u8 = 0x08;

// EXT flags.
const EXTFLAG_UPDATE_MASK: u8 = 0xFF; // SERIAL_* | USE_NUMERIC | FAST_TRIG | ALLOW_UPDATE | DORMANT | LED_INV

// TKT flags.
pub(crate) const TKT_OATH_HOTP: u8 = 0x40;
const TKT_CHAL_RESP: u8 = 0x40;
/// Append a carriage return after the typed ticket (`APPEND_CR`).
pub(crate) const TKT_APPEND_CR: u8 = 0x20;
const TKTFLAG_UPDATE_MASK: u8 = 0x3F; // TAB/DELAY/CR bits

// CFG flags.
pub(crate) const CFG_SHORT_TICKET: u8 = 0x02;
const CFG_HMAC_LT64: u8 = 0x04;
const CFG_CHAL_BTN_TRIG: u8 = 0x08;
pub(crate) const CFG_STATIC_TICKET: u8 = 0x20;
const CFG_CHAL_YUBICO: u8 = 0x20;
const CFG_CHAL_HMAC: u8 = 0x22;
/// Generate 8-digit HOTP rather than 6 (`OATH_HOTP8`).
pub(crate) const CFG_OATH_HOTP8: u8 = 0x02;

/// Whether a programmed slot answers host challenges rather than typing a ticket
/// on a button press.
///
/// `TKT_OATH_HOTP` and `TKT_CHAL_RESP` are the SAME bit in Yubico's layout, so the
/// ticket flag alone cannot tell the two apart — the cfgFlags mode bits decide, and
/// `CFG_CHAL_HMAC` is a two-bit value for exactly that reason. An OATH-HOTP slot
/// carries `CFG_OATH_HOTP8` without `CFG_CHAL_YUBICO`, so it is a typing slot.
fn is_chal_resp_slot(tkt: u8, cfg: u8) -> bool {
    tkt & TKT_CHAL_RESP != 0
        && (cfg & CFG_CHAL_HMAC == CFG_CHAL_HMAC
            || (cfg & CFG_CHAL_YUBICO != 0 && cfg & CFG_OATH_HOTP8 == 0))
}

/// Whether the slot demands a press: a typing slot always does, a
/// challenge-response slot only when it was programmed with `CFG_CHAL_BTN_TRIG`.
fn slot_needs_touch(tkt: u8, cfg: u8) -> bool {
    !is_chal_resp_slot(tkt, cfg) || cfg & CFG_CHAL_BTN_TRIG != 0
}
const CFGFLAG_UPDATE_MASK: u8 = 0x0C; // PACING_10MS | PACING_20MS

/// Yubico OTP use-counter ceiling — the counter is 15-bit, high bit reserved.
pub(crate) const USE_COUNTER_MAX: u16 = 0x7FFF;

const INS_OTP: u8 = 0x01;

// Slot-command P1 codes (ykman's SLOT.* vocabulary).
const P1_CONFIG_SLOT1: u8 = 0x01;
const P1_CONFIG_SLOT2: u8 = 0x03;
const P1_UPDATE_SLOT1: u8 = 0x04;
const P1_UPDATE_SLOT2: u8 = 0x05;
const P1_SWAP: u8 = 0x06;
const P1_CHAL_OTP_SLOT1: u8 = 0x20;
const P1_CHAL_OTP_SLOT2: u8 = 0x28;
const P1_CHAL_HMAC_SLOT1: u8 = 0x30;
const P1_CHAL_HMAC_SLOT2: u8 = 0x38;
// ykman DeviceInfo write over the OTP transport (SLOT_YK4_SET_DEVICE_INFO).
// Served only on the DEFAULT (permissive) build; `strict-config` swallows it as
// a no-op like a config write it does not honour.
#[cfg(not(feature = "strict-config"))]
const P1_SET_DEVICE_INFO: u8 = 0x15;
// The remaining ykman OTP-HID admin slots, DEFAULT-build only. SCAN_MAP is
// functional (button_ticket remaps typed output through it); DEVICE_CONFIG
// (legacy set-mode) and NDEF are inert on this USB-only board (no NFC radio; the
// interface set lives in EF_PHY), so they are accept+store for ykman parity.
#[cfg(not(feature = "strict-config"))]
const P1_NDEF1: u8 = 0x08;
#[cfg(not(feature = "strict-config"))]
const P1_NDEF2: u8 = 0x09;
#[cfg(not(feature = "strict-config"))]
const P1_DEVICE_CONFIG: u8 = 0x11;
#[cfg(not(feature = "strict-config"))]
const P1_SCAN_MAP: u8 = 0x12;
/// The 45-character YubiKey set a custom scan map covers, in scan-map index
/// order: modhex lowercase, modhex uppercase, digits, then `!` `\t` `\r`.
#[cfg(not(feature = "strict-config"))]
const YUBICO_CHARSET: &[u8; 45] = b"cbdefghijklnrtuvCBDEFGHIJKLNRTUV0123456789!\t\r";
#[cfg(not(feature = "strict-config"))]
const SCANMAP_LEN: usize = 45;

/// Whether a keyboard-HID slot P1 is an OTP *function* — programming a slot
/// (configure/update/swap) or a challenge-response — as opposed to an
/// identify/config slot (GET SERIAL, READ/WRITE CONFIG, status, admin). When the
/// OTP application is disabled via `ykman config usb`, the firmware takes the
/// former inert while keeping the latter live, so the host can still read the
/// DeviceInfo and re-enable OTP.
pub fn is_function_slot(slot_id: u8) -> bool {
    // SCAN_MAP is functional too — it decides what a slot types — so it goes inert
    // with the rest when the OTP application is disabled (audit run-34 #22). Under
    // `strict-config` it is unhandled anyway and falls to the bare-OK swallow.
    #[cfg(not(feature = "strict-config"))]
    if matches!(slot_id, P1_SCAN_MAP | P1_NDEF1 | P1_NDEF2) {
        return true;
    }
    matches!(
        slot_id,
        P1_CONFIG_SLOT1
            | P1_CONFIG_SLOT2
            | P1_UPDATE_SLOT1
            | P1_UPDATE_SLOT2
            | P1_SWAP
            | P1_CHAL_OTP_SLOT1
            | P1_CHAL_OTP_SLOT2
            | P1_CHAL_HMAC_SLOT1
            | P1_CHAL_HMAC_SLOT2
    )
}

/// "Wrong data" in this protocol is reported as `0x6700` (wrong length).
const SW_WRONG_DATA: Sw = Sw::WRONG_LENGTH;

pub struct OtpApplet<'a> {
    serial_id: [u8; 8],
    serial_hash: [u8; 32],
    /// How to read the OTP MKEK that roots the slot seal — never the key itself,
    /// so no copy of it sits in this applet's memory between operations.
    mkek_source: Option<FusedKey>,
    rng: &'a RefCell<dyn Rng>,
    presence: &'a RefCell<dyn UserPresence>,
    /// Status-record sequence number; bumped on every config write, reset on
    /// SELECT to 1/0 depending on whether any slot is programmed.
    config_seq: u8,
    /// Per-slot RAM session-use counter mixed into a typed Yubico-OTP token;
    /// resets each power cycle. One entry per slot (1–4). It belongs to the
    /// slot's RECORD, not to the index: `cmd_swap` moves it with the record.
    session_counter: [u8; SLOT_COUNT as usize],
    /// Whether each slot has taken this boot's use-counter advance: the session
    /// restarts at zero with every boot, so the first Yubico-OTP press advances
    /// it, as a YubiKey's first use does. The record's too: `cmd_swap` moves it.
    advanced: [bool; SLOT_COUNT as usize],
}

impl<'a> OtpApplet<'a> {
    pub fn new(
        serial_id: [u8; 8],
        serial_hash: [u8; 32],
        mkek_source: Option<FusedKey>,
        rng: &'a RefCell<dyn Rng>,
        presence: &'a RefCell<dyn UserPresence>,
    ) -> Self {
        Self {
            serial_id,
            serial_hash,
            mkek_source,
            rng,
            presence,
            config_seq: 1,
            session_counter: [0; SLOT_COUNT as usize],
            advanced: [false; SLOT_COUNT as usize],
        }
    }

    /// `None` past the latch when the fused key did not read ([`Device::fused`]).
    fn device<'k>(&'k self, mkek: &'k FusedRead) -> Option<Device<'k>> {
        Device::fused(&self.serial_hash, &self.serial_id, mkek)
    }

    /// Read+unseal a slot into `rec`; `Some(len)` only when it holds at least a
    /// full config. A `&self` helper so the `&mut self` command handlers read a
    /// slot without pinning a device borrow across their own mutations.
    ///
    /// A read the medium refused, or a fused key that did not read past the latch,
    /// reads as an absent slot here. The four gates that decide on the answer read
    /// fallibly: [`try_read_slot_m`](Self::try_read_slot_m), and SWAP's own device.
    ///
    /// **6 functions / 8 probes keep the collapse on purpose** — 7 under
    /// `strict-config`, where `apply_scanmap` is compiled out. The list is written
    /// down so a new one arrives unlisted rather than unnoticed, and NOTHING
    /// checks it: no gate in the tree derives this roster, so a name here can rot
    /// (it did — `cmd_chal` was not a function) with every row green.
    /// `button_ticket` (1, types nothing) · `status_bytes` (2, the valid/touch
    /// bits) · `cmd_status_ext` (1) · [`cmd_calculate`](Self::cmd_calculate) (1,
    /// an empty 9000 body) · `Applet::select` (2 `has_data`, the latched
    /// `config_seq`) · `apply_scanmap` (1, falls back to ASCII).
    ///
    /// [`migrate_seal`] left the list: it still writes nothing on a probe it could
    /// not complete, the alternative that destroys the record, but it reports one,
    /// because the page-58 lock must not take an unread slot for a moved one.
    fn read_slot_m<S: Storage>(
        &self,
        fs: &mut Fs<S>,
        fid: u16,
        rec: &mut SlotRecord,
    ) -> Option<usize> {
        self.try_read_slot_m(fs, fid, rec).ok().flatten()
    }

    /// [`read_slot_m`](Self::read_slot_m), fallible: `Err` is the refusal for a
    /// medium that could not answer, or a fused key that did not read past the
    /// latch, which at an access-code gate is not an unprogrammed slot.
    fn try_read_slot_m<S: Storage>(
        &self,
        fs: &mut Fs<S>,
        fid: u16,
        rec: &mut SlotRecord,
    ) -> core::result::Result<Option<usize>, Sw> {
        let mkek = read_fused(self.mkek_source);
        let dev = self.device(&mkek).ok_or(Sw::FUSED_KEY_UNREAD)?;
        try_read_slot(&dev, fs, fid, rec).map_err(|_| Sw::MEMORY_FAILURE)
    }

    /// Seal+write a slot record. `false` on a storage failure, or past the latch
    /// when the fused key did not read.
    fn put_slot<S: Storage>(&self, fs: &mut Fs<S>, fid: u16, rec: &SlotRecord) -> bool {
        let mkek = read_fused(self.mkek_source);
        let Some(dev) = self.device(&mkek) else {
            return false;
        };
        seal::seal_put(&dev, fs, &mut *self.rng.borrow_mut(), KeyFid::new(fid), rec)
    }

    /// Generate the typed ticket for a physical button press on `slot` (1–4: one
    /// or two clicks for the classic slots, three or four for slots 3/4). Builds
    /// the ticket via [`ticket::build`], persists any bumped use counter and
    /// writes the bytes to type into `out`. Returns `None` for an empty or
    /// challenge-response slot (nothing is typed). The `bool` is `true` when the
    /// bytes are ASCII to be keycode-mapped, `false` for raw scancodes.
    pub fn button_ticket<S: Storage>(
        &mut self,
        slot: u8,
        ts_secs: u32,
        rnd: [u8; 2],
        fs: &mut Fs<S>,
        out: &mut [u8; ticket::MAX_TICKET],
    ) -> Option<(usize, bool)> {
        if !(1..=SLOT_COUNT).contains(&slot) {
            return None;
        }
        let fid = EF_OTP_SLOT1 + (slot as u16 - 1);
        let mut rec = SlotRecord::vacant();
        self.read_slot_m(fs, fid, &mut rec)?;
        // A Yubico challenge-response slot types nothing on a press.
        let tkt = rec.expose()[OFF_TKT_FLAGS];
        let cfg = rec.expose()[OFF_CFG_FLAGS];
        if cfg & CFG_CHAL_YUBICO != 0 && tkt & TKT_CHAL_RESP != 0 {
            return None;
        }
        let idx = usize::from(slot - 1);
        let session = self.session_counter.get(idx).copied()?;
        // The session restarts at zero with every boot, warm or cold, so the first
        // Yubico-OTP press since then advances the stored counter before it types,
        // or it pairs a position an earlier boot already typed.
        let plain = tkt & TKT_OATH_HOTP == 0 && cfg & (CFG_SHORT_TICKET | CFG_STATIC_TICKET) == 0;
        let first = plain && !self.advanced.get(idx).copied()?;
        let bumped = first && rec.cycle_bump();
        let t = ticket::build(&mut rec, session, ts_secs, rnd, out);
        if t.persist || bumped {
            // The advance this press owes the PERSISTED half of the position. A
            // ticket typed without it is typed again: the next press reads the old
            // counter back and pairs it with a session this cycle already used —
            // measured, an in-cycle repeat at the very next press. So a refused
            // write types nothing and leaves the RAM half where the stored one is,
            // which retries the press rather than replaying it.
            //
            // A Yubico-OTP slot owes this write at its first press of each boot and
            // each session wrap, a HOTP slot at every press: a store that keeps
            // refusing denies those presses, which recovers; a repeat would not.
            if !self.put_slot(fs, fid, &rec) {
                return None;
            }
        }
        if let Some(counter) = self.session_counter.get_mut(idx) {
            *counter = t.new_session;
        }
        if first && let Some(advanced) = self.advanced.get_mut(idx) {
            *advanced = true;
        }
        let (len, encode) = (t.len, t.encode);
        // Functional custom scancode map (0x12): if one is stored and the whole
        // typed output is within the covered 45-char set, emit raw scancodes so a
        // non-US host types the intended characters. Absent under strict-config.
        #[cfg(not(feature = "strict-config"))]
        if encode
            && let Some(typed) = out.get_mut(..len)
            && self.apply_scanmap(fs, typed)
        {
            return Some((len, false));
        }
        Some((len, encode))
    }

    /// First 10 chars of the serial hex string — mixed into the Yubico-mode
    /// challenge block.
    fn serial_str10(&self) -> [u8; 10] {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut out = [0u8; 10];
        let digit = |nibble: u8| HEX.get(usize::from(nibble)).copied().unwrap_or_default();
        for (&b, pair) in self
            .serial_id
            .iter()
            .zip(out.as_chunks_mut::<2>().0.iter_mut())
        {
            pair.copy_from_slice(&[digit(b >> 4), digit(b & 0xF)]);
        }
        out
    }

    /// The 7-byte status record body — version, sequence, valid/touch bits, a
    /// zero pad and the (idle) status byte. Shared by the CCID status response
    /// and the keyboard interface's status frame ([`Self::hid_status_frame`]).
    fn status_bytes<S: Storage>(&mut self, fs: &mut Fs<S>) -> [u8; 7] {
        let (maj, min, patch) = VERSION;
        let mut opts = 0u8;
        let mut slot = SlotRecord::vacant();
        if self.read_slot_m(fs, EF_OTP_SLOT1, &mut slot).is_some() {
            opts |= CONFIG1_VALID;
            if slot_needs_touch(slot.expose()[OFF_TKT_FLAGS], slot.expose()[OFF_CFG_FLAGS]) {
                opts |= CONFIG1_TOUCH;
            }
        }
        if self.read_slot_m(fs, EF_OTP_SLOT2, &mut slot).is_some() {
            opts |= CONFIG2_VALID;
            if slot_needs_touch(slot.expose()[OFF_TKT_FLAGS], slot.expose()[OFF_CFG_FLAGS]) {
                opts |= CONFIG2_TOUCH;
            }
        }
        // [maj, min, patch, config_seq, opts, pad, status_byte]; status_byte is
        // always idle here — the touch wait is signalled to the host through the
        // keyboard frame protocol's keepalive (see firmware `otp_kbd`).
        [maj, min, patch, self.config_seq, opts, 0, 0]
    }

    /// Push the status record onto the CCID response. The Yubico OTP status is
    /// 6 bytes — version(3), program sequence(1), 2-byte touch/valid level — so the
    /// 7th byte of [`Self::status_bytes`] (the keyboard-frame-only idle status byte)
    /// is dropped here to match a real YubiKey.
    fn status<S: Storage>(&mut self, fs: &mut Fs<S>, res: &mut ResBuf) -> Sw {
        res.extend(&self.status_bytes(fs)[..6]);
        Sw::OK
    }

    /// The 8-byte status frame returned by a keyboard-interface GET_REPORT poll:
    /// a leading reserved byte then the status record, so the host reads version
    /// at `[1..4]`, the program sequence at `[4]` and the slot valid/touch bits
    /// at `[5]`.
    pub fn hid_status_frame<S: Storage>(&mut self, fs: &mut Fs<S>) -> [u8; 8] {
        hid::status_frame(self.status_bytes(fs))
    }

    /// Run one keyboard-interface frame command: the 64-byte payload becomes the
    /// APDU data and `slot_id` its P1. The response body (CRC framing is the
    /// transport's job) lands in `res`; an empty body means the host should read
    /// the status frame instead (a configure/swap that only bumps the seq).
    pub fn process_hid<S: Storage>(
        &mut self,
        slot_id: u8,
        payload: &[u8; hid::PAYLOAD_SIZE],
        fs: &mut Fs<S>,
        res: &mut ResBuf,
    ) -> Sw {
        let mut raw = Secret::<[u8; 5 + hid::PAYLOAD_SIZE]>::zeroed();
        let data_len = if slot_id == P1_SWAP {
            ACC_CODE_SIZE
        } else {
            hid::PAYLOAD_SIZE
        };
        let lc = u8::try_from(data_len).unwrap_or(u8::MAX);
        raw.expose_mut()[..5].copy_from_slice(&[0x00, INS_OTP, slot_id, 0x00, lc]);
        raw.expose_mut()[5..].copy_from_slice(payload);
        let Some(command) = raw.expose().get(..5 + data_len) else {
            return Sw::WRONG_LENGTH;
        };
        match Apdu::parse(command) {
            Ok(apdu) => self.process(&apdu, fs, res),
            Err(_) => Sw::WRONG_LENGTH,
        }
    }

    /// P1 = 0x01/0x03: write or delete a slot config.
    /// Refines `RSKeyAppletPolicies!OtpSlotMutationNeedsItsCode` — SEC-POL-005.
    fn cmd_configure<S: Storage>(&mut self, apdu: &Apdu, fs: &mut Fs<S>, res: &mut ResBuf) -> Sw {
        if apdu.p1 == P1_CONFIG_SLOT2 && apdu.p2 != 0 {
            return Sw::INCORRECT_P1P2;
        }
        let base = if apdu.p1 == P1_CONFIG_SLOT1 {
            EF_OTP_SLOT1
        } else {
            EF_OTP_SLOT2
        };
        let fid = base + apdu.p2 as u16;
        if fid > EF_OTP_SLOT_LAST {
            return Sw::INCORRECT_P1P2;
        }
        let Some(data) = apdu.data.get(..apdu.nc) else {
            return Sw::WRONG_LENGTH;
        };
        let Some(cfg) = data.first_chunk::<CONFIG_SIZE>() else {
            return Sw::WRONG_LENGTH;
        };
        let mut stored = SlotRecord::vacant();
        // A slot the medium could not read is not an unprogrammed one: the fold
        // skipped the access-code check below, and this command's other arm
        // DELETES the record — so one faulted probe overwrote or erased a
        // protected slot for a host that presented nothing.
        let programmed = match self.try_read_slot_m(fs, fid, &mut stored) {
            Ok(programmed) => programmed,
            Err(sw) => return sw,
        };
        if programmed.is_some() {
            // Existing config: the host must present its access code.
            let Some(code) = data.get(CONFIG_SIZE..CONFIG_SIZE + ACC_CODE_SIZE) else {
                return Sw::WRONG_LENGTH;
            };
            if !ct_eq(
                code,
                &stored.expose()[OFF_ACC_CODE..OFF_ACC_CODE + ACC_CODE_SIZE],
            ) {
                return Sw::SECURITY_STATUS_NOT_SATISFIED;
            }
        }
        if cfg.iter().any(|&b| b != 0) {
            if cfg[OFF_RFU] != 0 || cfg[OFF_RFU + 1] != 0 || !check_crc(cfg) {
                return SW_WRONG_DATA;
            }
            let mut rec = SlotRecord::vacant();
            rec.configure(cfg);
            if !self.put_slot(fs, fid, &rec) {
                return Sw::MEMORY_FAILURE;
            }
        } else if fs.delete(fid).is_err() && slot_still_live(fs, fid) {
            // An all-zero config deletes the slot. The reply is `status()`, taken
            // back off flash — so a slot that did not go reports itself VALID
            // under a 9000, which is the host being told without being told.
            return Sw::MEMORY_FAILURE;
        }
        self.config_seq = self.config_seq.wrapping_add(1);
        self.status(fs, res)
    }

    /// P1 = 0x04/0x05: update the flag bytes of an existing config, keeping its
    /// fixed part / UID / key.
    /// Refines `RSKeyAppletPolicies!OtpSlotMutationNeedsItsCode` — SEC-POL-005.
    fn cmd_update<S: Storage>(&mut self, apdu: &Apdu, fs: &mut Fs<S>, res: &mut ResBuf) -> Sw {
        if apdu.p1 == P1_UPDATE_SLOT2 && apdu.p2 != 0 {
            return Sw::INCORRECT_P1P2;
        }
        let base = if apdu.p1 == P1_UPDATE_SLOT1 {
            EF_OTP_SLOT1
        } else {
            EF_OTP_SLOT2
        };
        let fid = base + apdu.p2 as u16;
        if fid > EF_OTP_SLOT_LAST {
            return Sw::INCORRECT_P1P2;
        }
        let Some(data) = apdu.data.get(..apdu.nc) else {
            return Sw::WRONG_LENGTH;
        };
        let Some(cfg) = data.first_chunk::<CONFIG_SIZE>() else {
            return Sw::WRONG_LENGTH;
        };
        if cfg[OFF_RFU] != 0 || cfg[OFF_RFU + 1] != 0 || !check_crc(cfg) {
            return SW_WRONG_DATA;
        }
        let mut stored = SlotRecord::vacant();
        // An absent slot is updated by doing nothing, under an OK — so a read the
        // medium refused took that arm and reported a mutation that never ran.
        let programmed = match self.try_read_slot_m(fs, fid, &mut stored) {
            Ok(programmed) => programmed,
            Err(sw) => return sw,
        };
        if programmed.is_some() {
            let Some(code) = data.get(CONFIG_SIZE..CONFIG_SIZE + ACC_CODE_SIZE) else {
                return Sw::WRONG_LENGTH;
            };
            if !ct_eq(
                code,
                &stored.expose()[OFF_ACC_CODE..OFF_ACC_CODE + ACC_CODE_SIZE],
            ) {
                return Sw::SECURITY_STATUS_NOT_SATISFIED;
            }
            let mut merged = Secret::<[u8; CONFIG_SIZE]>::zeroed();
            merged.expose_mut().copy_from_slice(cfg);
            // Keep the secret material and fixed part; merge only the
            // updateable flag bits.
            merged.expose_mut()[..OFF_ACC_CODE].copy_from_slice(&stored.expose()[..OFF_ACC_CODE]);
            merged.expose_mut()[OFF_FIXED_SIZE] = stored.expose()[OFF_FIXED_SIZE];
            merged.expose_mut()[OFF_EXT_FLAGS] = (stored.expose()[OFF_EXT_FLAGS]
                & !EXTFLAG_UPDATE_MASK)
                | (cfg[OFF_EXT_FLAGS] & EXTFLAG_UPDATE_MASK);
            merged.expose_mut()[OFF_TKT_FLAGS] = (stored.expose()[OFF_TKT_FLAGS]
                & !TKTFLAG_UPDATE_MASK)
                | (cfg[OFF_TKT_FLAGS] & TKTFLAG_UPDATE_MASK);
            merged.expose_mut()[OFF_CFG_FLAGS] =
                if stored.expose()[OFF_TKT_FLAGS] & TKT_CHAL_RESP == 0 {
                    (stored.expose()[OFF_CFG_FLAGS] & !CFGFLAG_UPDATE_MASK)
                        | (cfg[OFF_CFG_FLAGS] & CFGFLAG_UPDATE_MASK)
                } else {
                    stored.expose()[OFF_CFG_FLAGS]
                };
            stored.reconfigure(merged.expose());
            if !self.put_slot(fs, fid, &stored) {
                return Sw::MEMORY_FAILURE;
            }
            self.config_seq = self.config_seq.wrapping_add(1);
        }
        self.status(fs, res)
    }

    /// P1 = 0x06: swap the two slots. Body layouts: empty = slots 1↔2, no code;
    /// `[code0..code5]` (6 bytes) = slots 1↔2 with an access code — the frame
    /// `ykman`/yubikit actually send for `otp swap`; `[a,b]` = slots (1+a)↔(2+b);
    /// `[a,b,code0..code5]` = that pair with a 6-byte access code. Swapping
    /// moves/deletes stored configs, so — like cmd_configure/cmd_update/delete
    /// (docs/guides/otp.md) — a programmed slot is only touched when the presented
    /// code matches its stored access code; an unprotected slot's all-zero code is
    /// satisfied by the default, so a plain `ykman otp swap` of unprotected slots
    /// is unchanged. Out-of-range offsets are rejected so a swap can never orphan a
    /// slot outside the 4-slot range.
    /// Refines `RSKeyAppletPolicies!OtpSlotMutationNeedsItsCode` — SEC-POL-005.
    fn cmd_swap<S: Storage>(&mut self, apdu: &Apdu, fs: &mut Fs<S>, res: &mut ResBuf) -> Sw {
        let (mut fid1, mut fid2) = (EF_OTP_SLOT1, EF_OTP_SLOT2);
        let mut code = Secret::<[u8; ACC_CODE_SIZE]>::zeroed();
        if apdu.nc == ACC_CODE_SIZE {
            // The standard `ykman otp swap` frame: a bare 6-byte access code, no
            // slot-offset bytes → swap the default slots 1↔2 with it. Missing this
            // arm rejected the real swap as WRONG_LENGTH (ykman: "Failed to write").
            let Some(presented) = apdu.data.first_chunk::<ACC_CODE_SIZE>() else {
                return Sw::WRONG_LENGTH;
            };
            code.expose_mut().copy_from_slice(presented);
        } else if apdu.nc == 2 || apdu.nc == 2 + ACC_CODE_SIZE {
            // RS-Key's 4-slot extension: [a,b] offsets, optionally + a 6-byte code.
            let Some((&[a, b], rest)) = apdu.data.split_first_chunk::<2>() else {
                return Sw::WRONG_LENGTH;
            };
            fid1 += u16::from(a);
            fid2 += u16::from(b);
            if apdu.nc == 2 + ACC_CODE_SIZE {
                let Some(presented) = rest.first_chunk::<ACC_CODE_SIZE>() else {
                    return Sw::WRONG_LENGTH;
                };
                code.expose_mut().copy_from_slice(presented);
            }
        } else if apdu.nc != 0 {
            return Sw::WRONG_LENGTH;
        }
        if fid1 > EF_OTP_SLOT_LAST || fid2 > EF_OTP_SLOT_LAST {
            return Sw::INCORRECT_P1P2;
        }
        // One read of the fused key for the whole swap: one that stopped reading
        // between the two writes would leave the second slot's record in both.
        let mkek = read_fused(self.mkek_source);
        let Some(dev) = Device::fused(&self.serial_hash, &self.serial_id, &mkek) else {
            return Sw::FUSED_KEY_UNREAD;
        };
        let put = |fs: &mut Fs<S>, fid: u16, rec: &SlotRecord| {
            seal::seal_put(&dev, fs, &mut *self.rng.borrow_mut(), KeyFid::new(fid), rec)
        };
        let mut a = SlotRecord::vacant();
        let mut b = SlotRecord::vacant();
        // Fallibly, and before anything moves. A slot read as absent where the
        // truth is present-but-unreadable loses its record twice over: its own
        // `unmatched` gate below is skipped, the OTHER slot's `None` arm deletes
        // it, and the other slot's record is written over it.
        let (Ok(na), Ok(nb)) = (
            try_read_slot(&dev, fs, fid1, &mut a),
            try_read_slot(&dev, fs, fid2, &mut b),
        ) else {
            return Sw::MEMORY_FAILURE;
        };
        // The access code gates a swap's move/delete just as it gates
        // overwrite/update/delete: a programmed slot may not be relocated or
        // deleted without its code (an unprotected slot's stored code is zero).
        let code = code.expose();
        let unmatched =
            |rec: &[u8; SLOT_SIZE]| !ct_eq(code, &rec[OFF_ACC_CODE..OFF_ACC_CODE + ACC_CODE_SIZE]);
        if (na.is_some() && unmatched(a.expose())) || (nb.is_some() && unmatched(b.expose())) {
            return Sw::SECURITY_STATUS_NOT_SATISFIED;
        }
        // Until both writes land each slot owes the boot's advance: a move that lands
        // half leaves a record under the other's RAM half, and its next press must
        // still pass every position an earlier boot typed.
        let (ia, ib) = (
            (fid1 - EF_OTP_SLOT1) as usize,
            (fid2 - EF_OTP_SLOT1) as usize,
        );
        let taken = [ia, ib].map(|i| self.advanced.get_mut(i).is_some_and(core::mem::take));
        match nb {
            Some(_) => {
                if !put(fs, fid1, &b) {
                    return Sw::MEMORY_FAILURE;
                }
            }
            None => {
                if fs.delete(fid1).is_err() && slot_still_live(fs, fid1) {
                    return Sw::MEMORY_FAILURE;
                }
            }
        }
        match na {
            Some(_) => {
                if !put(fs, fid2, &a) {
                    return Sw::MEMORY_FAILURE;
                }
            }
            None => {
                // A swallowed refusal here left this slot's record standing while
                // the arm above copied it to the other one: one public id in two
                // slots, holding one session counter, under a 9000.
                if fs.delete(fid2).is_err() && slot_still_live(fs, fid2) {
                    return Sw::MEMORY_FAILURE;
                }
            }
        }
        // The replay position is a PAIR — the record's persisted use counter and
        // the slot's RAM session counter — so the volatile half moves with the
        // record, or the move re-pairs it with one used fewer times (a replay).
        self.session_counter.swap(ia, ib);
        for (i, took) in [(ia, taken[1]), (ib, taken[0])] {
            if let Some(advanced) = self.advanced.get_mut(i) {
                *advanced = took;
            }
        }
        self.config_seq = self.config_seq.wrapping_add(1);
        self.status(fs, res)
    }

    /// P1 = 0x14: per-slot flag/fixed-part TLVs (extended status).
    fn cmd_status_ext<S: Storage>(&mut self, fs: &mut Fs<S>, res: &mut ResBuf) -> Sw {
        let mut slot = SlotRecord::vacant();
        for i in 0..SLOT_COUNT {
            if self
                .read_slot_m(fs, EF_OTP_SLOT1 + u16::from(i), &mut slot)
                .is_none()
            {
                continue;
            }
            let tkt = slot.expose()[OFF_TKT_FLAGS];
            let cfg = slot.expose()[OFF_CFG_FLAGS];
            // A plain (typed) Yubico-OTP slot also reports its public id.
            let plain_otp = !(cfg & CFG_CHAL_YUBICO != 0 && tkt & TKT_CHAL_RESP != 0)
                && tkt & TKT_OATH_HOTP == 0
                && cfg & (CFG_SHORT_TICKET | CFG_STATIC_TICKET) == 0;
            res.push(0xB0 + i);
            res.push(if plain_otp { 4 + 8 } else { 4 });
            res.push(0xA0);
            res.push(2);
            res.push(tkt);
            res.push(cfg);
            if plain_otp {
                res.push(0xC0);
                res.push(6);
                res.extend(&slot.expose()[..6]);
            }
        }
        Sw::OK
    }

    /// P1 = 0x20/0x28 (Yubico mode) / 0x30/0x38 (HMAC-SHA1): challenge-response.
    /// Challenge lengths are required up front — never overread the body.
    fn cmd_calculate<S: Storage>(&mut self, apdu: &Apdu, fs: &mut Fs<S>, res: &mut ResBuf) -> Sw {
        if (apdu.p1 == P1_CHAL_HMAC_SLOT2 || apdu.p1 == P1_CHAL_OTP_SLOT2) && apdu.p2 != 0 {
            return Sw::INCORRECT_P1P2;
        }
        let base = if apdu.p1 == P1_CHAL_HMAC_SLOT1 || apdu.p1 == P1_CHAL_OTP_SLOT1 {
            EF_OTP_SLOT1
        } else {
            EF_OTP_SLOT2
        };
        let fid = base + apdu.p2 as u16;
        if fid > EF_OTP_SLOT_LAST {
            return Sw::INCORRECT_P1P2;
        }
        let mut slot = SlotRecord::vacant();
        if self.read_slot_m(fs, fid, &mut slot).is_none() {
            // Protocol quirk: an empty slot answers 9000 with no body.
            return Sw::OK;
        }
        let tkt = slot.expose()[OFF_TKT_FLAGS];
        let cfg = slot.expose()[OFF_CFG_FLAGS];
        if !is_chal_resp_slot(tkt, cfg) {
            return SW_WRONG_DATA;
        }
        if cfg & CFG_CHAL_BTN_TRIG != 0
            && self
                .presence
                .borrow_mut()
                .request(Confirm::titled("Challenge-response?"))
                != Presence::Confirmed
        {
            return Sw::CONDITIONS_NOT_SATISFIED;
        }
        let Some(data) = apdu.data.get(..apdu.nc) else {
            return Sw::WRONG_LENGTH;
        };
        if apdu.p1 == P1_CHAL_HMAC_SLOT1 || apdu.p1 == P1_CHAL_HMAC_SLOT2 {
            // CFG_CHAL_HMAC is a TWO-bit mask (CHAL_YUBICO | 0x02) — Yubico decides
            // the mode with both bits because TKT_OATH_HOTP and TKT_CHAL_RESP are
            // the same bit and the check above cannot separate them. An any-bit test
            // let CFG_OATH_HOTP8 (0x02) alone enter this arm, so an OATH-HOTP slot —
            // which never carries CFG_CHAL_BTN_TRIG — answered HMAC challenges over
            // its HOTP seed with no touch. Match the whole mask.
            if cfg & CFG_CHAL_HMAC != CFG_CHAL_HMAC {
                return SW_WRONG_DATA;
            }
            let Some(chal) = data.first_chunk::<{ hid::PAYLOAD_SIZE }>() else {
                return Sw::WRONG_LENGTH;
            };
            // HMAC key = AES field + all 6 UID bytes (22 total). HMAC zero-pads
            // keys, so with the zero UID tail this equals the 20-byte-key HMAC.
            let mut key = Secret::<[u8; KEY_SIZE + UID_SIZE]>::zeroed();
            key.expose_mut()[..KEY_SIZE]
                .copy_from_slice(&slot.expose()[OFF_AES_KEY..OFF_AES_KEY + KEY_SIZE]);
            key.expose_mut()[KEY_SIZE..]
                .copy_from_slice(&slot.expose()[OFF_UID..OFF_UID + UID_SIZE]);
            // Variable-length challenges are padded by repeating the final
            // byte; trim that padding back off.
            let mut chal_len = hid::PAYLOAD_SIZE;
            if cfg & CFG_HMAC_LT64 != 0 {
                let pad = chal[hid::PAYLOAD_SIZE - 1];
                chal_len = chal.iter().rposition(|&b| b != pad).map_or(0, |i| i + 1);
            }
            res.extend(&hmac_sha1(
                key.expose(),
                chal.get(..chal_len).unwrap_or_default(),
            ));
        } else {
            // Mirror of the mask above: an OATH-HOTP slot sets 0x02 without
            // CHAL_YUBICO's 0x20, but a chal-resp slot in HMAC mode sets both — so
            // the Yubico arm must reject anything carrying the HMAC discriminator.
            if cfg & CFG_CHAL_YUBICO == 0 || cfg & CFG_OATH_HOTP8 != 0 {
                return SW_WRONG_DATA;
            }
            let Some(chal) = data.first_chunk::<6>() else {
                return Sw::WRONG_LENGTH;
            };
            // Challenge block = 6 host bytes + 10 chars of the serial string.
            let mut block = [0u8; 16];
            block[..6].copy_from_slice(chal);
            block[6..].copy_from_slice(&self.serial_str10());
            let mut key = Secret::<[u8; KEY_SIZE]>::zeroed();
            key.expose_mut()
                .copy_from_slice(&slot.expose()[OFF_AES_KEY..OFF_AES_KEY + KEY_SIZE]);
            aes128_encrypt_block(key.expose(), &mut block);
            res.extend(&block);
        }
        Sw::OK
    }

    fn cmd_otp<S: Storage>(&mut self, apdu: &Apdu, fs: &mut Fs<S>, res: &mut ResBuf) -> Sw {
        match apdu.p1 {
            P1_CONFIG_SLOT1 | P1_CONFIG_SLOT2 => self.cmd_configure(apdu, fs, res),
            P1_UPDATE_SLOT1 | P1_UPDATE_SLOT2 => self.cmd_update(apdu, fs, res),
            P1_SWAP => self.cmd_swap(apdu, fs, res),
            0x10 => {
                res.extend(&rsk_sdk::serial4(self.serial_id));
                Sw::OK
            }
            0x13 => rsk_devconf::config_tlv(&rsk_sdk::serial4(self.serial_id), fs, res),
            0x14 => self.cmd_status_ext(fs, res),
            P1_CHAL_OTP_SLOT1 | P1_CHAL_OTP_SLOT2 | P1_CHAL_HMAC_SLOT1 | P1_CHAL_HMAC_SLOT2 => {
                self.cmd_calculate(apdu, fs, res)
            }
            #[cfg(not(feature = "strict-config"))]
            P1_SET_DEVICE_INFO => self.cmd_set_device_info(apdu, fs),
            #[cfg(not(feature = "strict-config"))]
            P1_DEVICE_CONFIG => self.cmd_device_config(apdu, fs),
            #[cfg(not(feature = "strict-config"))]
            P1_SCAN_MAP => self.cmd_scan_map(apdu, fs),
            #[cfg(not(feature = "strict-config"))]
            P1_NDEF1 => self.cmd_ndef(apdu, fs, false),
            #[cfg(not(feature = "strict-config"))]
            P1_NDEF2 => self.cmd_ndef(apdu, fs, true),
            // Unknown P1 values (and, under `strict-config`, the admin-write
            // slots) fall through to a bare OK — the deliberate silent no-op the
            // host reads as "not implemented".
            _ => Sw::OK,
        }
    }

    /// SLOT_YK4_SET_DEVICE_INFO (`0x15`): ykman's DeviceInfo write over the OTP
    /// transport. The body is `[len][DeviceConfig TLV]` (yubikit
    /// `DeviceConfig.get_bytes()`) — the SAME blob CCID WRITE CONFIG persists, so a
    /// write here round-trips into the `0x13` / CCID READ CONFIG / CTAPHID `0x42`
    /// reads. Over the keyboard-HID transport the APDU body is a fixed 64 bytes, so
    /// trust the inner length byte, not `nc`. Ungated (parity); an empty inner
    /// blob is a no-op. Absent under `strict-config` (falls to the bare-OK swallow).
    #[cfg(not(feature = "strict-config"))]
    fn cmd_set_device_info<S: Storage>(&mut self, apdu: &Apdu, fs: &mut Fs<S>) -> Sw {
        let Some((&len, rest)) = apdu.data.split_first() else {
            return Sw::OK;
        };
        if len == 0 {
            return Sw::OK; // no config bytes → nothing to persist (status frame only)
        }
        let Some(conf) = rest.get(..usize::from(len)) else {
            return Sw::WRONG_DATA;
        };
        let presence = self.presence;
        let mut confirm =
            || presence.borrow_mut().request(rsk_devconf::LOCK_SET_CONFIRM) == Presence::Confirmed;
        let serial = rsk_sdk::serial4(self.serial_id);
        match rsk_devconf::persist_dev_conf(&serial, fs, conf, &mut confirm) {
            Ok(()) => {
                // ykman/yubikit confirm an OTP-transport write by the program-
                // sequence byte in the status frame advancing (`_is_sequence_updated`),
                // not by any response body. Bump it like a slot configure/update/swap
                // or `ykman config usb` fails with `CommandRejectedError: No data`.
                self.config_seq = self.config_seq.wrapping_add(1);
                Sw::OK
            }
            // A refusal, a locked configuration's included, leaves the sequence
            // where it was, which is how yubikit reads a rejected write.
            Err(e) => e.sw(),
        }
    }

    /// Legacy set-mode (`0x11`): the enabled-interface set lives in EF_PHY and is
    /// applied only at boot, so this is accept+store for ykman parity — inert on
    /// this USB-only board. Absent under `strict-config`.
    #[cfg(not(feature = "strict-config"))]
    fn cmd_device_config<S: Storage>(&mut self, apdu: &Apdu, fs: &mut Fs<S>) -> Sw {
        let body = apdu.data.get(..EF_OTP_DEVCFG_MAX).unwrap_or(apdu.data);
        if !body.is_empty() {
            let _ = fs.put(EF_OTP_DEVCFG, body);
            self.config_seq = self.config_seq.wrapping_add(1); // pgmSeq bump (see cmd_set_device_info)
        }
        Sw::OK
    }

    /// NDEF program (`0x08`/`0x09`): no NFC radio, so accept+store only — the
    /// stored record is never emitted over any transport. Absent under
    /// `strict-config`.
    #[cfg(not(feature = "strict-config"))]
    fn cmd_ndef<S: Storage>(&mut self, apdu: &Apdu, fs: &mut Fs<S>, slot2: bool) -> Sw {
        let body = apdu.data.get(..EF_OTP_NDEF_MAX).unwrap_or(apdu.data);
        if body.is_empty() {
            return Sw::OK;
        }
        // Same gate as SCAN_MAP, and for the same reason (audit run-34 #22, swept to
        // this sibling by run-35): yubikit puts the access code after the payload,
        // and a device-global write must satisfy EVERY programmed slot's code — it
        // is otherwise only as protected as the least-protected slot.
        let mut code = Secret::<[u8; ACC_CODE_SIZE]>::zeroed();
        if let Some(presented) = apdu.data.get(body.len()..body.len() + ACC_CODE_SIZE) {
            code.expose_mut().copy_from_slice(presented);
        }
        if !self.code_clears_every_slot(fs, code.expose()) {
            return Sw::SECURITY_STATUS_NOT_SATISFIED;
        }
        let fid = if slot2 { EF_OTP_NDEF2 } else { EF_OTP_NDEF1 };
        let _ = fs.put(fid, body);
        self.config_seq = self.config_seq.wrapping_add(1); // pgmSeq bump (see cmd_set_device_info)
        Sw::OK
    }

    /// SCAN_MAP (`0x12`): store the 45-byte custom HID-scancode table (yubikit
    /// `write_scan_map` puts it at the head of the frame, followed by the access
    /// code). `button_ticket` then remaps typed output through it. Absent under
    /// `strict-config`. (Exact HID framing is HW-unverified.)
    ///
    /// Gated like the slot writes: the map is global, so an all-zero one silences a
    /// protected slot's OTP and an all-`0x28` one makes it type Enters — changing
    /// what that slot emits without ever presenting its code (audit run-34 #22).
    #[cfg(not(feature = "strict-config"))]
    fn cmd_scan_map<S: Storage>(&mut self, apdu: &Apdu, fs: &mut Fs<S>) -> Sw {
        let data = apdu.data;
        let Some(map) = data.first_chunk::<SCANMAP_LEN>() else {
            return Sw::OK;
        };
        let mut code = Secret::<[u8; ACC_CODE_SIZE]>::zeroed();
        if let Some(presented) = data.get(SCANMAP_LEN..SCANMAP_LEN + ACC_CODE_SIZE) {
            code.expose_mut().copy_from_slice(presented);
        }
        if !self.code_clears_every_slot(fs, code.expose()) {
            return Sw::SECURITY_STATUS_NOT_SATISFIED;
        }
        let _ = fs.put(EF_OTP_SCANMAP, map);
        self.config_seq = self.config_seq.wrapping_add(1); // pgmSeq bump (see cmd_set_device_info)
        Sw::OK
    }

    /// Whether `code` satisfies *every* programmed slot's access code — the gate a
    /// device-global write needs, since it is otherwise only as protected as the
    /// least-protected slot. An unprotected slot's stored code is all-zero, so a
    /// plain `ykman otp set-scan-map` on an unprotected key is unchanged.
    #[cfg(not(feature = "strict-config"))]
    fn code_clears_every_slot<S: Storage>(
        &self,
        fs: &mut Fs<S>,
        code: &[u8; ACC_CODE_SIZE],
    ) -> bool {
        for i in 0..u16::from(SLOT_COUNT) {
            let mut rec = SlotRecord::vacant();
            // A slot the medium could not read is not an unprotected one, and this
            // gate is the only thing between a host and what a protected slot
            // TYPES — so an unreadable slot is one the code has not cleared.
            let Ok(programmed) = self.try_read_slot_m(fs, EF_OTP_SLOT1 + i, &mut rec) else {
                return false;
            };
            if programmed.is_some()
                && !ct_eq(
                    code,
                    &rec.expose()[OFF_ACC_CODE..OFF_ACC_CODE + ACC_CODE_SIZE],
                )
            {
                return false;
            }
        }
        true
    }

    /// If a complete custom scan map is stored AND every byte of `buf` (the typed
    /// output) is in the covered 45-char set, rewrite `buf` to the mapped raw HID
    /// scancodes (high bit = LeftShift) and return true; otherwise leave `buf`
    /// untouched (the caller keeps the ASCII path). All-or-nothing.
    #[cfg(not(feature = "strict-config"))]
    fn apply_scanmap<S: Storage>(&self, fs: &mut Fs<S>, buf: &mut [u8]) -> bool {
        let mut map = [0u8; SCANMAP_LEN];
        if fs
            .read(EF_OTP_SCANMAP, &mut map)
            .is_none_or(|n| n < SCANMAP_LEN)
        {
            return false;
        }
        if buf.iter().any(|&c| scanmap_scancode(&map, c).is_none()) {
            return false;
        }
        for c in buf.iter_mut() {
            if let Some(code) = scanmap_scancode(&map, *c) {
                *c = code;
            }
        }
        true
    }
}

/// The raw HID scancode (high bit = LeftShift) a custom scan map assigns to `ch`,
/// or None if `ch` is outside the 45-char YubiKey set the map covers.
#[cfg(not(feature = "strict-config"))]
fn scanmap_scancode(map: &[u8], ch: u8) -> Option<u8> {
    if map.len() < SCANMAP_LEN {
        return None;
    }
    YUBICO_CHARSET
        .iter()
        .position(|&c| c == ch)
        .and_then(|i| map.get(i).copied())
}

/// YK2 STATUS: the status record SELECT answers. yubikit reads it after the NDEF
/// write, which answers none; a YubiKey 5.8.0 serves it for any P1, P2, body or Le.
const INS_YK2_STATUS: u8 = 0x03;

impl<S: Storage> Applet<Fs<S>> for OtpApplet<'_> {
    fn aid(&self) -> &'static [u8] {
        OTP_AID
    }

    /// SELECT returns the status record.
    fn select(&mut self, _reselect: bool, fs: &mut Fs<S>, res: &mut ResBuf) -> Sw {
        self.config_seq = u8::from(fs.has_data(EF_OTP_SLOT1) || fs.has_data(EF_OTP_SLOT2));
        self.status(fs, res)
    }

    fn process(&mut self, apdu: &Apdu, fs: &mut Fs<S>, res: &mut ResBuf) -> Sw {
        if !apdu.is_basic_class() {
            return Sw::CLA_NOT_SUPPORTED;
        }
        match apdu.ins {
            INS_OTP => self.cmd_otp(apdu, fs, res),
            INS_YK2_STATUS => self.status(fs, res),
            _ => Sw::INS_NOT_SUPPORTED,
        }
    }
}

/// Whether the record is still on the device after a delete answered `Err`.
///
/// That `Err` folds two states, and only one of them is this applet's:
/// `Fs::delete` drops the EF_META record FIRST and removes the value anyway, so a
/// faulted read of that shared blob answers `Err` over a slot that really did go.
/// An OTP slot carries no head of its own (`assurance/deleters.toml`), which
/// makes that arm somebody else's record being unreadable — reporting `6581` for
/// it is a false alarm over a completed delete. A probe that cannot answer counts
/// as live, because the alarm is the safe direction once the value may be there.
fn slot_still_live<S: Storage>(fs: &mut Fs<S>, fid: u16) -> bool {
    fs.try_has_key(KeyFid::new(fid)) != Ok(false)
}

/// Read+unseal a slot file, CURRENT arm only; `Ok(Some(len))` at full config
/// length. Legacy plaintext and a pre-OTP seal both read `Ok(None)` until
/// [`migrate_seal`] re-seals them — a boot whose re-arm it refused leaves a slot
/// that types nothing. `Err` is a medium that could not answer, not an empty slot.
pub(crate) fn try_read_slot<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    fid: u16,
    rec: &mut SlotRecord,
) -> Result<Option<usize>> {
    Ok(rec.try_read(dev, fs, fid)?.filter(|&n| n >= CONFIG_SIZE))
}

/// The kind of one programming slot, as the no-host menu shows it. Derived
/// from the config's flag bits only — never from its secret bytes, which stay
/// in the unseal scratch and are zeroized with no copy made.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SlotKind {
    /// No readable config (never programmed, or sealed under an arm this
    /// device can no longer open).
    Empty,
    /// A typed Yubico-OTP ticket slot (short/long press).
    YubicoOtp,
    /// A static-password typing slot.
    StaticPassword,
    /// A challenge-response slot (Yubico or HMAC-SHA1).
    ChallengeResponse,
    /// An OATH-HOTP typing slot.
    OathHotp,
}

/// One programming slot's public state for the display.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SlotStatus {
    pub kind: SlotKind,
    /// Whether a press gates the slot's output (every typing slot demands
    /// one; a challenge-response slot only when programmed with the button
    /// trigger).
    pub touch: bool,
}

/// Snapshot the four programming slots' kinds and press requirements — the
/// read-only counterpart of the command handlers' `read_slot_m`, sharing its
/// unseal path (device identity, scratch, zeroize). Each slot is decrypted in
/// turn and only its type flags are reported; the secrets never surface.
pub fn slot_status<S: Storage>(dev: &Device, fs: &mut Fs<S>) -> [SlotStatus; 4] {
    let mut out = [SlotStatus {
        kind: SlotKind::Empty,
        touch: false,
    }; 4];
    let mut rec = SlotRecord::vacant();
    for (slot, fid) in out.iter_mut().zip(EF_OTP_SLOT1..=EF_OTP_SLOT_LAST) {
        if try_read_slot(dev, fs, fid, &mut rec)
            .ok()
            .flatten()
            .is_none()
        {
            continue;
        }
        let buf = rec.expose();
        let tkt = buf[OFF_TKT_FLAGS];
        let cfg = buf[OFF_CFG_FLAGS];
        *slot = SlotStatus {
            kind: if is_chal_resp_slot(tkt, cfg) {
                SlotKind::ChallengeResponse
            } else if tkt & TKT_OATH_HOTP != 0 {
                SlotKind::OathHotp
            } else if cfg & CFG_STATIC_TICKET != 0 {
                SlotKind::StaticPassword
            } else {
                SlotKind::YubicoOtp
            },
            touch: slot_needs_touch(tkt, cfg),
        };
    }
    out
}

/// Boot pass: bring every slot to a seal under the current kbase arm. A blob that
/// already unseals is left alone; a slot sealed under the pre-OTP (NO-OTP) arm is
/// recovered and re-sealed under the OTP arm once the fuse key is present; a
/// legacy plaintext config is sealed in place. Idempotent and crash-safe per slot
/// — GCM authentication tells the generations apart — so it runs unconditionally
/// at every boot (see `firmware/src/main.rs`), before any host command or press
/// touches a slot. Closes the one applet that historically
/// stored its secrets in the clear, and (via the pre-OTP arm, mirroring
/// keydev/PIV/seed) keeps an OTP burn from orphaning a slot provisioned before it.
/// Answers whether a slot is left under the chip-serial arm or in the clear on a
/// device that has the fused key — a re-seal the medium refused — or unread: a
/// probe it could not complete writes nothing, and the next boot looks again.
pub fn migrate_seal<S: Storage>(dev: &Device, fs: &mut Fs<S>, rng: &mut dyn Rng) -> bool {
    let mut left = false;
    let mut rec = SlotRecord::vacant();
    for i in 0..u16::from(SLOT_COUNT) {
        let fid = EF_OTP_SLOT1 + i;
        match rec.try_read(dev, fs, fid) {
            Ok(Some(_)) => continue, // already sealed under the current arm
            Ok(None) => {}
            Err(_) => {
                left = true;
                continue;
            }
        }
        // A slot sealed before the OTP MKEK was burned is under the NO-OTP kbase;
        // recover it via the pre-OTP arm and re-seal under the current (OTP) arm,
        // so a burn never silently orphans an existing slot.
        if dev.otp_key.is_some()
            && let Some(old) = dev.pre_otp_arm()
        {
            match rec.try_read(&old, fs, fid) {
                Ok(Some(_)) => {
                    // Ahead of the write and gating it, per `rsk_fs::request_rescrub`:
                    // the copy it supersedes is the pre-OTP one. The `continue` stays
                    // outside — falling through would re-seal that ciphertext as if it
                    // were plaintext.
                    let moved = rsk_fs::request_rescrub(fs).is_ok_and(|rearmed| {
                        seal::seal_put_over(dev, fs, rng, KeyFid::new(fid), &rec, Some(&rearmed))
                    });
                    left |= !moved;
                    continue;
                }
                Ok(None) => {}
                Err(_) => {
                    left = true;
                    continue;
                }
            }
        }
        if !dev.clear_arm_open() {
            continue; // past the latch a slot in the clear was planted
        }
        // Only re-seal a genuine plaintext config; anything longer is not a
        // legacy record — the smallest sealed blob is already > SLOT_SIZE,
        // asserted at compile time in `seal.rs`.
        //
        // The re-arm is the pre-OTP one's, for a copy that is weaker still: this
        // slot's AES key is in the clear on the medium. Gated on the OTP key
        // because that is what `run_at_rest_lap`'s caller gates the lap on.
        match rec.try_read_plaintext(fs, fid) {
            Ok(Some(_)) => {
                let moved =
                    rsk_fs::request_rescrub_if(fs, dev.otp_key.is_some()).is_ok_and(|rearmed| {
                        seal::seal_put_over(dev, fs, rng, KeyFid::new(fid), &rec, rearmed.as_ref())
                    });
                left |= !moved && dev.otp_key.is_some();
            }
            Ok(None) => {}
            Err(_) => left = true,
        }
    }
    left
}

/// CRC16 X.25 / CRC-CCITT reflected, poly 0x8408.
pub(crate) fn crc16(data: &[u8]) -> u16 {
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

/// A valid config CRCs (over all 52 bytes, the stored ~CRC included) to the
/// X.25 residual.
fn check_crc(config: &[u8]) -> bool {
    crc16(config) == 0xF0B8
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation,
    reason = "a test's fixture is its own bound, and a panic is its failure report"
)]
mod tests;
