// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! YKOATH applet — Yubico's OATH protocol over CCID: a credential store of HMAC
//! keys (SHA-1/SHA-256/SHA-512), CALCULATE / CALCULATE ALL for TOTP/HOTP, an
//! optional access code, and the Nitrokey OTP-PIN / password-safe extensions.

#![cfg_attr(not(test), no_std)]
// Host bytes: a panic here is a board that answers nothing until unplugged.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

mod counter;
mod seal;

use core::cell::RefCell;

use cfbk_crypto::{Device, FusedKey, FusedRead, hmac_sha1, hmac_sha256, hmac_sha512, read_fused};
use cfbk_fs::{Fs, KeyFid, RearmAttempted, Storage};
// The VALIDATE challenge's randomness and the `PROP_TOUCH` presence check are
// `cfbk-sdk`'s seams, shared with every sibling applet.
use cfbk_sdk::tlv::{find_tag, format_len};
pub use cfbk_sdk::{AlwaysConfirm, Confirm, Presence, Rng, UserPresence};
use cfbk_sdk::{Apdu, Applet, ResBuf, Sw};
use cfbk_secret::Secret;

/// YKOATH instance AID, all 8 bytes: YubiKit selects by the whole of it, ykman by 7.
pub const OATH_AID: &[u8] = &[0xA0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01, 0x01];

/// Version reported in the SELECT response — the shared
/// [`cfbk_sdk::FIRMWARE_VERSION`]. ykman gates protocol features (rename, touch)
/// on this; the full 5.x set is implemented.
pub const VERSION: (u8, u8, u8) = cfbk_sdk::FIRMWARE_VERSION;

// FIDs.
/// First credential slot, for fault injection through the storage interface.
pub const EF_OATH_CRED: u16 = cfbk_fs::counter::OATH_FIRST; // 255 cred slots, 0xBA00..=0xBAFE (each a sealed KeyFid)
const EF_OATH_CODE: KeyFid = KeyFid::new(0xBAFF); // SET CODE validation key, sealed
/// VALIDATE's read buffer, and so the widest access code that can still be
/// read back — otherwise `seal_read` fails and (pre-fix) VALIDATE unlocked the
/// applet without the code. SET CODE bounds its input far tighter
/// ([`CODE_TLV_MAX`]); this stays wide because a build before that rule stored
/// up to this much, and such a key must go on opening.
const OATH_CODE_MAX: usize = 128;
const EF_OTP_PIN: u16 = cfbk_fs::counter::OATH_PIN;

const MAX_OATH_CRED: u16 = cfbk_fs::counter::OATH_SLOTS;
/// Width of the VALIDATE challenge SELECT offers — the one place YKOATH fixes a
/// challenge length. A read path's challenge is [`CHALLENGE_MAX`] wide.
const CHALLENGE_LEN: usize = 8;
/// Widest challenge CALCULATE and CALCULATE ALL accept. A YubiKey 5.7.4 treats
/// it as an opaque byte string, HMACs exactly what it was sent and answers
/// `6A80` from 65 — on both read paths, before the credential lookup and
/// whatever the credential's type (worklog ORACLE-oathfido §E58).
const CHALLENGE_MAX: usize = 64;
const MAX_OTP_COUNTER: u8 = 3;
/// OTP-PIN record format tag. v1 = `[counter, 0x01, pin_derive_verifier(pin)]`
/// roots the verifier in the OTP MKEK (identical to the OpenPGP/PIV PINs), so a
/// flash-dump thief can no longer offline-brute-force it once the device is
/// provisioned. The legacy layout `[counter, double_hash_pin(pin)]` (33 B, no
/// tag) is a serial-only fast hash; it is recognised and upgraded to v1 on the
/// next successful VERIFY / CHANGE. See #35/#42 (pico-keys carryover).
const OTP_PIN_FMT_V1: u8 = 0x01;
/// `EF_OTP_PIN` record lengths: legacy `[counter, double_hash(32)]`, v1
/// `[counter, fmt, verifier(32)]`.
const OTP_PIN_REC_LEGACY: usize = 33;
const OTP_PIN_REC_V1: usize = 34;

// Data-object tags.
const TAG_NAME: u8 = 0x71;
const TAG_NAME_LIST: u8 = 0x72;
const TAG_KEY: u8 = 0x73;
const TAG_CHALLENGE: u8 = 0x74;
const TAG_RESPONSE: u8 = 0x75;
const TAG_NO_RESPONSE: u8 = 0x77;
const TAG_PROPERTY: u8 = 0x78;
const TAG_T_VERSION: u8 = 0x79;
const TAG_IMF: u8 = 0x7A;
const TAG_ALGO: u8 = 0x7B;
const TAG_TOUCH_RESPONSE: u8 = 0x7C;
const TAG_PASSWORD: u8 = 0x80;
const TAG_NEW_PASSWORD: u8 = 0x81;
const TAG_PWS_LOGIN: u8 = 0x83;
const TAG_PWS_PASSWORD: u8 = 0x84;
const TAG_PWS_METADATA: u8 = 0x85;
/// Private to the stored blob: the `only increasing` high-water mark. Never on
/// the wire — PUT refuses every tag outside [`PUT_TAGS`], so a host can neither
/// plant one nor read one back, and neither can it on a YubiKey.
const TAG_LAST_CHAL: u8 = 0xD0;

const ALG_HMAC_SHA1: u8 = 0x01;
const ALG_HMAC_SHA256: u8 = 0x02;
const ALG_HMAC_SHA512: u8 = 0x03;
const ALG_MASK: u8 = 0x0F;

const OATH_TYPE_HOTP: u8 = 0x10;
const OATH_TYPE_TOTP: u8 = 0x20;
const OATH_TYPE_MASK: u8 = 0xF0;

/// What a YubiKey 5.7.4 takes as OATH key material — one rule for a
/// credential's secret and for the access code, `6A80` and nothing stored
/// outside it (worklog ORACLE-oathfido §E59).
const SECRET_MIN: usize = 14;
const SECRET_MAX: usize = 64;
/// A credential's KEY TLV is `[type|alg, digits, secret…]`.
const KEY_TLV_MIN: usize = SECRET_MIN + 2;
const KEY_TLV_MAX: usize = SECRET_MAX + 2;
/// SET CODE's KEY TLV is `[alg, secret…]`.
const CODE_TLV_MIN: usize = SECRET_MIN + 1;
const CODE_TLV_MAX: usize = SECRET_MAX + 1;
/// Or SET CODE would take a code VALIDATE cannot read back — the protected-but-
/// unopenable state this bound exists to close.
const _: () = assert!(CODE_TLV_MAX <= OATH_CODE_MAX);
const NAME_MAX: usize = 64;
const DIGITS_MIN: u8 = 6;
const DIGITS_MAX: u8 = 8;
/// HOTP's initial moving factor, the one width ykman sends and the card takes.
const IMF_LEN: usize = 4;
/// Largest password-safe field (cfb-Key's own extension). Its length has to fit
/// the one byte GET CREDENTIAL writes, or the field would be stored unreadable.
const PWS_MAX: usize = 255;

/// YKOATH PROPERTIES bitmap. A YubiKey reads exactly these two bits and ignores
/// 2..7 (`78 FC` computes, `78 FF` asks for a touch) — so we do too.
const PROP_INCREASING: u8 = 0x01;
const PROP_TOUCH: u8 = 0x02;

/// Width of the stored high-water mark. Frozen, not derived: a stored `D0` is
/// recognised by its length, so a value that followed [`CHALLENGE_MAX`] would
/// make every mark an older build wrote unreadable. Right-zero-padded to it,
/// which makes the comparison the card's own — see [`raise_mark`].
const MARK_LEN: usize = 64;
/// A mark has to hold any challenge a read path can compare against it.
const _: () = assert!(CHALLENGE_MAX <= MARK_LEN);

// Instructions.
const INS_PUT: u8 = 0x01;
const INS_DELETE: u8 = 0x02;
const INS_SET_CODE: u8 = 0x03;
const INS_RESET: u8 = 0x04;
const INS_RENAME: u8 = 0x05;
const INS_LIST: u8 = 0xA1;
const INS_CALCULATE: u8 = 0xA2;
const INS_VALIDATE: u8 = 0xA3;
const INS_CALC_ALL: u8 = 0xA4;
const INS_SEND_REMAINING: u8 = 0xA5;
const INS_VERIFY_CODE: u8 = 0xB1;
const INS_VERIFY_PIN: u8 = 0xB2;
const INS_CHANGE_PIN: u8 = 0xB3;
const INS_SET_PIN: u8 = 0xB4;
const INS_GET_CREDENTIAL: u8 = 0xB5;

/// "Wrong data" in this protocol is reported as `0x6700` (wrong length), which
/// is what clients expect.
const SW_WRONG_DATA: Sw = Sw::WRONG_LENGTH;

/// Max stored credential blob. Bounds the PUT/RENAME rebuild buffers and every
/// slot read; comfortably above anything real clients send (name ≤64, key ≤66,
/// three password-safe fields ≤255 each).
const CRED_MAX: usize = 1024;

/// In-progress LIST / CALCULATE ALL pagination. YKOATH streams a large response
/// via `61xx` + SEND REMAINING (0xA5); this records where to resume the stable
/// sorted present-cred sweep and the context needed to rebuild the next page.
/// Any command other than SEND REMAINING clears it.
#[derive(Clone, Copy)]
enum Chain {
    None,
    List {
        ext: bool,
    },
    CalcAll {
        p2: u8,
        chal: [u8; CHALLENGE_MAX],
        chal_len: u8,
    },
}

/// How a LIST / CALCULATE ALL frame ended: with the last byte, with more to send
/// (the FID and offset to resume at, and the bytes left), or at an entry whose
/// rest it cannot tell — one that changed under the cursor.
enum Stop {
    Done,
    More(u16, usize, usize),
    Lost,
}

pub struct OathApplet<'a> {
    serial_id: [u8; 8],
    serial_hash: [u8; 32],
    /// How to read the OTP MKEK, once provisioned. OATH stores nothing under
    /// kbase today; wired anyway so every applet shares one derivation truth.
    mkek_source: Option<FusedKey>,
    rng: &'a RefCell<dyn Rng>,
    presence: &'a RefCell<dyn UserPresence>,
    /// Access-code session state. `true` when no code is set (everything
    /// allowed); with a code set, a new SELECT resets it, a re-SELECT keeps it,
    /// and VALIDATE/VERIFY PIN flip it back.
    validated: bool,
    /// Whether *this* session presented the OTP PIN. Distinct from `validated`,
    /// which VERIFY PIN also sets (it doubles as VALIDATE for the nitropy flow)
    /// and which SELECT sets unconditionally on a code-less applet — so
    /// `validated` alone cannot tell "the owner proved the PIN" from "no access
    /// code is configured", and the password-safe reads need the first.
    otp_pin_verified: bool,
    /// Challenge the host must answer in VALIDATE; regenerated on SELECT and
    /// SET CODE.
    challenge: [u8; CHALLENGE_LEN],
    /// LIST / CALCULATE ALL pagination cursor: the command context and the
    /// position in the sorted present-cred sweep to resume on SEND REMAINING.
    chain: Chain,
    chain_at: u16,
    /// Bytes already sent of the entry at FID `chain_at`: a page ends where its `Ne`
    /// does, inside an entry if need be, as a YubiKey 5.8.0's do.
    chain_skip: usize,
}

impl<'a> OathApplet<'a> {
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
            validated: true,
            otp_pin_verified: false,
            challenge: [0; CHALLENGE_LEN],
            chain: Chain::None,
            chain_at: 0,
            chain_skip: 0,
        }
    }

    /// `None` past the latch when the fused key did not read ([`Device::fused`]).
    fn device<'k>(&'k self, mkek: &'k FusedRead) -> Option<Device<'k>> {
        Device::fused(&self.serial_hash, &self.serial_id, mkek)
    }

    /// The 8-byte OATH device id — the salt ykman folds into its PBKDF2 access-code
    /// derivation. A one-way hash of `serial_hash` (sha256 of the full chip id), so
    /// it is stable across boots yet opaque like a real YubiKey's: not predictable
    /// from the semi-public device serial, and it does not expose `serial_hash`.
    fn serial_name(&self) -> [u8; 8] {
        let mut input = [0u8; 40];
        input[..8].copy_from_slice(b"\x72\x73\x6b-oath");
        input[8..].copy_from_slice(&self.serial_hash);
        let mut out = [0u8; 8];
        out.copy_from_slice(&cfbk_crypto::sha256(&input)[..8]);
        out
    }

    /// Seal the first `n` bytes of a credential blob into slot `fid`; `false` when
    /// the store refused it.
    fn store_cred<S: Storage>(
        &self,
        dev: &Device,
        fs: &mut Fs<S>,
        fid: u16,
        blob: &[u8],
        n: usize,
    ) -> bool {
        blob.get(..n).is_some_and(|body| {
            seal::seal_put(dev, fs, &mut *self.rng.borrow_mut(), KeyFid::new(fid), body)
        })
    }

    fn cmd_put<S: Storage>(&mut self, apdu: &Apdu, fs: &mut Fs<S>) -> Sw {
        if !self.validated {
            return Sw::SECURITY_STATUS_NOT_SATISFIED;
        }
        let Some(data) = apdu.data.get(..apdu.nc) else {
            return Sw::WRONG_LENGTH;
        };
        // Judged before a byte is written. PUT overwrites by name, so a body
        // accepted here and found unusable later does not occupy a free slot —
        // it replaces a working credential with a dead one under `9000`, and the
        // secret is gone (worklog TRACK-oath §7.7a, measured against the card).
        let Some(f) = parse_put(data) else {
            return Sw::WRONG_DATA;
        };

        // Rebuild in normalised form: NAME, KEY, PROPERTY as a real TLV, the
        // password-safe fields verbatim, and (HOTP) the IMF last as 8 bytes.
        let mut blob = Secret::<[u8; CRED_MAX]>::zeroed();
        let mut n = 0;
        let mut ok = emit_tlv(blob.expose_mut(), &mut n, TAG_NAME, f.name);
        ok &= emit_tlv(blob.expose_mut(), &mut n, TAG_KEY, f.key);
        if let Some(p) = f.prop {
            ok &= emit_tlv(blob.expose_mut(), &mut n, TAG_PROPERTY, &[p]);
        }
        for (t, v) in PutIter::new(data) {
            match t {
                TAG_NAME | TAG_KEY | TAG_IMF | TAG_PROPERTY => {}
                _ => ok &= emit_tlv(blob.expose_mut(), &mut n, t, v),
            }
        }
        if f.hotp {
            // The 4-byte initial moving factor is left-padded into the counter.
            let mut counter = [0u8; 8];
            if let Some(v) = f.imf {
                counter[8 - IMF_LEN..].copy_from_slice(v);
            }
            ok &= emit_tlv(blob.expose_mut(), &mut n, TAG_IMF, &counter);
        }
        if !ok {
            return Sw::FILE_FULL;
        }

        let mut scratch = Secret::<[u8; CRED_MAX]>::zeroed();
        let mkek = read_fused(self.mkek_source);
        let Some(dev) = self.device(&mkek) else {
            return Sw::FUSED_KEY_UNREAD;
        };
        let fid = match find_cred(&dev, fs, f.name, &mut scratch) {
            Ok(Some((fid, _))) => fid,
            Ok(None) => match free_slot(fs) {
                Some(fid) => fid,
                None => return Sw::FILE_FULL,
            },
            Err(sw) => return sw,
        };
        if self.store_cred(&dev, fs, fid, blob.expose(), n) {
            Sw::OK
        } else {
            Sw::MEMORY_FAILURE
        }
    }

    fn cmd_delete<S: Storage>(&mut self, apdu: &Apdu, fs: &mut Fs<S>) -> Sw {
        if !self.validated {
            return Sw::SECURITY_STATUS_NOT_SATISFIED;
        }
        let Some(data) = apdu.data.get(..apdu.nc) else {
            return Sw::WRONG_LENGTH;
        };
        let Some(name) = find_tag(data, TAG_NAME as u16) else {
            return Sw::WRONG_DATA;
        };
        let mut scratch = Secret::<[u8; CRED_MAX]>::zeroed();
        let mkek = read_fused(self.mkek_source);
        let Some(dev) = self.device(&mkek) else {
            return Sw::FUSED_KEY_UNREAD;
        };
        match find_cred(&dev, fs, name, &mut scratch) {
            // Read the answer: this command's whole effect is the removal, and a
            // `9000` over a TOTP secret still in flash is what the host prints as
            // "deleted". PIV's DELETE DATA and CTAP's deleteCredential both do.
            Ok(Some((fid, _))) => match fs.delete(fid) {
                Ok(()) => Sw::OK,
                Err(_) => Sw::MEMORY_FAILURE,
            },
            Ok(None) => Sw::DATA_INVALID,
            Err(sw) => sw,
        }
    }
    /// Refines `CfbKeyAppletSeams!AccessCodeRemovalNeedsTheCode` — SEC-SEAM-006.
    fn cmd_set_code<S: Storage>(&mut self, apdu: &Apdu, fs: &mut Fs<S>) -> Sw {
        if !self.validated {
            return Sw::SECURITY_STATUS_NOT_SATISFIED;
        }
        let Some(data) = apdu.data.get(..apdu.nc) else {
            return Sw::WRONG_LENGTH;
        };
        // `73 00` is the card's ONE spelling of "remove the access code" — the one
        // ykman sends. A body-less APDU is `6A80` there despite YKOATH's "if length
        // 0 is sent", and so is a `73` carrying key material with no proof after it.
        if let Some([key]) = parse_exact(data, [TAG_KEY]) {
            if !key.is_empty() {
                return Sw::WRONG_DATA;
            }
            // Answered, like the sibling removals: `select` derives `validated`
            // from `!code_set`, so a `9000` over a code that stayed hands the owner
            // a card that locks itself again on the next power cycle.
            let dropped = fs.delete_key(EF_OATH_CODE);
            self.validated = true;
            return match dropped {
                Ok(()) => Sw::OK,
                Err(_) => Sw::MEMORY_FAILURE,
            };
        }
        // KEY, CHALLENGE, RESPONSE and nothing else, in the card's order —
        // which is ykman's and the YKOATH document's.
        let Some([key, chal, resp]) = parse_exact(data, [TAG_KEY, TAG_CHALLENGE, TAG_RESPONSE])
        else {
            return Sw::WRONG_DATA;
        };
        // An algorithm byte plus key material a YubiKey would take. Judged
        // before the proof, so a body outside it is a syntax error and not a
        // failed authentication, and before a byte is written, so the standing
        // code survives the refusal.
        if !(CODE_TLV_MIN..=CODE_TLV_MAX).contains(&key.len()) {
            return Sw::WRONG_DATA;
        }
        // Exactly the width of the challenge the card itself hands out, which is
        // what ykman and Yubico Authenticator send; a 5.7.4 answers `6A80` to
        // every other length. Narrower is the half that matters — those 8 bytes
        // are the whole margin the proof has.
        if chal.len() != CHALLENGE_LEN {
            return Sw::WRONG_DATA;
        }
        // The host proves it knows the new code: response = HMAC(key, challenge).
        let mut mac = [0u8; 64];
        let Some(proof) = key
            .split_first()
            .and_then(|(&alg, secret)| oath_hmac(alg, secret, chal, &mut mac))
        else {
            return Sw::WRONG_DATA;
        };
        if !ct_eq(resp, proof) {
            return Sw::DATA_INVALID;
        }
        // From the fields, not `self.device`: the challenge below is written while
        // it lives, and a key that did not read refuses before anything is.
        let mkek = read_fused(self.mkek_source);
        let Some(dev) = Device::fused(&self.serial_hash, &self.serial_id, &mkek) else {
            return Sw::FUSED_KEY_UNREAD;
        };
        // Re-arm the one-shot at-rest lap (cfbk-fs `EF_HARDENED`) ahead of the seal and
        // gating it: the code this supersedes can still be keyed under the pre-OTP
        // arm, the public chip serial's, where a boot could not move it.
        let Ok(rearmed) = cfbk_fs::request_rescrub(fs) else {
            return Sw::MEMORY_FAILURE;
        };
        self.rng.borrow_mut().fill(&mut self.challenge);
        if !seal::seal_put_over(
            &dev,
            fs,
            &mut *self.rng.borrow_mut(),
            EF_OATH_CODE,
            key,
            Some(&rearmed),
        ) {
            return Sw::MEMORY_FAILURE;
        }
        // The OTP PIN stays: dropping it let any host that set a code read the
        // password safe. VERIFY PIN opens only a code-less applet, so it is no
        // second way past this code; the next command presents the code itself.
        self.validated = false;
        Sw::OK
    }

    fn cmd_reset<S: Storage>(&mut self, _apdu: &Apdu, fs: &mut Fs<S>) -> Sw {
        // `DE AD` is checked by `p1p2_ok`, ahead of the dispatch.
        // Prove the wipe rather than assume it. `present_creds` reads the in-RAM
        // present bitmap, which a boot scan truncated by a read fault leaves
        // *undecided* — so a live credential was skipped and the host still got
        // `9000` over a store that kept its TOTP secrets, the access code and the
        // OTP-PIN. PIV, OpenPGP and FIDO reset all enumerate through `for_each_key`,
        // honour its `complete` flag and propagate; this was the outlier (run-33).
        if let Err(sw) = wipe_oath(fs) {
            return sw;
        }
        self.validated = true;
        Sw::OK
    }

    fn cmd_list<S: Storage>(&mut self, apdu: &Apdu, fs: &mut Fs<S>, res: &mut ResBuf) -> Sw {
        if !self.validated {
            return Sw::SECURITY_STATUS_NOT_SATISFIED;
        }
        // Extended list (nitropy): one data byte 0x01 appends a properties byte.
        let ext = apdu.nc == 1 && apdu.data.first() == Some(&0x01);
        self.chain = Chain::List { ext };
        self.chain_at = 0;
        self.chain_skip = 0;
        self.page(fs, res, apdu.frame_cap())
    }

    /// One frame of the pending LIST / CALCULATE ALL: up to `cap` bytes from where the
    /// last stopped, cut at the byte as a YubiKey 5.8.0 cuts them. `61xx` names what is
    /// left (`00` for 256 and up); the frame with the last byte answers `9000`.
    fn page<S: Storage>(&mut self, fs: &mut Fs<S>, res: &mut ResBuf, cap: usize) -> Sw {
        let chain = self.chain;
        let budget = cap.min(res.capacity() - res.len());
        let stop = {
            let mkek = read_fused(self.mkek_source);
            let Some(dev) = self.device(&mkek) else {
                return Sw::FUSED_KEY_UNREAD;
            };
            let mut buf = [0u16; MAX_OATH_CRED as usize];
            let fids = present_creds(fs, &mut buf);
            let mut scratch = Secret::<[u8; CRED_MAX]>::zeroed();
            let mut entry = [0u8; PAGE_ENTRY_MAX];
            // By FID, not by index: the list is rebuilt every frame, and one that lost
            // an entry must not slide the cursor onto another.
            let mut idx = fids.partition_point(|&f| f < self.chain_at);
            let (mut skip, mut sent) = (self.chain_skip, 0);
            let mut stop = Stop::Done;
            while let Some(&fid) = fids.get(idx) {
                let len = match page_entry(&chain, &dev, fs, fid, &mut scratch, &mut entry) {
                    Some(len) if len > skip && (skip == 0 || fid == self.chain_at) => len,
                    // The entry the last frame stopped inside is gone, or no longer
                    // what it sent the head of: its tail cannot be told.
                    _ if skip > 0 => {
                        stop = Stop::Lost;
                        break;
                    }
                    _ => {
                        idx += 1;
                        continue;
                    }
                };
                let need = len - skip;
                let take = need.min(budget - sent);
                let Some(part) = entry.get(skip..skip + take) else {
                    stop = Stop::Lost;
                    break;
                };
                res.extend(part);
                sent += take;
                if take < need {
                    // What is left, counted only as far as SW2 can say it.
                    let mut left = need - take;
                    for &next in fids.iter().skip(idx + 1) {
                        if left > 0xFF {
                            break;
                        }
                        left += page_entry(&chain, &dev, fs, next, &mut scratch, &mut entry)
                            .unwrap_or(0);
                    }
                    stop = Stop::More(fid, skip + take, left);
                    break;
                }
                (idx, skip) = (idx + 1, 0);
            }
            if skip > 0 && idx == fids.len() {
                stop = Stop::Lost;
            }
            stop
        };
        match stop {
            Stop::More(at, skip, left) => {
                (self.chain_at, self.chain_skip) = (at, skip);
                cfbk_sdk::applet::bytes_remaining(left)
            }
            Stop::Done => {
                self.chain = Chain::None;
                Sw::OK
            }
            Stop::Lost => {
                self.chain = Chain::None;
                Sw::MEMORY_FAILURE
            }
        }
    }

    /// Refines `CfbKeyAppletSeams!ExemptRefusalPreservesStatus` — SEC-SEAM-005.
    fn cmd_validate<S: Storage>(&mut self, apdu: &Apdu, fs: &mut Fs<S>, res: &mut ResBuf) -> Sw {
        let Some(data) = apdu.data.get(..apdu.nc) else {
            return Sw::WRONG_LENGTH;
        };
        // RESPONSE then CHALLENGE — the order the YKOATH document lists and
        // ykman sends, and the only one the card takes.
        let Some([resp, chal]) = parse_exact(data, [TAG_RESPONSE, TAG_CHALLENGE]) else {
            return Sw::WRONG_DATA;
        };
        let mut code = Secret::<[u8; OATH_CODE_MAX]>::zeroed();
        let mkek = read_fused(self.mkek_source);
        let Some(dev) = self.device(&mkek) else {
            return Sw::FUSED_KEY_UNREAD;
        };
        // A present-but-unreadable code (over-long or corrupt) must keep the applet
        // LOCKED — a fail-open here unlocked it without the access code. A truly
        // absent code leaves the applet as select() set it (unlocked, no code).
        //
        // SELECT starts an unreadable code locked; a visible damaged record also
        // revokes a prior validation here, including a zero-length record.
        let Some(n) = seal::seal_read(&dev, fs, EF_OATH_CODE, &mut code) else {
            if fs.exists(EF_OATH_CODE.get()) {
                self.validated = false;
            }
            return Sw::DATA_INVALID;
        };
        let Some((&alg, secret)) = code.expose().get(..n).and_then(|c| c.split_first()) else {
            self.validated = false;
            return Sw::DATA_INVALID;
        };
        if secret.is_empty() && alg_supported(alg) {
            self.validated = false;
            return Sw::DATA_INVALID;
        }
        let mut mac = Secret::<[u8; 64]>::zeroed();
        let Some(proof) = oath_hmac(alg, secret, &self.challenge, mac.expose_mut()) else {
            return Sw::WRONG_DATA;
        };
        // A proof that does not match is `6A80` on a 5.7.4, which keeps `6984`
        // for "no code is installed" — the two branches above. One word for both
        // states left a host unable to tell a wrong password from no password.
        if !ct_eq(resp, proof) {
            return Sw::WRONG_DATA;
        }
        // Mutual authentication: answer the host's challenge with the same key.
        let Some(answer) = oath_hmac(alg, secret, chal, mac.expose_mut()) else {
            return Sw::WRONG_DATA;
        };
        let Ok(len) = u8::try_from(answer.len()) else {
            return Sw::EXEC_ERROR;
        };
        self.validated = true;
        res.push(TAG_RESPONSE);
        res.push(len);
        res.extend(answer);
        Sw::OK
    }

    /// Refines `CfbKeyAppletPolicies!OathCredentialNeedsItsGates` — SEC-POL-004.
    fn cmd_calculate<S: Storage>(&mut self, apdu: &Apdu, fs: &mut Fs<S>, res: &mut ResBuf) -> Sw {
        if !self.validated {
            return Sw::SECURITY_STATUS_NOT_SATISFIED;
        }
        let Some(data) = apdu.data.get(..apdu.nc) else {
            return Sw::WRONG_LENGTH;
        };
        // NAME then CHALLENGE and nothing else, the way the card reads it and
        // the way ykman writes it.
        let Some([name, chal]) = parse_exact(data, [TAG_NAME, TAG_CHALLENGE]) else {
            return Sw::WRONG_DATA;
        };
        let Some(chal) = challenge_of(chal) else {
            return Sw::WRONG_DATA;
        };
        let mut scratch = Secret::<[u8; CRED_MAX]>::zeroed();
        let mkek = read_fused(self.mkek_source);
        let Some(dev) = self.device(&mkek) else {
            return Sw::FUSED_KEY_UNREAD;
        };
        let (fid, mut n) = match find_cred(&dev, fs, name, &mut scratch) {
            Ok(Some(found)) => found,
            Ok(None) => return Sw::DATA_INVALID,
            Err(sw) => return sw,
        };
        let Some(blob) = scratch.expose().get(..n) else {
            return Sw::DATA_INVALID;
        };
        // The key is kept as a range, not a slice: the mark below rewrites the blob
        // in place, and a borrow held across that would need a second CRED_MAX buffer.
        let Some(key_at) = find_tag_range(blob, TAG_KEY) else {
            return Sw::WRONG_DATA;
        };
        let Some(&[ty_alg, _]) = blob.get(key_at.clone()).and_then(|k| k.first_chunk::<2>()) else {
            return Sw::WRONG_DATA;
        };
        let prop = cred_property(blob);
        // Touch-flagged credentials compute only after a confirmed press —
        // gated here, before the HOTP counter burns.
        if prop & PROP_TOUCH != 0
            && self
                .presence
                .borrow_mut()
                .request(Confirm::titled("Show OATH code?"))
                != Presence::Confirmed
        {
            return Sw::SECURITY_STATUS_NOT_SATISFIED;
        }
        let hotp = ty_alg & OATH_TYPE_MASK == OATH_TYPE_HOTP;
        // HOTP ignores the host challenge: the stored 8-byte counter is the
        // moving factor.
        let imf = if hotp {
            match find_tag_range(blob, TAG_IMF) {
                Some(r) if r.len() >= 8 => Some(r.start),
                _ => return Sw::WRONG_DATA,
            }
        } else {
            None
        };
        // `only increasing`: the challenge must beat this credential's mark, and
        // the raised mark is persisted BEFORE a code exists. The CCID layer puts
        // `res` on the wire whatever the status word is, so a code pushed ahead
        // of a failed write would be a replayable one the store never recorded.
        // TOTP only — HOTP ignores the challenge, and the card leaves it inert.
        if !hotp && prop & PROP_INCREASING != 0 {
            if !raise_mark(scratch.expose_mut(), &mut n, chal) {
                return Sw::WRONG_DATA;
            }
            if !self.store_cred(&dev, fs, fid, scratch.expose(), n) {
                return Sw::MEMORY_FAILURE;
            }
        }
        // HOTP's counter is the same kind of mark: its advance lands before the code.
        let mut counter = [0u8; 8];
        if let Some(at) = imf {
            let Some(stored) = scratch
                .expose_mut()
                .get_mut(at..)
                .and_then(|v| v.first_chunk_mut::<8>())
            else {
                return Sw::WRONG_DATA;
            };
            counter = *stored;
            *stored = u64::from_be_bytes(counter).wrapping_add(1).to_be_bytes();
            let published = counter::publish(
                &dev,
                fs,
                &mut *self.rng.borrow_mut(),
                KeyFid::new(fid),
                stored,
            );
            if !match published {
                Ok(true) => true,
                Ok(false) => self.store_cred(&dev, fs, fid, scratch.expose(), n),
                Err(_) => false,
            } {
                return Sw::MEMORY_FAILURE;
            }
        }
        res.push(TAG_RESPONSE + apdu.p2);
        let chal_eff = match imf {
            Some(_) => &counter[..],
            None => chal,
        };
        let computed = scratch
            .expose()
            .get(key_at)
            .and_then(|key| calculate(apdu.p2 == 0x01, key, chal_eff, res));
        if computed.is_none() {
            return Sw::EXEC_ERROR;
        }
        Sw::OK
    }

    fn cmd_calculate_all<S: Storage>(
        &mut self,
        apdu: &Apdu,
        fs: &mut Fs<S>,
        res: &mut ResBuf,
    ) -> Sw {
        if !self.validated {
            return Sw::SECURITY_STATUS_NOT_SATISFIED;
        }
        let Some(data) = apdu.data.get(..apdu.nc) else {
            return Sw::WRONG_LENGTH;
        };
        let Some(chal) = calc_all_challenge(data) else {
            return Sw::WRONG_DATA;
        };
        // Stash the challenge whole so SEND REMAINING pages recompute the same
        // codes — every byte of it, or a later page would answer a different
        // code from the first under one 9000.
        let mut chal_buf = [0u8; CHALLENGE_MAX];
        let (Some(head), Ok(chal_len)) = (chal_buf.get_mut(..chal.len()), u8::try_from(chal.len()))
        else {
            return Sw::WRONG_DATA;
        };
        head.copy_from_slice(chal);
        // `only increasing` is settled for the whole store before a byte of the
        // response is built. The card fails the ENTIRE command at the first
        // credential the challenge does not beat — empty body, plain credentials
        // collateral — while the marks before it have already advanced. Our pages
        // go out as they are built, so a refusal found on page 2 could not be
        // taken back: the pass has to finish first.
        if let Err(sw) = self.advance_marks(fs, chal) {
            return sw;
        }
        self.chain = Chain::CalcAll {
            p2: apdu.p2,
            chal: chal_buf,
            chal_len,
        };
        self.chain_at = 0;
        self.chain_skip = 0;
        self.page(fs, res, apdu.frame_cap())
    }

    /// Raise every only-increasing credential's mark to `chal`, in store order,
    /// stopping at the first one the challenge does not beat. The marks
    /// committed before that offender stay raised — the card is not atomic here
    /// either, measured twice plus a reversed-order control (worklog §6.4).
    ///
    /// Credentials CALCULATE ALL does not compute are skipped: HOTP, which
    /// ignores the challenge, and touch-gated ones, which the bulk read only
    /// advertises. The mark records the highest challenge at which a code was
    /// actually produced, so advancing a touch credential's here would make the
    /// individual CALCULATE the host sends next — at that same challenge —
    /// refuse the press it just asked for.
    fn advance_marks<S: Storage>(&self, fs: &mut Fs<S>, chal: &[u8]) -> Result<(), Sw> {
        let mkek = read_fused(self.mkek_source);
        let dev = self.device(&mkek).ok_or(Sw::FUSED_KEY_UNREAD)?;
        let mut buf = [0u16; MAX_OATH_CRED as usize];
        let fids = present_creds(fs, &mut buf);
        let mut scratch = Secret::<[u8; CRED_MAX]>::zeroed();
        for &fid in fids {
            let Some(mut n) = seal::try_seal_read(&dev, fs, KeyFid::new(fid), &mut scratch)
                .map_err(|_| Sw::MEMORY_FAILURE)?
            else {
                continue;
            };
            let Some(blob) = scratch.expose().get(..n) else {
                continue;
            };
            let prop = cred_property(blob);
            if prop & PROP_INCREASING == 0 || prop & PROP_TOUCH != 0 {
                continue;
            }
            let key = find_tag_range(blob, TAG_KEY).and_then(|k| blob.get(k));
            match key.and_then(|k| k.first_chunk::<2>()) {
                Some(&[ty_alg, _]) if ty_alg & OATH_TYPE_MASK != OATH_TYPE_HOTP => {}
                _ => continue,
            }
            // A blob an older build wrote can have no room for a mark, or carry
            // a `D0` of another width — it kept unrecognised tags verbatim. One
            // such record must not fail the bulk read for the whole store, so
            // skip it here; `page_entry` gives it no code either, and its own
            // CALCULATE still refuses.
            if !mark_has_room(blob) {
                continue;
            }
            if !raise_mark(scratch.expose_mut(), &mut n, chal) {
                return Err(Sw::WRONG_DATA);
            }
            if !self.store_cred(&dev, fs, fid, scratch.expose(), n) {
                return Err(Sw::MEMORY_FAILURE);
            }
        }
        Ok(())
    }

    fn cmd_verify_code<S: Storage>(&mut self, apdu: &Apdu, fs: &mut Fs<S>) -> Sw {
        // Same access-code gate as every other stored-data command: a locked applet
        // must not answer VERIFY CODE, which would be a replayable oracle on the
        // primary credential's current OTP across the access-code boundary.
        if !self.validated {
            return Sw::SECURITY_STATUS_NOT_SATISFIED;
        }
        if let Err(sw) = self.otp_pin_gate(fs) {
            return sw;
        }
        let Some(data) = apdu.data.get(..apdu.nc) else {
            return Sw::WRONG_LENGTH;
        };
        if find_tag(data, TAG_NAME as u16).is_none() {
            return Sw::WRONG_DATA;
        }
        // The named credential is ignored — slot 0 is always the one verified.
        let mut scratch = Secret::<[u8; CRED_MAX]>::zeroed();
        let mkek = read_fused(self.mkek_source);
        let Some(dev) = self.device(&mkek) else {
            return Sw::FUSED_KEY_UNREAD;
        };
        let Some(n) = seal::seal_read(&dev, fs, KeyFid::new(EF_OATH_CRED), &mut scratch) else {
            return Sw::DATA_INVALID;
        };
        let Some(blob) = scratch.expose().get(..n) else {
            return Sw::DATA_INVALID;
        };
        let Some((&[ty_alg, digits], secret)) =
            find_tag(blob, TAG_KEY as u16).and_then(|k| k.split_first_chunk::<2>())
        else {
            return Sw::WRONG_DATA;
        };
        if ty_alg & OATH_TYPE_MASK != OATH_TYPE_HOTP {
            return Sw::DATA_INVALID;
        }
        // A touch-flagged credential is exercised only after a confirmed press —
        // else VERIFY CODE is a presence-free guessing oracle on its current OTP,
        // the same reason cmd_calculate gates here.
        if cred_property(blob) & PROP_TOUCH != 0
            && self
                .presence
                .borrow_mut()
                .request(Confirm::titled("Verify OATH code?"))
                != Presence::Confirmed
        {
            return Sw::SECURITY_STATUS_NOT_SATISFIED;
        }
        let Some(imf) = find_tag(blob, TAG_IMF as u16).and_then(|v| v.first_chunk::<8>()) else {
            return Sw::WRONG_DATA;
        };
        let code_int = match find_tag(data, TAG_RESPONSE as u16).map(|v| v.first_chunk::<4>()) {
            Some(Some(&v)) => u32::from_be_bytes(v),
            Some(None) => return Sw::WRONG_DATA,
            None => 0,
        };
        let mut mac = Secret::<[u8; 64]>::zeroed();
        let Some(trunc) =
            oath_hmac(ty_alg, secret, imf, mac.expose_mut()).and_then(dynamic_truncation)
        else {
            return Sw::EXEC_ERROR;
        };
        let Some(modulus) = code_modulus(digits) else {
            return Sw::DATA_INVALID;
        };
        if trunc % modulus != code_int {
            return SW_WRONG_DATA;
        }
        Sw::OK
    }

    fn cmd_rename<S: Storage>(&mut self, apdu: &Apdu, fs: &mut Fs<S>) -> Sw {
        if !self.validated {
            return Sw::SECURITY_STATUS_NOT_SATISFIED;
        }
        let Some(data) = apdu.data.get(..apdu.nc) else {
            return Sw::WRONG_LENGTH;
        };
        if data.first() != Some(&TAG_NAME) {
            return SW_WRONG_DATA;
        }
        // Two TAG_NAME TLVs back to back: current name, then the new one.
        let mut names = PutIter::new(data).filter(|(t, _)| *t == TAG_NAME);
        let (Some((_, name)), Some((_, new_name))) = (names.next(), names.next()) else {
            return SW_WRONG_DATA;
        };
        // The same 1..=64 bound PUT enforces — otherwise every stored name is
        // one RENAME away from a length no host can address.
        if new_name.is_empty() || new_name.len() > NAME_MAX {
            return Sw::WRONG_DATA;
        }
        let mut scratch = Secret::<[u8; CRED_MAX]>::zeroed();
        let mkek = read_fused(self.mkek_source);
        let Some(dev) = self.device(&mkek) else {
            return Sw::FUSED_KEY_UNREAD;
        };
        // One credential per name: PUT holds it by overwriting, RENAME by refusing
        // a taken target (self-rename included, as on a YubiKey 5.7.4). Judged
        // before the source, which stays invisible only while both answer this.
        match find_cred(&dev, fs, new_name, &mut scratch) {
            Ok(None) => {}
            Ok(Some(_)) => return Sw::DATA_INVALID,
            Err(sw) => return sw,
        }
        let (fid, n) = match find_cred(&dev, fs, name, &mut scratch) {
            Ok(Some(found)) => found,
            Ok(None) => return Sw::DATA_INVALID,
            Err(sw) => return sw,
        };
        let Some(stored) = scratch.expose().get(..n) else {
            return Sw::DATA_INVALID;
        };
        // Rebuild the blob with the name TLV replaced in place.
        let mut blob = Secret::<[u8; CRED_MAX]>::zeroed();
        let mut bn = 0;
        let mut replaced = false;
        let mut ok = true;
        for (t, v) in cfbk_sdk::tlv::Tlv::new(stored) {
            if t == TAG_NAME as u16 && !replaced {
                ok &= emit_tlv(blob.expose_mut(), &mut bn, TAG_NAME, new_name);
                replaced = true;
            } else {
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "PUT stores one-byte tags; one an older build kept verbatim that the \
                              walker reads as two has always been rewritten by its low byte here"
                )]
                let tag = t as u8;
                ok &= emit_tlv(blob.expose_mut(), &mut bn, tag, v);
            }
        }
        if !ok {
            return Sw::FILE_FULL;
        }
        if self.store_cred(&dev, fs, fid, blob.expose(), bn) {
            Sw::OK
        } else {
            Sw::MEMORY_FAILURE
        }
    }

    fn cmd_get_credential<S: Storage>(
        &mut self,
        apdu: &Apdu,
        fs: &mut Fs<S>,
        res: &mut ResBuf,
    ) -> Sw {
        // Gated on validation: this returns stored password-safe secrets.
        if !self.validated {
            return Sw::SECURITY_STATUS_NOT_SATISFIED;
        }
        if let Err(sw) = self.otp_pin_gate(fs) {
            return sw;
        }
        let Some(data) = apdu.data.get(..apdu.nc) else {
            return Sw::WRONG_LENGTH;
        };
        if data.len() < 3 {
            return Sw::WRONG_DATA;
        }
        if data.first() != Some(&TAG_NAME) {
            return SW_WRONG_DATA;
        }
        let Some(name) = find_tag(data, TAG_NAME as u16) else {
            return SW_WRONG_DATA;
        };
        let mut scratch = Secret::<[u8; CRED_MAX]>::zeroed();
        let mkek = read_fused(self.mkek_source);
        let Some(dev) = self.device(&mkek) else {
            return Sw::FUSED_KEY_UNREAD;
        };
        let n = match find_cred(&dev, fs, name, &mut scratch) {
            Ok(Some((_, n))) => n,
            Ok(None) => return Sw::DATA_INVALID,
            Err(sw) => return sw,
        };
        let Some(blob) = scratch.expose().get(..n) else {
            return Sw::DATA_INVALID;
        };
        for tag in [
            TAG_NAME,
            TAG_PWS_LOGIN,
            TAG_PWS_PASSWORD,
            TAG_PWS_METADATA,
            TAG_PROPERTY,
        ] {
            if let Some(v) = find_tag(blob, tag as u16)
                && let Ok(len) = u8::try_from(v.len())
                && res.len() + 2 + v.len() <= res.capacity()
            {
                res.push(tag);
                res.push(len);
                res.extend(v);
            }
        }
        Sw::OK
    }

    /// Constant-time check of a presented OTP-PIN `pw` against a stored record.
    /// Handles both the v1 OTP-rooted verifier and the legacy serial-only double
    /// hash (which [`Self::cmd_verify_otp_pin`] / [`Self::cmd_change_otp_pin`]
    /// upgrade to v1 on success).
    fn otp_pin_matches(dev: &Device, rec: &[u8], pw: &[u8]) -> bool {
        match (rec.len(), rec) {
            (OTP_PIN_REC_V1, [_, OTP_PIN_FMT_V1, stored @ ..]) => {
                ct_eq(dev.pin_derive_verifier(pw).expose(), stored)
                    // kbase-migration fallback: a v1 verifier stored before the
                    // OTP key was provisioned. On a match the caller re-stores it
                    // under the OTP arm (verify/change rewrite v1 on success), so
                    // the PIN survives an OTP burn — mirrors the PIV/OpenPGP/FIDO
                    // PIN checks. Without this the legacy double_hash_pin was
                    // serial-only and burn-immune; v1 must not regress that.
                    || (dev.otp_key.is_some()
                        && ct_eq(dev.without_otp().pin_derive_verifier(pw).expose(), stored))
            }
            (OTP_PIN_REC_LEGACY, [_, stored @ ..]) => {
                ct_eq(dev.double_hash_pin(pw).expose(), stored)
            }
            _ => false,
        }
    }

    /// A fresh v1 record: `[MAX_OTP_COUNTER, 0x01, pin_derive_verifier(pw)]`.
    fn otp_pin_record_v1(dev: &Device, pw: &[u8]) -> [u8; OTP_PIN_REC_V1] {
        let mut rec = [0u8; OTP_PIN_REC_V1];
        rec[0] = MAX_OTP_COUNTER;
        rec[1] = OTP_PIN_FMT_V1;
        rec[2..].copy_from_slice(dev.pin_derive_verifier(pw).expose());
        rec
    }

    /// The gate the two password-safe reads (`0xB1` VERIFY CODE, `0xB5` GET
    /// CREDENTIAL) share: **once an OTP PIN exists it is required**, whether or
    /// not an access code is also set.
    ///
    /// `validated` alone was the gate, and on a code-less applet — the shipping
    /// default — `select()` sets it unconditionally, so a PIN the owner set
    /// guarded nothing: a fresh connection that presented no credential at all
    /// got the stored password back. `cmd_set_otp_pin` below already reasons
    /// about exactly this hole and defends itself with a touch; the two commands
    /// that actually return secrets never got the treatment.
    ///
    /// A store with neither a code nor a PIN stays open, as YKOATH intends for a
    /// code-less applet — this only makes the credential the owner *did* create
    /// mean something.
    /// A probe the medium could not answer is refused, not read as "no PIN set":
    /// `Fs::has_data` collapses the two, and the absent arm here hands the stored
    /// credentials to an unauthenticated host.
    fn otp_pin_gate<S: Storage>(&self, fs: &mut Fs<S>) -> Result<(), Sw> {
        let set = fs.try_exists(EF_OTP_PIN).map_err(|_| Sw::MEMORY_FAILURE)?;
        if set && !self.otp_pin_verified {
            return Err(Sw::SECURITY_STATUS_NOT_SATISFIED);
        }
        Ok(())
    }

    fn cmd_set_otp_pin<S: Storage>(&mut self, apdu: &Apdu, fs: &mut Fs<S>) -> Sw {
        // Setting the OTP-PIN mints an unlock secret; a locked (access-code)
        // applet must be validated first, else an unauthenticated host could
        // create the very PIN that unlocks the store.
        if !self.validated {
            return Sw::SECURITY_STATUS_NOT_SATISFIED;
        }
        // On a code-less applet select() leaves validated=true unconditionally, so
        // it proves nothing and this command is otherwise unauthenticated: a host
        // could plant a PIN on a factory-state key and unlock the store later,
        // through the access code the owner sets afterwards. Require the operator.
        if !fs.exists(EF_OATH_CODE.get())
            && self
                .presence
                .borrow_mut()
                .request(Confirm::titled("Set OATH PIN?"))
                != Presence::Confirmed
        {
            return Sw::SECURITY_STATUS_NOT_SATISFIED;
        }
        // Read after the touch, so the key is not held across the wait.
        let mkek = read_fused(self.mkek_source);
        let Some(dev) = self.device(&mkek) else {
            return Sw::FUSED_KEY_UNREAD;
        };
        // A faulted probe must not read as "no PIN yet": that arm overwrites the
        // owner's OTP-PIN with the caller's.
        match fs.try_exists(EF_OTP_PIN) {
            Ok(true) => return Sw::CONDITIONS_NOT_SATISFIED,
            Err(_) => return Sw::MEMORY_FAILURE,
            Ok(false) => {}
        }
        let Some(data) = apdu.data.get(..apdu.nc) else {
            return Sw::WRONG_LENGTH;
        };
        let Some(pw) = find_tag(data, TAG_PASSWORD as u16) else {
            return Sw::WRONG_DATA;
        };
        match fs.put(EF_OTP_PIN, &Self::otp_pin_record_v1(&dev, pw)) {
            Ok(()) => Sw::OK,
            Err(_) => Sw::MEMORY_FAILURE,
        }
    }

    /// Persist one retry decrement and confirm it stuck before an OTP-PIN compare,
    /// so a glitched or failed flash program can't widen the limiter (mirrors the
    /// FIDO clientPIN spend_and_verify_pin_hash read-back). `false` = fail closed, no compare.
    fn spend_otp_retry<S: Storage>(fs: &mut Fs<S>, rec: &mut [u8]) -> bool {
        let Some(counter) = rec.first_mut() else {
            return false;
        };
        *counter = counter.saturating_sub(1);
        if fs.put(EF_OTP_PIN, rec).is_err() {
            return false;
        }
        let mut back = [0u8; OTP_PIN_REC_V1];
        matches!(
            fs.read(EF_OTP_PIN, &mut back),
            Some(n) if n == rec.len() && rec.first() == Some(&back[0])
        )
    }

    /// The single OTP-PIN attempt chokepoint shared by VERIFY and CHANGE. Refuses
    /// once the retry counter is exhausted (`rec[0] == 0`) so neither path can turn
    /// the saturating floor into an unlimited guessing oracle (run-3 #2 / run-6);
    /// legitimate recovery after lock-out is RESET, not more guesses. Spends the
    /// retry (persist + read-back) before the constant-time compare so a glitched
    /// or failed flash program can't widen the limiter. Ok(()) only on a real match;
    /// the caller resets the counter on success. This is the sole caller of
    /// `spend_otp_retry`, so a future command cannot reintroduce the gap by forgetting the gate.
    fn spend_and_match_otp_pin<S: Storage>(
        dev: &Device,
        fs: &mut Fs<S>,
        rec: &mut [u8],
        pw: &[u8],
    ) -> Result<(), Sw> {
        if matches!(rec.first(), None | Some(0)) {
            return Err(Sw::SECURITY_STATUS_NOT_SATISFIED);
        }
        if !Self::spend_otp_retry(fs, rec) {
            return Err(Sw::SECURITY_STATUS_NOT_SATISFIED);
        }
        if !Self::otp_pin_matches(dev, rec, pw) {
            return Err(Sw::SECURITY_STATUS_NOT_SATISFIED);
        }
        Ok(())
    }

    fn cmd_change_otp_pin<S: Storage>(&mut self, apdu: &Apdu, fs: &mut Fs<S>) -> Sw {
        let mut buf = [0u8; OTP_PIN_REC_V1];
        let Some(rec) = read_otp_pin(fs, &mut buf) else {
            return Sw::CONDITIONS_NOT_SATISFIED;
        };
        let Some(data) = apdu.data.get(..apdu.nc) else {
            return Sw::WRONG_LENGTH;
        };
        let Some(pw) = find_tag(data, TAG_PASSWORD as u16) else {
            return Sw::WRONG_DATA;
        };
        let Some(new_pw) = find_tag(data, TAG_NEW_PASSWORD as u16) else {
            return Sw::WRONG_DATA;
        };
        // Built from the fields, not `self.device`: the flags below are written
        // while it lives. A key that did not read is no attempt, like bad TLV.
        let mkek = read_fused(self.mkek_source);
        let Some(dev) = Device::fused(&self.serial_hash, &self.serial_id, &mkek) else {
            return Sw::FUSED_KEY_UNREAD;
        };
        // A failed authentication drops the standing one — the rule E38 shipped
        // for OpenPGP and PIV, and the one this command's own sibling
        // (`cmd_verify_otp_pin`) already holds. Both flags, because `validated`
        // is reachable *through* the OTP PIN: VERIFY sets it too, doubling as
        // VALIDATE for the nitropy flow, so one bool carries both provenances and
        // leaving it standing would leave a status the caller could have got by
        // proving the very PIN it just failed. Placed like the sibling's — after
        // the record and TLV checks, so a malformed request is not an attempt.
        self.validated = false;
        self.otp_pin_verified = false;
        // Same anti-bruteforce gate as VERIFY: refuse at the counter floor. After a
        // lock-out even a correct old-PIN cannot CHANGE (that floor "recovery" was
        // the run-6 unlimited-guessing oracle); recover with RESET instead.
        if let Err(sw) = Self::spend_and_match_otp_pin(&dev, fs, rec, pw) {
            return sw;
        }
        // Re-arm the one-shot at-rest lap (cfbk-fs `EF_HARDENED`; audit run-35): the
        // record the write below supersedes may be keyed under the pre-OTP arm the
        // public chip serial derives. Before the write and gating it, like VERIFY —
        // a marker this command cannot clear is one the next boot obeys.
        let Ok(rearmed) = cfbk_fs::request_rescrub(fs) else {
            return Sw::MEMORY_FAILURE;
        };
        match fs.put_over(
            EF_OTP_PIN,
            &Self::otp_pin_record_v1(&dev, new_pw),
            Some(&rearmed),
        ) {
            Ok(()) => Sw::OK,
            Err(_) => Sw::MEMORY_FAILURE,
        }
    }

    fn cmd_verify_otp_pin<S: Storage>(&mut self, apdu: &Apdu, fs: &mut Fs<S>) -> Sw {
        let mut buf = [0u8; OTP_PIN_REC_V1];
        let Some(rec) = read_otp_pin(fs, &mut buf) else {
            return Sw::CONDITIONS_NOT_SATISFIED;
        };
        let Some(data) = apdu.data.get(..apdu.nc) else {
            return Sw::WRONG_LENGTH;
        };
        let Some(pw) = find_tag(data, TAG_PASSWORD as u16) else {
            return Sw::WRONG_DATA;
        };
        // From the fields, as in CHANGE: a key that did not read is no attempt.
        let mkek = read_fused(self.mkek_source);
        let Some(dev) = Device::fused(&self.serial_hash, &self.serial_id, &mkek) else {
            return Sw::FUSED_KEY_UNREAD;
        };
        // Any attempt clears a prior unlock; only a correct PIN restores one below. A
        // probe the flash failed reads as a code set, whose lock the PIN cannot open.
        let code_set = fs.try_exists(EF_OATH_CODE.get()).unwrap_or(true);
        let unlocked = self.validated;
        self.validated = false;
        self.otp_pin_verified = false;
        // Shared anti-bruteforce chokepoint: refuse at the counter floor, spend the
        // retry (persist + read-back), then constant-time compare.
        if let Err(sw) = Self::spend_and_match_otp_pin(&dev, fs, rec, pw) {
            return sw;
        }
        // The record the upgrade below supersedes may be keyed under the pre-OTP
        // arm, which the public chip serial derives. Re-arm the one-shot at-rest lap
        // (cfbk-fs `EF_HARDENED` invariant; audit run-35) BEFORE that write, so a
        // reset between the two appends costs the re-key and never the re-arm.
        //
        // A medium that cannot show the re-arm landed fails the verify: the write
        // below resets the counter, so skipping it would leave a mixed outcome
        // behind a standing success. Matches `cmd_change_otp_pin`'s strict arm.
        let Ok(rearmed) = cfbk_fs::request_rescrub(fs) else {
            return Sw::MEMORY_FAILURE;
        };
        // Success: reset the counter and lazily upgrade a legacy verifier (OTP PIN = VALIDATE).
        let _ = fs.put_over(
            EF_OTP_PIN,
            &Self::otp_pin_record_v1(&dev, pw),
            Some(&rearmed),
        );
        // A code-less applet opens on its PIN (the nitropy flow); a coded one keeps
        // only the unlock its code gave, and the PIN opens the password safe alone.
        self.validated = !code_set || unlocked;
        self.otp_pin_verified = true;
        Sw::OK
    }
}

/// The stored OTP-PIN record in `buf`, legacy or v1; `None` when there is none, or
/// one of neither length.
fn read_otp_pin<'b, S: Storage>(
    fs: &mut Fs<S>,
    buf: &'b mut [u8; OTP_PIN_REC_V1],
) -> Option<&'b mut [u8]> {
    let n = fs.read(EF_OTP_PIN, buf)?;
    if !(OTP_PIN_REC_LEGACY..=OTP_PIN_REC_V1).contains(&n) {
        return None;
    }
    buf.get_mut(..n)
}

impl<S: Storage> Applet<Fs<S>> for OathApplet<'_> {
    fn aid(&self) -> &'static [u8] {
        OATH_AID
    }

    /// Drop the VALIDATE result on deselect / card reset, so a later session must
    /// present the access code again rather than inheriting an unlocked store.
    /// `select` recomputes `validated` from whether a code is set.
    fn deselect(&mut self, _fs: &mut Fs<S>) {
        // Every field is named, as the secure reboot relies on this to end a session.
        // The challenge is public and SELECT redraws it; the cursor dies with `chain`.
        let Self {
            serial_id: _,
            serial_hash: _,
            mkek_source: _,
            rng: _,
            presence: _,
            validated,
            otp_pin_verified,
            challenge: _,
            chain,
            chain_at: _,
            chain_skip: _,
        } = self;
        *validated = false;
        *otp_pin_verified = false;
        *chain = Chain::None;
    }

    /// SELECT response: version + device id, plus a fresh challenge (and its
    /// algorithm) when an access code is set.
    fn select(&mut self, reselect: bool, fs: &mut Fs<S>, res: &mut ResBuf) -> Sw {
        let (maj, min, patch) = VERSION;
        res.push(TAG_T_VERSION);
        res.push(3);
        res.push(maj);
        res.push(min);
        res.push(patch);
        res.push(TAG_NAME);
        res.push(8);
        res.extend(&self.serial_name());
        // A probe the medium could not serve reads as CODE SET. `validated` below is
        // the access-code gate on every protected command, SELECT is unauthenticated
        // and host-driven, and the collapsed `false` opened the whole store for the
        // session — so the failed probe must lock it, not unlock it.
        let code_set = fs.try_exists(EF_OATH_CODE.get()).unwrap_or(true);
        if code_set {
            self.rng.borrow_mut().fill(&mut self.challenge);
            res.push(TAG_CHALLENGE);
            res.push(u8::try_from(CHALLENGE_LEN).unwrap_or(u8::MAX));
            res.extend(&self.challenge);
            res.push(TAG_ALGO);
            res.push(1);
            res.push(ALG_HMAC_SHA1);
        }
        // A new SELECT abandons any pending LIST / CALCULATE ALL page.
        self.chain = Chain::None;
        // A code-less applet is open on every SELECT. With a code, a re-SELECT keeps a
        // VALIDATE, as a YubiKey 5.8.0 and PIV and OpenPGP do; a new SELECT locks. The
        // OTP PIN (Nitrokey's, no oracle) is never inherited across any SELECT.
        self.validated = !code_set || (reselect && self.validated);
        self.otp_pin_verified = false;
        Sw::OK
    }

    fn process(&mut self, apdu: &Apdu, fs: &mut Fs<S>, res: &mut ResBuf) -> Sw {
        if !apdu.is_basic_class() {
            return Sw::CLA_NOT_SUPPORTED;
        }
        // A fresh command abandons any half-read LIST / CALCULATE ALL page; only
        // SEND REMAINING continues one.
        if apdu.ins != INS_SEND_REMAINING {
            self.chain = Chain::None;
        }
        // Judged for every command, ahead of its body and its access-code gate,
        // the way a 5.7.4 judges it. An instruction this applet does not
        // implement passes through to `6D00`: ISO 7816-4 §5.3.4 puts INS before
        // P1-P2.
        if !p1p2_ok(apdu.ins, apdu.p1, apdu.p2) {
            return Sw::WRONG_P1P2;
        }
        match apdu.ins {
            INS_PUT => self.cmd_put(apdu, fs),
            INS_DELETE => self.cmd_delete(apdu, fs),
            INS_SET_CODE => self.cmd_set_code(apdu, fs),
            INS_RESET => self.cmd_reset(apdu, fs),
            INS_RENAME => self.cmd_rename(apdu, fs),
            INS_LIST => self.cmd_list(apdu, fs, res),
            INS_CALCULATE => self.cmd_calculate(apdu, fs, res),
            INS_VALIDATE => self.cmd_validate(apdu, fs, res),
            INS_CALC_ALL => self.cmd_calculate_all(apdu, fs, res),
            // YKOATH response chaining: continue the LIST / CALCULATE ALL page whose
            // last frame returned 61xx. None owed is 6D00, as on a YubiKey 5.8.0.
            INS_SEND_REMAINING => match self.chain {
                Chain::List { .. } | Chain::CalcAll { .. } => self.page(fs, res, apdu.frame_cap()),
                Chain::None => Sw::INS_NOT_SUPPORTED,
            },
            INS_VERIFY_CODE => self.cmd_verify_code(apdu, fs),
            INS_VERIFY_PIN => self.cmd_verify_otp_pin(apdu, fs),
            INS_CHANGE_PIN => self.cmd_change_otp_pin(apdu, fs),
            INS_SET_PIN => self.cmd_set_otp_pin(apdu, fs),
            INS_GET_CREDENTIAL => self.cmd_get_credential(apdu, fs, res),
            _ => Sw::INS_NOT_SUPPORTED,
        }
    }
}

/// Whether a command this applet implements takes this `P1`/`P2` pair, as a
/// YubiKey 5.7.4 answers it — every row below is a measured cell, repeated
/// (worklog TRACK-oath2 §E60). `00 00` is the rule; `01` in `P2` is the
/// truncated read and **nothing else** — the card answers `6B00` to it on PUT,
/// DELETE, SET CODE, RENAME and LIST — and RESET alone is `DE AD`.
///
/// One owner, consulted before every dispatch, because the alternative is each
/// handler remembering: `P1` was read by no command at all, and `P2` by two.
/// An instruction that is not ours answers `6D00` instead, so it is left alone.
fn p1p2_ok(ins: u8, p1: u8, p2: u8) -> bool {
    match ins {
        INS_RESET => p1 == 0xDE && p2 == 0xAD,
        // The one place `P2` carries a meaning: `01` selects the truncated form.
        INS_CALCULATE | INS_CALC_ALL => p1 == 0x00 && matches!(p2, 0x00 | 0x01),
        // The card's own asymmetry, and it is stable: VALIDATE refuses only when
        // *both* bytes are set — `(00,02)`, `(01,00)`, `(02,00)`, `(00,FF)` and
        // `(FF,00)` all reach its handler, where every sibling wants `00 00`.
        INS_VALIDATE => p1 == 0x00 || p2 == 0x00,
        INS_PUT | INS_DELETE | INS_SET_CODE | INS_RENAME | INS_LIST | INS_VERIFY_CODE
        | INS_VERIFY_PIN | INS_CHANGE_PIN | INS_SET_PIN | INS_GET_CREDENTIAL => {
            p1 == 0x00 && p2 == 0x00
        }
        _ => true, // SEND REMAINING too: a 5.8.0 never judges its pair (measured).
    }
}

/// The width rule both read paths owe the challenge, or `None` where a YubiKey
/// answers `6A80`. One owner for both of them: CALCULATE and CALCULATE ALL have
/// to refuse the same widths and HMAC the same bytes, or a host reading one code
/// two ways gets two answers.
fn challenge_of(chal: &[u8]) -> Option<&[u8]> {
    (chal.len() <= CHALLENGE_MAX).then_some(chal)
}

/// CALCULATE ALL's body: the challenge has to be the **first** TLV, and a 5.7.4
/// ignores whatever follows it — the one command whose grammar is not
/// positional throughout (§E61).
fn calc_all_challenge(data: &[u8]) -> Option<&[u8]> {
    let (t, v) = tlv_at(data, 0)?;
    (t == TAG_CHALLENGE).then(|| data.get(v).and_then(challenge_of))?
}

/// A stored credential's YKOATH properties byte, or 0 when it carries none.
/// The one place the bitmap is read, so both bits mean the same thing to every
/// caller.
fn cred_property(blob: &[u8]) -> u8 {
    find_tag(blob, TAG_PROPERTY as u16)
        .and_then(|v| v.first().copied())
        .unwrap_or(0)
}

/// Compare `chal` against this credential's `only increasing` high-water mark
/// and, when it is strictly greater, write the new mark into `blob` for the
/// caller to persist. `false` = refuse the CALCULATE.
///
/// The mark is stored right-zero-padded to [`MARK_LEN`], which is both what lets
/// it be rewritten in place (no second `CRED_MAX` buffer on the stack) and
/// exactly the card's comparison: zero-extend both sides on the right and
/// compare unsigned. That one rule reproduces all ten mixed-width rows measured
/// on a 5.7.4 (worklog TRACK-oath §6.5), and at TOTP's 8-byte challenge it is
/// plain numeric `>`. An absent mark is all-zero, so a fresh credential refuses
/// challenge 0 and serves 1, as the card does.
fn raise_mark(blob: &mut [u8], n: &mut usize, chal: &[u8]) -> bool {
    let mut mark = [0u8; MARK_LEN];
    let (Some(head), Some(live)) = (mark.get_mut(..chal.len()), blob.get(..*n)) else {
        return false;
    };
    head.copy_from_slice(chal);
    match find_tag_range(live, TAG_LAST_CHAL) {
        Some(r) if r.len() == MARK_LEN => {
            let Some(stored) = blob.get_mut(r) else {
                return false;
            };
            if mark[..] <= stored[..] {
                return false;
            }
            stored.copy_from_slice(&mark);
            true
        }
        // A mark of another width can only be one a caller planted through an
        // older build, which stored unrecognised tags verbatim. Refuse rather
        // than append a second one the walker would never reach.
        Some(_) => false,
        None => mark != [0u8; MARK_LEN] && emit_tlv(blob, n, TAG_LAST_CHAL, &mark),
    }
}

/// Whether [`raise_mark`] can keep a mark in this blob: a stored one already at
/// [`MARK_LEN`], or room in a `CRED_MAX` buffer for a fresh one. Nothing this
/// build stores can fail it — PUT's rule bounds a body well under that — but a
/// record an older build wrote can, since it kept unrecognised tags verbatim.
/// Mirrors [`emit_tlv`]'s arithmetic for a [`MARK_LEN`] value (1 tag + 1 length
/// byte); `mark_has_room_matches_raise_mark` is the assertion tying the two.
fn mark_has_room(blob: &[u8]) -> bool {
    match find_tag_range(blob, TAG_LAST_CHAL) {
        Some(r) => r.len() == MARK_LEN,
        None => blob.len() + 2 + MARK_LEN <= CRED_MAX,
    }
}

/// Whether CALCULATE ALL may serve this credential a code, rather than the
/// protocol's "no response". False for an algorithm [`oath_hmac`] has no arm
/// for, and for an `only increasing` credential whose mark cannot be kept —
/// computing that one here would be the single path on which the property the
/// owner asked for is not enforced.
fn bulk_computable(blob: &[u8], ty_alg: u8) -> bool {
    alg_supported(ty_alg) && (cred_property(blob) & PROP_INCREASING == 0 || mark_has_room(blob))
}

/// Whether [`oath_hmac`] has an arm for this key byte's algorithm nibble — the
/// one owner of "which algorithms exist", shared by PUT's rule and the bulk
/// read that has to frame a credential it cannot compute.
fn alg_supported(ty_alg: u8) -> bool {
    matches!(
        ty_alg & ALG_MASK,
        ALG_HMAC_SHA1 | ALG_HMAC_SHA256 | ALG_HMAC_SHA512
    )
}

/// The decimal width a truncated HMAC is reduced to — one owner for the code
/// CALCULATE sends and the code VERIFY CODE compares. PUT bounds `digits` to
/// 6..=8, but a build before that stored anything the host sent and
/// `10^digits` would overflow — so an out-of-range record is refused rather than
/// silently compared at the wrong width.
fn code_modulus(digits: u8) -> Option<u32> {
    matches!(digits, DIGITS_MIN..=DIGITS_MAX).then(|| 10u32.pow(digits as u32))
}

/// HMAC with the credential's algorithm nibble; returns the digest, the head of `out`.
fn oath_hmac<'o>(alg: u8, key: &[u8], msg: &[u8], out: &'o mut [u8; 64]) -> Option<&'o [u8]> {
    match alg & ALG_MASK {
        ALG_HMAC_SHA1 => {
            out[..20].copy_from_slice(&hmac_sha1(key, msg));
            Some(&out[..20])
        }
        ALG_HMAC_SHA256 => {
            out[..32].copy_from_slice(&hmac_sha256(key, msg));
            Some(&out[..32])
        }
        ALG_HMAC_SHA512 => {
            out[..64].copy_from_slice(&hmac_sha512(key, msg));
            Some(&out[..64])
        }
        _ => None,
    }
}

/// RFC 4226 §5.3 dynamic truncation: 31 bits at the offset the digest's last
/// nibble names. `None` only for a digest under 19 bytes, which no HMAC here is.
fn dynamic_truncation(mac: &[u8]) -> Option<u32> {
    let off = usize::from(mac.last()? & 0xF);
    let word = mac.get(off..)?.first_chunk::<4>()?;
    Some(u32::from_be_bytes(*word) & 0x7FFF_FFFF)
}

/// The widest LIST / CALCULATE ALL entry: a 255-byte name TLV and a full-width
/// response TLV (a SHA-512 MAC and its digits byte).
const PAGE_ENTRY_MAX: usize = 2 + 255 + 2 + 1 + 64;

/// The whole entry `chain` answers for the credential at `fid`, built into `out`;
/// its length, or `None` for a credential the read leaves out. Pure, so a frame
/// that stopped inside it rebuilds it byte for byte.
fn page_entry<S: Storage>(
    chain: &Chain,
    dev: &Device,
    fs: &mut Fs<S>,
    fid: u16,
    scratch: &mut Secret<[u8; CRED_MAX]>,
    out: &mut [u8; PAGE_ENTRY_MAX],
) -> Option<usize> {
    let n = seal::seal_read(dev, fs, KeyFid::new(fid), scratch)?;
    let blob = scratch.expose().get(..n)?;
    let (Some(name), Some(key)) = (
        find_tag(blob, TAG_NAME as u16),
        find_tag(blob, TAG_KEY as u16),
    ) else {
        return None;
    };
    let mut e = ResBuf::new(out);
    match *chain {
        Chain::List { ext } => {
            if key.is_empty() || name.len() + 2 > 255 {
                return None;
            }
            e.push(TAG_NAME_LIST);
            e.push(u8::try_from(name.len() + 1 + usize::from(ext)).ok()?);
            e.push(*key.first()?);
            e.extend(name);
            if ext {
                let mut props = 0u8;
                if find_tag(blob, TAG_PWS_LOGIN as u16).is_some()
                    || find_tag(blob, TAG_PWS_PASSWORD as u16).is_some()
                    || find_tag(blob, TAG_PWS_METADATA as u16).is_some()
                {
                    props |= 0x4;
                }
                if cred_property(blob) & PROP_TOUCH != 0 {
                    props |= 0x1;
                }
                e.push(props);
            }
        }
        Chain::CalcAll { p2, chal, chal_len } => {
            let (Some(&[ty_alg, digits]), Ok(name_len)) =
                (key.first_chunk::<2>(), u8::try_from(name.len()))
            else {
                return None;
            };
            e.push(TAG_NAME);
            e.push(name_len);
            e.extend(name);
            if ty_alg & OATH_TYPE_MASK == OATH_TYPE_HOTP {
                // HOTP is never computed in bulk (it would burn counters).
                e.push(TAG_NO_RESPONSE);
                e.push(1);
                e.push(digits);
            } else if cred_property(blob) & PROP_TOUCH != 0 {
                e.push(TAG_TOUCH_RESPONSE);
                e.push(1);
                e.push(digits);
            } else if bulk_computable(blob, ty_alg) {
                e.push(TAG_RESPONSE + p2);
                let chal = chal.get(..usize::from(chal_len))?;
                // `alg_supported` is exactly `oath_hmac`'s domain.
                let _ = calculate(p2 == 0x01, key, chal, &mut e);
            } else {
                // A build before PUT's rule could store an algorithm nibble that
                // has no HMAC. There is no code, and a `0x76` TLV one byte long is
                // not one either: the protocol's own "no response" says so.
                e.push(TAG_NO_RESPONSE);
                e.push(1);
                e.push(digits);
            }
        }
        Chain::None => return None,
    }
    Some(e.len())
}

/// Append `[len][digits][code]` to `res` — the RFC 4226 dynamic truncation
/// when `truncate`, the full HMAC otherwise. The caller has already pushed the
/// response tag. `key` = `[type|alg, digits, secret…]`.
fn calculate(truncate: bool, key: &[u8], chal: &[u8], res: &mut ResBuf) -> Option<()> {
    let (&[ty_alg, digits], secret) = key.split_first_chunk::<2>()?;
    let mut out = [0u8; 64];
    let mac = oath_hmac(ty_alg, secret, chal, &mut out)?;
    if truncate {
        let trunc = dynamic_truncation(mac)?;
        res.push(4 + 1);
        res.push(digits);
        // RFC 4226 §5.3: the code is the truncation reduced to the credential's
        // decimal width — what a 5.7.4 sends, and what VERIFY CODE compares. A
        // width from before PUT bounded it has no modulus; the bare truncation
        // keeps such a record readable instead of unanswerable.
        let code = code_modulus(digits).map_or(trunc, |m| trunc % m);
        res.extend(&code.to_be_bytes());
    } else {
        res.push(u8::try_from(mac.len() + 1).ok()?);
        res.push(digits);
        res.extend(mac);
    }
    Some(())
}

/// FIDs of every present OATH credential (slots `EF_OATH_CRED..`), in ascending
/// FID order: the head of `out` they were written to. Reads occupancy straight from
/// the in-RAM present index via [`cfbk_fs::Fs::present_slots`] — O(255) bit tests,
/// no flash access — instead of a whole-partition [`for_each_key`] scan on every
/// LIST / CALCULATE ALL (which cost tens of ms on a busy store: the exact
/// anti-pattern fixed for FIDO's `slot_map`). Occupancy-equivalent — both derive
/// from the boot [`scan`](cfbk_fs::Fs::scan) seed kept live by every put/delete —
/// and ascending by construction, so enumeration output stays byte-identical to
/// the old sorted `for_each_key` sweep. A stale present bit at worst costs one
/// skipped `seal_read` at the call site; the absent direction keeps the bulk
/// pass's torn-migration semantics (no new false-absent).
///
/// [`for_each_key`]: cfbk_fs::Fs::for_each_key
fn present_creds<'o, S: Storage>(
    fs: &mut Fs<S>,
    out: &'o mut [u16; MAX_OATH_CRED as usize],
) -> &'o [u16] {
    let mut occ = [false; MAX_OATH_CRED as usize];
    fs.present_slots(EF_OATH_CRED, &mut occ);
    let live = occ
        .iter()
        .zip(EF_OATH_CRED..)
        .filter_map(|(&p, fid)| p.then_some(fid));
    let mut n = 0;
    for (slot, fid) in out.iter_mut().zip(live) {
        *slot = fid;
        n += 1;
    }
    out.split_at(n).0
}

/// The 255 credential slots — everything the access code exists to protect.
fn is_oath_cred_fid(fid: u16) -> bool {
    (EF_OATH_CRED..EF_OATH_CODE.get()).contains(&fid)
}

/// The two records that gate access: the access-code key and the OTP-PIN. Kept
/// separate from `is_oath_cred_fid` so `wipe_oath` can delete them last.
///
/// Public because the device-wide `Fs::factory_wipe` bypasses `wipe_oath` and
/// needs the same rule — it was private for a release, so the firmware could not
/// name it and a torn device reset left the credentials live with no lock at all
/// (audit run-36). OATH's failure mode is the sharper one of the family: its
/// siblings re-provision a *published* credential over surviving secrets, while a
/// missing `EF_OATH_CODE` is no credential at all, because `select` derives
/// `validated` from `!code_set`.
pub fn is_oath_lock_fid(fid: u16) -> bool {
    fid == EF_OATH_CODE.get() || fid == EF_OTP_PIN
}

/// Progress backstop for [`sweep`]: every batched `force_delete` clears one
/// *distinct* live fid and the two predicates span 257 of them between them, so
/// needing more deletes than that means the backend keeps re-yielding what it
/// removed.
const RESET_MAX_DELETES: u32 = 257;

/// Fids one [`sweep`] pass collects before deleting them. Named because the wrap
/// to a second pass is a code path, and the test that crosses it has to size its
/// fixture off this rather than off a copy of the number.
const SWEEP_BATCH: usize = 32;

/// Delete every live OATH record, and say so only when the sweep provably
/// completed, with the at-rest lap re-armed around the sweeps.
fn wipe_oath<S: Storage>(fs: &mut Fs<S>) -> Result<(), Sw> {
    // A tombstone appends like a re-seal, and `EF_OTP_PIN` migrates only on a
    // successful verify — so this can supersede a chip-serial-rooted verifier and
    // owes the at-rest lap (cfbk-fs `EF_HARDENED`) a re-arm, ahead of the sweeps.
    //
    // The failure does NOT stop the write, unlike the gated sites: "leave the
    // record in force" means, on a wipe, leave the secrets live.
    let attempted = cfbk_fs::attempt_rescrub(fs);
    let swept = sweep_phases(fs, &attempted);
    // Retry, BETWEEN the sweeps and their `?` rather than after their last one: a
    // refused head leaves the marker latched over every tombstone [`sweep_phases`]
    // appended, and a sweep that faults on the way is exactly when that is true and
    // unrecoverable.
    //
    // A single-shot refusal is the only kind either call recovers from, and where
    // the head landed this costs no append at all — `Fs::delete` skips a backend it
    // already marked absent.
    let _retried = cfbk_fs::attempt_rescrub(fs);
    swept
}

/// The delete half of [`wipe_oath`]. Mirrors `cfbk_piv::files::sweep_phases`:
/// batched because `for_each_key` cannot delete mid-iteration, de-duped because it
/// yields one entry per stored *version*, and `force_delete` so a present-cache
/// false-absent cannot loop.
///
/// Its own function so the at-rest re-arm can stand between it and its caller's
/// answer: every early return in here is one a re-arm written BELOW them would be
/// skipped by, which is the case that re-arm exists for.
fn sweep_phases<S: Storage>(fs: &mut Fs<S>, _attempted: &RearmAttempted) -> Result<(), Sw> {
    // Two phases, and the order carries the security property. `for_each_key`
    // yields in flash-ring (write) order, not FID order, so one combined sweep can
    // reach the access code before the credentials — and a power cut there leaves
    // the credentials live behind no lock at all, since `select` derives
    // `validated` from `!code_set`. Credentials first, proven empty, then the
    // unlock records.
    let creds = sweep(fs, is_oath_cred_fid)?;
    let locks = sweep(fs, is_oath_lock_fid)?;
    if creds || locks {
        return Err(Sw::MEMORY_FAILURE);
    }
    Ok(())
}

/// One phase of [`wipe_oath`]: delete every live fid matching `pred`, reporting
/// success only when the enumeration provably completed over an empty range.
///
/// `Ok(true)` is "the range is clear, and a metadata record over it could not be
/// PROVEN dropped" — carried to the end of the wipe rather than stopped on, for the reason
/// `Fs::force_delete_halves` states.
fn sweep<S: Storage>(fs: &mut Fs<S>, pred: fn(u16) -> bool) -> Result<bool, Sw> {
    let mut deleted = 0u32;
    let mut orphaned = false;
    loop {
        let mut fids = [0u16; SWEEP_BATCH];
        let mut n = 0;
        let complete = fs.for_each_key(&mut |fid| {
            if pred(fid)
                && let Some((batch, [slot, ..])) = fids.split_at_mut_checked(n)
                && !batch.contains(&fid)
            {
                *slot = fid;
                n += 1;
            }
        });
        if n == 0 {
            // A truncated walk (flash read fault) can hide a live fid, so an empty
            // batch only proves the range is clear when the enumeration completed.
            return if complete {
                Ok(orphaned)
            } else {
                Err(Sw::MEMORY_FAILURE)
            };
        }
        deleted += u32::try_from(n).map_err(|_| Sw::MEMORY_FAILURE)?;
        if deleted > RESET_MAX_DELETES {
            return Err(Sw::MEMORY_FAILURE);
        }
        for &fid in fids.iter().take(n) {
            let gone = fs.force_delete_halves(fid);
            gone.value.map_err(|_| Sw::MEMORY_FAILURE)?;
            orphaned |= gone.record.is_err();
        }
    }
}

/// One stored credential's public metadata, unsealed for the trusted display.
/// The secret HMAC key is never surfaced — only its type/hash byte is decoded.
pub struct OathCredView<'a> {
    /// Credential label (issuer:account), with any `<period>/` prefix stripped;
    /// sanitise before display.
    pub name: &'a [u8],
    /// HOTP (event-based) when set, else TOTP (time-based).
    pub hotp: bool,
    /// HMAC hash algorithm (`ALG_HMAC_SHA1/256/512`, the key byte's low nibble).
    pub algo: u8,
    /// Code length (digits).
    pub digits: u8,
    /// TOTP step in seconds (from the `<period>/` name prefix, default 30); `0`
    /// for HOTP (counter-based, no period).
    pub period: u16,
    /// Whether the credential is touch-gated.
    pub touch: bool,
}

/// Split a Yubico OATH credential id into its optional `<period>/` prefix and the
/// bare `issuer:account` label. A TOTP credential whose step is not the default 30 s
/// is stored as `"<period>/issuer:account"`; the default-30 case carries no prefix.
/// Returns `(period, label)` — `period` is `None` when there is no numeric prefix.
fn split_period(name: &[u8]) -> (Option<u16>, &[u8]) {
    let mut i = 0;
    while i < 4 && name.get(i).is_some_and(u8::is_ascii_digit) {
        i += 1;
    }
    match (name.get(..i), name.get(i), name.get(i + 1..)) {
        (Some(digits), Some(&b'/'), Some(label)) if i > 0 => {
            let period = digits
                .iter()
                .fold(0u16, |p, &d| p * 10 + u16::from(d - b'0'));
            (Some(period), label)
        }
        _ => (None, name),
    }
}

/// A short ASCII label for an OATH hash algorithm (the key byte's low nibble).
pub fn algo_name(algo: u8) -> &'static str {
    match algo {
        ALG_HMAC_SHA1 => "SHA1",
        ALG_HMAC_SHA256 => "SHA256",
        ALG_HMAC_SHA512 => "SHA512",
        _ => "?",
    }
}

/// Visit every stored credential's public metadata for the trusted display,
/// returning the count. Each credential is device-unsealed (no PIN, no SET-CODE
/// gate) into a scratch buffer the callback borrows for the call; the scratch —
/// which holds the secret key bytes — is zeroized before returning, and the view
/// exposes only name / type / algorithm / digits / touch. No code is computed
/// (the device has no clock for TOTP, and HOTP would mutate a counter).
pub fn for_each_cred<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    mut f: impl FnMut(OathCredView<'_>),
) -> usize {
    let mut buf = [0u16; MAX_OATH_CRED as usize];
    let fids = present_creds(fs, &mut buf);
    let mut scratch = Secret::<[u8; CRED_MAX]>::zeroed();
    let mut count = 0;
    for &fid in fids {
        let Some(n) = seal::seal_read(dev, fs, KeyFid::new(fid), &mut scratch) else {
            continue;
        };
        let Some(blob) = scratch.expose().get(..n) else {
            continue;
        };
        let (Some(name), Some(key)) = (
            find_tag(blob, TAG_NAME as u16),
            find_tag(blob, TAG_KEY as u16),
        ) else {
            continue;
        };
        let Some(&ty_alg) = key.first() else {
            continue;
        };
        let hotp = ty_alg & OATH_TYPE_MASK == OATH_TYPE_HOTP;
        let algo = ty_alg & ALG_MASK;
        let digits = key.get(1).copied().unwrap_or(0);
        let touch = cred_property(blob) & PROP_TOUCH != 0;
        let (period_prefix, label) = split_period(name);
        let period = if hotp { 0 } else { period_prefix.unwrap_or(30) };
        f(OathCredView {
            name: label,
            hotp,
            algo,
            digits,
            period,
            touch,
        });
        count += 1;
    }
    scratch.wipe();
    count
}

/// Find a present credential whose `TAG_NAME` equals `name`; the blob is left in
/// `buf`. Only present slots are read (see [`present_creds`]).
///
/// `Err` when the name is found nowhere and a slot the flash would not serve could
/// hold it: PUT would file the name twice and RENAME take a taken one.
fn find_cred<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    name: &[u8],
    buf: &mut Secret<[u8; CRED_MAX]>,
) -> Result<Option<(u16, usize)>, Sw> {
    let mut fids = [0u16; MAX_OATH_CRED as usize];
    let mut raw = Secret::<[u8; seal::MAX_BLOB]>::zeroed();
    let mut unread = false;
    let mut found = None;
    for &fid in present_creds(fs, &mut fids) {
        let n = match fs.try_read_key(KeyFid::new(fid), raw.expose_mut()) {
            Ok(Some(n)) => n,
            Ok(None) => continue,
            Err(_) => {
                unread = true;
                continue;
            }
        };
        if let Some(n) = raw.expose().get(..n).and_then(|b| seal::open(dev, b, buf))
            && buf
                .expose()
                .get(..n)
                .and_then(|b| find_tag(b, TAG_NAME as u16))
                == Some(name)
        {
            counter::apply(dev, fs, KeyFid::new(fid), buf, n).map_err(|_| Sw::MEMORY_FAILURE)?;
            found = Some((fid, n));
            break;
        }
    }
    raw.wipe();
    match found {
        None if unread => Err(Sw::MEMORY_FAILURE),
        found => Ok(found),
    }
}

/// Boot pass: seal any OATH secret slot still stored as legacy plaintext. A blob
/// that already unseals is left alone; one that does not is taken to be a
/// pre-seal plaintext credential and re-sealed in place. Covers every present
/// credential and the SET CODE key. Idempotent and crash-safe per slot — GCM
/// authentication tells the sealed and plaintext generations apart — so it can
/// run unconditionally at every boot (see `firmware/src/main.rs`), before any
/// host command touches a credential. Closes the one applet that historically
/// stored its secrets in the clear (FIDO / PIV / OpenPGP always sealed theirs).
/// Answers whether a record is left under the chip-serial arm or in the clear on a
/// fused device, a legacy OTP-PIN included.
pub fn migrate_seal<S: Storage>(dev: &Device, fs: &mut Fs<S>, rng: &mut dyn Rng) -> bool {
    let mut buf = [0u16; MAX_OATH_CRED as usize];
    let fids = present_creds(fs, &mut buf);
    let mut out = Secret::<[u8; CRED_MAX]>::zeroed();
    // Sized to hold a full sealed blob so a sealed-but-unauthenticating record
    // reads back at its true length and is skipped rather than truncated and
    // mis-resealed (mirrors `cfbk_otp::migrate_seal`).
    let mut raw = Secret::<[u8; seal::MAX_BLOB]>::zeroed();
    let mut left = false;
    for &fid in fids {
        left |= reseal_if_plaintext(dev, fs, rng, KeyFid::new(fid), &mut out, raw.expose_mut());
    }
    left |= reseal_if_plaintext(dev, fs, rng, EF_OATH_CODE, &mut out, raw.expose_mut());
    out.wipe();
    raw.wipe();
    // A legacy OTP-PIN is a serial-only hash a flash writer can plant; it moves to v1
    // at its next VERIFY, so until then it keeps the page-58 lock waiting too, as
    // does a probe of it the flash failed.
    let legacy_pin = fs
        .try_read(EF_OTP_PIN, &mut [0u8; 1])
        .map_or(true, |n| n == Some(OTP_PIN_REC_LEGACY));
    left || (dev.otp_key.is_some() && legacy_pin)
}

/// Bring `fid` to a seal under the current kbase arm. No-op if it already
/// authenticates there. A secret sealed under the pre-OTP (NO-OTP) arm is
/// recovered and re-sealed under the OTP arm; otherwise the stored bytes are
/// sealed in place only if they can still be legacy plaintext
/// ([`is_legacy_plaintext`]). No-op when the slot is absent or could not be read.
/// Answers whether the slot is left under the chip-serial arm or in the clear on a
/// fused device, or unread: the next boot looks again.
fn reseal_if_plaintext<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    rng: &mut dyn Rng,
    fid: KeyFid,
    out: &mut Secret<[u8; CRED_MAX]>,
    raw: &mut [u8],
) -> bool {
    // ONE read, every arm tried over its bytes: a later read the flash failed sent a
    // sealed record down the plaintext arm below, and re-sealing its ciphertext as
    // the secret destroyed it. A failed read waits for the next boot.
    let n = match fs.try_read_key(fid, raw) {
        Ok(Some(n)) => n,
        Ok(None) => return false,
        Err(_) => return true,
    };
    let Some(blob) = raw.get(..n) else {
        return false; // longer than any sealed blob or plaintext record
    };
    if seal::open(dev, blob, out).is_some() {
        return false; // already sealed under the current arm
    }
    // A credential sealed before the OTP MKEK was burned is under the NO-OTP
    // kbase. Recover it via the pre-OTP arm and re-seal under the current (OTP)
    // arm — else the fall-through below would re-seal the *ciphertext* as if it
    // were plaintext (double-encrypting and destroying the secret). Plaintext and
    // sealed OATH blobs overlap in length (a cred TLV is variable-length), so
    // unlike the OTP applet this cannot be a size guard — it must be the AEAD
    // trial-decrypt. Mirrors keydev/PIV/seed.
    if dev.otp_key.is_some()
        && let Some(old) = dev.pre_otp_arm()
        && let Some(n) = seal::open(&old, blob, out)
    {
        if counter::apply(&old, fs, fid, out, n).is_err() {
            return true;
        }
        // Ahead of the write and gating it, per `cfbk_fs::request_rescrub`: the copy
        // it supersedes is the pre-OTP one. The `return` stays outside — falling
        // through would re-seal that ciphertext as if it were plaintext.
        //
        // RESIDUAL: every command reads the CURRENT arm only, so a skipped
        // credential leaves LIST answering `9000` over an EMPTY body until a later
        // boot migrates it (measured). A reader fallback would re-admit the
        // chip-serial arm at every command, not just at boot.
        let moved = out.expose().get(..n).is_some_and(|plain| {
            cfbk_fs::request_rescrub(fs)
                .is_ok_and(|rearmed| seal::seal_put_over(dev, fs, rng, fid, plain, Some(&rearmed)))
        });
        return !moved;
    }
    // The re-arm is the pre-OTP arm's, for a copy weaker still: this record's HMAC
    // secret is in the clear on the medium. Gated on the OTP key because that is
    // what `run_at_rest_lap`'s caller gates the lap on. Past the latch it was planted.
    if dev.clear_arm_open() && is_legacy_plaintext(fid, blob) {
        let moved = cfbk_fs::request_rescrub_if(fs, dev.otp_key.is_some())
            .is_ok_and(|rearmed| seal::seal_put_over(dev, fs, rng, fid, blob, rearmed.as_ref()));
        return !moved && dev.otp_key.is_some();
    }
    false
}

/// Whether the stored bytes at `fid` can still be a pre-seal plaintext record,
/// rather than a sealed one that authenticated under neither arm. Re-sealing the
/// latter double-wraps it — and past `CRED_MAX` truncates its GCM tag away —
/// destroying the secret, which is what `cfbk_piv::migrate_kbase` refuses to do.
/// Every build that wrote plaintext credentials emitted `cmd_put`'s normalised
/// NAME‖KEY, which ciphertext all but never parses as. RESIDUAL: the SET CODE key
/// is shapeless bytes, so only the length bound covers `EF_OATH_CODE`.
fn is_legacy_plaintext(fid: KeyFid, blob: &[u8]) -> bool {
    if blob.len() > CRED_MAX {
        return false;
    }
    !is_oath_cred_fid(fid.get())
        || (blob.first() == Some(&TAG_NAME) && find_tag(blob, TAG_KEY as u16).is_some())
}

/// Lowest unused credential slot for a new PUT, or `None` if all 255 are taken.
/// Reads occupancy from the in-RAM present index (see [`present_creds`]) — no flash
/// scan on the PUT path. A live slot always carries a set present bit after the boot
/// scan, so this cannot hand out an occupied slot in normal operation.
fn free_slot<S: Storage>(fs: &mut Fs<S>) -> Option<u16> {
    let mut used = [false; MAX_OATH_CRED as usize];
    fs.present_slots(EF_OATH_CRED, &mut used);
    used.iter()
        .zip(EF_OATH_CRED..)
        .find_map(|(&u, fid)| (!u).then_some(fid))
}

/// The BER-TLV starting at `blob[at..]`: its tag and the byte range of its
/// value. `None` on a truncated or over-long one, which ends any walk.
fn tlv_at(blob: &[u8], at: usize) -> Option<(u8, core::ops::Range<usize>)> {
    let t = *blob.get(at)?;
    let mut i = at + 1;
    let l0 = *blob.get(i)?;
    i += 1;
    let len = match l0 {
        0x82 => {
            let v = ((*blob.get(i)? as usize) << 8) | *blob.get(i + 1)? as usize;
            i += 2;
            v
        }
        0x81 => {
            let v = *blob.get(i)? as usize;
            i += 1;
            v
        }
        n => n as usize,
    };
    let end = i.checked_add(len)?;
    (end <= blob.len()).then_some((t, i..end))
}

/// Byte range of the first `tag` value inside `blob` (so callers can mutate it
/// in place — the HOTP counter bump).
fn find_tag_range(blob: &[u8], tag: u8) -> Option<core::ops::Range<usize>> {
    let mut i = 0;
    while i < blob.len() {
        let (t, v) = tlv_at(blob, i)?;
        if t == tag {
            return Some(v);
        }
        i = v.end;
    }
    None
}

/// The body of a command a YubiKey 5.7.4 reads by position: exactly `tags`, in
/// that order, with nothing before, between or after them. `None` is the card's
/// `6A80` — a reordered, repeated or unknown tag, a missing field, or a byte
/// left over (worklog ORACLE-oathfido §E61). The length octet is decoded as
/// everywhere else here, so only the grammar is judged.
fn parse_exact<const N: usize>(data: &[u8], tags: [u8; N]) -> Option<[&[u8]; N]> {
    let mut out = [&[][..]; N];
    let mut at = 0;
    for (slot, &tag) in out.iter_mut().zip(tags.iter()) {
        let (t, v) = tlv_at(data, at)?;
        if t != tag {
            return None;
        }
        at = v.end;
        *slot = data.get(v)?;
    }
    (at == data.len()).then_some(out)
}

/// Tags a credential body may carry, in the order a YubiKey requires them: the
/// four YKOATH ones first, then cfb-Key's password-safe extension (which no
/// YubiKey implements, so the Nitrokey spec governs those three and they may sit
/// anywhere). Position here is both the duplicate bitmask's bit and the sort key
/// the order rule compares.
///
/// An allow-list rather than a skip-list, which also settles run-3 #6: no tag
/// here uses the 2-byte BER form (`tag & 0x1f == 0x1f`), so a stored credential
/// can never be re-read differently by the SDK's `Tlv` walker.
const PUT_TAGS: [u8; 7] = [
    TAG_NAME,
    TAG_KEY,
    TAG_PROPERTY,
    TAG_IMF,
    TAG_PWS_LOGIN,
    TAG_PWS_PASSWORD,
    TAG_PWS_METADATA,
];
/// How many of [`PUT_TAGS`] are the ordered YKOATH ones.
const PUT_TAGS_ORDERED: usize = 4;

/// A credential body PUT has accepted, field by field.
struct PutFields<'d> {
    name: &'d [u8],
    key: &'d [u8],
    imf: Option<&'d [u8; IMF_LEN]>,
    prop: Option<u8>,
    hotp: bool,
}

/// Split a PUT body into its fields, or `None` where a YubiKey 5.7.4 answers
/// `6A80` and stores nothing: an unknown or repeated tag, KEY before NAME, a
/// field outside its measured bounds, or anything left over after the last TLV.
/// The card's grid is in the worklog (TRACK-oath §7); every bound here is a
/// measured cell, not a guess.
fn parse_put(data: &[u8]) -> Option<PutFields<'_>> {
    let (mut name, mut key, mut imf, mut prop) = (None, None, None, None);
    let (mut seen, mut order) = (0u8, 0usize);
    let mut it = PutIter::new(data);
    for (t, v) in it.by_ref() {
        let idx = PUT_TAGS.iter().position(|&x| x == t)?;
        if seen & (1 << idx) != 0 {
            return None;
        }
        seen |= 1 << idx;
        // PutIter yields in wire order, so the YKOATH tags climbing this index
        // is the card's NAME, KEY, PROPERTY, IMF ordering.
        if idx < PUT_TAGS_ORDERED {
            if idx < order {
                return None;
            }
            order = idx;
        }
        match t {
            TAG_NAME => name = Some(v),
            TAG_KEY => key = Some(v),
            TAG_IMF => imf = Some(v),
            TAG_PROPERTY => prop = Some(*v.first()?),
            // A password-safe field longer than its one-byte length would be
            // stored where GET CREDENTIAL could never serve it back.
            _ if v.len() > PWS_MAX => return None,
            _ => {}
        }
    }
    // Whatever PutIter could not decode stays in `rest`: trailing junk, a
    // truncated TLV, or a property tag with no byte after it.
    if !it.rest.is_empty() {
        return None;
    }
    let (name, key) = (name?, key?);
    if name.is_empty() || name.len() > NAME_MAX {
        return None;
    }
    let &[ty_alg, digits] = key.first_chunk::<2>()?;
    // key = [type|alg, digits, secret…], so the length bound covers both bytes.
    if !(KEY_TLV_MIN..=KEY_TLV_MAX).contains(&key.len())
        || !(DIGITS_MIN..=DIGITS_MAX).contains(&digits)
        || !alg_supported(ty_alg)
    {
        return None;
    }
    let hotp = match ty_alg & OATH_TYPE_MASK {
        OATH_TYPE_HOTP => true,
        OATH_TYPE_TOTP => false,
        _ => return None,
    };
    // The IMF seeds HOTP's counter; TOTP has no moving factor to seed.
    let imf = match imf {
        Some(v) if hotp => Some(v.try_into().ok()?),
        Some(_) => return None,
        None => None,
    };
    Some(PutFields {
        name,
        key,
        imf,
        prop,
        hotp,
    })
}

/// TLV walk over PUT data. `TAG_PROPERTY` is special-cased per the YKOATH spec:
/// a bare `(tag, value)` byte pair with no length octet (ykman sends exactly
/// that). Everything else is a normal BER-TLV. Malformed input ends iteration.
struct PutIter<'d> {
    rest: &'d [u8],
}

impl<'d> PutIter<'d> {
    fn new(data: &'d [u8]) -> Self {
        Self { rest: data }
    }
}

impl<'d> Iterator for PutIter<'d> {
    type Item = (u8, &'d [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let b = self.rest;
        let t = *b.first()?;
        if t == TAG_PROPERTY {
            let (v, rest) = (b.get(1..2)?, b.get(2..)?);
            self.rest = rest;
            return Some((t, v));
        }
        let mut p = 1;
        let l0 = *b.get(p)?;
        p += 1;
        let len = match l0 {
            0x82 => {
                let v = ((*b.get(p)? as usize) << 8) | *b.get(p + 1)? as usize;
                p += 2;
                v
            }
            0x81 => {
                let v = *b.get(p)? as usize;
                p += 1;
                v
            }
            n => n as usize,
        };
        let end = p.checked_add(len)?;
        let (v, rest) = (b.get(p..end)?, b.get(end..)?);
        self.rest = rest;
        Some((t, v))
    }
}

/// Append a BER-TLV to `buf`; `false` on overflow.
fn emit_tlv(buf: &mut [u8], n: &mut usize, tag: u8, val: &[u8]) -> bool {
    let Ok(len) = u16::try_from(val.len()) else {
        return false;
    };
    let mut lenb = [0u8; 3];
    let ln = format_len(len, &mut lenb);
    let end = *n + 1 + ln + val.len();
    let (Some(head), Some((t, rest))) = (
        lenb.get(..ln),
        buf.get_mut(*n..end).and_then(<[u8]>::split_first_mut),
    ) else {
        return false;
    };
    let (l, v) = rest.split_at_mut(ln);
    *t = tag;
    l.copy_from_slice(head);
    v.copy_from_slice(val);
    *n = end;
    true
}

/// Constant-time equality — the access-code MAC compare must not be a timing
/// oracle, and short responses must never match.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    cfbk_crypto::ct_eq(a, b)
}

/// Kani proof harnesses (`cargo kani -p cfbk-oath`): exhaustive over every input
/// up to the stated bound, where the unit tests only sample.
#[cfg(kani)]
#[path = "kani.rs"]
mod proofs;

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
