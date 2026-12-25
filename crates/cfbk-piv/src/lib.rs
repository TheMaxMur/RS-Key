// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

#![cfg_attr(not(test), no_std)]
// Host bytes: a panic here is a board that answers nothing until unplugged.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

//! `cfbk-piv` — the PIV card applet: the NIST SP 800-73-4 command subset plus the
//! Yubico extensions `ykman piv` / `yubico-piv-tool` exercise (metadata, serial,
//! attestation, move/delete, set-mgm-key, set-retries, reset), reached over CCID.
//! Pure and host-testable; the key types come from `cfbk-ec` / `cfbk-rsa`, private
//! keys at rest are GCM-sealed (`seal`), and management operations (IMPORT KEY,
//! PUT DATA, SET MGM KEY, MOVE KEY, SET RETRIES) require management-key auth.

extern crate alloc;

mod attestation;
mod auth;
mod ccc;
mod chuid;
pub mod files;
pub mod info;
mod keygen;
mod objects;
mod seal;
mod x509;

use core::cell::RefCell;

use cfbk_crypto::{Device, FusedKey, FusedRead, read_fused};
use cfbk_ec::EcError;
use cfbk_fs::{Fs, Sealed, Storage};
use cfbk_rsa::{MAX_RSA_BYTES, MAX_RSA_PUBDO, RSA_PUB_EXP_BE, RsaError, RsaKey, make_rsa_pub_body};
// The randomness and the slot touch-policy check are `cfbk-sdk`'s seams, shared
// with every sibling applet; `cfbk-rsa` declares its own identical `Rng` two tiers
// down, so the private-key calls bridge the two through [`RsaRng`].
use cfbk_sdk::tlv::{find_tag, format_len};
pub use cfbk_sdk::{AlwaysConfirm, Presence, Rng, UserPresence};
use cfbk_sdk::{Apdu, Applet, ResBuf, Sw};
use cfbk_secret::Secret;
use zeroize::Zeroize;

use files::*;

/// The PIV AID prefix the dispatcher matches. The full requested AID is
/// `A0 00 00 03 08 00 00 10 00 01 00`.
/// The PIV application AID, SP 800-73-4 §2.2 in full: the NIST RID followed by
/// the application identifier and its version. Registered whole rather than as
/// the bare RID, because SELECT matches a candidate as a PREFIX of this — so the
/// 9-byte version-agnostic prefix and the bare RID both still select, while
/// `RID ‖ anything else` no longer does. SP 800-85A-4 C.1.1.2 names
/// `A0 00 00 03 08 00 00 00 00` as an INVALID AID expecting `6A82`, and it is
/// only invalid against the full value.
pub const PIV_AID: &[u8] = &[
    0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
];

/// Reported PIV application version — the shared [`cfbk_sdk::FIRMWARE_VERSION`]
/// (default 5.8.0, `FW_VERSION`-overridable).
pub const VERSION: (u8, u8, u8) = cfbk_sdk::FIRMWARE_VERSION;

/// The status word each [`RsaError`] answers with. This table **is** wire
/// surface — `rsa_sw_reproduces_every_status_word` pins all four arms — and
/// `cfbk-openpgp` carries its own copy: the one crate that could host a shared
/// mapping is `cfbk-sdk`, and paying for it there would put the RSA crate in
/// every applet's dependency closure. Whole argument: `cfbk-rsa/src/error.rs`.
pub(crate) fn rsa_sw(e: RsaError) -> Sw {
    match e {
        RsaError::BadWidth => Sw::WRONG_LENGTH,
        RsaError::BadBlock => Sw::WRONG_DATA,
        RsaError::BadBlob => Sw::MEMORY_FAILURE,
        RsaError::Failed => Sw::EXEC_ERROR,
    }
}

/// Hands the applet-tier randomness seam ([`cfbk_sdk::Rng`]) to `cfbk-rsa`, which
/// declares its own identical one: it is an algorithm crate two tiers down and
/// naming `cfbk-sdk` would invert the dependency. Same bytes, one more vtable hop
/// on the paths that draw a blinding factor or PKCS#1 padding, not per limb.
pub(crate) struct RsaRng<'a>(pub(crate) &'a mut dyn Rng);

impl cfbk_rsa::Rng for RsaRng<'_> {
    fn fill(&mut self, buf: &mut [u8]) {
        self.0.fill(buf);
    }
}

/// The status word each [`EcError`] answers with — the EC twin of [`rsa_sw`],
/// and `cfbk-openpgp` (`keys::ec_sw`) carries the same arms for the same reason.
/// `ec_sw_reproduces_every_status_word` pins them.
pub(crate) fn ec_sw(e: EcError) -> Sw {
    match e {
        EcError::Failed => Sw::EXEC_ERROR,
        EcError::BadPoint => Sw::WRONG_DATA,
        EcError::RejectedPoint => Sw::MEMORY_FAILURE,
        EcError::Unsupported => Sw::FUNC_NOT_SUPPORTED,
    }
}

/// The same bridge as [`RsaRng`] for `cfbk-ec`, which declares its own `Rng` for
/// the same reason. Only [`cfbk_ec::PrivKey::generate`] draws from it.
pub(crate) struct EcRng<'a>(pub(crate) &'a mut dyn Rng);

impl cfbk_ec::Rng for EcRng<'_> {
    fn fill(&mut self, buf: &mut [u8]) {
        self.0.fill(buf);
    }
}

const INS_VERIFY: u8 = 0x20;
const INS_CHANGE_PIN: u8 = 0x24;
const INS_RESET_RETRY: u8 = 0x2C;
/// Shared with the OpenPGP GENERATE INS; PIV uses P1 = 0x00 (OpenPGP: 0x80/0x81).
pub const INS_ASYM_KEYGEN: u8 = 0x47;
const INS_AUTHENTICATE: u8 = 0x87;
const INS_GET_DATA: u8 = 0xCB;
const INS_PUT_DATA: u8 = 0xDB;
const INS_MOVE_KEY: u8 = 0xF6;
const INS_GET_METADATA: u8 = 0xF7;
const INS_YK_SERIAL: u8 = 0xF8;
const INS_ATTESTATION: u8 = 0xF9;
const INS_SET_RETRIES: u8 = 0xFA;
const INS_RESET: u8 = 0xFB;
const INS_VERSION: u8 = 0xFD;
const INS_IMPORT_ASYM: u8 = 0xFE;
const INS_SET_MGMKEY: u8 = 0xFF;

const CHUID_ID: u32 = 0x5FC102;
const CCC_ID: u32 = 0x5FC107;
/// PivmanData (ADMIN DATA) TLV: outer `0x80 { 0x81 = flags, 0x82 = derived-key
/// salt, 0x83 = PIN-change timestamp }`; flag bit `0x02` means the management key
/// is PIN-protected (a host reads it back from PRINTED). ykman writes the salt
/// only for the deprecated PIN-*derived* management key; the timestamp is the
/// last-PIN-change record it displays.
const PIVMAN_TAG: u8 = 0x80;
const PIVMAN_FLAGS_TAG: u8 = 0x81;
// Salt (0x82) is only ever *read* to be dropped, never re-emitted, so it needs no
// named constant in the encoder; tests spell the raw tag with a `// salt` note.
const PIVMAN_TS_TAG: u8 = 0x83;
const PIVMAN_FLAG_MGM_PROTECTED: u8 = 0x02;
/// Upper bound for a PivmanData record we re-emit: outer tag+len, the 3-byte
/// flags TLV, and a preserved timestamp TLV whose value we cap at 16 bytes (a
/// real one is 4). The salt is never re-emitted, so it is not budgeted.
const PIVMAN_TS_MAX: usize = 16;
const PIVMAN_MAX: usize = 2 + 3 + 2 + PIVMAN_TS_MAX;
/// PivmanProtectedData TLV: outer `0x88 { 0x89 = raw management key }`.
const PROTECTED_TAG: u8 = 0x88;
const PROTECTED_MGM_TAG: u8 = 0x89;
// GET/PUT DATA (SP 800-73-4): 5C = the object-id path, 53 = the data object.
const TAG_DATA_PATH: u8 = 0x5C;
const TAG_DATA_OBJECT: u8 = 0x53;

/// Which GENERAL AUTHENTICATE handshake issued the pending `challenge`. The two
/// flows attach opposite confidentiality to that field — mutual auth returns the
/// witness *encrypted* (proof = decrypt it), single auth returns the challenge in
/// *plaintext* (proof = encrypt it) — so a challenge issued by one flow must never
/// be consumed by the other. Without this tag the plaintext single-auth challenge
/// could be replayed as the mutual-auth witness, authenticating with no key.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ChallengeKind {
    #[default]
    None,
    MutualWitness,
    SingleChallenge,
}

/// Volatile per-selection security state.
#[derive(Default)]
pub(crate) struct Session {
    pub(crate) has_pin: bool,
    /// The PIN verified *and* unspent since: a pin-policy ALWAYS slot needs both.
    /// A private-key operation at any PIN-gated slot spends this one alone
    /// ([`auth::general_authenticate`]), leaving the card's PIN status standing.
    pub(crate) pin_fresh: bool,
    pub(crate) has_mgm: bool,
    pub(crate) has_challenge: bool,
    pub(crate) chal_kind: ChallengeKind,
    pub(crate) challenge: [u8; 16],
    /// The 9B algorithm the outstanding challenge/witness was issued under. A
    /// step-2 presented under a different algorithm is refused, so an AES-192
    /// witness cannot be answered as 3DES (both are 24-byte keys, so the
    /// length gate alone does not separate them).
    pub(crate) chal_algo: u8,
}

impl Session {
    /// Set (or clear) the card's PIN security status. Freshness never outlives it,
    /// so every writer of `has_pin` goes through here — only a key operation spends
    /// freshness on its own.
    fn set_pin(&mut self, verified: bool) {
        self.has_pin = verified;
        self.pin_fresh = verified;
    }

    /// Drop an outstanding GENERAL AUTHENTICATE challenge/witness.
    fn clear_challenge(&mut self) {
        self.has_challenge = false;
        self.chal_kind = ChallengeKind::None;
        self.chal_algo = 0;
        #[expect(
            clippy::disallowed_methods,
            reason = "the challenge lives in the applet between GENERAL AUTHENTICATE's two halves; this is its wipe point"
        )]
        self.challenge.zeroize();
    }

    fn reset(&mut self) {
        // Every field is named, so a new one does not compile until its reset is decided:
        // `set_pin` clears the PIN pair, `clear_challenge` the witness it wipes.
        let Self {
            has_pin: _,
            pin_fresh: _,
            has_mgm,
            has_challenge: _,
            chal_kind: _,
            challenge: _,
            chal_algo: _,
        } = self;
        *has_mgm = false;
        self.set_pin(false);
        self.clear_challenge();
    }
}

pub struct PivApplet<'a> {
    serial_id: [u8; 8],
    serial_hash: [u8; 32],
    /// How to read the OTP MKEK, once provisioned — never the key itself, so no
    /// copy of it sits in this applet's memory between operations.
    mkek_source: Option<FusedKey>,
    rng: &'a RefCell<dyn Rng>,
    presence: &'a RefCell<dyn UserPresence>,
    sess: Session,
    /// Set once `scan_files` has provisioned the default files this power-cycle,
    /// so a re-SELECT skips its flash probes. Left clear while the 9B head is
    /// owed, and cleared by a RESET that failed part-way (see `select`).
    files_ensured: bool,
}

impl<'a> PivApplet<'a> {
    /// `presence` is the BOOTSEL button (shared with the FIDO/OpenPGP/OTP
    /// applets) — it gates the slot/management touch policies.
    pub fn new(
        serial_id: [u8; 8],
        serial_hash: [u8; 32],
        mkek_source: Option<FusedKey>,
        rng: &'a RefCell<dyn Rng>,
        presence: &'a RefCell<dyn UserPresence>,
    ) -> Self {
        PivApplet {
            serial_id,
            serial_hash,
            mkek_source,
            rng,
            presence,
            sess: Session::default(),
            files_ensured: false,
        }
    }

    /// Age an outstanding 9B challenge/witness against the command about to run.
    /// Measured on a YubiKey 5.7.4, 3/3 over 10 slots: one survives another
    /// GENERAL AUTHENTICATE (any P1/P2, success or failure) and a GET METADATA of
    /// 9B itself; everything else drops it, including commands that fail. §3.2.4
    /// does not give the lifetime, but it does say an interrupted GA chain "has no
    /// effect on the PIV Card Application" — this is that principle one command
    /// wider, and it narrows the race in which a host sharing the card completes
    /// someone else's handshake.
    fn age_challenge(&mut self, ins: u8, p2: u8) {
        if ins == INS_AUTHENTICATE || (ins == INS_GET_METADATA && p2 == SLOT_CARDMGM) {
            return;
        }
        self.sess.clear_challenge();
    }

    /// Owned copies of the device identifiers, for building a [`Device`] that
    /// does not hold a borrow of `self` across `&mut self` calls. The MKEK is read
    /// from the fuses here, so it is live only while the caller holds the tuple.
    fn device_ids(&self) -> ([u8; 32], [u8; 8], FusedRead) {
        (
            self.serial_hash,
            self.serial_id,
            read_fused(self.mkek_source),
        )
    }

    /// If `apdu` is a PIV RSA GENERATE, validate it fully and return the slot,
    /// modulus size and resolved policy bytes so the firmware can run the slow
    /// prime search itself (stepping [`cfbk_rsa::RsaKeygen`] between
    /// CCID keepalives). `None` falls through to normal dispatch — EC generate,
    /// or any error (re-validated there so the right SW is reported).
    pub fn rsa_generate_params<S: Storage>(
        &mut self,
        _fs: &mut Fs<S>,
        p1: u8,
        p2: u8,
        data: &[u8],
    ) -> Option<(u8, usize, [u8; 2])> {
        // The shortcut's copy of `process`'s challenge ageing: a GENERATE served
        // from here never reaches `process` at all. Its `Lc = 1` refusal is not
        // copied and does not need to be — a one-byte body cannot parse as a
        // generate template, so the guard below declines and `process` answers. It is unobservable today and no
        // test can fail on it — `begin_handshake` drops `has_mgm`, so past the
        // guard below there is never a challenge left to age, and a *declined*
        // GENERATE falls through to `process`, which ages it there. Both facts
        // belong to other files (`auth.rs`, `cfbk-device`'s `ccid.rs`); this line
        // is what holds if either moves.
        self.age_challenge(INS_ASYM_KEYGEN, p2);
        if p1 != 0x00 || !self.sess.has_mgm || !(is_key(p2) || p2 == SLOT_ATTESTATION) {
            return None;
        }
        let req = keygen::parse_gen_template(data).ok()?;
        if p2 == SLOT_ATTESTATION && !keygen::valid_f9_template(req.algo, data, true) {
            return None;
        }
        let nbits = keygen::rsa_size_from_algo(req.algo)? * 8;
        let pol = keygen::resolved_policies(p2, req.pin_policy, req.touch_policy).ok()?;
        Some((p2, nbits, pol))
    }

    /// Store the firmware-generated RSA key and its metadata and write
    /// the `7F49` response body into `resp`; returns its length and the status.
    pub fn rsa_generate_finish<S: Storage>(
        &mut self,
        fs: &mut Fs<S>,
        rng: &mut dyn Rng,
        slot: u8,
        pol: [u8; 2],
        key: &RsaKey,
        resp: &mut [u8],
    ) -> (usize, Sw) {
        let Some(algo) = keygen::rsa_algo_from_size(key.size()) else {
            return (0, Sw::EXEC_ERROR);
        };
        let mkek = read_fused(self.mkek_source);
        let Some(dev) = Device::fused(&self.serial_hash, &self.serial_id, &mkek) else {
            return (0, Sw::FUSED_KEY_UNREAD);
        };
        let mut res = ResBuf::new(resp);
        let sw = keygen::finish_rsa(&dev, fs, rng, slot, algo, pol, key, &mut res);
        (res.len(), sw)
    }
}

/// The SELECT application property template (`61 { … }`); the outer length
/// byte is filled in (some implementations leave it 0).
fn apt(res: &mut ResBuf) -> Sw {
    // NIST SP 800-73-4 §3.1.1: 4F is the PIV PIX and 79 MUST wrap a nested 4F with
    // the NIST RID (a flat 79 makes OpenSC's piv_match_card fall back to OpenPGP).
    // Nothing optional follows: byte for byte a YubiKey 5.8.0's template.
    const BODY: &[u8] = &[
        0x4F, 0x06, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00, // PIV application AID (PIX)
        0x79, 0x07, 0x4F, 0x05, 0xA0, 0x00, 0x00, 0x03,
        0x08, // tag alloc authority → NIST RID
    ];
    let len = u8::try_from(BODY.len()).unwrap_or(u8::MAX);
    if !res.push(0x61) || !res.push(len) || !res.extend(BODY) {
        return Sw::WRONG_LENGTH;
    }
    Sw::OK
}

impl<S: Storage> Applet<Fs<S>> for PivApplet<'_> {
    fn aid(&self) -> &'static [u8] {
        PIV_AID
    }

    /// PIV GET DATA (certificates) routinely exceeds 256 bytes, and a short
    /// command (OpenSC, yubikey.rs) reads the rest with standard GET RESPONSE,
    /// so opt into the dispatcher's response chaining.
    fn response_chaining(&self) -> bool {
        true
    }

    /// SP 800-73-4 Part 2 §3.1.1 makes this a `shall`: when the requested AID is
    /// the PIV AID "or the right-truncated version thereof" and PIV is already
    /// current, "the setting of all security status indicators in the PIV Card
    /// Application shall be unchanged" — §2.4.2 counting the PIN and the card
    /// application administration key among them. Another AID or a power cycle
    /// clears it through dispatcher deselect; unsupported AID never reaches it.
    /// A YubiKey 5.7.4 kept every status on re-SELECT.
    /// Refines `CfbKeyAppletSeams!ReselectPreservesAccessStatus` — SEC-SEAM-004.
    fn select(&mut self, reselect: bool, fs: &mut Fs<S>, res: &mut ResBuf) -> Sw {
        if !reselect {
            self.sess.reset();
        }
        // The default PIN/PUK/retry/mgmt/attestation files are provisioned once
        // and afterwards only ever removed by a path that recreates them (PIV
        // `reset_files`) or reboots (trusted-display factory wipe → `sys_reset`);
        // `authenticatorReset` leaves them. So past the first SELECT this
        // power-cycle they are present — skip the flash probes scan_files would
        // otherwise repeat on every re-SELECT, unless it left the 9B head owed.
        if !self.files_ensured {
            let (serial_hash, serial_id, mkek) = self.device_ids();
            let Some(dev) = Device::fused(&serial_hash, &serial_id, &mkek) else {
                return Sw::FUSED_KEY_UNREAD;
            };
            let mut rng = self.rng.borrow_mut();
            match files::scan_files(&dev, fs, &mut *rng) {
                Ok(landed) => self.files_ensured = landed,
                Err(_) => return Sw::MEMORY_FAILURE,
            }
        }
        apt(res)
    }

    fn deselect(&mut self, _fs: &mut Fs<S>) {
        self.sess.reset();
    }

    fn process(&mut self, apdu: &Apdu, fs: &mut Fs<S>, res: &mut ResBuf) -> Sw {
        self.age_challenge(apdu.ins, apdu.p2);
        // A body this short can be no command's — not one BER-TLV, not a PIN,
        // not a key. A YubiKey 5.7.4 answers `6A80` to `Lc = 1` on every
        // instruction and treats every other length exactly as `Lc = 0`,
        // including on the two ungated reads that answer `9000` and ignore
        // their body. It outranks the ACL there, which is sound because the
        // answer depends on nothing: same for `41`, `00` and `5C`, with and
        // without `Le`, short and extended.
        if apdu.nc == 1 {
            return Sw::WRONG_DATA;
        }
        let (serial_hash, serial_id, mkek) = self.device_ids();
        let dev = Device::fused(&serial_hash, &serial_id, &mkek);
        if apdu.ins == INS_VERIFY {
            return self.verify(dev.as_ref(), fs, apdu, res);
        }
        let Some(dev) = dev else {
            return Sw::FUSED_KEY_UNREAD;
        };
        match apdu.ins {
            INS_VERSION => {
                res.extend(&[VERSION.0, VERSION.1, VERSION.2]);
                Sw::OK
            }
            INS_YK_SERIAL => {
                res.extend(&cfbk_sdk::serial4(self.serial_id));
                Sw::OK
            }
            INS_CHANGE_PIN => self.change_pin(&dev, fs, apdu),
            INS_RESET_RETRY => self.reset_retry(&dev, fs, apdu),
            INS_AUTHENTICATE => {
                let mut rng = self.rng.borrow_mut();
                let mut presence = self.presence.borrow_mut();
                auth::general_authenticate(
                    &mut self.sess,
                    &dev,
                    fs,
                    &mut *rng,
                    &mut *presence,
                    apdu.p1,
                    apdu.p2,
                    apdu.data,
                    res,
                )
            }
            INS_ASYM_KEYGEN => self.keygen(&dev, fs, apdu, res),
            INS_GET_DATA => self.get_data(fs, apdu, res),
            INS_PUT_DATA => self.put_data(fs, apdu),
            INS_GET_METADATA => self.get_metadata(&dev, fs, apdu, res),
            INS_SET_MGMKEY => self.set_mgmkey(&dev, fs, apdu),
            INS_MOVE_KEY => self.move_key(fs, apdu),
            INS_SET_RETRIES => self.set_retries(&dev, fs, apdu),
            INS_RESET => self.reset(&dev, fs, apdu),
            INS_ATTESTATION => {
                if apdu.p2 != 0x00 {
                    return Sw::INCORRECT_P1P2;
                }
                let mut rng = self.rng.borrow_mut();
                keygen::attest(
                    &dev,
                    fs,
                    &mut *rng,
                    apdu.p1,
                    cfbk_sdk::serial4(self.serial_id),
                    res,
                )
            }
            INS_IMPORT_ASYM => {
                let mut rng = self.rng.borrow_mut();
                keygen::import(&self.sess, &dev, fs, &mut *rng, apdu.p1, apdu.p2, apdu.data)
            }
            // Only ever with no tail owed, which the dispatcher serves first. A
            // YubiKey 5.8.0's PIV answers it `6A80`, its other applets `6D00`.
            cfbk_sdk::apdu::INS_GET_RESPONSE => Sw::WRONG_DATA,
            _ => Sw::INS_NOT_SUPPORTED,
        }
    }
}

impl PivApplet<'_> {
    /// VERIFY (INS 0x20): the PIV application PIN, reference 0x80.
    fn verify<S: Storage>(
        &mut self,
        dev: Option<&Device>,
        fs: &mut Fs<S>,
        apdu: &Apdu,
        _res: &mut ResBuf,
    ) -> Sw {
        // Both halves of VERIFY's own framing are `6A80` on a YubiKey 5.7.4, not
        // `6A86` and not `6700`: measured over P1 `01`/`02`/`7F`/`FE` and over
        // `FF` carrying a body, 3 runs each, and none of them moves the standing
        // status (only a malformed body at P1 `00` does, below).
        if apdu.p1 != 0x00 && apdu.p1 != 0xFF {
            return Sw::WRONG_DATA;
        }
        // SP 800-73-4's VERIFY response table has no `6A88` for an undefined key
        // reference: it is `6A80`, and that is what a YubiKey 5.7.4 answers to
        // `00`, `01`, `04`, `81`, `82`, `9B` and `FF` alike (measured, case 1 and
        // with an Le, 3/3). Only `80` names a reference this application has —
        // one it can still be *missing*, which is the `6A88` below.
        if apdu.p2 != REF_PIN {
            return Sw::WRONG_DATA;
        }
        if !fs.has_data(EF_PIN) {
            return Sw::REFERENCE_NOT_FOUND;
        }
        if apdu.p1 == 0xFF {
            // SP 800-73: reset the security status of the PIN.
            if apdu.nc != 0 {
                return Sw::WRONG_DATA;
            }
            self.sess.set_pin(false);
            return Sw::OK;
        }
        if apdu.nc == 0 {
            let left = match retries_left(fs, RETRY_PIN) {
                Ok(l) => l,
                Err(sw) => return sw,
            };
            if left == 0 {
                return Sw::PIN_BLOCKED;
            }
            if self.sess.has_pin {
                return Sw::OK;
            }
            return Sw::retries(left);
        }
        // SP 800-73-4 pt2 §2.4.3 fixes the reference at 8 bytes on the wire, so a
        // body that cannot be one is not a mismatch and must not cost a retry —
        // three of them blocked the PIN. A YubiKey answers 6A80 and still drops the
        // standing status (measured 1-16, 24, 32). `Lc = 1` never reaches here on
        // either card — `process` refuses it above the whole applet — so its
        // keeping the status is that rule's consequence, not an exception to this
        // one. Ahead of `check_ref` so it also precedes the blocked floor, which is
        // the oracle's order too.
        if apdu.nc != PIN_WIRE_LEN {
            self.sess.set_pin(false);
            return Sw::WRONG_DATA;
        }
        // SP 800-73-4 Part 2 §3.2.1.1 on a mismatch: "the card command shall
        // fail, the PIV Card Application shall return the status word '63 CX',
        // **the security status of the key reference shall be set to FALSE**, and
        // the retry counter … shall be decremented by one." A YubiKey 5.7.4 does
        // exactly that, measured: sign, one wrong VERIFY, and the next signature
        // is 6982. Ours kept signing, so a user who blocked the card by typing
        // wrong PINs — the human reflex, and the standard advice for a card they
        // think is compromised — did not stop an attacker who already had a live
        // verified session.
        // Only the compare needs the key: a logout or a status query still answers
        // while it does not read past the latch, and a refusal here is no attempt.
        let Some(dev) = dev else {
            return Sw::FUSED_KEY_UNREAD;
        };
        let sw = check_ref(dev, fs, EF_PIN, RETRY_PIN, apdu.data);
        self.sess.set_pin(sw.is_ok());
        sw
    }

    /// CHANGE REFERENCE DATA (INS 0x24): `old ‖ new`, one wire form each.
    ///
    /// A reference this command does not have is `6A88`, on the P1 axis as well
    /// as the P2 one — measured on a YubiKey 5.7.4 over P2 `00`/`01`/`04`/`82`/
    /// `9B`/`FF` and P1 `01`/`FF`, 3 runs. It disagrees with `verify`'s `6A80`
    /// for the same class; the card is not consistent across the two commands
    /// and we follow the card, not the pattern.
    fn change_pin<S: Storage>(&mut self, dev: &Device, fs: &mut Fs<S>, apdu: &Apdu) -> Sw {
        if apdu.p1 != 0x00 {
            return Sw::REFERENCE_NOT_FOUND;
        }
        let which = match apdu.p2 {
            REF_PIN => PinRef::Pin,
            REF_PUK => PinRef::Puk,
            _ => return Sw::REFERENCE_NOT_FOUND,
        };
        let Some((old, new)) = wire_reference_pair(apdu) else {
            return Sw::WRONG_DATA;
        };
        change_reference(dev, fs, which, old, new)
    }

    /// RESET RETRY COUNTER (INS 0x2C): unblock/replace the PIN with the PUK.
    /// `6A88` for anything but `P1 = 00, P2 = 80`, as on `change_pin` — and here
    /// `81` names no reference either, since the PUK is the credential rather
    /// than the target.
    fn reset_retry<S: Storage>(&mut self, dev: &Device, fs: &mut Fs<S>, apdu: &Apdu) -> Sw {
        if apdu.p1 != 0x00 || apdu.p2 != REF_PIN {
            return Sw::REFERENCE_NOT_FOUND;
        }
        let Some((puk, new)) = wire_reference_pair(apdu) else {
            return Sw::WRONG_DATA;
        };
        unblock_pin_with_puk(dev, fs, puk, new)
    }

    /// SET RETRIES (INS 0xFA): resets both references to their defaults with the
    /// new totals. Requires the management key **and** the current PIN — it wipes
    /// PIN/PUK, so mgmt alone must not reset an unknown PIN (matches YubiKey).
    fn set_retries<S: Storage>(&mut self, dev: &Device, fs: &mut Fs<S>, apdu: &Apdu) -> Sw {
        if !self.sess.has_mgm || !self.sess.has_pin {
            return Sw::SECURITY_STATUS_NOT_SATISFIED;
        }
        // A DELIBERATE divergence, not an oversight: `00 FA 00 00` on a YubiKey
        // 5.7.4 answers 9000 and sets both counters to 0/0, permanently blocking
        // the card — only a factory reset recovers, and it takes the keys. That is
        // AGENTS.md's one parity carve-out (never adopt a behaviour that loses
        // user data), so this refusal stays. Pinned by a test; do not "fix" it.
        if apdu.p1 == 0 || apdu.p2 == 0 {
            return Sw::WRONG_DATA;
        }
        // This one write leads the re-arm below and stays there: four plaintext
        // counter bytes supersede no chip-serial-rooted copy, so a refused re-arm
        // leaves a retriable command — new totals, both references in force.
        if fs
            .put(EF_RETRIES, &[apdu.p1, apdu.p1, apdu.p2, apdu.p2])
            .is_err()
        {
            return Sw::MEMORY_FAILURE;
        }
        // Re-arm the one-shot at-rest lap (cfbk-fs `EF_HARDENED`): the PUK is never
        // verified on this path, so the record the writes below supersede is still
        // keyed under the pre-OTP arm. Before them and gating them — a reset between
        // the two appends keeps whichever landed, and a REFUSED re-arm reaches that
        // same end state with no reset in it, so the re-seed must not go ahead.
        let Ok(rearmed) = cfbk_fs::request_rescrub(fs) else {
            return Sw::MEMORY_FAILURE;
        };
        let stored = put_pin_verifier(dev, fs, EF_PIN, &DEFAULT_PIN, Some(&rearmed))
            .and_then(|()| put_pin_verifier(dev, fs, EF_PUK, &DEFAULT_PUK, Some(&rearmed)));
        if stored.is_err() {
            return Sw::MEMORY_FAILURE;
        }
        self.sess.set_pin(false);
        Sw::OK
    }

    /// RESET (INS 0xFB): only with both references blocked.
    fn reset<S: Storage>(&mut self, dev: &Device, fs: &mut Fs<S>, apdu: &Apdu) -> Sw {
        if apdu.p1 != 0x00 || apdu.p2 != 0x00 {
            return Sw::INCORRECT_P1P2;
        }
        let (pin_left, puk_left) = match (retries_left(fs, RETRY_PIN), retries_left(fs, RETRY_PUK))
        {
            (Ok(p), Ok(k)) => (p, k),
            _ => return Sw::REFERENCE_NOT_FOUND,
        };
        if pin_left != 0 || puk_left != 0 {
            return Sw::WRONG_DATA;
        }
        let mut rng = self.rng.borrow_mut();
        if files::reset_files(dev, fs, &mut *rng).is_err() {
            // A half-swept card may have lost the files SELECT's fast path assumes
            // are there, so re-arm the provisioning instead of trusting it — a
            // retried RESET must not answer 6A88 for the rest of the power cycle.
            self.sess.reset();
            self.files_ensured = false;
            return Sw::MEMORY_FAILURE;
        }
        self.sess.reset();
        // reset_files re-provisions the defaults, so they stay present — keep the
        // SELECT fast-path armed rather than forcing a re-scan next SELECT.
        self.files_ensured = true;
        Sw::OK
    }

    /// GENERATE ASYMMETRIC KEY PAIR (INS 0x47). EC runs inline; RSA normally
    /// arrives via the firmware fast-path, with a blocking fallback for host use.
    fn keygen<S: Storage>(
        &mut self,
        dev: &Device,
        fs: &mut Fs<S>,
        apdu: &Apdu,
        res: &mut ResBuf,
    ) -> Sw {
        // The management key outranks everything about the request — its body's
        // length, its template's tag, and its P1P2. A YubiKey 5.7.4 answers
        // `6982` to an unauthenticated GENERATE at every length 0..40, to a
        // template with the wrong tag, to `P1 = 01` and to a P2 naming no slot;
        // only once authenticated does it tell them apart. The same ordering PUT
        // DATA took at `0x08F3`. Our P1P2 strictness is unchanged and sits below,
        // where E140 kept it — the reference ignores both bytes there.
        if !self.sess.has_mgm {
            return Sw::SECURITY_STATUS_NOT_SATISFIED;
        }
        // A missing body is a bad request rather than a length error, the
        // spelling the reference uses for every framing refusal on this command.
        if apdu.data.first() != Some(&TAG_GEN_TEMPLATE) {
            return Sw::WRONG_DATA;
        }
        if apdu.p1 != 0x00 || !(is_key(apdu.p2) || apdu.p2 == SLOT_ATTESTATION) {
            return Sw::INCORRECT_P1P2;
        }
        let req = match keygen::parse_gen_template(apdu.data) {
            Ok(r) => r,
            Err(sw) => return sw,
        };
        if apdu.p2 == SLOT_ATTESTATION && !keygen::valid_f9_template(req.algo, apdu.data, true) {
            return Sw::WRONG_DATA;
        }
        let mut rng = self.rng.borrow_mut();
        match req.algo {
            ALGO_ECCP256 | ALGO_ECCP384 | ALGO_ED25519 | ALGO_X25519 => {
                keygen::generate_ec(dev, fs, &mut *rng, apdu.p2, &req, res)
            }
            ALGO_RSA1024 | ALGO_RSA2048 | ALGO_RSA3072 | ALGO_RSA4096 => {
                keygen::generate_rsa_blocking(dev, fs, &mut *rng, apdu.p2, &req, res)
            }
            _ => Sw::WRONG_DATA,
        }
    }

    /// GET DATA (INS 0xCB).
    fn get_data<S: Storage>(&mut self, fs: &mut Fs<S>, apdu: &Apdu, res: &mut ResBuf) -> Sw {
        // A YubiKey 5.8.0 answers a P1-P2 other than `3FFF`, and a tag list it
        // cannot read, as it answers an object it does not hold: `6A82`.
        if apdu.p1 != 0x3F || apdu.p2 != 0xFF {
            return Sw::FILE_NOT_FOUND;
        }
        let d = apdu.data;
        if d.len() < 3 || d.first() != Some(&TAG_DATA_PATH) {
            return Sw::FILE_NOT_FOUND;
        }
        let l = usize::from(d.get(1).copied().unwrap_or_default());
        if l == 0 || l > 3 {
            return Sw::FILE_NOT_FOUND;
        }
        let Some(path) = d.get(2..2 + l) else {
            return Sw::FILE_NOT_FOUND;
        };
        let mut id: u32 = 0;
        for &b in path {
            id = id << 8 | u32::from(b);
        }
        // Before the object is looked up: an absent one must answer the same
        // 6982 a present one does, or the gate becomes a probe for what the card
        // holds (measured on a YubiKey, both cells, 3 runs).
        if read_needs_pin(id) && !self.sess.has_pin {
            return Sw::SECURITY_STATUS_NOT_SATISFIED;
        }
        if id == DISCOVERY_ID {
            res.extend(DISCOVERY);
            return Sw::OK;
        }
        // An escrowed card reads its management key back here, synthesized from
        // the sealed 0x9B slot; otherwise PRINTED is an ordinary data object.
        if id == PRINTED_ID && mgm_is_protected(fs) {
            return self.get_protected_mgm(fs, res);
        }
        let mut obj = [0u8; objects::RECORD_MAX];
        let n = match object_fid(id) {
            Some(EF_ATTESTATION_CERT) => {
                return match attestation::read(fs, &mut obj) {
                    Ok((_, [])) => Sw::FILE_NOT_FOUND,
                    Ok((_, body)) => match push_tlv(res, TAG_DATA_OBJECT, body) {
                        Ok(()) => Sw::OK,
                        Err(sw) => sw,
                    },
                    Err(sw) => sw,
                };
            }
            // `Storage::read` returns the value's FULL stored length; clamp to the
            // bytes we actually hold. Host writers cap at MAX_OBJECT (put_data), so
            // this only bites a flash-corrupted over-length record.
            Some(fid) => match fs.read(fid, &mut obj[..MAX_OBJECT]) {
                Some(n) if n > 0 => n.min(MAX_OBJECT),
                // No host-provisioned CHUID: synthesize a default so Windows' PIV
                // minidriver has the card GUID it needs to enumerate the slots (a
                // 6A82 here leaves RSA/EC auth "pending" under CAPI). A real PUT DATA
                // persists at this same fid and wins the read above.
                _ if id == CHUID_ID => {
                    let synth = chuid::default_chuid(&self.serial_hash);
                    obj[..chuid::CHUID_LEN].copy_from_slice(&synth);
                    chuid::CHUID_LEN
                }
                _ if id == CCC_ID => {
                    let Some(dst) = obj.get_mut(..ccc::CCC.len()) else {
                        return Sw::EXEC_ERROR;
                    };
                    dst.copy_from_slice(&ccc::CCC);
                    ccc::CCC.len()
                }
                _ => return Sw::FILE_NOT_FOUND,
            },
            None if objects::in_pool(id) => match objects::read(fs, id, &mut obj) {
                Ok(Some(n)) => n,
                Ok(None) => return Sw::FILE_NOT_FOUND,
                Err(sw) => return sw,
            },
            None => return Sw::FILE_NOT_FOUND,
        };
        let Some(object) = obj.get(..n) else {
            return Sw::EXEC_ERROR;
        };
        if push_tlv(res, TAG_DATA_OBJECT, object).is_err() {
            return Sw::WRONG_LENGTH;
        }
        Sw::OK
    }

    /// GET DATA for the PRINTED object (`5FC109`) once protection is enabled (the
    /// caller checks the ADMIN-DATA flag): the PIN-protected management key,
    /// synthesized from the sealed 0x9B auth slot, so there is no second copy at
    /// rest. Never reached without the flag, so the key is not disclosed unless
    /// the user opted in.
    fn get_protected_mgm<S: Storage>(&mut self, fs: &mut Fs<S>, res: &mut ResBuf) -> Sw {
        if !self.sess.has_pin {
            return Sw::SECURITY_STATUS_NOT_SATISFIED;
        }
        let mkek = read_fused(self.mkek_source);
        let Some(dev) = Device::fused(&self.serial_hash, &self.serial_id, &mkek) else {
            return Sw::FUSED_KEY_UNREAD;
        };
        let mut mgm = match mgm_read(&dev, fs) {
            Ok(k) => k,
            Err(sw) => return sw,
        };
        let klen = mgm.key().len();
        // PivmanProtectedData: 88 { 89 <key> }, wrapped in the 53 response object.
        let mut body = Secret::<[u8; 4 + 32]>::zeroed();
        let (Some(dst), Ok(len)) = (body.expose_mut().get_mut(4..4 + klen), u8::try_from(klen))
        else {
            mgm.wipe();
            return Sw::EXEC_ERROR;
        };
        dst.copy_from_slice(mgm.key());
        mgm.wipe();
        body.expose_mut()[..4].copy_from_slice(&[PROTECTED_TAG, len + 2, PROTECTED_MGM_TAG, len]);
        let r = match body.expose().get(..4 + klen) {
            Some(object) if push_tlv(res, TAG_DATA_OBJECT, object).is_ok() => Sw::OK,
            _ => Sw::WRONG_LENGTH,
        };
        body.wipe();
        r
    }

    /// PUT DATA (INS 0xDB, management-gated).
    fn put_data<S: Storage>(&mut self, fs: &mut Fs<S>, apdu: &Apdu) -> Sw {
        // A YubiKey 5.8.0 answers `6982` without the management key whatever the
        // request (a one-byte body is refused before any command runs), then
        // `6A80` to a P1-P2 or a body it cannot take.
        if !self.sess.has_mgm {
            return Sw::SECURITY_STATUS_NOT_SATISFIED;
        }
        if apdu.p1 != 0x3F || apdu.p2 != 0xFF {
            return Sw::WRONG_DATA;
        }
        let Some((path, obj)) = put_data_parts(apdu.data) else {
            return Sw::WRONG_DATA;
        };
        let id = u32::from_be_bytes([0, path[0], path[1], path[2]]);
        let fid = match (path[0], path[1], path[2]) {
            (0x5F, 0xFF, 0x01) => return attestation::put(fs, obj),
            // ADMIN DATA (5FFF00): the protection flags. Plaintext (non-secret).
            (0x5F, 0xFF, 0x00) => EF_PIVMAN_DATA,
            // PRINTED (5FC109) carrying an escrow record: the key it holds is
            // already sealed in the 0x9B slot that GET DATA synthesizes from, and
            // storing the host's copy would leave a management key in plaintext at
            // rest. Acknowledged, not persisted. Ordinary printed information
            // falls through to the generic object below and round-trips.
            (0x5F, 0xC1, 0x09) if is_mgm_escrow(obj) => return Sw::OK,
            // While the escrow is live, PRINTED *is* the escrow: GET DATA answers
            // with the synthesized key, so other content stored under it could
            // never be read back. Refused rather than acknowledged and hidden —
            // and a YubiKey's alternative, overwriting the escrow, loses the only
            // copy of a management key the owner may never have seen.
            // `try_mgm_is_protected`: a probe the medium could not answer reads as
            // "no escrow", and this refusal is then the branch that never runs —
            // the write lands, hidden under the synthesized key it was refused for.
            (0x5F, 0xC1, b @ 0x09) if !obj.is_empty() => match try_mgm_is_protected(fs) {
                Ok(true) => return Sw::CONDITIONS_NOT_SATISFIED,
                Err(sw) => return sw,
                Ok(false) => match data_object_fid(b) {
                    Some(fid) => fid,
                    None => return Sw::WRONG_DATA,
                },
            },
            (0x5F, 0xC1, b) => match data_object_fid(b) {
                Some(fid) => fid,
                None => return put_pooled(fs, id, obj),
            },
            _ if objects::in_pool(id) => return put_pooled(fs, id, obj),
            _ => return Sw::WRONG_DATA,
        };
        if obj.is_empty() {
            return match fs.delete(fid) {
                Ok(()) => Sw::OK,
                Err(_) => Sw::MEMORY_FAILURE,
            };
        }
        if obj.len() > MAX_OBJECT {
            return Sw::WRONG_LENGTH;
        }
        match fs.put(fid, obj) {
            Ok(()) => Sw::OK,
            Err(e) => objects::put_sw(e),
        }
    }

    /// GET METADATA (INS 0xF7, Yubico).
    fn get_metadata<S: Storage>(
        &mut self,
        dev: &Device,
        fs: &mut Fs<S>,
        apdu: &Apdu,
        res: &mut ResBuf,
    ) -> Sw {
        // Kept strict on purpose. A YubiKey 5.7.4 ignores P1 here entirely and
        // serves the full record for `01`, `02`, `80` and `FF` alike (measured,
        // 3 runs) — and ignores P1P2 on INS `47`, `FA`, `FF`, `F6`, `FE`, `FB`,
        // `F9` and `CB` too: the PIN commands' key reference and this command's
        // P2 are the only P1P2 that card judges. Parity does not run this
        // direction — the standing ruling keeps our strictness where the
        // reference is *looser*. (`FD` and `FE` are P1P2-blind on our side as
        // well, so this is the majority of the applet, not all of it.)
        if apdu.p1 != 0x00 {
            return Sw::INCORRECT_P1P2;
        }
        let key_ref = apdu.p2;
        match key_ref {
            REF_PIN | REF_PUK => {
                let (fid, retry, default) = if key_ref == REF_PIN {
                    (EF_PIN, RETRY_PIN, &DEFAULT_PIN)
                } else {
                    (EF_PUK, RETRY_PUK, &DEFAULT_PUK)
                };
                let mut rec = [0u8; PIN_REC_LEN];
                let Some(PIN_REC_LEN) = fs.read(fid, &mut rec) else {
                    return Sw::REFERENCE_NOT_FOUND;
                };
                let is_default = ct_eq(
                    &rec[2..PIN_REC_LEN],
                    dev.pin_derive_verifier(default).expose(),
                );
                let (total, left) = match retries(fs, retry) {
                    Ok(t) => t,
                    Err(sw) => return sw,
                };
                // The algorithm tag every other slot carries, so the record a
                // host parses has one shape whichever reference it named.
                res.extend(&[0x01, 0x01, ALGO_PIN]);
                res.extend(&[0x05, 0x01, is_default as u8]);
                res.extend(&[0x06, 0x02, total, left]);
                Sw::OK
            }
            SLOT_CARDMGM => {
                let mut meta = [0u8; 8];
                let Some(n) = fs.meta_find(key_fid(SLOT_CARDMGM).get(), &mut meta) else {
                    return Sw::REFERENCE_NOT_FOUND;
                };
                if n < 3 {
                    return Sw::REFERENCE_NOT_FOUND;
                }
                let mut mgm = match mgm_read(dev, fs) {
                    Ok(k) => k,
                    Err(sw) => return sw,
                };
                let is_default = ct_eq(mgm.key(), &DEFAULT_MGM);
                mgm.wipe();
                // The record's own algorithm and touch policy: the head only caches them.
                let (algo, touch) = mgm.policy.unwrap_or((meta[0], meta[2]));
                // Tag `05` answers "is this slot as it left the factory", not
                // "are these the factory key bytes" — a YubiKey 5.7.4 clears it
                // when the FACTORY key is written back with `P2 = 0xFE`,
                // measured 2 runs.
                //
                // The touch byte only. `meta[1]` looks like the same argument,
                // but `0x0875` shipped `PINPOLICY_ALWAYS` there and `0x08D7`
                // changed the mint without repairing what was written, so folding
                // it in would clear the flag on every upgraded card still holding
                // the factory key — losing a true warning to make a byte no
                // reference varies agree. `&`, not `&&`: the key compare is
                // `ct_eq` and this must not reintroduce a branch on its result.
                let is_default = is_default & (touch == TOUCHPOLICY_NEVER);
                res.extend(&[0x01, 0x01, algo]);
                res.extend(&[0x02, 0x02, meta[1], touch]);
                res.extend(&[0x05, 0x01, is_default as u8]);
                Sw::OK
            }
            s if is_key(s) => {
                // meta_find gates existence, and SEC-STORE-006 says that is not the
                // same as the key being there: a faulted EF_META drop leaves an
                // ORPHAN head, which both producers report rather than prevent.
                //
                // Over one this answers 9000 with the head and the cached point
                // (EC) or 6400 (RSA), never 6A88 — measured. Kept, because the
                // has_key probe it replaced is a flash fetch per slot per call.
                // Sized to hold a cached EC public point trailing the 4-byte
                // [algo, pin_pol, touch_pol, origin] head (see slot_pubkey_tlv).
                let mut meta = [0u8; 4 + MAX_EC_POINT];
                let Some(n) = fs.meta_find(key_fid(s).get(), &mut meta) else {
                    return Sw::REFERENCE_NOT_FOUND;
                };
                let n = n.min(meta.len());
                if n < 4 {
                    return Sw::REFERENCE_NOT_FOUND;
                }
                res.extend(&[0x01, 0x01, meta[0]]);
                res.extend(&[0x02, 0x02, meta[1], meta[2]]);
                res.extend(&[0x03, 0x01, meta[3]]);
                let Some(head) = meta.get(..n) else {
                    return Sw::REFERENCE_NOT_FOUND;
                };
                self.slot_pubkey_tlv(dev, fs, s, head, res)
            }
            SLOT_ATTESTATION => {
                let mut plain = Secret::<[u8; seal::MAX_PLAIN]>::zeroed();
                let key = match attestation::load(dev, fs, &mut plain) {
                    Ok(Some(key)) => key,
                    Ok(None) => return Sw::REFERENCE_NOT_FOUND,
                    Err(sw) => return sw,
                };
                let mut public = [0; MAX_RSA_BYTES];
                let n = match key.public(&mut public) {
                    Ok(n) => n,
                    Err(sw) => return sw,
                };
                let [algo, pin, touch, origin] = key.head;
                res.extend(&[1, 1, algo, 2, 2, pin, touch, 3, 1, origin]);
                Self::public_tlv(algo, &public, n, res)
            }
            _ => Sw::REFERENCE_NOT_FOUND,
        }
    }

    /// Metadata tag 0x04: the slot public key as `81/82` (RSA) or `86` (EC)
    /// TLVs, the encoding `yubikit` expects.
    fn slot_pubkey_tlv<S: Storage>(
        &mut self,
        dev: &Device,
        fs: &mut Fs<S>,
        slot: u8,
        meta: &[u8],
        res: &mut ResBuf,
    ) -> Sw {
        let mut public = [0u8; MAX_RSA_BYTES];
        let pn = match keygen::slot_public(dev, fs, slot, meta, &mut public) {
            Ok(n) => n,
            Err(sw) => return sw,
        };
        let Some(&algo) = meta.first() else {
            return Sw::EXEC_ERROR;
        };
        Self::public_tlv(algo, &public, pn, res)
    }

    fn public_tlv(algo: u8, public: &[u8], pn: usize, res: &mut ResBuf) -> Sw {
        let Some(public) = public.get(..pn) else {
            return Sw::EXEC_ERROR;
        };
        let mut body = [0u8; MAX_RSA_PUBDO];
        let n = match algo {
            ALGO_RSA1024 | ALGO_RSA2048 | ALGO_RSA3072 | ALGO_RSA4096 => {
                make_rsa_pub_body(public, RSA_PUB_EXP_BE, &mut body)
            }
            _ => {
                let Ok(pn) = u16::try_from(public.len()) else {
                    return Sw::EXEC_ERROR;
                };
                let mut len = [0u8; 3];
                let ll = format_len(pn, &mut len);
                // `86 <len> <point>`, as many bytes as `body` holds.
                let tlv = [0x86].iter().chain(len.iter().take(ll)).chain(public);
                let mut n = 0;
                for (dst, &b) in body.iter_mut().zip(tlv) {
                    *dst = b;
                    n += 1;
                }
                n
            }
        };
        let Some(tlv) = body.get(..n) else {
            return Sw::EXEC_ERROR;
        };
        if push_tlv(res, 0x04, tlv).is_err() {
            return Sw::WRONG_LENGTH;
        }
        Sw::OK
    }

    /// SET MGM KEY (INS 0xFF, management-gated).
    fn set_mgmkey<S: Storage>(&mut self, dev: &Device, fs: &mut Fs<S>, apdu: &Apdu) -> Sw {
        if apdu.p1 != 0xFF {
            return Sw::INCORRECT_P1P2;
        }
        let touch = match apdu.p2 {
            0xFF => TOUCHPOLICY_NEVER,
            0xFE => TOUCHPOLICY_ALWAYS,
            _ => return Sw::INCORRECT_P1P2,
        };
        if !self.sess.has_mgm {
            return Sw::SECURITY_STATUS_NOT_SATISFIED;
        }
        if apdu.nc < 5 {
            return Sw::WRONG_LENGTH;
        }
        let Some(&[algo, key_ref, klen]) = apdu.data.first_chunk::<3>() else {
            return Sw::WRONG_LENGTH;
        };
        let klen = usize::from(klen);
        // The FIPS-style profile refuses *new* 3DES management keys
        // (SP 800-131A); an existing 3DES key still authenticates, so a
        // reflashed device can migrate itself to AES.
        let tdes = cfg!(not(feature = "fips-profile"));
        let len_ok = mgm_key_len(algo) == Some(klen) && (tdes || algo != ALGO_3DES);
        if key_ref != SLOT_CARDMGM || !len_ok {
            return Sw::WRONG_DATA;
        }
        if apdu.nc != 3 + klen {
            return Sw::WRONG_LENGTH;
        }
        let Some(key) = apdu.data.get(3..3 + klen) else {
            return Sw::WRONG_LENGTH;
        };
        // The head and the escrow record are read before anything is written: a read
        // that failed after the key landed answered 6A88 or 6581 over a key in force.
        let mut meta = [0u8; 8];
        match fs.try_meta_find(key_fid(SLOT_CARDMGM).get(), &mut meta) {
            Ok(Some(n)) if n >= 3 => {}
            Ok(_) => return Sw::REFERENCE_NOT_FOUND,
            Err(_) => return Sw::MEMORY_FAILURE,
        }
        let revoke = match escrow_revocation(fs) {
            Ok(r) => r,
            Err(sw) => return sw,
        };
        // One record carries the key, its algorithm and its touch policy, so the
        // change lands whole or not at all. The head is a cache of it that a refused
        // write leaves stale until `files::scan_files`, not a reason to answer 6581.
        let mut rng = self.rng.borrow_mut();
        if mgm_put(dev, fs, &mut *rng, algo, touch, key).is_err() {
            return Sw::MEMORY_FAILURE;
        }
        let _ = fs.meta_add(key_fid(SLOT_CARDMGM).get(), &[algo, meta[1], touch]);
        // Revoke the one-key escrow LAST, mirroring `protect_mgm_key`'s ordering:
        // clearing the flag before its key is really replaced would strand a
        // PRINTED-only owner whenever the seal write fails. ykman re-sets it.
        if let Some((admin, len)) = revoke
            && admin
                .get(..len)
                .is_none_or(|rec| fs.put(EF_PIVMAN_DATA, rec).is_err())
        {
            return Sw::MEMORY_FAILURE;
        }
        Sw::OK
    }

    /// The refusal a MOVE KEY from `from` to `to` gets before anything is read or
    /// written, in the order a YubiKey 5.8.0 judges it; `None` when it may go on.
    fn move_refusal<S: Storage>(fs: &mut Fs<S>, to: u8, from: u8) -> Option<Sw> {
        // The destination, the source, then the pair: one that takes no key `6A80`,
        // one that takes none `6A88`, and a self-move (which would write the key
        // back and then delete it) `6A80`.
        if !is_key(to) && to != 0xFF {
            return Some(Sw::WRONG_DATA);
        }
        if !is_key(from) {
            return Some(Sw::REFERENCE_NOT_FOUND);
        }
        if to == from {
            return Some(Sw::WRONG_DATA);
        }
        // Then the slots, source first: an empty source is `6A88` even onto a key,
        // and a move onto a key is `6A80` with both kept. A probe the medium could
        // not serve is neither empty nor free.
        match fs.try_has_key(key_fid(from)) {
            Ok(true) => {}
            Ok(false) => return Some(Sw::REFERENCE_NOT_FOUND),
            Err(_) => return Some(Sw::MEMORY_FAILURE),
        }
        if to == 0xFF {
            return None;
        }
        match fs.try_has_key(key_fid(to)) {
            Ok(false) => None,
            Ok(true) => Some(Sw::WRONG_DATA),
            Err(_) => Some(Sw::MEMORY_FAILURE),
        }
    }

    /// MOVE KEY (INS 0xF6, Yubico 5.7, management-gated): move (or, to 0xFF,
    /// delete) a key with its metadata. Certificate objects stay where they are, as
    /// a YubiKey 5.8.0 leaves them: carrying one wrote over the destination's own.
    fn move_key<S: Storage>(&mut self, fs: &mut Fs<S>, apdu: &Apdu) -> Sw {
        // The command's whole request is in P1P2, so a body says nothing and is
        // ignored rather than refused — a YubiKey 5.7.4 answers `6982`
        // unauthenticated and `6A88` for an empty source slot authenticated, at
        // every length from 0 to 40 alike. Its own `6700` outranked the
        // management key, which is the ordering E81 ended for PUT DATA.
        if !self.sess.has_mgm {
            return Sw::SECURITY_STATUS_NOT_SATISFIED;
        }
        let (to, from) = (apdu.p1, apdu.p2);
        if let Some(sw) = Self::move_refusal(fs, to, from) {
            return sw;
        }
        // The sealed blob is bound to the device, not the fid, so it moves
        // verbatim. Sized to the largest sealed record (RSA-4096 `P ‖ Q`); a
        // smaller buffer would truncate/overrun-slice a 3072/4096 key's blob.
        let mut blob = Secret::<[u8; seal::MAX_BLOB]>::zeroed();
        // `try_read_key`: the empty-slot answer over a slot the medium merely could
        // not read tells the host the slot is EMPTY, and its next move is to fill it.
        let blob_n = match fs.try_read_key(key_fid(from), blob.expose_mut()) {
            Ok(Some(n)) => n,
            Ok(None) => return Sw::REFERENCE_NOT_FOUND,
            Err(_) => return Sw::MEMORY_FAILURE,
        };
        if to != 0xFF {
            let Some(sealed) = blob.expose().get(..blob_n) else {
                blob.wipe();
                return Sw::MEMORY_FAILURE;
            };
            // Same power-cut ordering as IMPORT: the destination's own origin
            // record goes before its new key, so a tear can never leave the moved
            // key wearing the destination's provenance.
            if let Err(sw) = keygen::drop_slot_meta(fs, to) {
                blob.wipe();
                return sw;
            }
            if fs.put_key(key_fid(to), Sealed::wrap(sealed)).is_err() {
                blob.wipe();
                return Sw::MEMORY_FAILURE;
            }
            // Sized to read the full source record (head + any cached point).
            // The point is carried to the destination best-effort — kept when
            // EF_META has room, else dropped to the head alone (see meta_add_slot).
            // `try_meta_find`: a head the medium could not read is not "this key has
            // no metadata" — the moved key would land at the destination with none,
            // and GET METADATA and the PIN/touch gate both answer off that head.
            let mut meta = [0u8; 4 + MAX_EC_POINT];
            let head = match fs.try_meta_find(key_fid(from).get(), &mut meta) {
                Ok(n) => n,
                Err(_) => {
                    blob.wipe();
                    return Sw::MEMORY_FAILURE;
                }
            };
            if let Some(n) = head {
                let record = meta.get(..n).unwrap_or(&meta);
                if let Err(e) = keygen::meta_add_slot(fs, key_fid(to).get(), record) {
                    blob.wipe();
                    return e;
                }
            }
        }
        // Carry the cached public point to the destination slot (best-effort), then
        // drop the source's — the point is the key's, as its metadata is. Skip it when
        // `to == 0xFF` (the delete sentinel): there is no destination slot, so a put
        // to `pubkey_fid(0xFF)` would only strand an unread `0xD4FF` orphan file.
        if to != 0xFF {
            let mut pk = [0u8; MAX_EC_POINT];
            if let Some(pn) = fs.read(pubkey_fid(from), &mut pk) {
                let _ = fs.put(pubkey_fid(to), pk.get(..pn).unwrap_or(&pk));
            }
        }
        blob.wipe();
        let dropped = fs.delete_key(key_fid(from));
        let _ = fs.delete(pubkey_fid(from));
        // A head left over a key that is GONE is what GET METADATA, and the
        // PIN/touch gate reading the same record, would answer for. One EF_META
        // read can fault where the next lands, so the head earns a retry; the key
        // is read back too, because a `remove` that failed leaves the source
        // holding a live key and that is not an OK move either.
        // The read-back resolves to STILL THERE on a probe the medium could not
        // serve: the collapsed `false` let a failed `remove` answer OK over a key
        // that is still live, which is the shape `Fs::delete` closed one layer up.
        if dropped.is_err()
            && (fs.try_has_key(key_fid(from)).unwrap_or(true)
                || fs.meta_delete(key_fid(from).get()).is_err())
        {
            return Sw::MEMORY_FAILURE;
        }
        Sw::OK
    }
}

/// Largest stored data-object body (certificate objects included): the 3072 bytes a
/// command chain reassembles less the `5C 03 id 53 82 LL LL` header, 3063 as on a
/// YubiKey 5.8.0 (one extended APDU carries 3046).
pub const MAX_OBJECT: usize = 3072 - 9;

/// PUT DATA for an object in the pool: an empty body deletes it, anything else is
/// stored.
fn put_pooled<S: Storage>(fs: &mut Fs<S>, id: u32, obj: &[u8]) -> Sw {
    let stored = if obj.is_empty() {
        objects::delete(fs, id)
    } else {
        objects::write(fs, id, obj)
    };
    match stored {
        Ok(()) => Sw::OK,
        Err(sw) => sw,
    }
}

/// The `5C` path and the `53` object of a PUT DATA body, read as a YubiKey 5.8.0
/// reads them: `5C 03` first, `53` straight after in its shortest length form, and
/// anything past the object ignored. `None` is its `6A80`.
fn put_data_parts(data: &[u8]) -> Option<(&[u8; 3], &[u8])> {
    let rest = data.strip_prefix(&[TAG_DATA_PATH, 3])?;
    let (path, rest) = rest.split_first_chunk::<3>()?;
    let (len, rest) = match rest.strip_prefix(&[TAG_DATA_OBJECT])? {
        [n @ 0..=0x7F, rest @ ..] => (usize::from(*n), rest),
        [0x81, n @ 0x80..=0xFF, rest @ ..] => (usize::from(*n), rest),
        [0x82, hi @ 1..=0xFF, lo, rest @ ..] => (usize::from(*hi) << 8 | usize::from(*lo), rest),
        _ => return None,
    };
    Some((path, rest.get(..len)?))
}

const RETRY_PIN: usize = 0;
const RETRY_PUK: usize = 2;

fn retries<S: Storage>(fs: &mut Fs<S>, idx: usize) -> Result<(u8, u8), Sw> {
    let mut r = [0u8; 4];
    let Some(4) = fs.read(EF_RETRIES, &mut r) else {
        return Err(Sw::REFERENCE_NOT_FOUND);
    };
    match (r.get(idx), r.get(idx + 1)) {
        (Some(&total), Some(&left)) => Ok((total, left)),
        _ => Err(Sw::REFERENCE_NOT_FOUND),
    }
}

fn retries_left<S: Storage>(fs: &mut Fs<S>, idx: usize) -> Result<u8, Sw> {
    retries(fs, idx).map(|(_, l)| l)
}

fn set_retries_left<S: Storage>(fs: &mut Fs<S>, idx: usize, left: u8) -> Result<(), Sw> {
    let mut r = [0u8; 4];
    let Some(4) = fs.read(EF_RETRIES, &mut r) else {
        return Err(Sw::REFERENCE_NOT_FOUND);
    };
    let Some(slot) = r.get_mut(idx + 1) else {
        return Err(Sw::REFERENCE_NOT_FOUND);
    };
    *slot = left;
    fs.put(EF_RETRIES, &r).map_err(|_| Sw::MEMORY_FAILURE)
}

fn reset_counter<S: Storage>(fs: &mut Fs<S>, idx: usize) -> Sw {
    match retries(fs, idx) {
        Ok((total, _)) => match set_retries_left(fs, idx, total) {
            Ok(()) => Sw::OK,
            Err(sw) => sw,
        },
        Err(sw) => sw,
    }
}

/// The `old ‖ new` body of CHANGE REFERENCE DATA / RESET RETRY COUNTER: exactly
/// two [`PIN_WIRE_LEN`] blocks, split at the wire form and not at whatever length
/// the card happens to have stored. Splitting at the stored length is what let an
/// `8 ‖ 6` body mint a reference the wire form cannot present, and sizing the
/// gate off it would leave a card poisoned that way unable to spend its PUK
/// counter — the one precondition `INS FB` RESET has.
fn wire_reference_pair<'a>(apdu: &'a Apdu) -> Option<(&'a [u8], &'a [u8])> {
    (apdu.nc == 2 * PIN_WIRE_LEN).then(|| apdu.data.split_at(PIN_WIRE_LEN))
}

/// Boot-pass migration: re-seal every sealed PIV key slot under the OTP kbase
/// (no-op without the OTP key). PIN/PUK verifiers migrate lazily at their own
/// verify instead — they are one-way derivations of the PIN. Answers whether a
/// slot is left under the chip-serial arm.
pub fn migrate_kbase<S: Storage>(dev: &Device, fs: &mut Fs<S>, rng: &mut dyn Rng) -> bool {
    seal::migrate_kbase(dev, fs, rng)
}

/// Verify a PIN/PUK against its stored verifier, with the retry dance —
/// decrement on mismatch (`63Cx`, `6983` at zero), reset on success.
/// Refines `CfbKeyRetryLattice!NoAuthWhenBlocked` — SEC-LAT-001.
/// Refines `CfbKeyRetryLattice!WrongAttemptIsCharged` — SEC-LAT-002.
fn check_ref<S: Storage>(dev: &Device, fs: &mut Fs<S>, fid: u16, retry: usize, pin: &[u8]) -> Sw {
    let (total, left) = match retries(fs, retry) {
        Ok(t) => t,
        Err(sw) => return sw,
    };
    if left == 0 {
        return Sw::PIN_BLOCKED;
    }
    let mut rec = [0u8; PIN_REC_LEN];
    let Some(PIN_REC_LEN) = fs.read(fid, &mut rec) else {
        return Sw::MEMORY_FAILURE;
    };
    // Spend the attempt BEFORE comparing, and read the counter back before
    // trusting it — `cfbk-fido`'s `spend_and_verify_pin_hash` and the OTP fuse
    // writes do the same. This single write is the anti-bruteforce gate, and
    // comparing first left a window in which a write that *silently* did not
    // land (a glitch, a partial program) answered `63Cx` to a wrong PIN and
    // `9000` to the right one with the counter frozen — unlimited guesses at
    // full speed. Ordering is what closes it, not the read-back alone: on a
    // full counter the success path rewrites the value it already holds, so a
    // read-back after the comparison is satisfied by a store that stored
    // nothing. The cost is that a power cut here spends a retry the holder did
    // not use, which is the direction to fail in.
    if set_retries_left(fs, retry, left - 1).is_err() {
        return Sw::MEMORY_FAILURE;
    }
    match retries_left(fs, retry) {
        Ok(n) if n == left - 1 => {}
        _ => return Sw::MEMORY_FAILURE,
    }
    let ver = dev.pin_derive_verifier(pin);
    let mut matched = ct_eq(ver.expose(), &rec[2..PIN_REC_LEN]);
    if !matched
        && dev.otp_key.is_some()
        && ct_eq(
            dev.without_otp().pin_derive_verifier(pin).expose(),
            &rec[2..PIN_REC_LEN],
        )
    {
        // kbase-migration fallback: the correct PIN against a verifier stored
        // before the OTP key was provisioned — re-store it under the OTP arm
        // (sealed key slots migrate in the boot pass, not here).
        // Re-arm the one-shot at-rest lap: the verifier the write below supersedes
        // is keyed under the pre-OTP arm, which the public chip serial alone derives
        // (cfbk-fs `EF_HARDENED` invariant; audit run-35). Ahead of the write and
        // gating it — the two are separate appends, and neither a reset between them
        // nor a medium that refuses the re-arm may leave the marker over the copy.
        let Ok(rearmed) = cfbk_fs::request_rescrub(fs) else {
            return Sw::MEMORY_FAILURE;
        };
        if put_pin_verifier(dev, fs, fid, pin, Some(&rearmed)).is_err() {
            return Sw::MEMORY_FAILURE;
        }
        matched = true;
    }
    if matched {
        if set_retries_left(fs, retry, total).is_err() {
            return Sw::MEMORY_FAILURE;
        }
        return Sw::OK;
    }
    let left = left - 1;
    if left == 0 {
        Sw::PIN_BLOCKED
    } else {
        Sw::retries(left)
    }
}

/// Which PIV reference a change/verify targets — the application PIN or the PUK.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PinRef {
    Pin,
    Puk,
}

impl PinRef {
    fn fid_retry(self) -> (u16, usize) {
        match self {
            PinRef::Pin => (EF_PIN, RETRY_PIN),
            PinRef::Puk => (EF_PUK, RETRY_PUK),
        }
    }
}

/// Pad a collected numeric PIN/PUK (`1..=8` bytes) to the 8-byte PIV wire form
/// (trailing `0xFF`), matching ykman / yubico-piv-tool. On-device (panel) entry
/// MUST store the verifier over this padded form, or a host `VERIFY` — which
/// always pads — will not match. `None` for empty / over-long input.
pub fn pad_pin(entered: &[u8]) -> Option<Secret<[u8; PIN_WIRE_LEN]>> {
    if entered.is_empty() || entered.len() > PIN_WIRE_LEN {
        return None;
    }
    let mut out = Secret::new([0xFFu8; PIN_WIRE_LEN]);
    out.expose_mut()
        .get_mut(..entered.len())?
        .copy_from_slice(entered);
    Some(out)
}

/// The rule for a NEW PIN or PUK value: SP 800-73-4 §2.4.3 puts the reference at
/// 6-8 bytes, `0xFF`-padded to 8. Only the length half is enforced, and that is
/// deliberate — a YubiKey 5.7.4 accepts a non-digit reference on both the PIN and
/// the PUK (measured), hosts are written against it, and the length is the half
/// that matters anyway: it is what makes the search space larger than the retry
/// counter. Without it the card accepted a 3-digit PIN as its own credential —
/// 1000 candidates against three tries.
fn check_new_reference(new: &[u8]) -> Result<(), Sw> {
    // The RAW slice is what gets stored: `put_pin_verifier` takes its length as
    // the record's own. So the wire form is the rule, not a bound — anything
    // shorter or longer is stored at that length and becomes a reference no
    // conformant host can ever present, i.e. the card wedged until a factory
    // reset. This is the one owner: panel callers reach it through [`pad_pin`].
    if new.len() != PIN_WIRE_LEN {
        return Err(Sw::WRONG_DATA);
    }
    // Trailing padding is not part of the value. `0xFF` is unambiguous here even
    // though non-digits are allowed: it is the pad byte the wire form defines.
    let len = new.iter().rposition(|&b| b != PIN_PAD).map_or(0, |i| i + 1);
    if !(PIN_MIN_LEN..=PIN_WIRE_LEN).contains(&len) {
        return Err(Sw::WRONG_DATA);
    }
    Ok(())
}

/// Change a PIN or PUK: verify `old` (burns a retry on mismatch, exactly like the
/// CHANGE REFERENCE DATA APDU), then store `new`. Shared by that handler and the
/// on-device panel flow; panel callers pad both via [`pad_pin`] first so the
/// stored verifier matches the host's padded wire form.
pub fn change_reference<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    which: PinRef,
    old: &[u8],
    new: &[u8],
) -> Sw {
    let (fid, retry) = which.fid_retry();
    // The OLD reference is judged first: a YubiKey spends a retry on a wrong one
    // whether or not the new value is well formed, and only a correct old value
    // reaches the format check. SP 800-85A-4 C.2.2.1's "the retry counter remains
    // unchanged" is about exactly that case, and it holds.
    match check_ref(dev, fs, fid, retry, old) {
        Sw::OK => {}
        sw => return sw,
    }
    if let Err(sw) = check_new_reference(new) {
        return sw;
    }
    if put_pin_verifier(dev, fs, fid, new, None).is_err() {
        return Sw::MEMORY_FAILURE;
    }
    Sw::OK
}

/// Unblock the PIN with the PUK (RESET RETRY COUNTER): verify `puk`, set the PIN to
/// `new`, and reset the PIN retry counter. Shared by the APDU handler and the panel.
/// Refines `CfbKeyRetryLattice!BudgetRisesOnlyWithItsSecret` — SEC-LAT-003.
pub fn unblock_pin_with_puk<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    puk: &[u8],
    new: &[u8],
) -> Sw {
    match check_ref(dev, fs, EF_PUK, RETRY_PUK, puk) {
        Sw::OK => {}
        sw => return sw,
    }
    if let Err(sw) = check_new_reference(new) {
        return sw;
    }
    // Re-arm the one-shot at-rest lap (cfbk-fs `EF_HARDENED`): only the PUK is
    // verified here, so a PIN blocked before it ever migrated is superseded while
    // still keyed under the pre-OTP arm. Before the write and gating it — a reset
    // between the two appends must not be able to keep the marker, and a medium that
    // refuses the re-arm reaches that state outright.
    let Ok(rearmed) = cfbk_fs::request_rescrub(fs) else {
        return Sw::MEMORY_FAILURE;
    };
    let stored = put_pin_verifier(dev, fs, EF_PIN, new, Some(&rearmed));
    if stored.is_err() {
        return Sw::MEMORY_FAILURE;
    }
    reset_counter(fs, RETRY_PIN)
}

/// Remaining verify attempts for the PIN or PUK — for on-panel status display.
pub fn reference_retries_left<S: Storage>(fs: &mut Fs<S>, which: PinRef) -> Option<u8> {
    let (_, retry) = which.fid_retry();
    retries_left(fs, retry).ok()
}

/// Verify the PIN or PUK against its stored verifier — the retry dance (burns an attempt on
/// mismatch → `63Cx` / `6983`, resets on success). For the on-panel change/unblock flows to
/// gate on the *current* secret before collecting the new one; the host VERIFY APDU stays
/// its own path. Callers mirroring the host wire pad via [`pad_pin`] first.
///
/// It takes no session state on purpose: this is the *old-secret* check of a
/// CHANGE REFERENCE DATA / RESET RETRY COUNTER, and a YubiKey 5.7.4 keeps the
/// card's standing PIN status through a failed one — even the attempt that blocks
/// the reference. Only VERIFY revokes; the pair is pinned by
/// `only_a_failed_verify_revokes_the_standing_one`.
pub fn verify_reference<S: Storage>(dev: &Device, fs: &mut Fs<S>, which: PinRef, pin: &[u8]) -> Sw {
    let (fid, retry) = which.fid_retry();
    check_ref(dev, fs, fid, retry, pin)
}

/// Whether a PRINTED body is exactly a PivmanProtectedData escrow record —
/// `88 L1 { 89 L2 <key> }`, nothing around it, `L2` a management-key length.
/// Matched exactly rather than scanned for: a `find_tag` scan swallows ordinary
/// printed information that happens to carry those tags, which is the very
/// defect this arm sits beside, and misses a `88` the host nested one level down.
fn is_mgm_escrow(obj: &[u8]) -> bool {
    let [PROTECTED_TAG, outer, PROTECTED_MGM_TAG, klen, ..] = *obj else {
        return false;
    };
    let (outer, klen) = (outer as usize, klen as usize);
    obj.len() == 2 + outer && outer == 2 + klen && is_mgm_key_len(klen)
}

/// A length a 9B management key can have — [`mgm_key_len`]'s image.
fn is_mgm_key_len(len: usize) -> bool {
    [ALGO_3DES, ALGO_AES128, ALGO_AES192, ALGO_AES256]
        .iter()
        .any(|&algo| mgm_key_len(algo) == Some(len))
}

/// Whether the management key is marked PIN-protected (the ADMIN-DATA `0x02`
/// flag). The PRINTED object only yields the key when this is set, so a default
/// or plain management key is never PIN-readable.
///
/// Collapsing, and only for GET DATA, where an unreadable record costs the `6A82`
/// an absent object already answers. The other direction is the one that must not
/// happen there: a `true` over no escrow would synthesize the LIVE management key
/// for the PIN. Every site that writes on the answer takes
/// [`try_mgm_is_protected`].
fn mgm_is_protected<S: Storage>(fs: &mut Fs<S>) -> bool {
    try_mgm_is_protected(fs).unwrap_or(false)
}

/// [`mgm_is_protected`] with the failed probe kept apart from the absence.
fn try_mgm_is_protected<S: Storage>(fs: &mut Fs<S>) -> Result<bool, Sw> {
    // Sized to hold a real ykman PivmanData (flags + 16-byte salt + 4-byte timestamp ≈ 29B);
    // `Storage::read` returns the value's FULL stored length, so clamp to the bytes we hold
    // before slicing — a larger record must not panic, and an unparsable one fails closed
    // (read as not protected), the safe direction.
    let mut obj = [0u8; 64];
    let Some(n) = fs
        .try_read(EF_PIVMAN_DATA, &mut obj)
        .map_err(|_| Sw::MEMORY_FAILURE)?
    else {
        return Ok(false);
    };
    let body = obj.get(..n).unwrap_or(&obj);
    Ok(find_tag(pivman_inner(body), PIVMAN_FLAGS_TAG as u16)
        .and_then(|f| f.first())
        .is_some_and(|flags| flags & PIVMAN_FLAG_MGM_PROTECTED != 0))
}

/// The record that revokes the PIN-readable escrow: ADMIN DATA with its `0x02`
/// flag cleared and the rest carried forward ([`pivman_set_protected`] with the
/// bit off). `None` without the flag, so a host's PivmanData is only rewritten
/// when there is an escrow to revoke.
///
/// Fallible on BOTH probes: a record read absent out of a fault leaves the flag
/// standing over the host's own new key — PIN-readable, under the `9000` that
/// says revoked. Its one caller reads it before it writes the key.
fn escrow_revocation<S: Storage>(fs: &mut Fs<S>) -> Result<Option<([u8; PIVMAN_MAX], usize)>, Sw> {
    if !try_mgm_is_protected(fs)? {
        return Ok(None);
    }
    // Sized as in `try_mgm_is_protected`: a real ykman record (flags + salt + timestamp).
    let mut prior = [0u8; 64];
    let Some(n) = fs
        .try_read(EF_PIVMAN_DATA, &mut prior)
        .map_err(|_| Sw::MEMORY_FAILURE)?
    else {
        return Ok(None);
    };
    let mut admin = [0u8; PIVMAN_MAX];
    let len = pivman_rebuild(prior.get(..n).unwrap_or(&prior), false, &mut admin);
    Ok(Some((admin, len)))
}

/// Replace the PIV management key with a fresh random AES-256 key and mark it
/// PIN-protected (the ykman `--protect` model): the key is sealed in the 0x9B
/// auth slot and the ADMIN-DATA flag is set, so a host reads it back from the
/// PRINTED object (`5FC109`) after a PIN VERIFY. The user never sees the key.
/// Shared by the on-panel "Protect management key" action — physical presence at
/// the trusted panel is the authorisation (no prior management-key auth).
///
/// SECURITY: after this, the PIV PIN **alone** grants management access (it
/// unlocks the random mgmt key), exactly as YubiKey's `--protect`. Caller-gated
/// behind the device PIN + a deliberate hold on the panel.
///
/// Power-cut ordering: the key's record is written before the ADMIN flag, so a torn
/// write leaves the flag clear → PRINTED reads absent (fail-closed, no half-key
/// disclosure). Re-running this (or a PIV factory reset) recovers: the only prior
/// state it reads is the touch byte, and an absent one resolves to the default.
///
/// The ADMIN-DATA record is rebuilt from any prior host-written one
/// (`pivman_set_protected`): the PIN-change timestamp and unrelated flag bits
/// survive, so on-panel protect no longer discards a host's PivmanData. A touch
/// gate raised with `SET MGM KEY P2 = 0xFE` survives too — see below.
pub fn protect_mgm_key<S: Storage>(dev: &Device, fs: &mut Fs<S>, rng: &mut dyn Rng) -> Sw {
    // Read any existing PivmanData up front (before the writes below), so the new
    // record can carry its timestamp / flags forward.
    let mut prior_buf = [0u8; 64];
    let Ok(prior_len) = fs.try_read(EF_PIVMAN_DATA, &mut prior_buf) else {
        return Sw::MEMORY_FAILURE;
    };
    let prior = match prior_len {
        Some(n) => prior_buf.get(..n).unwrap_or(&prior_buf),
        None => &[][..],
    };
    let mut admin = [0u8; PIVMAN_MAX];
    let admin_len = pivman_set_protected(prior, &mut admin);

    // The one thing about the slot this action was not asked to change. Only
    // `SET MGM KEY P2 = 0xFE` raises the gate, and it is a setting rather than a
    // property of the key bytes, so re-keying does not retire it; anything but a
    // stored ALWAYS resolves to the published default, which keeps a spurious or
    // torn record from inventing one.
    // `try_meta_find`, not `meta_find`: a head the medium could not read answers the
    // same `None` as one that was never written, and the default it resolves to is
    // TOUCHPOLICY_NEVER — so a faulted probe would retire the owner's touch gate on
    // the way through, and the rebuild below would make that permanent.
    let mut cur = [0u8; 8];
    let Ok(head) = fs.try_meta_find(key_fid(SLOT_CARDMGM).get(), &mut cur) else {
        return Sw::MEMORY_FAILURE;
    };
    // The record's own touch policy where it seals one; the head caches it. A read
    // the flash failed is no absent record: the head's word then could drop a gate
    // only the record carries. One no arm opens is re-keyed, as it always was.
    let stored = match mgm_read(dev, fs) {
        Ok(k) => k.policy.map(|(_, t)| t),
        Err(sw)
            if sw == Sw::REFERENCE_NOT_FOUND
                && !matches!(fs.try_has_key(key_fid(SLOT_CARDMGM)), Ok(false)) =>
        {
            return Sw::MEMORY_FAILURE;
        }
        Err(_) => None,
    };
    let touch = match stored.or(head.filter(|&n| n >= 3).map(|_| cur[2])) {
        Some(TOUCHPOLICY_ALWAYS) => TOUCHPOLICY_ALWAYS,
        _ => TOUCHPOLICY_NEVER,
    };

    let mut key = Secret::<[u8; 32]>::zeroed();
    rng.fill(key.expose_mut());
    let sealed = mgm_put(dev, fs, rng, ALGO_AES256, touch, key.expose());
    key.wipe();
    if sealed.is_err() {
        return Sw::MEMORY_FAILURE;
    }
    // A cache of the record: a refused write must not stop the flag below, without
    // which the new key is reachable by no one.
    let _ = fs.meta_add(
        key_fid(SLOT_CARDMGM).get(),
        &[ALGO_AES256, MGM_PIN_POLICY, touch],
    );
    let Some(record) = admin.get(..admin_len) else {
        return Sw::MEMORY_FAILURE;
    };
    if fs.put(EF_PIVMAN_DATA, record).is_err() {
        return Sw::MEMORY_FAILURE;
    }
    Sw::OK
}

/// Rebuild the PivmanData (ADMIN DATA) record with the MGM_PROTECTED flag forced
/// on. See [`pivman_rebuild`].
pub(crate) fn pivman_set_protected(prior: &[u8], out: &mut [u8; PIVMAN_MAX]) -> usize {
    pivman_rebuild(prior, true, out)
}

/// Rebuild the PivmanData (ADMIN DATA) record for the given PIN-protected-mgmt
/// state from an arbitrary `prior` record, writing the encoded object into `out`
/// and returning its length. The MGM_PROTECTED flag is forced to `protected`; any
/// other flag bits and the PIN-change timestamp (`0x83`) in `prior` are carried
/// forward; the derived-key salt (`0x82`) is deliberately dropped.
///
/// Dropping the salt mirrors ykman's `--protect`: once the management key is a
/// fresh random device-sealed key it is no longer derived from PIN+salt, so a
/// left-over salt would only mislead a host into the derivation path. A malformed
/// `prior` contributes nothing (flags default to 0, no timestamp) and never
/// panics — the record is always a well-formed `80 { 81 .. }`.
fn pivman_rebuild(prior: &[u8], protected: bool, out: &mut [u8; PIVMAN_MAX]) -> usize {
    let inner = pivman_inner(prior);
    let prior_flags = find_tag(inner, PIVMAN_FLAGS_TAG as u16)
        .and_then(|f| f.first().copied())
        .unwrap_or(0);
    let flags = if protected {
        prior_flags | PIVMAN_FLAG_MGM_PROTECTED
    } else {
        prior_flags & !PIVMAN_FLAG_MGM_PROTECTED
    };
    let ts = find_tag(inner, PIVMAN_TS_TAG as u16)
        .map(|t| t.get(..PIVMAN_TS_MAX).unwrap_or(t))
        .unwrap_or(&[]);

    // Body = 81 01 <flags> [83 <len> <ts>]; outer = 80 <body_len> <body>.
    let mut body = [0u8; 3 + 2 + PIVMAN_TS_MAX];
    body[..3].copy_from_slice(&[PIVMAN_FLAGS_TAG, 0x01, flags]);
    let mut n = 3;
    if !ts.is_empty()
        && let Some(value) = body.get_mut(5..5 + ts.len())
    {
        value.copy_from_slice(ts);
        body[3] = PIVMAN_TS_TAG;
        body[4] = u8::try_from(ts.len()).unwrap_or(u8::MAX);
        n += 2 + ts.len();
    }
    out[0] = PIVMAN_TAG;
    out[1] = u8::try_from(n).unwrap_or(u8::MAX);
    if let (Some(dst), Some(src)) = (out.get_mut(2..2 + n), body.get(..n)) {
        dst.copy_from_slice(src);
    }
    2 + n
}

/// The inner TLV run of a `80 <len> { .. }` PivmanData record, clamped to what `record`
/// holds; empty for anything else.
fn pivman_inner(record: &[u8]) -> &[u8] {
    match (record.first(), record.get(1), record.get(2..)) {
        (Some(&PIVMAN_TAG), Some(&len), Some(rest)) => rest.get(..usize::from(len)).unwrap_or(rest),
        _ => &[],
    }
}

/// Constant-time slice equality (length public).
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    cfbk_crypto::ct_eq(a, b)
}

/// Append `tag { payload }` with a DER length to `res`.
pub(crate) fn push_tlv(res: &mut ResBuf, tag: u8, payload: &[u8]) -> Result<(), Sw> {
    let len = u16::try_from(payload.len()).map_err(|_| Sw::WRONG_LENGTH)?;
    let mut ll = [0u8; 3];
    let n = format_len(len, &mut ll);
    let head = ll.get(..n).ok_or(Sw::WRONG_LENGTH)?;
    if !res.push(tag) || !res.extend(head) || !res.extend(payload) {
        return Err(Sw::WRONG_LENGTH);
    }
    Ok(())
}

/// Build the GENERAL AUTHENTICATE response `7C { tag payload }`.
pub(crate) fn dyn_auth_resp(res: &mut ResBuf, tag: u8, payload: &[u8]) -> Result<(), Sw> {
    let len = u16::try_from(payload.len()).map_err(|_| Sw::WRONG_LENGTH)?;
    let mut ll = [0u8; 3];
    let inner = u16::try_from(1 + format_len(len, &mut ll) + payload.len())
        .map_err(|_| Sw::WRONG_LENGTH)?;
    let mut oll = [0u8; 3];
    let on = format_len(inner, &mut oll);
    let head = oll.get(..on).ok_or(Sw::WRONG_LENGTH)?;
    if !res.push(TAG_DYN_AUTH) || !res.extend(head) {
        return Err(Sw::WRONG_LENGTH);
    }
    push_tlv(res, tag, payload)
}

/// Wrap a DER certificate as the Yubico certificate object
/// `70 { cert } 71 { 0 } FE { }` (uncompressed).
pub fn wrap_cert_object(cert: &[u8], out: &mut [u8]) -> usize {
    // A certificate is at most `x509::MAX_CERT`, far below the 65,535 a length holds.
    let mut ll = [0u8; 3];
    let n = format_len(u16::try_from(cert.len()).unwrap_or(u16::MAX), &mut ll);
    let object = [0x70]
        .iter()
        .chain(ll.iter().take(n))
        .chain(cert)
        .chain(&[0x71, 0x01, 0x00, 0xFE, 0x00]);
    let mut p = 0;
    for (dst, &b) in out.iter_mut().zip(object) {
        *dst = b;
        p += 1;
    }
    p
}

/// Kani proof harnesses (`cargo kani -p cfbk-piv`): exhaustive over every input up
/// to the stated bound, where the unit tests only sample.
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

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation,
    reason = "a test's fixture is its own bound, and a panic is its failure report"
)]
#[path = "reselect_tests.rs"]
mod reselect_tests;

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation,
    reason = "a test's fixture is its own bound, and a panic is its failure report"
)]
#[path = "challenge_tests.rs"]
mod challenge_tests;

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation,
    reason = "a test's fixture is its own bound, and a panic is its failure report"
)]
#[path = "dying_tests.rs"]
mod dying_tests;
