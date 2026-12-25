// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! GENERAL AUTHENTICATE (INS 0x87): management-key mutual/single auth (3DES/AES
//! witness–challenge–response), slot private-key operations (raw RSA — blinded
//! with a CRT-fault check — and ECDSA over a host digest), and ECDH via tag
//! 0x85 (the operation `ykman calculate_secret` performs). Every private-key
//! operation enforces the key's stored touch policy ([`check_touch`]), requested
//! once per logical operation (mutual auth touches at the witness step only);
//! a witness mismatch fails closed; symmetric operations are 9B-only.

use cfbk_crypto::{
    Device, aes_ecb_decrypt_block, aes_ecb_encrypt_block, des3_decrypt_block, des3_encrypt_block,
};
use cfbk_ec::PrivKey;
use cfbk_fs::{Fs, Storage};
use cfbk_rsa::crt;
use cfbk_sdk::tlv::{Tlv, find_tag};
use cfbk_sdk::{Presence, ResBuf, Rng, Sw, UserPresence};
use cfbk_secret::Secret;

use crate::files::*;
use crate::keygen;
use crate::seal;
use crate::x509;
use crate::{ChallengeKind, Session, ct_eq, dyn_auth_resp};

enum Dir {
    Encrypt,
    Decrypt,
}

/// Enforce the slot/management-key touch policy before a private-key operation.
/// `NEVER` passes through; every other byte — `ALWAYS`, `CACHED` (treated as
/// ALWAYS: with no wall clock the 15-second window cannot be honoured, so it errs
/// strict) and anything an older build stored — requires a physical touch, and a
/// non-confirmation fails the operation.
fn check_touch(policy: u8, presence: &mut dyn UserPresence) -> Result<(), Sw> {
    // `NEVER` is the only value that skips the prompt. Listing the values that
    // *require* one instead made every other byte — an explicit `DEFAULT`, or a
    // record an older build stored verbatim — mean "no touch", while `info`
    // rendered it "Default" and the attestation extension carried it as written
    // (audit run-34 #18). New keys can no longer hold such a byte; this is the
    // read side of the same invariant, so a legacy one is not a hole either.
    if policy == TOUCHPOLICY_NEVER {
        return Ok(());
    }
    match presence.request(cfbk_sdk::Confirm::titled("Use PIV key?")) {
        Presence::Confirmed => Ok(()),
        _ => Err(Sw::SECURITY_STATUS_NOT_SATISFIED),
    }
}

/// Refines `CfbKeyAppletPolicies!PivOperationNeedsSlotPolicy` — SEC-POL-001.
/// Refines `CfbKeyAppletSeams!NoKeyOpOnTheAdminStatus` — SEC-SEAM-003.
/// Whether the session satisfies a slot's resolved PIN policy. Only `NEVER`
/// skips the PIN; listing known gated values made unknown bytes ungated.
fn pin_satisfied(sess: &Session, pinpol: u8) -> bool {
    match pinpol {
        PINPOLICY_NEVER => true,
        // "verified every time immediately before" (SP 800-73-4 pt1 §3.2.1 Table 5):
        // the VERIFY must also be unspent — see [`GenAuth::spend_pin`].
        PINPOLICY_ALWAYS => sess.has_pin && sess.pin_fresh,
        _ => sess.has_pin,
    }
}

/// One ECB block under the management key; `data` is `chal_len` bytes.
fn mgm_crypt(algo: u8, key: &[u8], data: &mut [u8], dir: Dir) -> Result<(), Sw> {
    match algo {
        ALGO_3DES => {
            let key: &[u8; 24] = key.try_into().map_err(|_| Sw::MEMORY_FAILURE)?;
            let block: &mut [u8; 8] = data.try_into().map_err(|_| Sw::WRONG_DATA)?;
            match dir {
                Dir::Encrypt => des3_encrypt_block(key, block),
                Dir::Decrypt => des3_decrypt_block(key, block),
            }
            Ok(())
        }
        _ => {
            let block: &mut [u8; 16] = data.try_into().map_err(|_| Sw::WRONG_DATA)?;
            match dir {
                Dir::Encrypt => aes_ecb_encrypt_block(key, block),
                Dir::Decrypt => aes_ecb_decrypt_block(key, block),
            }
            .map_err(|_| Sw::MEMORY_FAILURE)
        }
    }
}

/// Shared context for one GENERAL AUTHENTICATE call: the session, device, flash,
/// RNG and presence, plus the resolved per-request parameters. The four tag
/// operations are methods so each takes only its own tag data (and the response
/// buffer), keeping [`general_authenticate`] a thin dispatcher.
struct GenAuth<'c, S: Storage> {
    sess: &'c mut Session,
    dev: &'c Device<'c>,
    fs: &'c mut Fs<S>,
    rng: &'c mut dyn Rng,
    presence: &'c mut dyn UserPresence,
    algo: u8,
    /// The algorithm the slot's key was stored under (`meta[0]`).
    slot_algo: u8,
    key_ref: u8,
    pin_policy: u8,
    touch_policy: u8,
    chal_len: usize,
}

impl<S: Storage> GenAuth<'_, S> {
    /// Spend the PIN freshness an ALWAYS slot reads. Measured on a YubiKey 5.7.4: a
    /// private-key operation at any PIN-gated slot closes every ALWAYS slot, and
    /// nothing clears the PIN's own status — 9B included, hence `is_key`.
    /// Refines `CfbKeyAppletPolicies!PivAlwaysSpendsFreshness` — SEC-POL-002.
    fn spend_pin(&mut self) {
        if self.pin_policy != PINPOLICY_NEVER && is_key(self.key_ref) {
            self.sess.pin_fresh = false;
        }
    }

    /// The slot's EC key, bound to the algorithm the host asked for — and the point
    /// of no return for [`Self::spend_pin`]. Measured on a YubiKey 5.7.4: once a
    /// request reaches the key the freshness is gone whether the computation then
    /// succeeds or not (a garbage ECDH point costs it), while a wrong algorithm, an
    /// unprovisioned slot or a denied touch never reaches it and costs nothing.
    fn load_ec(&mut self) -> Result<PrivKey, Sw> {
        let key = seal::load_ec_key(self.dev, self.fs, key_fid(self.key_ref))?;
        // Defence in depth: [`Self::algo_is_the_keys`] already refused a mismatch
        // before this call, off the stored head rather than the sealed key.
        let want = keygen::curve_for_algo(self.algo).ok_or(Sw::WRONG_DATA)?;
        if key.curve() != want {
            return Err(Sw::WRONG_DATA);
        }
        self.spend_pin();
        Ok(key)
    }

    /// The requested algorithm must be the one the slot's key was stored under.
    /// Judged before the touch and before the load, so a mismatch neither prompts
    /// nor spends: measured on a YubiKey 5.7.4, 2 runs over nine cells — a P-256
    /// slot addressed as ECCP384, RSA-2048 or Ed25519, an ECDH asked at `9B` or at
    /// an RSA/AES slot, and an empty `81` at a key slot under any symmetric
    /// algorithm — every one of them `6A80`, spending nothing. Ours answered
    /// `6A86`, and `6581` for the RSA arm, whose seal read ran first. Without it
    /// the RSA arm also had no algorithm check at all: an RSA-2048 request at an
    /// RSA-3072 slot loaded the 3072 key and spent before refusing on length.
    ///
    /// Inside the RSA family the byte may differ, and has to. SP 800-73 has no id
    /// for RSA-3072 or RSA-4096 — `0x05`/`0x16` are Yubico's — so a host holding
    /// only the standard table can name such a key by no byte the card would
    /// accept, and Windows' own PIV minidriver is exactly that host: it answers
    /// `SCARD_E_INVALID_PARAMETER` and the key is unusable, which is what issue
    /// #79 turned out to be. A YubiKey 5.7.4 insists on the exact byte (measured,
    /// nine cells at a provisioned slot: only its own id is `9000`) and is itself
    /// unusable for an RSA-4096 key under that minidriver — measured on one, same
    /// error. So this diverges from the reference deliberately, in the direction
    /// of the key working.
    ///
    /// What the byte still never chooses is the key or its size: both come from
    /// the slot. That is why the body is pinned to the SLOT's modulus here — the
    /// relaxation admits a host that names the family, not one that names a
    /// different key — and why it is judged here rather than at the load, so a
    /// mismatch still neither prompts for a touch nor spends the freshness.
    fn algo_is_the_keys(&self, body: &[u8]) -> Result<(), Sw> {
        if self.algo == self.slot_algo {
            return Ok(());
        }
        match (
            keygen::rsa_size_from_algo(self.algo),
            keygen::rsa_size_from_algo(self.slot_algo),
        ) {
            (Some(_), Some(want)) if body.len() == want => Ok(()),
            _ => Err(Sw::WRONG_DATA),
        }
    }

    /// Start a management-key handshake: record the outstanding challenge and
    /// drop any standing 9B status — measured on a YubiKey 5.7.4, a step 1
    /// revokes and nothing else at 9B does. 9B-only; both callers check.
    fn begin_handshake(&mut self, kind: ChallengeKind) {
        self.sess.has_challenge = true;
        self.sess.chal_kind = kind;
        self.sess.chal_algo = self.algo;
        self.sess.has_mgm = false;
    }

    /// t80 mutual auth: step 1 (empty witness) returns an encrypted witness under
    /// the management key; step 2 verifies the returned witness and answers the
    /// host challenge. Only a `MutualWitness` this device issued may be verified.
    fn mutual_auth(
        &mut self,
        mgm: &[u8],
        w: &[u8],
        host_chal: Option<&[u8]>,
        res: &mut ResBuf,
    ) -> Result<(), Sw> {
        if w.is_empty() {
            // Mutual auth step 1: return the encrypted witness. The touch is
            // requested here (the start of the handshake) so step 2 needs no
            // second one.
            if self.key_ref != SLOT_CARDMGM {
                return Err(Sw::WRONG_DATA);
            }
            check_touch(self.touch_policy, self.presence)?;
            let chal = block_mut(&mut self.sess.challenge, self.chal_len)?;
            self.rng.fill(chal);
            let mut enc = [0u8; 16];
            let witness = block_mut(&mut enc, self.chal_len)?;
            witness.copy_from_slice(chal);
            mgm_crypt(self.algo, mgm, witness, Dir::Encrypt)?;
            self.begin_handshake(ChallengeKind::MutualWitness);
            dyn_auth_resp(res, TAG_AUTH_WITNESS, witness)?;
            return Ok(());
        }
        // Mutual auth step 2: host returns the decrypted witness + its own
        // challenge; verify, then answer with the encrypted host challenge.
        if self.key_ref != SLOT_CARDMGM {
            return Err(Sw::WRONG_DATA);
        }
        // Only a witness this device issued *encrypted* (mutual step 1) may be
        // verified here — never a plaintext single-auth challenge.
        if !self.sess.has_challenge
            || self.sess.chal_kind != ChallengeKind::MutualWitness
            || self.sess.chal_algo != self.algo
        {
            return Err(Sw::WRONG_DATA);
        }
        let host_chal = host_chal.filter(|c| !c.is_empty()).ok_or(Sw::WRONG_DATA)?;
        self.sess.has_challenge = false;
        self.sess.chal_kind = ChallengeKind::None;
        if w.len() != self.chal_len || !ct_eq(w, block(&self.sess.challenge, self.chal_len)?) {
            return Err(Sw::DATA_INVALID);
        }
        self.sess.has_mgm = true;
        if host_chal.len() != self.chal_len {
            return Err(Sw::DATA_INVALID);
        }
        let mut enc = [0u8; 16];
        let answer = block_mut(&mut enc, self.chal_len)?;
        answer.copy_from_slice(host_chal);
        mgm_crypt(self.algo, mgm, answer, Dir::Encrypt)?;
        dyn_auth_resp(res, TAG_AUTH_RESPONSE, answer)?;
        Ok(())
    }

    /// t81 single auth step 1: issue a plaintext challenge for the host to
    /// encrypt and return (verified in [`Self::single_auth_verify`]).
    fn single_challenge(&mut self, res: &mut ResBuf) -> Result<(), Sw> {
        self.rng
            .fill(block_mut(&mut self.sess.challenge, self.chal_len)?);
        self.begin_handshake(ChallengeKind::SingleChallenge);
        dyn_auth_resp(
            res,
            TAG_AUTH_CHALLENGE,
            block(&self.sess.challenge, self.chal_len)?,
        )?;
        Ok(())
    }

    /// t81 slot private-key operation over the host-supplied challenge `c`: raw
    /// RSA (blinded, CRT-fault-checked), ECDSA over the digest, or PureEdDSA over
    /// the message. Symmetric algos are refused — see the arm's oracle note.
    fn slot_key_op(&mut self, c: &[u8], res: &mut ResBuf) -> Result<(), Sw> {
        self.algo_is_the_keys(c)?;
        match self.algo {
            ALGO_RSA1024 | ALGO_RSA2048 | ALGO_RSA3072 | ALGO_RSA4096 => {
                check_touch(self.touch_policy, self.presence)?;
                let crt = seal::load_rsa_crt(self.dev, self.fs, key_fid(self.key_ref))?;
                self.spend_pin();
                if c.len() != crt.modulus_len() {
                    return Err(Sw::WRONG_DATA);
                }
                let mut out = Secret::<[u8; cfbk_rsa::MAX_RSA_BYTES]>::zeroed();
                let n = crt::private_op(
                    &crt,
                    c,
                    &mut crate::RsaRng(&mut *self.rng),
                    out.expose_mut(),
                )
                .map_err(crate::rsa_sw)?;
                dyn_auth_resp(
                    res,
                    TAG_AUTH_RESPONSE,
                    out.expose().get(..n).ok_or(Sw::EXEC_ERROR)?,
                )?;
                out.wipe();
            }
            ALGO_ECCP256 | ALGO_ECCP384 => {
                // A YubiKey 5.8.0 refuses a challenge wider than the field instead of
                // signing its leftmost bytes; judged before the touch and the PIN spend.
                if c.len() > keygen::nist_field_len(self.algo) {
                    return Err(Sw::WRONG_DATA);
                }
                check_touch(self.touch_policy, self.presence)?;
                let key = self.load_ec()?;
                let mut raw = [0u8; 96];
                let rn = key.sign(c, &mut raw).map_err(crate::ec_sw)?;
                let mut der = [0u8; 112];
                let dn = x509::ecdsa_sig_der(raw.get(..rn).ok_or(Sw::EXEC_ERROR)?, &mut der)?;
                dyn_auth_resp(res, TAG_AUTH_RESPONSE, der.get(..dn).ok_or(Sw::EXEC_ERROR)?)?;
            }
            ALGO_ED25519 => {
                check_touch(self.touch_policy, self.presence)?;
                let key = self.load_ec()?;
                // PureEdDSA signs the raw message `c`; the 64-byte signature is
                // returned bare (no ASN.1 wrapping).
                let mut sig = [0u8; 64];
                let n = key.sign(c, &mut sig).map_err(crate::ec_sw)?;
                dyn_auth_resp(res, TAG_AUTH_RESPONSE, sig.get(..n).ok_or(Sw::EXEC_ERROR)?)?;
            }
            ALGO_3DES | ALGO_AES128 | ALGO_AES192 | ALGO_AES256 => {
                // "Internal authenticate" — encrypting caller-chosen data under
                // the 9B management key — has no legitimate PIV consumer, and
                // chained with the single-auth challenge (81-empty -> 81 below)
                // it is an oracle that forges `has_mgm` with zero key knowledge:
                // E(mgm, R) submitted as the 82 response decrypts back to R.
                // The only sanctioned symmetric flows are mutual-witness (t80)
                // and single-auth (t81-empty challenge -> t82 verify). Refuse.
                return Err(Sw::WRONG_DATA);
            }
            _ => return Err(Sw::WRONG_DATA),
        }
        Ok(())
    }

    /// t82 single auth step 2: verify the host-encrypted challenge. Only a
    /// `SingleChallenge` this device issued in plaintext may be answered here.
    fn single_auth_verify(&mut self, mgm: &[u8], r: &[u8]) -> Result<(), Sw> {
        if self.key_ref != SLOT_CARDMGM {
            return Err(Sw::WRONG_DATA);
        }
        if !self.sess.has_challenge
            || self.sess.chal_kind != ChallengeKind::SingleChallenge
            || self.sess.chal_algo != self.algo
        {
            return Err(Sw::WRONG_DATA);
        }
        check_touch(self.touch_policy, self.presence)?;
        self.sess.has_challenge = false;
        self.sess.chal_kind = ChallengeKind::None;
        if r.len() != self.chal_len {
            return Err(Sw::DATA_INVALID);
        }
        let mut dec = [0u8; 16];
        let plain = block_mut(&mut dec, self.chal_len)?;
        plain.copy_from_slice(r);
        mgm_crypt(self.algo, mgm, plain, Dir::Decrypt)?;
        if !ct_eq(plain, block(&self.sess.challenge, self.chal_len)?) {
            return Err(Sw::DATA_INVALID);
        }
        self.sess.has_mgm = true;
        Ok(())
    }

    /// t85 ECDH ("exponentiation") for the key-management slots — NIST ECDH or
    /// X25519 (`ykman calculate_secret`). Enforces the key's touch policy first.
    fn ecdh_op(&mut self, pp: &[u8], res: &mut ResBuf) -> Result<(), Sw> {
        if !is_key(self.key_ref) {
            return Err(Sw::WRONG_DATA);
        }
        self.algo_is_the_keys(pp)?;
        if !matches!(self.algo, ALGO_ECCP256 | ALGO_ECCP384 | ALGO_X25519) {
            return Err(Sw::WRONG_DATA);
        }
        check_touch(self.touch_policy, self.presence)?;
        // The point is judged by the curve, after the key is loaded and the
        // freshness spent — including an empty one. Measured on a YubiKey 5.7.4:
        // an unusable point still closes every ALWAYS slot, because the request
        // reached the key; what it cannot do is come back as anything but 6A80.
        let key = self.load_ec()?;
        let mut shared = Secret::<[u8; 48]>::zeroed();
        let n = key
            .ecdh(pp, shared.expose_mut())
            .map_err(|_| Sw::WRONG_DATA)?;
        dyn_auth_resp(
            res,
            TAG_AUTH_RESPONSE,
            shared.expose().get(..n).ok_or(Sw::EXEC_ERROR)?,
        )?;
        shared.wipe();
        Ok(())
    }
}

/// A challenge buffer's first `len` bytes: the algorithm's block, 8 or 16 of its 16.
fn block(buf: &[u8; 16], len: usize) -> Result<&[u8], Sw> {
    buf.get(..len).ok_or(Sw::EXEC_ERROR)
}

/// [`block`], to write.
fn block_mut(buf: &mut [u8; 16], len: usize) -> Result<&mut [u8], Sw> {
    buf.get_mut(..len).ok_or(Sw::EXEC_ERROR)
}

#[cfg(test)]
#[path = "auth_freshness_tests.rs"]
mod freshness_tests;

#[allow(clippy::too_many_arguments)]
pub(crate) fn general_authenticate<S: Storage>(
    sess: &mut Session,
    dev: &Device,
    fs: &mut Fs<S>,
    rng: &mut dyn Rng,
    presence: &mut dyn UserPresence,
    algo: u8,
    key_ref: u8,
    data: &[u8],
    res: &mut ResBuf,
) -> Sw {
    // One word for this command's whole framing. A YubiKey 5.7.4 answers `6A80`
    // to an empty body, to a wrong template tag and to a one-byte body alike, and
    // never `6700` — the same spelling `0x0920` gave VERIFY's P1 axis. This
    // command has no ACL of its own, being the authentication, so its framing is
    // all it can answer for.
    if data.first() != Some(&TAG_DYN_AUTH) {
        return Sw::WRONG_DATA;
    }
    let Some(dyn_auth) = find_tag(data, TAG_DYN_AUTH as u16) else {
        return Sw::WRONG_DATA;
    };
    if dyn_auth.is_empty() {
        return Sw::WRONG_DATA;
    }

    // A legacy or stray metadata entry must never enable private operations on F9.
    if key_ref == SLOT_ATTESTATION {
        return Sw::REFERENCE_NOT_FOUND;
    }
    // Management-key sanity (algo class + stored length).
    let mut mgm_key = None;
    if key_ref == SLOT_CARDMGM {
        // Same class, same word as every other "this key is not that algorithm"
        // cell: a YubiKey answers 6A80 to any body at 9B under a non-9B algorithm
        // (measured, 2 runs, and E42 §6.9's sweep).
        let Some(want) = mgm_key_len(algo) else {
            return Sw::WRONG_DATA;
        };
        let Ok(k) = mgm_read(dev, fs) else {
            return Sw::MEMORY_FAILURE;
        };
        if k.key().len() != want {
            return Sw::WRONG_DATA;
        }
        mgm_key = Some(k);
    }

    let mut meta = [0u8; 8];
    // A key/mgmt slot's meta is [algo, pin_policy, touch_policy, (origin)] — every
    // writer emits >= 3 bytes; reject a short record rather than read policy from
    // the zero-fill (matches info::read_slot's n >= 3 guard).
    match fs.meta_find(key_fid(key_ref).get(), &mut meta) {
        Some(n) if n >= 3 => {}
        _ => return Sw::REFERENCE_NOT_FOUND,
    }
    // A 9B record seals its own algorithm and touch policy; the head caches them.
    let (slot_algo, touch_policy) = mgm_key
        .as_ref()
        .and_then(|k| k.policy)
        .unwrap_or((meta[0], meta[2]));
    // The management key's *declared* algorithm must be the one being used. Only
    // its stored length was checked, and 3DES and AES-192 are both 24 bytes — so an
    // AES-192 key completed a full 3DES mutual authentication, the one algorithm
    // `fips-profile` provisioning refuses (audit run-34 #19).
    // `WRONG_DATA`, the same status the `chal_algo` binding below answers, so
    // one class of "this key is not that algorithm" has one status word.
    if key_ref == SLOT_CARDMGM && slot_algo != algo {
        return Sw::WRONG_DATA;
    }
    // Only a record an OLDER build wrote can still hold an unresolved `0` here — no
    // host may send one (E80) — and it has to mean what the store-time resolver
    // means, or a legacy slot and a new one behave differently at the same slot
    // with nothing to notice it. Hence one owner for the table. Any other byte is
    // taken as stored, so an undefined one reaches `pin_satisfied`'s closed arm.
    let pinpol = if meta[1] == PINPOLICY_DEFAULT {
        keygen::default_pin_policy(key_ref)
    } else {
        meta[1]
    };
    if is_key(key_ref) && !pin_satisfied(sess, pinpol) {
        return Sw::SECURITY_STATUS_NOT_SATISFIED;
    }

    let chal_len: usize = if algo == ALGO_3DES { 8 } else { 16 };
    let op = first_operation(dyn_auth);
    let mgm = mgm_key.as_ref().map_or(&[][..], MgmKey::key);

    let sw = {
        let mut ga = GenAuth {
            sess: &mut *sess,
            dev,
            fs: &mut *fs,
            rng: &mut *rng,
            presence: &mut *presence,
            algo,
            slot_algo,
            key_ref,
            pin_policy: pinpol,
            touch_policy,
            chal_len,
        };
        match op {
            Some((Op::Witness, w)) => {
                let host_chal = find_tag(dyn_auth, TAG_AUTH_CHALLENGE as u16);
                ga.mutual_auth(mgm, w, host_chal, res)
            }
            // Empty at 9B opens the single-auth handshake; at a key slot it is a
            // private-key operation over an empty challenge, which is what the
            // oracle answers with a signature where we answered random bytes.
            Some((Op::Challenge, c)) if c.is_empty() && key_ref == SLOT_CARDMGM => {
                ga.single_challenge(res)
            }
            Some((Op::Challenge, c)) => ga.slot_key_op(c, res),
            Some((Op::Response, r)) => ga.single_auth_verify(mgm, r),
            Some((Op::Exponentiation, pp)) => ga.ecdh_op(pp, res),
            // No operation tag the card recognises. A YubiKey answers 6A80 to
            // every such body — an unknown tag, a truncated TLV, a lone empty
            // response placeholder — where we used to answer 9000 and do nothing.
            None => Err(Sw::WRONG_DATA),
        }
    };
    if let Some(k) = &mut mgm_key {
        k.wipe();
    }

    match sw {
        Ok(()) => Sw::OK,
        Err(e) => e,
    }
}

/// The operation this dynamic-auth template asks for: the FIRST tag in body order
/// that names one. Measured on a YubiKey 5.7.4, 3 runs: `7C .. 82 00 81 00 85 <pt>`
/// signs and the same body with `85` before `81` agrees, so precedence is position
/// and not a fixed table — `find_tag` per tag is order-blind, and an ordinary ECDH
/// body carrying an empty `81` returned random bytes instead of a shared secret.
///
/// An EMPTY `82` is the response placeholder every conformant body opens with, not
/// a request to verify one; a non-empty `82` is single-auth step 2.
fn first_operation(dyn_auth: &[u8]) -> Option<(Op, &[u8])> {
    Tlv::new(dyn_auth).find_map(|(t, v)| match Op::from_tag(t) {
        Some(Op::Response) if v.is_empty() => None,
        Some(op) => Some((op, v)),
        None => None,
    })
}

/// The operations a dynamic-auth template can name. `general_authenticate`
/// dispatches on this rather than on a raw tag, so a variant added here without an
/// arm there is a compile error — where the two hand-kept lists it replaces would
/// have let the card accept the tag and then refuse the body with `6A80`.
enum Op {
    Witness,
    Challenge,
    Response,
    Exponentiation,
}

impl Op {
    /// Tags compare as `u16` because `Tlv` also yields two-byte ones, and matching
    /// on a truncated low byte would let `0x0181` pass for `0x81`.
    fn from_tag(tag: u16) -> Option<Self> {
        const WITNESS: u16 = TAG_AUTH_WITNESS as u16;
        const CHALLENGE: u16 = TAG_AUTH_CHALLENGE as u16;
        const RESPONSE: u16 = TAG_AUTH_RESPONSE as u16;
        const EXPONENTIATION: u16 = TAG_AUTH_EXPONENTIATION as u16;
        match tag {
            WITNESS => Some(Self::Witness),
            CHALLENGE => Some(Self::Challenge),
            RESPONSE => Some(Self::Response),
            EXPONENTIATION => Some(Self::Exponentiation),
            _ => None,
        }
    }
}
