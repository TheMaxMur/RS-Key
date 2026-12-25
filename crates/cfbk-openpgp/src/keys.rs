// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Private-key sealing and the asymmetric operations. Keys live in the internal
//! EFs `EF_PK_SIG`/`DEC`/`AUT`, AES-256-GCM-sealed under the random DEK (key =
//! `dek[16..48]`, nonce-PRF key = `dek[0..16]`; the DEK itself is PIN-wrapped,
//! see [`crate::pin`]). EC blobs are `[curve_id] ‖ scalar`; signatures are raw
//! `r ‖ s` (fixed field width), NOT DER.

use cfbk_secret::Secret;

use cfbk_crypto::aes::aes_decrypt_cfb_256;
use cfbk_crypto::{Device, aes256gcm_decrypt, aes256gcm_encrypt, hmac_sha256};
use cfbk_fs::{Fs, KeyFid, Sealed, Storage};
use cfbk_sdk::Sw;

use cfbk_ec::{Curve, EcError, PrivKey};
use cfbk_rsa::{MAX_CRT_PLAIN, MAX_RSA_BYTES, RsaCrt, RsaError};

// Re-exported for `cfbk-display`, the only caller that names the keygen result
// type (`Box<RsaKey>`, in its `Hooks`) without an `cfbk-rsa` dependency of its
// own; the firmware and the emulator have one and go direct.
pub use cfbk_rsa::RsaKey;

use crate::Rng;
use crate::consts::*;
use crate::dobj::{
    ATTR_BP256R1, ATTR_BP384R1, ATTR_CV25519, ATTR_ED25519, ATTR_P256K1, ATTR_P256R1, ATTR_P384R1,
    ATTR_P521R1,
};
use crate::pin::{Session, load_dek};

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

/// The same bridge for `cfbk-ec`, which declares its own `Rng` for the same
/// reason. Only [`cfbk_ec::PrivKey::generate`] draws from it — signing and
/// public-point derivation are deterministic.
pub(crate) struct EcRng<'a>(pub(crate) &'a mut dyn Rng);

impl cfbk_ec::Rng for EcRng<'_> {
    fn fill(&mut self, buf: &mut [u8]) {
        self.0.fill(buf);
    }
}

/// The status word each [`EcError`] answers with. This table **is** wire
/// surface — `ec_sw_reproduces_every_status_word` pins every arm — and
/// `cfbk-piv` carries its own copy, for the reason `cfbk_ec::EcError`'s module
/// doc gives: a shared mapping in `cfbk-sdk` would put the EC crate in every
/// applet's dependency closure.
pub(crate) fn ec_sw(e: EcError) -> Sw {
    match e {
        EcError::Failed => Sw::EXEC_ERROR,
        EcError::BadPoint => Sw::WRONG_DATA,
        EcError::RejectedPoint => Sw::MEMORY_FAILURE,
        EcError::Unsupported => Sw::FUNC_NOT_SUPPORTED,
    }
}

/// Largest stored EC key blob: `[curve_id] ‖ scalar` (P-521 scalar = 66 bytes).
const MAX_EC_KDATA: usize = 1 + 66;

// ---------------------------------------------------------------- DEK seal ---
//
// Key blobs are AES-256-GCM-sealed under the PIN-wrapped DEK: the record is
// `nonce(12) ‖ ct ‖ tag(16)`, GCM key = `dek[16..48]`, AAD = the device serial
// hash. The 12-byte nonce is SYNTHETIC — `HMAC-SHA256(dek[0..16], fid ‖ plain)`
// truncated — so two distinct keys (or the same key in two slots) never share a
// nonce, killing the block-0 keystream reuse the old fixed-IV CFB seal had, and
// GCM adds the authentication CFB lacked. A synthetic nonce needs no RNG, so the
// (RNG-less) import path is unaffected. Records written by the older seal (bare
// fixed-IV CFB ciphertext) still load: `dek_unseal` trial-decrypts under GCM and,
// on an auth failure, falls back to the legacy CFB decrypt, and the caller then
// re-seals the key forward the first time it is loaded.

const DEK_NONCE_LEN: usize = 12;
const DEK_TAG_LEN: usize = 16;
/// Bytes the GCM seal adds over the plaintext (`nonce ‖ … ‖ tag`).
pub const DEK_SEAL_OVERHEAD: usize = DEK_NONCE_LEN + DEK_TAG_LEN;

/// Synthetic 12-byte nonce for `fid`'s `plain`: `HMAC(nonce_key, fid)` re-keys a
/// second HMAC over the plaintext, so distinct key material always yields a
/// distinct nonce (and identical material re-seals identically — no reuse risk).
fn synth_nonce(nonce_key: &[u8; IV_SIZE], fid: KeyFid, plain: &[u8]) -> [u8; DEK_NONCE_LEN] {
    let sub = hmac_sha256(nonce_key, &fid.get().to_be_bytes());
    let full = hmac_sha256(&sub, plain);
    let mut nonce = [0u8; DEK_NONCE_LEN];
    nonce.copy_from_slice(&full[..DEK_NONCE_LEN]);
    nonce
}

/// Seal `plain` under the split DEK halves into `out` as `nonce ‖ ct ‖ tag`;
/// returns the record length. Pure over the key material so it is unit-testable
/// without a PIN session.
fn seal_with(
    key: &[u8; 32],
    nonce_key: &[u8; IV_SIZE],
    serial_hash: &[u8],
    fid: KeyFid,
    plain: &[u8],
    out: &mut [u8],
) -> Result<usize, Sw> {
    let n = plain
        .len()
        .checked_add(DEK_SEAL_OVERHEAD)
        .ok_or(Sw::WRONG_LENGTH)?;
    if out.len() < n {
        return Err(Sw::WRONG_LENGTH);
    }
    let nonce = synth_nonce(nonce_key, fid, plain);
    out.get_mut(..DEK_NONCE_LEN)
        .ok_or(Sw::WRONG_LENGTH)?
        .copy_from_slice(&nonce);
    out.get_mut(DEK_NONCE_LEN..DEK_NONCE_LEN + plain.len())
        .ok_or(Sw::WRONG_LENGTH)?
        .copy_from_slice(plain);
    let tag = aes256gcm_encrypt(
        key,
        &nonce,
        serial_hash,
        out.get_mut(DEK_NONCE_LEN..DEK_NONCE_LEN + plain.len())
            .ok_or(Sw::WRONG_LENGTH)?,
    );
    out.get_mut(DEK_NONCE_LEN + plain.len()..n)
        .ok_or(Sw::WRONG_LENGTH)?
        .copy_from_slice(&tag);
    Ok(n)
}

/// Unseal a `blob` under the split DEK halves into `out`; returns
/// `(plaintext_len, was_legacy)`. Tries the GCM format, falling back to the legacy
/// fixed-IV CFB decrypt only when `is_legacy_len` says the record is the width a
/// pre-GCM record for this slot would have. Pure over the key material.
///
/// The predicate is what makes the fallback safe. `aes_decrypt_cfb_256` takes a
/// fixed-size key and IV, so it *cannot* fail: without a shape test, any GCM
/// authentication failure — a wrong DEK after a torn TERMINATE, tampering, a flash
/// bit-flip — was silently reinterpreted as "this must be a legacy record", the
/// garbage plaintext was accepted as a key, and the callers below re-sealed it
/// **over the original ciphertext**. A legacy record is bare ciphertext of the
/// plaintext, a GCM one is that plus [`DEK_SEAL_OVERHEAD`], so the two widths are
/// disjoint for every slot and the shape decides unambiguously (audit run-33).
fn unseal_with(
    key: &[u8; 32],
    nonce_key: &[u8; IV_SIZE],
    serial_hash: &[u8],
    blob: &[u8],
    out: &mut [u8],
    is_legacy_len: fn(usize) -> bool,
) -> Result<(usize, bool), Sw> {
    if blob.len() >= DEK_NONCE_LEN + DEK_TAG_LEN {
        let pt_len = blob.len() - DEK_NONCE_LEN - DEK_TAG_LEN;
        if out.len() >= pt_len {
            let mut nonce = [0u8; DEK_NONCE_LEN];
            nonce.copy_from_slice(blob.get(..DEK_NONCE_LEN).ok_or(Sw::WRONG_DATA)?);
            let mut tag = [0u8; DEK_TAG_LEN];
            tag.copy_from_slice(blob.get(blob.len() - DEK_TAG_LEN..).ok_or(Sw::WRONG_DATA)?);
            let plaintext = out.get_mut(..pt_len).ok_or(Sw::WRONG_LENGTH)?;
            plaintext.copy_from_slice(
                blob.get(DEK_NONCE_LEN..DEK_NONCE_LEN + pt_len)
                    .ok_or(Sw::WRONG_DATA)?,
            );
            if aes256gcm_decrypt(key, &nonce, serial_hash, plaintext, &tag).is_ok() {
                return Ok((pt_len, false));
            }
        }
    }
    // Legacy fixed-IV CFB record (bare ciphertext, no nonce/tag).
    if !is_legacy_len(blob.len()) {
        // A record of GCM shape whose tag did not verify: an authentication
        // failure, not a legacy record. Fail closed rather than hand back an
        // unauthenticated decrypt the caller would re-seal over the original.
        return Err(Sw::SECURITY_STATUS_NOT_SATISFIED);
    }
    if out.len() < blob.len() {
        return Err(Sw::WRONG_LENGTH);
    }
    let plaintext = out.get_mut(..blob.len()).ok_or(Sw::WRONG_LENGTH)?;
    plaintext.copy_from_slice(blob);
    aes_decrypt_cfb_256(key, nonce_key, plaintext).map_err(|_| Sw::EXEC_ERROR)?;
    Ok((blob.len(), true))
}

/// Legal widths of a pre-GCM **EC** record: the curve-id byte plus a scalar —
/// 32 (P-256/K-256/bp256/Ed25519/X25519), 48 (P-384/bp384) or 66 (P-521), the
/// largest of which is [`MAX_EC_KDATA`].
fn legacy_ec_len(n: usize) -> bool {
    matches!(n, 33 | 49 | 67)
}

/// Legal widths of a pre-GCM **AES** record: one raw AES key.
fn legacy_aes_len(n: usize) -> bool {
    matches!(n, 16 | 24 | 32)
}

/// Legal widths of a pre-GCM **RSA** record: `P‖Q`, or the five CRT fields, for a
/// half that [`cfbk_rsa::crt::parse_rsa_blob`] would accept (32..=256, a multiple of 32).
fn legacy_rsa_len(n: usize) -> bool {
    let half_ok = |h: usize| (32..=256).contains(&h) && h.is_multiple_of(32);
    (n.is_multiple_of(2) && half_ok(n / 2)) || (n.is_multiple_of(5) && half_ok(n / 5))
}

/// The DEK's GCM key and nonce-PRF key, as [`split_dek`] hands them out.
type DekKeys = (Secret<[u8; 32]>, Secret<[u8; IV_SIZE]>);

/// Split the DEK into the GCM key (`dek[16..48]`) and the nonce-PRF key
/// (`dek[0..16]`, also the legacy CFB IV) — disjoint bytes of one random DEK.
fn split_dek(dek: &[u8; DEK_SIZE]) -> DekKeys {
    let mut key = Secret::<[u8; 32]>::zeroed();
    key.expose_mut()
        .copy_from_slice(&dek[IV_SIZE..IV_SIZE + 32]);
    let mut nk = Secret::<[u8; IV_SIZE]>::zeroed();
    nk.expose_mut().copy_from_slice(&dek[..IV_SIZE]);
    (key, nk)
}

/// Load the DEK and [`split_dek`] it.
pub(crate) fn load_dek_keys<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    sess: &Session,
) -> Result<DekKeys, Sw> {
    let mut dek = Secret::<[u8; DEK_SIZE]>::zeroed();
    load_dek(dev, fs, sess, &mut dek)?;
    let keys = split_dek(dek.expose());
    dek.wipe();
    Ok(keys)
}

/// Seal `plain` under the DEK into `out` (`nonce ‖ ct ‖ tag`); returns its length.
fn dek_seal<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    sess: &Session,
    fid: KeyFid,
    plain: &[u8],
    out: &mut [u8],
) -> Result<usize, Sw> {
    let (mut key, mut nk) = load_dek_keys(dev, fs, sess)?;
    let r = seal_with(key.expose(), nk.expose(), dev.serial_hash, fid, plain, out);
    key.wipe();
    nk.wipe();
    r
}

/// Unseal a DEK `blob` into `out`; returns `(plaintext_len, was_legacy)`.
/// `is_legacy_len` names the widths a pre-GCM record for this slot could have —
/// see [`unseal_with`] for why the fallback must not be shape-blind. The
/// plaintext is a key, so it goes only into a buffer that wipes itself.
fn dek_unseal<S: Storage, const N: usize>(
    dev: &Device,
    fs: &mut Fs<S>,
    sess: &Session,
    blob: &[u8],
    out: &mut Secret<[u8; N]>,
    is_legacy_len: fn(usize) -> bool,
) -> Result<(usize, bool), Sw> {
    let (mut key, mut nk) = load_dek_keys(dev, fs, sess)?;
    let r = unseal_with(
        key.expose(),
        nk.expose(),
        dev.serial_hash,
        blob,
        out.expose_mut(),
        is_legacy_len,
    );
    key.wipe();
    nk.wipe();
    r
}

// ------------------------------------------------------------------ curves ---

/// Map a stored algorithm-attribute (`[algo_id ‖ oid]`) to its curve by matching
/// the **OID only**: for a NIST curve the leading id byte is `ECDSA` (0x13) on a
/// signing key but `ECDH` (0x12) on the decipher key, yet both denote the same
/// curve. Unsupported curves (X448 / Ed448) return `None`.
pub fn curve_from_attr(attr: &[u8]) -> Option<Curve> {
    let oid = attr.get(1..)?;
    fn oid_of(tmpl: &[u8]) -> Option<&[u8]> {
        tmpl.get(2..)
    }
    if Some(oid) == oid_of(ATTR_P256R1) {
        Some(Curve::P256)
    } else if Some(oid) == oid_of(ATTR_P384R1) {
        Some(Curve::P384)
    } else if Some(oid) == oid_of(ATTR_P521R1) {
        Some(Curve::P521)
    } else if Some(oid) == oid_of(ATTR_BP256R1) {
        Some(Curve::Bp256)
    } else if Some(oid) == oid_of(ATTR_BP384R1) {
        Some(Curve::Bp384)
    } else if Some(oid) == oid_of(ATTR_P256K1) {
        Some(Curve::K256)
    } else if Some(oid) == oid_of(ATTR_ED25519) {
        Some(Curve::Ed25519)
    } else if Some(oid) == oid_of(ATTR_CV25519) {
        Some(Curve::X25519)
    } else {
        None
    }
}

// -------------------------------------------------------- store / load / DO --

/// Seal the EC private key under the DEK and write it to `fid`
/// (`EF_PK_SIG`/`DEC`/`AUT`/`ATT`). Blob = `dek_encrypt([curve_id] ‖ scalar)`.
pub fn store_ec_key<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    sess: &Session,
    fid: KeyFid,
    key: &PrivKey,
) -> Result<(), Sw> {
    let mut dek = Secret::<[u8; DEK_SIZE]>::zeroed();
    load_dek(dev, fs, sess, &mut dek)?;
    let r = store_ec_key_under(dev, fs, dek.expose(), fid, key);
    dek.wipe();
    r
}

/// [`store_ec_key`] under a DEK the caller holds: the first boot seals the
/// attestation key with the DEK it has just minted, before any PIN is verified.
pub(crate) fn store_ec_key_under<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    dek: &[u8; DEK_SIZE],
    fid: KeyFid,
    key: &PrivKey,
) -> Result<(), Sw> {
    let scalar = key.scalar();
    let n = 1 + scalar.len();
    let mut kdata = Secret::<[u8; MAX_EC_KDATA]>::zeroed();
    kdata.expose_mut()[0] = key.curve().id();
    kdata
        .expose_mut()
        .get_mut(1..n)
        .ok_or(Sw::WRONG_DATA)?
        .copy_from_slice(scalar);
    let mut blob = Secret::<[u8; MAX_EC_KDATA + DEK_SEAL_OVERHEAD]>::zeroed();
    let (gcm, nk) = split_dek(dek);
    let bn = seal_with(
        gcm.expose(),
        nk.expose(),
        dev.serial_hash,
        fid,
        kdata.expose().get(..n).ok_or(Sw::WRONG_DATA)?,
        blob.expose_mut(),
    )?;
    fs.put_key(
        fid,
        Sealed::wrap(blob.expose().get(..bn).ok_or(Sw::WRONG_DATA)?),
    )
    .map_err(|_| Sw::MEMORY_FAILURE)
}

/// What PSO:CDS, PSO:DECIPHER's RSA and ECDH arms and INTERNAL AUTHENTICATE answer
/// with no key in the slot (or one the flash cannot serve): `6985` from a YubiKey
/// 5.8.0 for all three, RSA or EC attributes.
const KEY_ABSENT: Sw = Sw::CONDITIONS_NOT_SATISFIED;

/// Read and unseal the EC key stored at `fid`. A key still in the legacy CFB
/// seal is transparently re-sealed to the authenticated fresh-nonce format.
pub fn load_ec_key<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    sess: &Session,
    fid: KeyFid,
) -> Result<PrivKey, Sw> {
    let mut blob = Secret::<[u8; MAX_EC_KDATA + DEK_SEAL_OVERHEAD]>::zeroed();
    let n = fs.read_key(fid, blob.expose_mut()).ok_or(KEY_ABSENT)?;
    let n = n.min(MAX_EC_KDATA + DEK_SEAL_OVERHEAD);
    let mut kdata = Secret::<[u8; MAX_EC_KDATA]>::zeroed();
    let (pt, legacy) = dek_unseal(
        dev,
        fs,
        sess,
        blob.expose().get(..n).ok_or(Sw::WRONG_DATA)?,
        &mut kdata,
        legacy_ec_len,
    )?;
    if pt < 2 {
        return Err(Sw::WRONG_DATA);
    }
    let curve = Curve::from_id(kdata.expose()[0]).ok_or(Sw::WRONG_DATA)?;
    let key = PrivKey::from_scalar(curve, kdata.expose().get(1..pt).ok_or(Sw::WRONG_DATA)?)
        .ok_or(Sw::WRONG_DATA)?;
    kdata.wipe();
    blob.wipe();
    if legacy {
        let _ = store_ec_key(dev, fs, sess, fid, &key);
    }
    Ok(key)
}

/// Seal an AES key under the DEK and write it to `EF_AES_KEY`. A DEC GENERATE
/// seeds an AES-256 key when the DO is empty; `PUT DATA D5` installs a
/// host-supplied one, and nothing overwrites that.
///
/// [`AES_KEY_LENS`] is enforced HERE, not at the callers: the widths are what
/// `load_aes_key` and `aes_pso` can serve, and a slot sealed at any other one is
/// unreadable and undeletable. It is not unrecoverable — this writes through
/// without reading the old value, so `PUT DATA D5` repairs any unloadable record —
/// but two callers make the check a coin-flip away from living in only one.
pub fn store_aes_key<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    sess: &Session,
    key: &[u8],
) -> Result<(), Sw> {
    if !AES_KEY_LENS.contains(&key.len()) {
        return Err(Sw::WRONG_DATA);
    }
    let mut blob = Secret::<[u8; 32 + DEK_SEAL_OVERHEAD]>::zeroed();
    let bn = dek_seal(dev, fs, sess, EF_AES_KEY, key, blob.expose_mut())?;
    fs.put_key(
        EF_AES_KEY,
        Sealed::wrap(blob.expose().get(..bn).ok_or(Sw::WRONG_DATA)?),
    )
    .map_err(|_| Sw::MEMORY_FAILURE)
}

/// Load + DEK-unseal the symmetric AES key (`EF_AES_KEY`) for the AES PSO
/// operations. Returns the key bytes in a 32-byte buffer that wipes itself,
/// plus the real length (16/24/32 → AES-128/192/256).
pub fn load_aes_key<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    sess: &Session,
) -> Result<(Secret<[u8; 32]>, usize), Sw> {
    let mut blob = Secret::<[u8; 32 + DEK_SEAL_OVERHEAD]>::zeroed();
    let bn = fs
        .read_key(EF_AES_KEY, blob.expose_mut())
        .filter(|&n| n > 0)
        .ok_or(Sw::REFERENCE_NOT_FOUND)?;
    let bn = bn.min(32 + DEK_SEAL_OVERHEAD);
    let mut kdata = Secret::<[u8; 32]>::zeroed();
    let (n, legacy) = dek_unseal(
        dev,
        fs,
        sess,
        blob.expose().get(..bn).ok_or(Sw::WRONG_DATA)?,
        &mut kdata,
        legacy_aes_len,
    )?;
    blob.wipe();
    // No legacy record can be narrower: GENERATE only ever minted 32 bytes, and
    // `PUT DATA D5` (which can write 16) has always sealed under GCM.
    if legacy && n == 32 {
        let _ = store_aes_key(dev, fs, sess, kdata.expose());
    }
    Ok((kdata, n))
}

// -------------------------------------------------------- signature counter --

/// Zero the PSO:CDS signature counter (on a new SIG key).
pub fn reset_sig_count<S: Storage>(fs: &mut Fs<S>) -> Result<(), Sw> {
    fs.put(EF_SIG_COUNT, &[0, 0, 0])
        .map_err(|_| Sw::MEMORY_FAILURE)
}

/// Spend PW1 if the PW-status "PW1 valid for one signature" flag is set
/// (`EF_PW_PRIV[0] == 0`): PSO:CDS runs this after every attempt past its PIN check,
/// ATTEST after every one past its touch.
pub fn spend_one_shot_pw1<S: Storage>(fs: &mut Fs<S>, sess: &mut Session) {
    let mut pw = [0u8; 8];
    // A probe that FAILED is not a status byte reading "valid for several": the
    // collapsed `read` left PW1 standing, so one flash fault bought unlimited
    // further signatures on a single PIN entry. Fail closed by spending PW1 rather
    // than refusing — the attempt this command made was authorised, and only the
    // NEXT one is in question.
    let one_shot = match fs.try_read(EF_PW_PRIV, &mut pw) {
        Ok(v) => v.is_some() && pw[0] == 0,
        Err(_) => true,
    };
    if one_shot {
        sess.has_pw1 = false;
    }
}

/// Bump the 3-byte big-endian PSO:CDS counter, after a signature and only then.
pub fn inc_sig_count<S: Storage>(fs: &mut Fs<S>) -> Result<(), Sw> {
    let mut c = [0u8; 3];
    match fs
        .try_read(EF_SIG_COUNT, &mut c)
        .map_err(|_| Sw::MEMORY_FAILURE)?
    {
        Some(3) => {}
        Some(_) => return Err(Sw::MEMORY_FAILURE),
        None => return Err(Sw::REFERENCE_NOT_FOUND),
    }
    let v = (((c[0] as u32) << 16) | ((c[1] as u32) << 8) | c[2] as u32).wrapping_add(1);
    let [_, high, middle, low] = v.to_be_bytes();
    let q = [high, middle, low];
    fs.put(EF_SIG_COUNT, &q).map_err(|_| Sw::MEMORY_FAILURE)
}

// ---------------------------------------------------------------------- RSA --
//
// The algorithm lives in [`cfbk_rsa`]; what stays here is the applet's own half —
// sealing a key into the DEK-protected store, loading it back, and the
// PSO:DECIPHER and signing command framing. The stored blob is `P ‖ Q ‖ dP ‖ dQ ‖ qInv`
// (older `P ‖ Q` blobs still load); on load the exponent is forced to 65537 —
// gpg only ever imports e = 65537.

/// The status word each [`RsaError`] answers with. This table **is** wire
/// surface — `rsa_sw_reproduces_every_status_word` pins all four arms — and
/// `cfbk-piv` carries its own copy: the one crate that could host a shared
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

/// Seal the RSA key's CRT params `P ‖ Q ‖ dP ‖ dQ ‖ qInv` under the DEK and write
/// it to `fid`, so signing skips the per-op key rebuild (see [`cfbk_rsa::crt`]).
pub fn store_rsa_key<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    sess: &Session,
    fid: KeyFid,
    key: &RsaKey,
) -> Result<(), Sw> {
    let mut kdata = Secret::<[u8; MAX_CRT_PLAIN]>::zeroed();
    let mut blob = Secret::<[u8; MAX_CRT_PLAIN + DEK_SEAL_OVERHEAD]>::zeroed();
    let n = cfbk_rsa::crt::crt_plaintext(key, kdata.expose_mut()).map_err(rsa_sw)?;
    let bn = dek_seal(
        dev,
        fs,
        sess,
        fid,
        kdata.expose().get(..n).ok_or(Sw::WRONG_DATA)?,
        blob.expose_mut(),
    )?;
    fs.put_key(
        fid,
        Sealed::wrap(blob.expose().get(..bn).ok_or(Sw::WRONG_DATA)?),
    )
    .map_err(|_| Sw::MEMORY_FAILURE)
}

/// Read and unseal the RSA key at `fid`, rebuilding it from `P ‖ Q` (present at
/// the front of either the 2-field or the 5-field CRT layout) with `E = 65537`.
/// Used by the non-signing paths (DECIPHER, GET METADATA); signing uses
/// [`load_rsa_crt`], which skips the rebuild. A key still in the legacy CFB seal
/// is re-sealed forward.
pub fn load_rsa_key<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    sess: &Session,
    fid: KeyFid,
) -> Result<RsaKey, Sw> {
    let mut blob = Secret::<[u8; MAX_CRT_PLAIN + DEK_SEAL_OVERHEAD]>::zeroed();
    let bn = fs.read_key(fid, blob.expose_mut()).ok_or(KEY_ABSENT)?;
    let bn = bn.min(MAX_CRT_PLAIN + DEK_SEAL_OVERHEAD);
    let mut kdata = Secret::<[u8; MAX_CRT_PLAIN]>::zeroed();
    let (n, legacy) = dek_unseal(
        dev,
        fs,
        sess,
        blob.expose().get(..bn).ok_or(Sw::WRONG_DATA)?,
        &mut kdata,
        legacy_rsa_len,
    )?;
    let kd = kdata.expose();
    let (half, _) = cfbk_rsa::crt::parse_rsa_blob(kd.get(..n).ok_or(Sw::WRONG_DATA)?)
        .map_err(|_| Sw::WRONG_DATA)?;
    let key = cfbk_rsa::rsa_from_pqe(
        cfbk_rsa::RSA_PUB_EXP_BE,
        kd.get(..half).ok_or(Sw::WRONG_DATA)?,
        kd.get(half..2 * half).ok_or(Sw::WRONG_DATA)?,
    )
    .ok_or(Sw::WRONG_DATA)?;
    kdata.wipe();
    blob.wipe();
    if legacy {
        let _ = store_rsa_key(dev, fs, sess, fid, &key);
    }
    Ok(key)
}

/// Load the CRT signing parameters of an RSA key — new `P‖Q‖dP‖dQ‖qInv` blobs
/// slice directly, older `P‖Q` blobs recompute once (see
/// [`cfbk_rsa::crt::crt_from_plain`]). A key still in the legacy CFB seal is
/// re-sealed forward, upgrading it straight to the 5-field authenticated layout.
pub fn load_rsa_crt<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    sess: &Session,
    fid: KeyFid,
) -> Result<RsaCrt, Sw> {
    let mut blob = Secret::<[u8; MAX_CRT_PLAIN + DEK_SEAL_OVERHEAD]>::zeroed();
    let bn = fs.read_key(fid, blob.expose_mut()).ok_or(KEY_ABSENT)?;
    let bn = bn.min(MAX_CRT_PLAIN + DEK_SEAL_OVERHEAD);
    let mut kdata = Secret::<[u8; MAX_CRT_PLAIN]>::zeroed();
    let unsealed = dek_unseal(
        dev,
        fs,
        sess,
        blob.expose().get(..bn).ok_or(Sw::WRONG_DATA)?,
        &mut kdata,
        legacy_rsa_len,
    );
    blob.wipe();
    let (n, legacy) = unsealed?;
    let kd = kdata.expose();
    let crt = cfbk_rsa::crt::crt_from_plain(kd.get(..n).ok_or(Sw::WRONG_DATA)?);
    // Migrate a legacy CFB key forward — now straight to the 5-field GCM layout.
    if legacy
        && crt.is_ok()
        && let Ok((half, _)) = cfbk_rsa::crt::parse_rsa_blob(kd.get(..n).ok_or(Sw::WRONG_DATA)?)
        && let Some(key) = cfbk_rsa::rsa_from_pqe(
            cfbk_rsa::RSA_PUB_EXP_BE,
            kd.get(..half).ok_or(Sw::WRONG_DATA)?,
            kd.get(half..2 * half).ok_or(Sw::WRONG_DATA)?,
        )
    {
        let _ = store_rsa_key(dev, fs, sess, fid, &key);
    }
    kdata.wipe();
    crt.map_err(rsa_sw)
}

/// PSO:DECIPHER for RSA: strip the leading OpenPGP padding-indicator byte, run
/// `cᵈ mod n` on the fixed-width CRT core — blinded and Bellcore-fault-checked, the same
/// private op PSO:CDS uses — then unpad PKCS#1 v1.5 in constant time. `data` is
/// the raw command data field (`apdu.data`).
pub fn rsa_decipher(
    crt: &RsaCrt,
    rng: &mut dyn Rng,
    data: &[u8],
    out: &mut [u8],
) -> Result<usize, Sw> {
    let key_size = crt.modulus_len();
    let ct = cryptogram(data, key_size)?;
    let mut em = Secret::<[u8; MAX_RSA_BYTES]>::zeroed();
    // `MEMORY_FAILURE` for every refusal, whichever step it came from: a YubiKey
    // 5.8.0 answers it to bad padding in any position, to c = 0, n - 1 and n.
    let block = em
        .expose_mut()
        .get_mut(..key_size)
        .ok_or(Sw::WRONG_LENGTH)?;
    let res = cfbk_rsa::crt::private_op(crt, ct, &mut RsaRng(rng), block)
        .and_then(|_| cfbk_rsa::pkcs1v15::unpad_encrypt(block, out))
        .map_err(|_| Sw::MEMORY_FAILURE);
    em.wipe();
    res
}

/// PSO:CDS and INTERNAL AUTHENTICATE for RSA: PKCS#1 v1.5 over the command data as
/// sent. A YubiKey 5.8.0 signs anything up to `k − 11` bytes that way and answers
/// `6581` past it, the width PKCS#1 v1.5's framing leaves.
pub fn rsa_sign_block(
    crt: &RsaCrt,
    rng: &mut dyn Rng,
    data: &[u8],
    out: &mut [u8],
) -> Result<usize, Sw> {
    if data.len() + cfbk_rsa::pkcs1v15::PKCS1_V15_OVERHEAD > crt.modulus_len() {
        return Err(Sw::MEMORY_FAILURE);
    }
    cfbk_rsa::pkcs1v15::rsa_sign_crt(crt, data, &mut RsaRng(rng), out).map_err(rsa_sw)
}

/// [`rsa_decipher`] for a key the fixed-width CRT core cannot take: a legacy `P‖Q` blob
/// whose prime width is not a 32-multiple, which older firmware could store and
/// which [`cfbk_rsa::crt::crt_from_plain`] refuses. Such a key already cannot
/// sign; it would lose the ability to decrypt its own archived messages too, so
/// it takes the software private op instead — blinded and Bellcore-fault-checked
/// like the fixed-width path, and ending in the same constant-time unpad.
pub fn rsa_decipher_legacy(
    key: &RsaKey,
    rng: &mut dyn Rng,
    data: &[u8],
    out: &mut [u8],
) -> Result<usize, Sw> {
    let key_size = key.size();
    let ct = cryptogram(data, key_size)?;
    // The CRT arm's answer to every refusal, so the two arms stay one surface.
    cfbk_rsa::pkcs1v15::rsa_decrypt(key, ct, &mut RsaRng(rng), out).map_err(|_| Sw::MEMORY_FAILURE)
}

/// The cryptogram behind the padding indicator, exactly one modulus wide. A
/// YubiKey 5.8.0 answers `6A80` to a command with no data at all and `6581` to a
/// cryptogram of any other width, longer or shorter.
fn cryptogram(data: &[u8], key_size: usize) -> Result<&[u8], Sw> {
    let (_, ct) = data.split_first().ok_or(Sw::WRONG_DATA)?;
    if ct.len() == key_size {
        Ok(ct)
    } else {
        Err(Sw::MEMORY_FAILURE)
    }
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
#[path = "keys_tests.rs"]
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
#[path = "keys_rsa_tests.rs"]
mod rsa_tests;

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation,
    reason = "a test's fixture is its own bound, and a panic is its failure report"
)]
#[path = "keys_seal_tests.rs"]
mod seal_tests;

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation,
    reason = "a test's fixture is its own bound, and a panic is its failure report"
)]
#[path = "keys_limits_tests.rs"]
mod limits_tests;
