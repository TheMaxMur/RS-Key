// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! GENERATE ASYMMETRIC KEY PAIR (0x47), IMPORT ASYMMETRIC KEY (0xFE) and
//! ATTESTATION (0xF9). Neither GENERATE nor IMPORT writes a certificate, as on a
//! YubiKey; both require management-key auth.

use cfbk_crypto::Device;
use cfbk_ec::{Curve, MAX_EC_PUBDO, PrivKey, make_ec_pubkey_do};
use cfbk_fs::{Fs, Storage};
use cfbk_rsa::{
    MAX_RSA_BYTES, MAX_RSA_PUBDO, RsaKey, generate_rsa, make_rsa_response, rsa_from_pqe,
};
use cfbk_sdk::Rng;
use cfbk_sdk::tlv::find_tag;
use cfbk_sdk::{ResBuf, Sw};
use cfbk_secret::Secret;

use crate::Session;
use crate::attestation::{self, Key};
use crate::files::*;
use crate::seal;
use crate::x509;

// Yubico generation/import template policy tags.
const TAG_PIN_POLICY: u16 = 0xAA;
const TAG_TOUCH_POLICY: u16 = 0xAB;

/// Parsed `AC` generation template: algorithm + optional policy tags.
pub(crate) struct GenReq {
    pub algo: u8,
    pub pin_policy: Option<u8>,
    pub touch_policy: Option<u8>,
}

pub(crate) fn parse_gen_template(data: &[u8]) -> Result<GenReq, Sw> {
    let Some(&first) = data.first() else {
        return Err(Sw::WRONG_LENGTH);
    };
    if first != TAG_GEN_TEMPLATE {
        return Err(Sw::WRONG_DATA);
    }
    let ac = find_tag(data, TAG_GEN_TEMPLATE as u16)
        .filter(|v| !v.is_empty())
        .ok_or(Sw::WRONG_DATA)?;
    let algo = find_tag(ac, 0x80)
        .and_then(|v| v.first().copied())
        .ok_or(Sw::WRONG_DATA)?;
    // SP 800-131A: no RSA-1024 generation under the FIPS-style profile. This is
    // the one template parser, so it also covers the firmware prime-search path.
    if cfg!(feature = "fips-profile") && algo == ALGO_RSA1024 {
        return Err(Sw::WRONG_DATA);
    }
    let pin_policy = find_tag(ac, TAG_PIN_POLICY).and_then(|v| v.first().copied());
    let touch_policy = find_tag(ac, TAG_TOUCH_POLICY).and_then(|v| v.first().copied());
    Ok(GenReq {
        algo,
        pin_policy,
        touch_policy,
    })
}

/// The PIV algorithm id for an RSA key, keyed off its modulus length in bytes
/// ([`RsaKey::size`]): 128→1024, 256→2048, 384→3072, 512→4096. The single
/// source of truth for size→algo, shared by the firmware fast-path and the
/// display retired-slot store so they cannot drift.
pub(crate) fn rsa_algo_from_size(modulus_bytes: usize) -> Option<u8> {
    Some(match modulus_bytes {
        128 => ALGO_RSA1024,
        256 => ALGO_RSA2048,
        384 => ALGO_RSA3072,
        512 => ALGO_RSA4096,
        _ => return None,
    })
}

/// Inverse of [`rsa_algo_from_size`]: modulus length in bytes for a PIV RSA
/// algorithm id.
pub(crate) fn rsa_size_from_algo(algo: u8) -> Option<usize> {
    Some(match algo {
        ALGO_RSA1024 => 128,
        ALGO_RSA2048 => 256,
        ALGO_RSA3072 => 384,
        ALGO_RSA4096 => 512,
        _ => return None,
    })
}

/// The PIN policy a slot has when the request names none. Shared with the use-time
/// resolution in `crate::auth`, which is the other owner of the same question: a
/// `0` byte an older build stored means "the card's default", and a legacy slot
/// and a new one have to agree about what that is.
pub(crate) fn default_pin_policy(slot: u8) -> u8 {
    match slot {
        SLOT_SIGNATURE => PINPOLICY_ALWAYS,
        // SP 800-73-4 makes 9E the slot usable WITHOUT a PIN — physical access,
        // contactless — and a YubiKey defaults it to NEVER (measured, 3 runs).
        // ONCE made the slot useless for the one thing it is for.
        SLOT_CARDAUTH => PINPOLICY_NEVER,
        _ => PINPOLICY_ONCE,
    }
}

/// Resolve the metadata policy bytes: the signature slot defaults to PIN-always,
/// the card-authentication slot to PIN-never, everything else to PIN-once; touch
/// defaults to never everywhere. The one owner — `auth.rs` resolves a legacy
/// unresolved byte through here too, so a record an older build wrote and one
/// this build writes mean the same thing at the same slot.
///
/// "Default" is an **absent** tag; `DEFAULT` (`0`) on the wire is a value, and an
/// undefined one — a YubiKey 5.7.4 answers `6A80` to `AA 01 00` and `AB 01 00`
/// exactly as it does to `0xFF` (3/3, on `9E` and `9A`, E80). A literal 0 must not
/// reach flash either way: both gates read the byte with an equality test, so a
/// value they did not recognise silently meant "no gate" while `info` still
/// rendered "Default" and the attestation extension carried it verbatim (audit
/// run-34 #18). A `0` an older build already stored still resolves at use time —
/// that is `crate::auth`'s job, not this one's.
pub(crate) fn resolved_policies(
    slot: u8,
    req_pin: Option<u8>,
    req_touch: Option<u8>,
) -> Result<[u8; 2], Sw> {
    let pin = match req_pin {
        None => default_pin_policy(slot),
        Some(p @ (PINPOLICY_NEVER | PINPOLICY_ONCE | PINPOLICY_ALWAYS)) => p,
        Some(_) => return Err(Sw::WRONG_DATA),
    };
    let touch = match req_touch {
        // An ABSENT tag is "the card's default", and a YubiKey 5.7.4 resolves that
        // to NEVER on every slot (measured, 3 runs × 4 slots). ALWAYS here made a
        // plain `ykman piv keys generate` mint a key that hangs every scripted use
        // waiting for a press nobody asked for; ask with `--touch-policy ALWAYS`.
        None => TOUCHPOLICY_NEVER,
        Some(t @ (TOUCHPOLICY_NEVER | TOUCHPOLICY_ALWAYS | TOUCHPOLICY_CACHED)) => t,
        Some(_) => return Err(Sw::WRONG_DATA),
    };
    Ok([pin, touch])
}

/// The public half of the key in `slot` — the EC or EdDSA point, or the RSA modulus —
/// into `out`, for a key whose metadata head is `meta`: what GET METADATA reports and
/// what a certificate for that key carries.
pub(crate) fn slot_public<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    slot: u8,
    meta: &[u8],
    out: &mut [u8],
) -> Result<usize, Sw> {
    let Some(&algo) = meta.first() else {
        return Err(Sw::REFERENCE_NOT_FOUND);
    };
    match algo {
        // The modulus without rebuilding the private key: `from_p_q`'s CRT
        // precompute costs ~50 ms on RSA-4096 and nothing here needs it.
        ALGO_RSA1024 | ALGO_RSA2048 | ALGO_RSA3072 | ALGO_RSA4096 => {
            seal::load_rsa_modulus(dev, fs, key_fid(slot), out).map_err(|_| Sw::EXEC_ERROR)
        }
        // The per-slot cache first (O(1) at any slot count), then the legacy
        // in-EF_META cache of older keys, and only then `d·G` from the scalar.
        ALGO_ECCP256 | ALGO_ECCP384 | ALGO_ED25519 | ALGO_X25519 => {
            let out = out.get_mut(..MAX_EC_POINT).ok_or(Sw::EXEC_ERROR)?;
            if let Some(n) = fs.read(pubkey_fid(slot), out) {
                return Ok(n.min(out.len()));
            }
            if let Some(cached) = meta.get(4..).filter(|c| !c.is_empty())
                && let Some(dst) = out.get_mut(..cached.len())
            {
                dst.copy_from_slice(cached);
                return Ok(cached.len());
            }
            let key = seal::load_ec_key(dev, fs, key_fid(slot)).map_err(|_| Sw::EXEC_ERROR)?;
            key.public_point(out).map_err(crate::ec_sw)
        }
        _ => Err(Sw::REFERENCE_NOT_FOUND),
    }
}

/// The EC/EdDSA curve a non-RSA GENERATE algorithm produces.
pub(crate) fn curve_for_algo(algo: u8) -> Option<Curve> {
    Some(match algo {
        ALGO_ECCP256 => Curve::P256,
        ALGO_ECCP384 => Curve::P384,
        ALGO_ED25519 => Curve::Ed25519,
        ALGO_X25519 => Curve::X25519,
        _ => return None,
    })
}

/// Build the metadata record for an EC key slot into `out`: the 4-byte
/// `[algo, pin_policy, touch_policy, origin]` head with the uncompressed public
/// `point` appended, so GET METADATA emits it (tag 0x04) instead of recomputing
/// `d·G` per probe. An empty `point` writes just the head (uncacheable path).
/// Returns the record; `out` must be `>= 4 + point.len()`.
fn ec_slot_meta<'o>(
    algo: u8,
    pol: [u8; 2],
    origin: u8,
    point: &[u8],
    out: &'o mut [u8],
) -> &'o [u8] {
    let [pin, touch] = pol;
    let mut n = 0;
    for (dst, &b) in out
        .iter_mut()
        .zip([algo, pin, touch, origin].iter().chain(point))
    {
        *dst = b;
        n += 1;
    }
    let out: &'o [u8] = out;
    out.split_at(n).0
}

/// EF_META bytes kept free for every slot's essential 4-byte head, so an optional
/// cached public point can never crowd a head out. Well above the max PIV meta
/// record count (4 active + 20 retired + card-mgmt + attestation slots) times the
/// 8-byte head record, so every slot's head — and thus provisioning — always fits.
pub(crate) const META_POINT_RESERVE: usize = 256;

/// Store a slot's meta record best-effort. `rec` is the 4-byte
/// `[algo, pin_pol, touch_pol, origin]` head, optionally followed by the cached
/// public point ([`ec_slot_meta`]). The head is essential (GET METADATA and the
/// PIN/touch gate read it); the point is only a GET METADATA speed-up. If the full
/// record would leave too little room for other slots' heads, store just the head
/// — GET METADATA then derives the point on the fly, exactly as for a key made by
/// pre-cache firmware. So the optional cache can never fail provisioning or leave a
/// key without its metadata, and EF_META stays bounded regardless of slot count.
pub(crate) fn meta_add_slot<S: Storage>(fs: &mut Fs<S>, fid: u16, rec: &[u8]) -> Result<(), Sw> {
    if fs.meta_add_reserve(fid, rec, META_POINT_RESERVE).is_ok() {
        return Ok(());
    }
    fs.meta_add(fid, rec.get(..4).unwrap_or(rec))
        .map_err(|_| Sw::MEMORY_FAILURE)
}

/// Retire provenance and the legacy public-point cache before replacing a key.
/// A refused cache refresh must not publish the preceding key's public point;
/// origin retirement also prevents certifying an imported key as generated.
pub(crate) fn drop_slot_meta<S: Storage>(fs: &mut Fs<S>, slot: u8) -> Result<(), Sw> {
    fs.force_delete(pubkey_fid(slot))
        .map_err(|_| Sw::MEMORY_FAILURE)?;
    fs.meta_delete(key_fid(slot).get())
        .map_err(|_| Sw::MEMORY_FAILURE)
}

/// The EC / Ed25519 / X25519 arm of GENERATE; RSA goes through
/// [`crate::PivApplet::rsa_generate_finish`] (the firmware runs the dual-core
/// prime search, CCID keepalives flowing meanwhile) or the blocking fallback
/// below.
pub(crate) fn generate_ec<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    rng: &mut dyn Rng,
    slot: u8,
    req: &GenReq,
    res: &mut ResBuf,
) -> Sw {
    let Some(curve) = curve_for_algo(req.algo) else {
        return Sw::WRONG_DATA;
    };
    // Resolve BEFORE the first write, as `generate_rsa_blocking` and the firmware's
    // RSA fast path already do. Resolving after meant a request this firmware
    // refuses — a host sending Yubico's Bio PIN policies 0x04/0x05, say — answered
    // 6A80 with the slot's previous key and certificate already replaced, and the new
    // key left governed by the OLD key's metadata (audit run-36).
    let pol = match resolved_policies(slot, req.pin_policy, req.touch_policy) {
        Ok(p) => p,
        Err(sw) => return sw,
    };
    let Some(key) = PrivKey::generate(curve, &mut crate::EcRng(rng)) else {
        return Sw::EXEC_ERROR;
    };
    let mut point = [0u8; MAX_EC_POINT];
    let plen = match key.public_point(&mut point) {
        Ok(n) => n,
        Err(e) => return crate::ec_sw(e),
    };
    let Some(point) = point.get(..plen) else {
        return Sw::EXEC_ERROR;
    };
    if slot == SLOT_ATTESTATION {
        if let Err(sw) = attestation::store(dev, fs, rng, Key::Ec(&key), pol, ORIGIN_GENERATED) {
            return sw;
        }
    } else {
        // The old head goes before the key, as IMPORT's does: one that cannot be dropped
        // refuses with nothing written, and a tear leaves a key with no head, which nothing
        // uses, where writing the key first left it under the old key's policies.
        if let Err(e) = drop_slot_meta(fs, slot) {
            return e;
        }
        if let Err(e) = seal::store_ec_key(dev, fs, rng, key_fid(slot), &key) {
            return e;
        }
        // Cache the public point in its own per-slot file so GET METADATA stays O(1) at
        // any slot count — the shared EF_META cache fills after ~10 EC slots and the
        // rest would recompute d·G. Best-effort: on failure GET METADATA derives it.
        let _ = fs.put(pubkey_fid(slot), point);
        let mut mbuf = [0u8; 4 + MAX_EC_POINT];
        let rec = ec_slot_meta(req.algo, pol, ORIGIN_GENERATED, point, &mut mbuf);
        if let Err(e) = meta_add_slot(fs, key_fid(slot).get(), rec) {
            return e;
        }
    }
    let mut out = [0u8; MAX_EC_PUBDO];
    let n = make_ec_pubkey_do(point, &mut out);
    let Some(body) = out.get(..n) else {
        return Sw::EXEC_ERROR;
    };
    if !res.extend(body) {
        return Sw::WRONG_LENGTH;
    }
    Sw::OK
}

/// Store a freshly generated RSA key and emit the
/// `7F49 { 81 N, 82 E }` response. Shared by the firmware keygen fast-path and
/// the blocking in-process fallback.
#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_rsa<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    rng: &mut dyn Rng,
    slot: u8,
    algo: u8,
    pol: [u8; 2],
    key: &RsaKey,
    res: &mut ResBuf,
) -> Sw {
    if slot == SLOT_ATTESTATION {
        if let Err(sw) = attestation::store(dev, fs, rng, Key::Rsa(key), pol, ORIGIN_GENERATED) {
            return sw;
        }
    } else {
        // The old head first, for `generate_ec`'s reason.
        if let Err(sw) = drop_slot_meta(fs, slot) {
            return sw;
        }
        if let Err(sw) = seal::store_rsa_key(dev, fs, rng, key_fid(slot), key) {
            return sw;
        }
        if fs
            .meta_add(
                key_fid(slot).get(),
                &[algo, pol[0], pol[1], ORIGIN_GENERATED],
            )
            .is_err()
        {
            return Sw::MEMORY_FAILURE;
        }
    }
    let mut out = [0u8; MAX_RSA_PUBDO];
    let dn = make_rsa_response(key, &mut out);
    let Some(body) = out.get(..dn) else {
        return Sw::EXEC_ERROR;
    };
    if !res.extend(body) {
        return Sw::WRONG_LENGTH;
    }
    Sw::OK
}

/// Blocking RSA generation — the in-process fallback (host tests; on-device the
/// firmware fast-path steps the prime search itself).
pub(crate) fn generate_rsa_blocking<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    rng: &mut dyn Rng,
    slot: u8,
    req: &GenReq,
    res: &mut ResBuf,
) -> Sw {
    let Some(nbytes) = rsa_size_from_algo(req.algo) else {
        return Sw::WRONG_DATA;
    };
    // Judged before the prime search, not after: a refusable template used to buy
    // a full RSA-4096 keygen before answering `6A80`.
    let pol = match resolved_policies(slot, req.pin_policy, req.touch_policy) {
        Ok(p) => p,
        Err(sw) => return sw,
    };
    #[cfg(test)]
    let generate_rsa = direct_tests::generate_rsa_with_injected_failure;
    let key = match generate_rsa(&mut crate::RsaRng(&mut *rng), nbytes * 8) {
        Ok(k) => k,
        Err(e) => return crate::rsa_sw(e),
    };
    finish_rsa(dev, fs, rng, slot, req.algo, pol, &key, res)
}

/// Is `slot` a retired slot with neither a key nor a certificate object?
///
/// Both halves matter: a slot holding only a certificate is taken — that certificate is
/// someone's, and the key the panel minted there would get none of its own.
///
/// Fallible on purpose: `has_key` / `has_data` answer the same `false` for an absent
/// record and for one the flash could not read, and this predicate is the *whole*
/// authorisation for the panel generate — there is no management key behind it. A
/// collapsed probe therefore reported an occupied slot free and the generate wrote
/// over the sealed key and the certificate.
fn retired_slot_is_free<S: Storage>(fs: &mut Fs<S>, slot: u8) -> Result<bool, Sw> {
    if fs
        .try_has_key(key_fid(slot))
        .map_err(|_| Sw::MEMORY_FAILURE)?
    {
        return Ok(false);
    }
    match cert_fid_for_slot(slot) {
        Some(f) => Ok(!fs.try_has_data(f).map_err(|_| Sw::MEMORY_FAILURE)?),
        None => Ok(true),
    }
}

/// On-device EC / EdDSA key generation into an empty retired slot (82–95), driven by
/// the trusted display. There is no management-key auth — physical presence at the panel
/// is the authorisation — so it is deliberately fenced to retired slots that hold
/// neither a key nor a certificate: it can only fill an empty slot, never overwrite one
/// (the four primary slots and F9 stay USB-managed). EC P-256/P-384, Ed25519 and X25519 only — these are instant; RSA
/// runs its slow dual-core prime search in the firmware and persists via
/// [`store_retired_rsa`]. Stores the sealed key and the metadata, the same writes the host
/// GENERATE makes (no certificate, as on a YubiKey), so `ykman` / GET DATA see a normal
/// slot after.
pub(crate) fn generate_retired_ec<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    rng: &mut dyn Rng,
    slot: u8,
    algo: u8,
) -> Result<(), Sw> {
    if !is_retired(slot) {
        return Err(Sw::INCORRECT_P1P2);
    }
    // Never clobber a key or a cert on-device: overwriting a retired slot needs USB + mgmt-key.
    if !retired_slot_is_free(fs, slot)? {
        return Err(Sw::SECURITY_STATUS_NOT_SATISFIED);
    }
    let curve = curve_for_algo(algo).ok_or(Sw::WRONG_DATA)?;
    let Some(key) = PrivKey::generate(curve, &mut crate::EcRng(rng)) else {
        return Err(Sw::EXEC_ERROR);
    };
    let mut point = [0u8; MAX_EC_POINT];
    let plen = key.public_point(&mut point).map_err(crate::ec_sw)?;
    let point = point.get(..plen).ok_or(Sw::EXEC_ERROR)?;
    // A stale head a failed MOVE left goes first, for `generate_ec`'s reason.
    drop_slot_meta(fs, slot)?;
    seal::store_ec_key(dev, fs, rng, key_fid(slot), &key)?;
    let pol = resolved_policies(slot, None, None)?;
    let mut mbuf = [0u8; 4 + MAX_EC_POINT];
    let rec = ec_slot_meta(algo, pol, ORIGIN_GENERATED, point, &mut mbuf);
    meta_add_slot(fs, key_fid(slot).get(), rec)
}

/// Persist a display-generated RSA key into an empty retired slot — the RSA companion
/// to [`generate_retired_ec`]. The slow prime search runs in the firmware (dual-core,
/// off this function), so this only writes the result: the sealed key and the
/// metadata, with the same empty-retired-slot fence (it can only fill an
/// empty slot, never overwrite one; the four primary slots and F9 stay USB-managed).
pub(crate) fn store_retired_rsa<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    rng: &mut dyn Rng,
    slot: u8,
    key: &RsaKey,
) -> Result<(), Sw> {
    if !is_retired(slot) {
        return Err(Sw::INCORRECT_P1P2);
    }
    if !retired_slot_is_free(fs, slot)? {
        return Err(Sw::SECURITY_STATUS_NOT_SATISFIED);
    }
    let algo = rsa_algo_from_size(key.size()).ok_or(Sw::EXEC_ERROR)?;
    drop_slot_meta(fs, slot)?;
    seal::store_rsa_key(dev, fs, rng, key_fid(slot), key)?;
    let pol = resolved_policies(slot, None, None)?;
    fs.meta_add(
        key_fid(slot).get(),
        &[algo, pol[0], pol[1], ORIGIN_GENERATED],
    )
    .map_err(|_| Sw::MEMORY_FAILURE)
}

/// Import an RSA key from its CRT primes (tags 0x01 `p`, 0x02 `q`), fixing the
/// public exponent at 65537. A YubiKey 5.8.0 takes each prime at exactly half the
/// modulus width, and answers `6A80` to every key it will not use.
fn import_rsa<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    rng: &mut dyn Rng,
    algo: u8,
    slot: u8,
    pol: [u8; 2],
    data: &[u8],
) -> Result<(), Sw> {
    let Some(want) = rsa_size_from_algo(algo) else {
        return Err(Sw::WRONG_DATA);
    };
    let (Some(p), Some(q)) = (find_tag(data, 0x01), find_tag(data, 0x02)) else {
        return Err(Sw::WRONG_DATA);
    };
    if p.len() * 2 != want || q.len() * 2 != want {
        return Err(Sw::WRONG_DATA);
    }
    let key = rsa_from_pqe(&[0x01, 0x00, 0x01], p, q)
        .filter(|key| key.size() == want)
        .ok_or(Sw::WRONG_DATA)?;
    // Before the meta drop, after which a refusal would leave the slot's key unreachable.
    // Composite factors pass `rsa_from_pqe` and fail only this trial signature.
    cfbk_rsa::crt::pairwise_consistent(&key, &mut crate::RsaRng(&mut *rng))
        .map_err(|_| Sw::WRONG_DATA)?;
    if slot == SLOT_ATTESTATION {
        return attestation::store(dev, fs, rng, Key::Rsa(&key), pol, ORIGIN_IMPORTED);
    }
    drop_slot_meta(fs, slot)?;
    seal::store_rsa_key(dev, fs, rng, key_fid(slot), &key)
}

/// Import a NIST-curve key from its scalar (tag 0x06); rejects a zero/invalid
/// scalar early by deriving the public point.
fn import_ec<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    rng: &mut dyn Rng,
    algo: u8,
    slot: u8,
    pol: [u8; 2],
    data: &[u8],
) -> Result<(), Sw> {
    let Some(scalar) = find_tag(data, 0x06).filter(|v| !v.is_empty()) else {
        return Err(Sw::WRONG_DATA);
    };
    let Some(curve) = curve_for_algo(algo) else {
        return Err(Sw::WRONG_DATA);
    };
    // Exactly the field length, not at most: a short scalar is a different key
    // from the one the host meant, and `06 01 01` was stored and signed with as
    // d = 1. Left-padding is the host's job — a YubiKey refuses every other
    // length too, including 32 bytes offered as P-384 (measured, 3 runs).
    let field = nist_field_len(algo);
    if scalar.len() != field {
        return Err(Sw::WRONG_DATA);
    }
    let Some(key) = PrivKey::from_scalar(curve, scalar) else {
        return Err(Sw::WRONG_DATA);
    };
    // Reject the zero/invalid scalar early: deriving the public point fails for
    // out-of-range keys.
    let mut pt = [0u8; MAX_EC_POINT];
    if key.public_point(&mut pt).is_err() {
        return Err(Sw::WRONG_DATA);
    }
    if slot == SLOT_ATTESTATION {
        return attestation::store(dev, fs, rng, Key::Ec(&key), pol, ORIGIN_IMPORTED);
    }
    drop_slot_meta(fs, slot)?;
    seal::store_ec_key(dev, fs, rng, key_fid(slot), &key)
}

/// Import an Edwards-curve key from its raw 32-byte seed/scalar (tag 0x07
/// Ed25519, 0x08 X25519).
fn import_edwards<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    rng: &mut dyn Rng,
    algo: u8,
    slot: u8,
    data: &[u8],
) -> Result<(), Sw> {
    // yubikit tags the raw 32-byte seed/scalar 0x07 (Ed25519) / 0x08 (X25519).
    let (tag, curve) = if algo == ALGO_ED25519 {
        (0x07u16, Curve::Ed25519)
    } else {
        (0x08u16, Curve::X25519)
    };
    let Some(scalar) = find_tag(data, tag).filter(|v| !v.is_empty()) else {
        return Err(Sw::WRONG_DATA);
    };
    // Exactly 32, as in `import_ec`: the Curve25519 seed and scalar are fixed
    // width, and a short one is a different key from the one the host meant.
    if scalar.len() != 32 {
        return Err(Sw::WRONG_DATA);
    }
    // ykman / yubico-piv-tool import the X25519 private key little-endian
    // (RFC 8410 / RFC 7748); `PrivKey` keeps the scalar as a big-endian MPI
    // (keys.rs reverses it for the curve op), so flip the imported bytes — else
    // the slot's public key disagrees with the key's real identity and ciphertext
    // bound to it can't be decrypted. Ed25519's tag 0x07 is a hash seed, not an
    // integer, so it is imported verbatim.
    let mut flipped = Secret::<[u8; 32]>::zeroed();
    let scalar = if algo == ALGO_X25519 {
        for (dst, &b) in flipped.expose_mut().iter_mut().rev().zip(scalar) {
            *dst = b;
        }
        flipped.expose().as_slice()
    } else {
        scalar
    };
    let key = PrivKey::from_scalar(curve, scalar);
    flipped.wipe();
    let Some(key) = key else {
        return Err(Sw::WRONG_DATA);
    };
    drop_slot_meta(fs, slot)?;
    seal::store_ec_key(dev, fs, rng, key_fid(slot), &key)
}

/// A malformed tail or duplicate must not destroy an irreplaceable signer.
/// RSA imports may omit the three derived CRT values, as on ordinary slots.
pub(crate) fn valid_f9_template(algo: u8, mut data: &[u8], generate: bool) -> bool {
    if !attestation::supported(algo) {
        return false;
    }
    if generate {
        let Some((TAG_GEN_TEMPLATE, body)) = x509::take(&mut data) else {
            return false;
        };
        if !data.is_empty() {
            return false;
        }
        data = body;
    }
    let mut seen = 0u16;
    while !data.is_empty() {
        let Some((tag, value)) = x509::take(&mut data) else {
            return false;
        };
        let bit = match u16::from(tag) {
            TAG_PIN_POLICY if value.len() == 1 => 7,
            TAG_TOUCH_POLICY if value.len() == 1 => 8,
            0x80 if generate && value == [algo] => 0,
            1..=5 if !generate && rsa_size_from_algo(algo) == Some(value.len() * 2) => tag,
            6 if !generate
                && curve_for_algo(algo).is_some()
                && value.len() == nist_field_len(algo) =>
            {
                tag
            }
            _ => return false,
        };
        if seen & (1 << bit) != 0 {
            return false;
        }
        seen |= 1 << bit;
    }
    true
}

/// IMPORT ASYMMETRIC KEY; gated on management-key auth.
pub(crate) fn import<S: Storage>(
    sess: &Session,
    dev: &Device,
    fs: &mut Fs<S>,
    rng: &mut dyn Rng,
    algo: u8,
    slot: u8,
    data: &[u8],
) -> Sw {
    // The management key first, as on the reference: `00 FE 06 01` with a body is
    // `6982` there unauthenticated, not a P1P2 refusal. Which slots this command
    // takes is a property of the card that a caller holding no credential has no
    // business learning one refusal at a time.
    if !sess.has_mgm {
        return Sw::SECURITY_STATUS_NOT_SATISFIED;
    }
    if slot == SLOT_ATTESTATION {
        if !valid_f9_template(algo, data, false) {
            return Sw::WRONG_DATA;
        }
    } else if !is_key(slot) {
        // `6A80`, not a P1P2 refusal: a YubiKey 5.8.0 answers a bad slot as it
        // answers a bad algorithm or body once the management key is in.
        return Sw::WRONG_DATA;
    }
    // SP 800-131A: no RSA-1024 import under the FIPS-style profile either.
    if cfg!(feature = "fips-profile") && algo == ALGO_RSA1024 {
        return Sw::WRONG_DATA;
    }
    let pin_policy = find_tag(data, TAG_PIN_POLICY).and_then(|v| v.first().copied());
    let touch_policy = find_tag(data, TAG_TOUCH_POLICY).and_then(|v| v.first().copied());
    // Resolve BEFORE the first write, as `generate_ec` does and for the same
    // reason (audit run-36): every import arm drops the slot meta and seals the new
    // key, so refusing after left the old key gone and the new one un-gateable.
    let pol = match resolved_policies(slot, pin_policy, touch_policy) {
        Ok(p) => p,
        Err(sw) => return sw,
    };
    let stored = match algo {
        ALGO_RSA1024 | ALGO_RSA2048 | ALGO_RSA3072 | ALGO_RSA4096 => {
            import_rsa(dev, fs, rng, algo, slot, pol, data)
        }
        ALGO_ECCP256 | ALGO_ECCP384 => import_ec(dev, fs, rng, algo, slot, pol, data),
        ALGO_ED25519 | ALGO_X25519 => import_edwards(dev, fs, rng, algo, slot, data),
        _ => Err(Sw::WRONG_DATA),
    };
    if let Err(sw) = stored {
        return sw;
    }
    if slot == SLOT_ATTESTATION {
        return Sw::OK;
    }
    // Cache the public point for EC slots (import is not a hot path, so derive it
    // once from the freshly sealed key); RSA keeps the bare 4-byte record.
    let mut mbuf = [0u8; 4 + MAX_EC_POINT];
    let mut point = [0u8; MAX_EC_POINT];
    let cached: &[u8] = if matches!(
        algo,
        ALGO_ECCP256 | ALGO_ECCP384 | ALGO_ED25519 | ALGO_X25519
    ) {
        match seal::load_ec_key(dev, fs, key_fid(slot))
            .and_then(|k| k.public_point(&mut point).map_err(crate::ec_sw))
            .map(|plen| point.get(..plen).unwrap_or_default())
        {
            Ok(point) => {
                let _ = fs.put(pubkey_fid(slot), point);
                point
            }
            Err(_) => &[],
        }
    } else {
        &[]
    };
    let rec = ec_slot_meta(algo, pol, ORIGIN_IMPORTED, cached, &mut mbuf);
    if let Err(e) = meta_add_slot(fs, key_fid(slot).get(), rec) {
        return e;
    }
    Sw::OK
}

/// Build an attestation certificate for a *generated* slot key, signed by the
/// F9 key, returned as bare DER (as real YubiKeys do).
pub(crate) fn attest<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    rng: &mut dyn Rng,
    slot: u8,
    serial4: [u8; 4],
    res: &mut ResBuf,
) -> Sw {
    if !is_key(slot) {
        return Sw::REFERENCE_NOT_FOUND;
    }
    if !fs.has_key(key_fid(slot)) {
        return Sw::REFERENCE_NOT_FOUND;
    }
    let mut meta = [0u8; 8];
    let Some(meta_len) = fs.meta_find(key_fid(slot).get(), &mut meta) else {
        return Sw::REFERENCE_NOT_FOUND;
    };
    if meta_len < 4 || meta[3] != ORIGIN_GENERATED {
        return Sw::WRONG_DATA;
    }
    let mut plain = Secret::<[u8; seal::MAX_PLAIN]>::zeroed();
    let signer = match attestation::load(dev, fs, &mut plain) {
        Ok(Some(key)) => key,
        Ok(None) => return Sw::REFERENCE_NOT_FOUND,
        Err(sw) => return sw,
    };
    let mut object = [0; attestation::RECORD];
    let issuer = match attestation::read(fs, &mut object) {
        Ok((_, body)) => match x509::issuer(body) {
            Some(issuer) => issuer,
            None => return Sw::CONDITIONS_NOT_SATISFIED,
        },
        Err(sw) => return sw,
    };
    let mut public = [0u8; MAX_RSA_BYTES];
    let spki = match subject_key(dev, fs, slot, meta[0], &mut public) {
        Ok(spki) => spki,
        Err(sw) => return sw,
    };
    let att = x509::AttestExt {
        firmware: [crate::VERSION.0, crate::VERSION.1, crate::VERSION.2],
        serial: serial4,
        policy: [meta[1], meta[2]],
    };
    let mut cert = [0; cfbk_sdk::applet::RESP_BUILD];
    let n = match x509::statement(slot, spki, att, issuer, &signer, rng, &mut cert) {
        Ok(n) => n,
        Err(sw) => return sw,
    };
    if !cert.get(..n).is_some_and(|c| res.extend(c)) {
        return Sw::WRONG_LENGTH;
    }
    Sw::OK
}

fn subject_key<'a, S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    slot: u8,
    algo: u8,
    out: &'a mut [u8],
) -> Result<x509::Spki<'a>, Sw> {
    if rsa_size_from_algo(algo).is_some() {
        let n = seal::load_rsa_modulus(dev, fs, key_fid(slot), out)?;
        return Ok(x509::Spki::Rsa {
            n: out.get(..n).ok_or(Sw::EXEC_ERROR)?,
            e: cfbk_rsa::RSA_PUB_EXP_BE,
        });
    }
    let curve = curve_for_algo(algo).ok_or(Sw::WRONG_DATA)?;
    let key = seal::load_ec_key(dev, fs, key_fid(slot))?;
    let n = key.public_point(out).map_err(crate::ec_sw)?;
    if curve != key.curve() {
        return Err(Sw::MEMORY_FAILURE);
    }
    let point = out.get(..n).ok_or(Sw::EXEC_ERROR)?;
    Ok(if matches!(curve, Curve::Ed25519 | Curve::X25519) {
        x509::Spki::Rfc8410 { curve, point }
    } else {
        x509::Spki::Ec { curve, point }
    })
}

/// A P-256 / P-384 key's field length: its imported scalar's exact length, and the
/// longest ECDSA challenge GENERAL AUTHENTICATE signs with it.
pub(crate) fn nist_field_len(algo: u8) -> usize {
    if algo == ALGO_ECCP256 { 32 } else { 48 }
}

#[cfg(test)]
#[path = "keygen_direct_tests.rs"]
mod direct_tests;
