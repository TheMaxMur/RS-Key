// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! The rescue device key: a secp256k1 keypair for device attestation. A
//! provisioned OTP DEVK is the scalar itself; otherwise the key lives sealed in
//! flash (`EF_DEVCERT_KEY`), minted on first use. The seal is AES-256-GCM
//! (`[fmt] ‖ nonce ‖ ct ‖ tag`) under a key HKDF-derived from `derive_kbase`.
//! Older AES-256-CBC records (fixed serial-hash IV, no MAC) still load and are
//! re-sealed as GCM by [`migrate_kbase`] at boot.
//!
//! The seal gives confidentiality, not authenticity: the pre-OTP arm keys off the
//! public chip serial alone, so a flash-writer can forge a record that opens under
//! it even after the MKEK burn (audit run-27 #8).

use k256::ecdsa::signature::hazmat::PrehashSigner;
use k256::ecdsa::{Signature, SigningKey};
use cfbk_crypto::{Device, Mode, aes_decrypt, aes256gcm_decrypt, aes256gcm_encrypt, hkdf_sha256};
use cfbk_fs::{Fs, KeyFid, Sealed, Storage};
use cfbk_secret::Secret;

use crate::Rng;

/// The sealed device key. Outside every applet reset scope, like `EF_PHY`.
pub const EF_DEVCERT_KEY: KeyFid = KeyFid::new(0xE0C1);
/// The uploaded device attestation certificate.
pub const EF_DEVCERT: u16 = 0x2F02;

/// AEAD generation marker for a GCM-sealed keydev blob (`[0x20] ‖ nonce ‖ ct ‖
/// tag`). Distinguishes the current format from the legacy CBC records — a bare
/// 32-byte blob (pre-OTP CBC) or `[0x11] ‖ ct` (OTP-arm CBC).
const FMT_GCM: u8 = 0x20;
/// Legacy tag: an OTP-arm AES-CBC record (33 bytes). Retained for load +
/// migration only; no new record uses CBC.
const TAG_OTP: u8 = 0x11;

const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// `[FMT_GCM] ‖ nonce(12) ‖ ct(32) ‖ tag(16)`.
const GCM_LEN: usize = 1 + NONCE_LEN + 32 + TAG_LEN;

const INFO_KEYDEV: &[u8] = b"KEYDEV/SEAL";

/// The GCM sealing key for `arm`: HKDF-SHA256(serial_hash, kbase(arm), info).
fn kenc(arm: &Device) -> Secret<[u8; 32]> {
    let mut kbase = arm.derive_kbase();
    let mut out = Secret::<[u8; 32]>::zeroed();
    hkdf_sha256(
        arm.serial_hash,
        kbase.expose(),
        INFO_KEYDEV,
        out.expose_mut(),
    )
    .expect("32-byte HKDF output");
    kbase.wipe();
    out
}

/// Seal `scalar` as `[FMT_GCM] ‖ nonce ‖ ct ‖ tag` under the current arm's key,
/// AAD = serial_hash.
fn seal_gcm(dev: &Device, rng: &mut dyn Rng, scalar: &[u8; 32]) -> [u8; GCM_LEN] {
    let mut rec = [0u8; GCM_LEN];
    rec[0] = FMT_GCM;
    rng.fill(&mut rec[1..1 + NONCE_LEN]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&rec[1..1 + NONCE_LEN]);
    let ctpos = 1 + NONCE_LEN;
    rec[ctpos..ctpos + 32].copy_from_slice(scalar);
    let mut key = kenc(dev);
    let tag = aes256gcm_encrypt(
        key.expose(),
        &nonce,
        dev.serial_hash,
        &mut rec[ctpos..ctpos + 32],
    );
    key.wipe();
    rec[ctpos + 32..].copy_from_slice(&tag);
    rec
}

/// GCM-open a keydev blob, deriving the key from `arm` and authenticating with
/// `dev.serial_hash` as AAD. `None` on a malformed blob or auth failure.
fn gcm_open(dev: &Device, arm: &Device, buf: &[u8]) -> Option<Secret<[u8; 32]>> {
    if buf.len() != GCM_LEN || buf[0] != FMT_GCM {
        return None;
    }
    let ctpos = 1 + NONCE_LEN;
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&buf[1..ctpos]);
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&buf[ctpos + 32..]);
    let mut scalar = Secret::<[u8; 32]>::zeroed();
    scalar.expose_mut().copy_from_slice(&buf[ctpos..ctpos + 32]);
    let mut key = kenc(arm);
    let r = aes256gcm_decrypt(
        key.expose(),
        &nonce,
        dev.serial_hash,
        scalar.expose_mut(),
        &tag,
    );
    key.wipe();
    if r.is_ok() {
        Some(scalar)
    } else {
        scalar.wipe();
        None
    }
}

/// Decrypt a legacy AES-CBC keydev record (fixed serial-hash IV, no MAC): a bare
/// 32-byte pre-OTP blob or the tagged 33-byte OTP-arm blob. Kept for load +
/// migration of devices provisioned before the GCM format.
fn cbc_open(dev: &Device, buf: &[u8]) -> Option<Secret<[u8; 32]>> {
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&dev.serial_hash[..16]);
    let mut scalar = Secret::<[u8; 32]>::zeroed();
    let mut kbase = match buf.len() {
        32 => {
            scalar.expose_mut().copy_from_slice(&buf[..32]);
            dev.pre_otp_arm()?.derive_kbase()
        }
        33 if buf[0] == TAG_OTP => {
            dev.otp_key?;
            scalar.expose_mut().copy_from_slice(&buf[1..33]);
            dev.derive_kbase()
        }
        _ => return None,
    };
    let r = aes_decrypt(kbase.expose(), &iv, Mode::Cbc, scalar.expose_mut());
    kbase.wipe();
    if r.is_ok() {
        Some(scalar)
    } else {
        scalar.wipe();
        None
    }
}

/// Recover the keydev scalar from any supported on-flash form: GCM under the
/// current arm, GCM under the pre-OTP arm (a key sealed before provisioning),
/// or a legacy CBC record.
fn unseal_scalar(dev: &Device, buf: &[u8]) -> Option<Secret<[u8; 32]>> {
    if let Some(s) = gcm_open(dev, dev, buf) {
        return Some(s);
    }
    if dev.otp_key.is_some()
        && let Some(old) = dev.pre_otp_arm()
        && let Some(s) = gcm_open(dev, &old, buf)
    {
        return Some(s);
    }
    cbc_open(dev, buf)
}

/// A provisioned DEVK is the scalar itself (no flash, no derivation); an
/// invalid DEVK scalar fails outright, with no flash fallback. Without a DEVK,
/// unseal the stored key or mint + GCM-seal one first.
pub fn load_or_generate<S: Storage>(
    dev: &Device,
    devk: Option<&[u8; 32]>,
    fs: &mut Fs<S>,
    rng: &mut dyn Rng,
) -> Option<SigningKey> {
    if let Some(devk) = devk {
        return SigningKey::from_bytes(devk.into()).ok();
    }
    let mut buf = Secret::<[u8; GCM_LEN]>::zeroed();
    let key = match fs.try_read_key(EF_DEVCERT_KEY, buf.expose_mut()) {
        Ok(Some(n)) => {
            let mut scalar = unseal_scalar(dev, &buf.expose()[..n.min(GCM_LEN)])?;
            let k = SigningKey::from_bytes(scalar.expose().into()).ok();
            scalar.wipe();
            k
        }
        // Only a CONFIRMED absence mints. A probe the flash could not answer is not
        // a device without a key, and the arm below PERSISTS: it would retire every
        // certificate the standing key ever issued, permanently, and KEYDEV_SIGN
        // P1=0x02 reaches here with no presence at all.
        Err(_) => None,
        Ok(None) => {
            // Draw until the scalar is a valid non-zero field element
            // (overwhelmingly the first draw), then persist it GCM-sealed.
            let mut scalar = Secret::<[u8; 32]>::zeroed();
            let key = loop {
                rng.fill(scalar.expose_mut());
                if let Ok(k) = SigningKey::from_bytes(scalar.expose().into()) {
                    break k;
                }
            };
            let rec = seal_gcm(dev, rng, scalar.expose());
            scalar.wipe();
            if fs.put_key(EF_DEVCERT_KEY, Sealed::wrap(&rec)).is_err() {
                return None;
            }
            Some(key)
        }
    };
    buf.wipe();
    key
}

/// Boot-pass migration: bring the stored keydev to the current GCM form under
/// the current kbase arm. Upgrades a legacy CBC record (removing the fixed-IV /
/// no-MAC weakness) and re-seals a pre-OTP GCM blob under the OTP arm once the
/// fuse key is present. No-op when the key is absent or already current;
/// idempotent (the re-seal is one atomic record write). Answers whether the key is
/// left under the chip-serial arm, or unread, which keeps the page-58 lock waiting;
/// a record no arm opens is not counted, since no boot could ever move it.
pub fn migrate_kbase<S: Storage>(dev: &Device, fs: &mut Fs<S>, rng: &mut dyn Rng) -> bool {
    let mut buf = Secret::<[u8; GCM_LEN]>::zeroed();
    let n = match fs.try_read_key(EF_DEVCERT_KEY, buf.expose_mut()) {
        Ok(Some(n)) => n.min(GCM_LEN),
        Ok(None) => {
            buf.wipe();
            return false;
        }
        // Unread is unchecked; the next boot looks again.
        Err(_) => {
            buf.wipe();
            return true;
        }
    };
    // Already GCM under the current arm? Nothing to do.
    if let Some(mut s) = gcm_open(dev, dev, &buf.expose()[..n]) {
        s.wipe();
        buf.wipe();
        return false;
    }
    // The current-arm GCM case returned above, so a GCM-length blob here opened
    // under `without_otp`, and a bare 32-byte CBC record is pre-OTP by construction
    // (33 is OTP-armed): both are copies the public chip serial alone derives.
    let weak = dev.otp_key.is_some() && matches!(n, GCM_LEN | 32);
    // Otherwise recover via the pre-OTP GCM arm or a legacy CBC record and
    // re-seal as GCM under the current arm.
    let mut left = false;
    if let Some(mut scalar) = unseal_scalar(dev, &buf.expose()[..n]) {
        let rec = seal_gcm(dev, rng, scalar.expose());
        scalar.wipe();
        // Ahead of the write and gating it, per `cfbk_fs::request_rescrub`: this pass
        // runs before the boot's lap, but a boot that could not read this slot has
        // already latched the marker, and the lap gates on it and nothing else.
        let moved = cfbk_fs::request_rescrub_if(fs, weak).is_ok_and(|rearmed| {
            fs.put_key_over(EF_DEVCERT_KEY, Sealed::wrap(&rec), rearmed.as_ref())
                .is_ok()
        });
        left = weak && !moved;
    }
    buf.wipe();
    left
}

/// ECDSA over a host-supplied 32-byte digest; returns r || s (64 bytes), with
/// RFC 6979 deterministic nonces.
pub fn sign_digest(key: &SigningKey, digest: &[u8; 32]) -> Option<[u8; 64]> {
    let sig: Signature = key.sign_prehash(digest).ok()?;
    let mut out = [0u8; 64];
    out.copy_from_slice(&sig.to_bytes());
    Some(out)
}

/// The uncompressed SEC1 public point (65 bytes), as KEYDEV_SIGN P1=0x02
/// returns it.
pub fn public_uncompressed(key: &SigningKey) -> [u8; 65] {
    let mut out = [0u8; 65];
    let pt = key.verifying_key().to_sec1_point(false);
    out.copy_from_slice(pt.as_bytes());
    out
}

#[cfg(test)]
#[path = "keydev_tests.rs"]
mod tests;
