// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Applet initialisation: creates the absent EFs (DEK, PIN verifiers, default
//! working DOs). Idempotent — every write is guarded by a presence check —
//! and run once at boot.

use cfbk_crypto::{Device, PinKdf};
use cfbk_fs::{Fs, Sealed, Storage};

use crate::Rng;
use crate::consts::*;
use crate::files::PW_STATUS_DEFAULT;

/// Errors from [`scan_files`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A flash write failed.
    Storage,
    /// An AEAD seal failed (a buffer-size invariant was violated).
    Crypto,
}

const KDF_DEFAULT: &[u8] = &[0x81, 0x01, 0x00];
const UIF_DEFAULT: &[u8] = &[0x00, 0x20];
/// ISO 5218 `9`, "not applicable" — a member of `SEX_VALUES`, and what a factory
/// YubiKey holds. `'0'` was our own invention and is no longer accepted, so a card
/// that kept it could read `5F35` and not write the byte back.
const SEX_DEFAULT: &[u8] = &[0x39];
const SIG_COUNT_ZERO: &[u8] = &[0x00, 0x00, 0x00];
const PW_RETRIES_INIT: &[u8] = &[
    0x01,
    PW_RETRIES_DEFAULT,
    PW_RETRIES_DEFAULT,
    PW_RETRIES_DEFAULT,
];

fn put<S: Storage>(fs: &mut Fs<S>, fid: u16, data: &[u8]) -> Result<(), Error> {
    fs.put(fid, data).map_err(|_| Error::Storage)
}

/// Is `fid` provisioned? A probe the medium could not answer is a storage error
/// here, never an absence: every guard in this module writes a FACTORY DEFAULT
/// over the file it reads absent, and `Fs::has_data` answers the same `false` for
/// both — so one faulted `EF_PW1` probe put `PW1_DEFAULT` back over the owner's
/// verifier and handed `123456` the PW1 security status.
fn provisioned<S: Storage>(fs: &mut Fs<S>, fid: u16) -> Result<bool, Error> {
    fs.try_exists(fid).map_err(|_| Error::Storage)
}

/// [`provisioned`] for the repairs that need the bytes as well.
fn read_file<S: Storage>(fs: &mut Fs<S>, fid: u16, buf: &mut [u8]) -> Result<Option<usize>, Error> {
    fs.try_read(fid, buf).map_err(|_| Error::Storage)
}

/// Build a PIN verifier record `[len, 0x01, verifier(32)]` and store it.
fn put_pin_verifier<S: Storage>(
    fs: &mut Fs<S>,
    dev: &Device,
    fid: u16,
    pin: &[u8],
) -> Result<(), Error> {
    crate::pin::put_verifier(dev, fs, fid, pin, None).map_err(|_| Error::Storage)
}

/// Initialise the OpenPGP EFs: the DEK (sealed under the default PINs), the PIN
/// verifiers, and the default working DOs.
pub fn scan_files<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    rng: &mut dyn Rng,
) -> Result<(), Error> {
    // DEK: generate once, and judge BOTH wrapped copies together. One power cut
    // between the two writes below used to be permanent — `has_key(EF_DEK_PW1)`
    // alone made this guard false on the next boot, so PW3's copy was never
    // created, while the verifier further down still went in. PW3 then verified
    // for good and everything needing the DEK answered `6A88`, with TERMINATE DF
    // the only way out. Same two-record class as the PIN update E29 closed.
    //
    // Only while NEITHER verifier exists: past that the card has been provisioned,
    // and a missing copy is a lost record rather than an interrupted first boot —
    // regenerating the DEK there would throw the keys away. Nothing can be lost in
    // the window this does cover: no key can exist before the first boot finishes.
    let provisioning = !provisioned(fs, EF_PW1)? && !provisioned(fs, EF_PW3)?;
    let mut reset_dek = false;
    if provisioning
        && (!provisioned(fs, EF_DEK_PW1.get())? || !provisioned(fs, EF_DEK_PW3.get())?)
        && !provisioned(fs, EF_DEK_RC.get())?
        && !provisioned(fs, EF_DEK)?
    {
        let mut random_dek = cfbk_secret::Secret::<[u8; DEK_SIZE]>::zeroed();
        rng.fill(random_dek.expose_mut());
        let mut session_pw1 = dev.pin_derive_session(PW1_DEFAULT);
        let mut session_pw3 = dev.pin_derive_session(PW3_DEFAULT);
        let mut def = cfbk_secret::Secret::<[u8; DEK_FILE_SIZE]>::zeroed();
        def.expose_mut()[0] = DEK_FORMAT_V3;
        let mut nonce = [0u8; 12];

        rng.fill(&mut nonce);
        dev.encrypt_with_aad(
            session_pw1.expose(),
            random_dek.expose(),
            PinKdf::V2,
            &nonce,
            &mut def.expose_mut()[1..],
        )
        .map_err(|_| Error::Crypto)?;
        fs.put_key(EF_DEK_PW1, Sealed::wrap(def.expose()))
            .map_err(|_| Error::Storage)?;

        // PW3's DEK copy, sealed under the PW3 session. No `EF_DEK_RC` is created:
        // the resetting code is deactivated until `PUT DATA 0xD3` (put_reset_code)
        // seals its own copy under the admin-chosen RC.
        rng.fill(&mut nonce);
        dev.encrypt_with_aad(
            session_pw3.expose(),
            random_dek.expose(),
            PinKdf::V2,
            &nonce,
            &mut def.expose_mut()[1..],
        )
        .map_err(|_| Error::Crypto)?;
        fs.put_key(EF_DEK_PW3, Sealed::wrap(def.expose()))
            .map_err(|_| Error::Storage)?;

        // The attestation key is sealed under this DEK, so now is the one moment
        // before a PIN that can mint it. Best effort: what a failure leaves out,
        // the first ATTEST mints under the verified PIN's DEK.
        let _ = crate::attest::provision(dev, fs, rng, random_dek.expose());

        random_dek.wipe();
        session_pw1.wipe();
        session_pw3.wipe();
        def.wipe();
        reset_dek = true;
    }

    if reset_dek || !provisioned(fs, EF_PW1)? {
        put_pin_verifier(fs, dev, EF_PW1, PW1_DEFAULT)?;
    }
    // No EF_RC verifier at init: the resetting code stays unset until an admin
    // sets it via PUT DATA 0xD3. (Seeding it to PW3_DEFAULT made RESET RETRY P1=0
    // an unauthenticated PW1-reset backdoor.)
    if reset_dek || !provisioned(fs, EF_PW3)? {
        put_pin_verifier(fs, dev, EF_PW3, PW3_DEFAULT)?;
    }

    if !provisioned(fs, EF_SIG_COUNT)? {
        put(fs, EF_SIG_COUNT, SIG_COUNT_ZERO)?;
    }
    if !provisioned(fs, EF_PW_PRIV)? {
        put(fs, EF_PW_PRIV, PW_STATUS_DEFAULT)?;
    }
    for fid in [EF_UIF_SIG, EF_UIF_DEC, EF_UIF_AUT, EF_UIF_ATT] {
        if !provisioned(fs, fid)? {
            put(fs, fid, UIF_DEFAULT)?;
        }
    }
    if !provisioned(fs, EF_KDF)? {
        put(fs, EF_KDF, KDF_DEFAULT)?;
    }
    if !provisioned(fs, EF_PW_RETRIES)? {
        put(fs, EF_PW_RETRIES, PW_RETRIES_INIT)?;
    }
    neutralize_default_reset_code(dev, fs)?;
    settle_rc_retry_counter(fs)?;
    settle_pw_status_maxima(fs)?;
    settle_sex_code(fs)?;
    Ok(())
}

/// SECURITY: firmware through bcdDevice 0x07F6 seeded the resetting code to the
/// public admin default "12345678" with an active retry counter, making
/// `RESET RETRY P1=0` an unauthenticated PW1-reset backdoor. Neutralise any
/// already-provisioned card still carrying that default RC — delete the RC
/// verifier and its DEK copy — restoring the spec's "reset code deactivated
/// until PUT DATA 0xD3" state. A real admin-set RC (a different verifier) is
/// left untouched. The retry counter is not zeroed here: `settle_rc_retry_counter`
/// owns that byte for every card, including the ones this function cannot reach.
fn neutralize_default_reset_code<S: Storage>(dev: &Device, fs: &mut Fs<S>) -> Result<(), Error> {
    let mut rec = [0u8; 64];
    // RC verifier record is [len, 0x01, verifier(32)].
    let stored = match read_file(fs, EF_RC, &mut rec)? {
        Some(n) if n >= 34 && rec[0] != 0 => &rec[2..34],
        None => {
            // The missing verifier alone cannot identify an obsolete wrapper.
            // Authenticate it under the public code before deleting it; unread
            // or unidentified copies remain available for owner recovery.
            let mut blob = cfbk_secret::Secret::<[u8; DEK_FILE_SIZE]>::zeroed();
            if let Ok(Some(DEK_FILE_SIZE)) = fs.try_read_key(EF_DEK_RC, blob.expose_mut())
                && blob.expose()[0] == DEK_FORMAT_V3
            {
                for arm in [*dev, dev.without_otp()] {
                    let session = arm.pin_derive_session(PW3_DEFAULT);
                    let mut dek = cfbk_secret::Secret::<[u8; DEK_SIZE]>::zeroed();
                    if arm
                        .decrypt_with_aad(
                            session.expose(),
                            &blob.expose()[1..],
                            PinKdf::V2,
                            dek.expose_mut(),
                        )
                        .is_ok()
                    {
                        let _attempted = cfbk_fs::attempt_rescrub(fs);
                        let _ = fs.delete_key(EF_DEK_RC);
                        break;
                    }
                }
            }
            return Ok(());
        }
        _ => return Ok(()),
    };
    let is_default = cfbk_crypto::ct_eq(stored, dev.pin_derive_verifier(PW3_DEFAULT).expose())
        || (dev.otp_key.is_some()
            && cfbk_crypto::ct_eq(
                stored,
                dev.without_otp().pin_derive_verifier(PW3_DEFAULT).expose(),
            ));
    if !is_default {
        return Ok(());
    }
    // Both tombstones supersede chip-serial-rooted records when `is_default` matched
    // the pre-OTP arm, and TERMINATE DF re-runs `scan_files` mid-session — after the
    // lap, unlike boot — so the at-rest lap (cfbk-fs `EF_HARDENED`) owes a re-arm here.
    //
    // The one re-arm whose failure does NOT stop the write: "leave the record in
    // force" means, here, a live unauthenticated `RESET RETRY P1=0` path, and
    // refusing would abort `scan_files` before `settle_rc_retry_counter` too.
    let _attempted = cfbk_fs::attempt_rescrub(fs);
    let _ = fs.delete(EF_RC);
    let _ = fs.delete_key(EF_DEK_RC);
    Ok(())
}

/// Hold DO C4's RC error counter to 0 while no resetting code exists (OpenPGP
/// Card 3.4 §4.3.4). Firmware 0x07F7..=0x0852 stopped seeding an RC verifier but
/// still wrote a live RC counter into `EF_PW_PRIV`, and init only writes that
/// record when it is absent — so those cards advertise a reset code they do not
/// have, and `neutralize_default_reset_code` never sees them (it keys on an RC
/// that is already gone). Idempotent: the flash write happens only on repair.
fn settle_rc_retry_counter<S: Storage>(fs: &mut Fs<S>) -> Result<(), Error> {
    if provisioned(fs, EF_RC)? {
        return Ok(());
    }
    let mut pw = [0u8; 8];
    let Some(n) = read_file(fs, EF_PW_PRIV, &mut pw)? else {
        return Ok(());
    };
    let n = n.min(pw.len());
    let idx = pw_retry_idx(EF_RC);
    let pw = pw.get_mut(..n).ok_or(Error::Storage)?;
    if let Some(retry) = pw.get_mut(idx)
        && *retry != 0
    {
        *retry = 0;
        put(fs, EF_PW_PRIV, pw)?;
    }
    Ok(())
}

/// Restore DO C4's three max-length bytes on a card an older build let move them.
/// Firmware through bcdDevice 0x0897 copied a PUT DATA `0xC4` body across the
/// flag *and* all three maxima, so `01 06 06 06` announced max 6 for good; the
/// writer touches the flag only now, and nothing else in the applet ever rewrites
/// those bytes — so without this a card carrying one is stuck announcing a limit
/// `gpg` then refuses to let its owner exceed, with TERMINATE DF the only escape.
/// Idempotent: the flash write happens only on repair.
fn settle_pw_status_maxima<S: Storage>(fs: &mut Fs<S>) -> Result<(), Error> {
    let mut pw = [0u8; 8];
    let Some(n) = read_file(fs, EF_PW_PRIV, &mut pw)? else {
        return Ok(());
    };
    let n = n.min(pw.len());
    let pw = pw.get_mut(..n).ok_or(Error::Storage)?;
    let mut moved = false;
    for (i, want) in PW_STATUS_DEFAULT
        .iter()
        .enumerate()
        .take(PW1_RETRY_IDX)
        .skip(1)
    {
        if let Some(value) = pw.get_mut(i)
            && *value != *want
        {
            *value = *want;
            moved = true;
        }
    }
    if moved {
        put(fs, EF_PW_PRIV, pw)?;
    }
    Ok(())
}

/// Seed DO `5F35` at first boot and settle a byte outside `SEX_VALUES`: firmware
/// through bcdDevice 0x08F1 wrote `'0'`, which the list no longer takes, so such a
/// card can read the DO out of `65` and not write it back. Any byte outside the
/// list, not only `'0'` — the cost is the same and it settles a record some other
/// build left. Idempotent: the flash write happens only on repair.
///
/// Runs LAST because it is the one write `scan_files` makes on an otherwise
/// settled card, and a failing `put` must not skip the security repair above it.
fn settle_sex_code<S: Storage>(fs: &mut Fs<S>) -> Result<(), Error> {
    let mut sex = [0u8; 1];
    if read_file(fs, EF_SEX, &mut sex)? != Some(1) || !SEX_VALUES.contains(&sex[0]) {
        put(fs, EF_SEX, SEX_DEFAULT)?;
    }
    Ok(())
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
#[path = "init_tests.rs"]
mod tests;
