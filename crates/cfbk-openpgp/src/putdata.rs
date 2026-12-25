// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! PUT DATA (INS 0xDA): write the working DOs, with the algorithm-attribute
//! redirect (C1/C2/C3 → EF_ALGO_PRIV1/2/3). The reset code (0xD3), the AES key
//! (0xD5) and PW-status (0xC4) are routed by the dispatch to their own handlers
//! (they touch the DEK / the sealed key / the status file, not the generic DO
//! store).

use cfbk_crypto::Device;
use cfbk_fs::{Fs, KeyFid, Storage};
use cfbk_sdk::Sw;

use crate::consts::*;
use crate::files::{DoSource, source};
use crate::pin::Session;

/// The length OpenPGP 3.4 §4.4.2 fixes for `fid`, where it fixes one — the
/// individual DOs, which §4.4.1 has no rows for at all; only the `C5`/`C6`/`CD`
/// aggregates that republish them appear there.
///
/// `C5`/`C6`/`CD` republish these DOs as fixed-width slices, so a value of any
/// other length reads back as two different things: itself standalone, and a
/// truncation (or a zero-pad) inside the aggregate. Refusing the write is the
/// only answer that keeps one DO one value — and it is what a YubiKey does, at
/// every length, leaving the DO untouched.
fn fixed_do_len(fid: u16) -> Option<usize> {
    match fid {
        EF_FP_SIG | EF_FP_DEC | EF_FP_AUT | EF_FP_ATT | EF_FP_CA1 | EF_FP_CA2 | EF_FP_CA3
        | EF_FP_CA4 => Some(FP_LEN),
        EF_TS_SIG | EF_TS_DEC | EF_TS_AUT | EF_TS_ATT => Some(TS_LEN),
        _ => None,
    }
}

/// The maximum §4.4.1 gives `fid`, where it gives one — a cap, not a fixed width,
/// so an empty write still deletes the DO.
///
/// Measured on a YubiKey 5.7.4, 3/3: 39 bytes of name and 8 of language
/// preference are `9000`, one byte more is `6A80`, and so are 254 and 255 — the
/// DO untouched every time. Ours took any length, and the cardholder reader that
/// feeds the trusted display carries an 8-byte language field, so a longer one
/// was already being shown cut.
fn max_do_len(fid: u16) -> Option<usize> {
    match fid {
        EF_CH_NAME => Some(NAME_MAX),
        EF_LANG_PREF => Some(LANG_MAX),
        EF_SEX => Some(1),
        _ => None,
    }
}

/// Whether `sess` may write the DO addressed by `fid`. Private DOs 1/3 are the
/// cardholder's and need PW2 — §5's access table gives the admin no override on
/// them, and a YubiKey 5.7.4 refuses PW3 on both, 3/3 — everything else is PW3.
///
/// One owner for PUT DATA's whole ACL: the dispatch asks first, so nothing about
/// the request — not the tag, not the body's length — is judged ahead of the
/// password, and the routed handlers below re-state it for a direct caller.
pub fn write_authorized(sess: &Session, fid: u16) -> bool {
    if fid == EF_PRIV_DO_1 || fid == EF_PRIV_DO_3 {
        sess.has_pw2
    } else {
        sess.has_pw3
    }
}

/// Whether PUT DATA has anywhere to put `fid` at all — the union of the tags the
/// dispatch routes to their own handlers and the ones [`put_data`] writes itself.
///
/// One owner for the same reason [`write_authorized`] is: the `MAX_DO_BYTES` gate
/// sits above the routing split, so without this it judged the body's length for
/// tags no arm below it can write. A YubiKey 5.7.4 answers `6B00` to `7A`, `FFFF`
/// and `0042` at every length under PW3. A test walks the whole 16-bit space and
/// pins both the agreement with the command AND the resulting set by name — the
/// agreement alone is vacuous wherever this returns false, so it would catch a
/// widened table and not a narrowed one.
pub fn writable(fid: u16) -> bool {
    fid == EF_AES_KEY.get()
        || matches!(
            fid,
            EF_CH_CERT
                | EF_RESET_CODE
                | EF_PW_STATUS
                | EF_ALGO_SIG
                | EF_ALGO_DEC
                | EF_ALGO_AUT
                | EF_FP_ATT
                | EF_FP_CA4
                | EF_TS_ATT
        )
        || (matches!(source(fid), DoSource::Flash) && fid != EF_ATT_CERT)
}

fn algorithm_slot(fid: u16) -> Option<KeyFid> {
    match fid {
        EF_ALGO_SIG => Some(EF_PK_SIG),
        EF_ALGO_DEC => Some(EF_PK_DEC),
        EF_ALGO_AUT => Some(EF_PK_AUT),
        _ => None,
    }
}

/// Write `data` to the DO addressed by `fid` (empty `data` deletes it, unless
/// the DO has a fixed length).
pub fn put_data<S: Storage>(fs: &mut Fs<S>, sess: &Session, fid: u16, data: &[u8]) -> Sw {
    // The password is judged BEFORE the tag: a YubiKey 5.7.4 answers a flat `6982`
    // to every tag until PW3 and only then tells `6B00` from `9000` (7 tags × 3
    // states × 3 runs). Resolving first let an unauthenticated caller enumerate
    // the writable set by the `6B00`-vs-`6982` split. `fid` is P1P2, not a lookup.
    if !write_authorized(sess, fid) {
        return Sw::SECURITY_STATUS_NOT_SATISFIED;
    }

    let target = match fid {
        // Routed away by the dispatch (put_reset_code / put_pw_status / put_kdf);
        // rejected here so a direct call cannot write them as raw DOs. `EF_KDF` is
        // the one that used to fall through: stored as an opaque DO, it left the
        // PW1/PW3 verifiers holding values `gpg` had already stopped sending (#104).
        EF_RESET_CODE | EF_PW_STATUS | EF_KDF => return Sw::CONDITIONS_NOT_SATISFIED,
        // OpenPGP 3.4, "Access conditions for Data Objects": the DS-Counter is
        // WRITE = *Never*, reset only internally by generating or importing a new
        // signature key. It is the card's only evidence that the key was used while
        // its owner was away, so the admin PIN — the credential the evidence exists
        // to hold to account — must not roll it back. Deleting it was also a
        // post-crypto DoS: `inc_sig_count` runs *after* PSO:CDS has signed, so every
        // signature burned the private-key op and then returned 6A88 until reboot.
        EF_SIG_COUNT => return Sw::CONDITIONS_NOT_SATISFIED,
        // Algorithm attributes write to the private storage read back by `dobj`.
        EF_ALGO_SIG | EF_ALGO_DEC | EF_ALGO_AUT => algo_tag_to_priv(fid),
        // A YubiKey takes a host's certificate for its attestation key. This card's
        // is the self-signed root of every statement it makes, and stays so.
        EF_ATT_CERT => return Sw::WRONG_P1P2,
        EF_FP_ATT | EF_FP_CA4 | EF_TS_ATT => fid,
        f if matches!(source(f), DoSource::Flash) => f,
        // PUT DATA carries its target in P1P2, so a tag this command cannot write
        // is a wrong P1P2 and not a missing object: a YubiKey 5.7.4 answers `6B00`
        // to `C5`, `C6`, `CD`, `7A` and to a tag it does not know at all — measured
        // 3/3, and **only with PW3 verified**, which is the state this arm is now
        // the only way to reach. The computed aggregates are the ones a host
        // actually reaches for: they are read from `6E`/`73` and only look writable.
        _ => return Sw::WRONG_P1P2,
    };

    // Only the algorithms DO 0xFA advertises. Unvalidated, `nbits` came straight off
    // the wire into `RsaKeygen`, which took any 32-byte multiple — so PW3 could set
    // rsa512 and the key the *owner* generated afterwards was factorable, while
    // GET DATA C1 reported whatever was written. An empty value clears back to the
    // rsa2k default (`dobj::emit_algoinfo`).
    if matches!(fid, EF_ALGO_SIG | EF_ALGO_DEC | EF_ALGO_AUT)
        && !data.is_empty()
        && !crate::dobj::advertised_algo(fid, data)
    {
        return Sw::WRONG_DATA;
    }
    let rsa = crate::dobj::canonical_algo(data).filter(|_| algorithm_slot(fid).is_some());
    let data = rsa.as_ref().map_or(data, |attr| &attr[..]);

    // Refines `CfbKeyAppletPolicies!AttributeChangeInvalidatesTheKey` — SEC-POL-003.
    if let Some(slot) = algorithm_slot(fid) {
        // Every probe below is fallible on purpose: an unreadable attribute reads as
        // the default and an unreadable key slot reads as empty, and either one lets
        // the invalidation be skipped while the attribute changes underneath a key
        // that stays.
        let mut current = [0u8; 16];
        let Ok(stored) = fs.try_read(target, &mut current) else {
            return Sw::MEMORY_FAILURE;
        };
        let current = match stored {
            Some(n) if n > 0 => match current.get(..n.min(current.len())) {
                Some(value) => value,
                None => return Sw::MEMORY_FAILURE,
            },
            _ => DEFAULT_ALGO,
        };
        let replacement = if data.is_empty() { DEFAULT_ALGO } else { data };
        if !crate::dobj::same_algo(current, replacement) {
            match fs.try_has_key(slot) {
                Ok(true) if fs.force_delete(slot.get()).is_err() => return Sw::MEMORY_FAILURE,
                Err(_) => return Sw::MEMORY_FAILURE,
                _ => {}
            }
            let public = slot_pub_fid(slot);
            match fs.try_has_data(public) {
                Ok(true) if fs.force_delete(public).is_err() => return Sw::MEMORY_FAILURE,
                Err(_) => return Sw::MEMORY_FAILURE,
                _ => {}
            }
        }
    }

    // Including the empty write, which would otherwise delete the DO: a YubiKey
    // refuses length 0 here too, and there is no way to express "no fingerprint"
    // in C5 anyway — an absent one already reads as zeroes.
    if fixed_do_len(fid).is_some_and(|want| data.len() != want) {
        return Sw::WRONG_DATA;
    }
    if max_do_len(fid).is_some_and(|max| data.len() > max) {
        return Sw::WRONG_DATA;
    }
    // §4.4.3.4 enumerates the sex DO's values rather than bounding them, so this
    // is a content gate, and the list is the card's rather than ISO 5218's: a
    // YubiKey answers `6A80` to `'A'` and to `'0'`, a code the standard defines.
    if fid == EF_SEX
        && !data.is_empty()
        && data
            .first()
            .is_some_and(|value| !SEX_VALUES.contains(value))
    {
        return Sw::WRONG_DATA;
    }

    // OpenPGP 3.4 §4.4.3.6, the D6–D8 table, and Yubico's D9: UIF 02 is "permanently
    // enabled … not changeable with PUT DATA", cleared only by TERMINATE DF — the one
    // touch setting meant to survive an admin-PIN compromise, so no writer lowers it.
    if matches!(fid, EF_UIF_SIG | EF_UIF_DEC | EF_UIF_AUT | EF_UIF_ATT) {
        // `try_read`: the guard fires only on the value it managed to read, so an
        // unreadable record skipped it entirely — and `02` is clearable ONLY by a
        // factory reset, which makes the lowering irreversible.
        let mut cur = [0u8; 2];
        let Ok(stored) = fs.try_read(target, &mut cur) else {
            return Sw::MEMORY_FAILURE;
        };
        if let Some(n) = stored
            && n >= 1
            && cur[0] == UIF_PERMANENT
            && data.first() != Some(&UIF_PERMANENT)
        {
            return Sw::CONDITIONS_NOT_SATISFIED;
        }
        // Reject undefined flag values and a wrong general-feature-management byte
        // rather than storing something the card would echo back as meaningful.
        if !matches!(data, [] | [0..=UIF_PERMANENT, _]) {
            return Sw::WRONG_DATA;
        }
    }

    if data.is_empty() {
        let _ = fs.delete(target);
    } else if fs.put(target, data).is_err() {
        return Sw::MEMORY_FAILURE;
    }
    Sw::OK
}

/// PUT DATA AES key (`0xD5` → `EF_AES_KEY`): install the symmetric key PSO:ENC and
/// PSO:DECIPHER use. PW3, and the widths `store_aes_key` enforces — §7.2.11's 16
/// (AES-128) or 32 (AES-256). Extended Capabilities b2 announces AES, and `D5` is
/// the spec's only way for a host to supply the key it announces; without this the
/// only key those operations could ever use was the one GENERATE mints internally.
///
/// §7.2.11 gives `D5` no deletion, so an empty body is `6A80` like any other wrong
/// width and **there is no way to remove an installed key** — only overwriting it,
/// or the TERMINATE DF + ACTIVATE FILE reset that §7.2.17 gives every DO.
/// Deliberate: an empty write disarming an announced capability is the worse silence.
pub fn put_aes_key<S: Storage>(dev: &Device, fs: &mut Fs<S>, sess: &Session, data: &[u8]) -> Sw {
    if !sess.has_pw3 {
        return Sw::SECURITY_STATUS_NOT_SATISFIED;
    }
    match crate::keys::store_aes_key(dev, fs, sess, data) {
        Ok(()) => Sw::OK,
        Err(sw) => sw,
    }
}

/// PUT DATA PW status (`0xC4` → `EF_PW_PRIV`): set the "PW1 valid for several
/// PSO:CDS" flag, the DO's only writable byte. Requires PW3.
pub fn put_pw_status<S: Storage>(fs: &mut Fs<S>, sess: &Session, data: &[u8]) -> Sw {
    if !sess.has_pw3 {
        return Sw::SECURITY_STATUS_NOT_SATISFIED;
    }
    // §4.4.2 on the max-length bytes: "should not be changed". A card that lets
    // them move publishes a claim about itself it does not enforce — C4 could be
    // made to announce max 6 while VERIFY went on comparing a 40-byte password.
    // A YubiKey 5.7.4 takes a ONE-byte write of 00 or 01 and refuses every other
    // length and value with 6A80, leaving the DO alone; the flag is the whole
    // writable surface.
    let [flag @ 0..=1] = data else {
        return Sw::WRONG_DATA;
    };
    let mut pw = [0u8; 7];
    let n = match fs.read(EF_PW_PRIV, &mut pw) {
        Some(n) => n.min(pw.len()),
        None => return Sw::REFERENCE_NOT_FOUND,
    };
    pw[0] = *flag;
    let Some(pw) = pw.get(..n) else {
        return Sw::MEMORY_FAILURE;
    };
    if fs.put(EF_PW_PRIV, pw).is_err() {
        return Sw::MEMORY_FAILURE;
    }
    Sw::OK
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
#[path = "putdata_tests.rs"]
mod tests;
