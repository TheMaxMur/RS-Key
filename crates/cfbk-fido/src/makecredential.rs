// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! `authenticatorMakeCredential`: packed self attestation preserves the exact
//! COSE id. Standalone Ed25519 (Windows Hello) and, by default, both ML-DSA-87
//! variants use basic. Enterprise requests keep a certificate. An explicit
//! `none` suppresses attestation unless enterprise attestation was performed.
//! Resident keys (rk) are stored; non-resident credentials carry the full box in
//! authData. A configured PIN requires a verified `pinUvAuthParam`
//! (`enforce_pin`), which sets the `uv` flag — except for a non-discoverable
//! credential, which `makeCredUvNotRqd` lets through on presence alone. Request
//! extensions are sealed into the box and echoed in the authData extension
//! output (ED flag); excludeList is credProtect-aware. Enterprise attestation
//! (request field 0x0A: level 2, or level 1 for an RP on the stored list) signs
//! with the org key and its chain and returns the `ep` flag; with no org key the
//! device key attests, still with `ep`, and over an org chain that is not whole
//! the device key attests without it.

// Host bytes: a panic here is a board that answers nothing until unplugged.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

use minicbor::encode::Write;
use minicbor::encode::write::Cursor;
use minicbor::{Decoder, Encoder};

#[cfg(feature = "composite-pqc")]
use crate::composite::MAX_PUBLIC;
#[cfg(not(feature = "composite-pqc"))]
use cfbk_crypto::MLDSA87_PK_LEN as MAX_PUBLIC;
use cfbk_crypto::pinproto::PinProto;
use cfbk_crypto::sha256;
use cfbk_fs::{Fs, Storage};
use cfbk_secret::Secret;

use crate::cbordec::{cbor, def_arr, def_map, parse_credential_descriptors, skip_value};
use crate::cert;
use crate::clientpin::{UvOutcome, builtin_uv_enabled, builtin_uv_step};
use crate::consts::{
    AAGUID, ALG_ED25519, ALG_EDDSA, ALG_ES256, ALG_ES256K, ALG_ES384, ALG_ES512, ALG_ESP256,
    ALG_ESP384, ALG_ESP512, ALG_MLDSA44, ALG_MLDSA65, ALG_MLDSA87, ATT_FMT_NONE, ATT_FMT_PACKED,
    CRED_PROT_UV_OPTIONAL, CRED_PROT_UV_REQUIRED, CURVE_ED25519, CURVE_MLDSA44, CURVE_MLDSA65,
    CURVE_MLDSA87, CURVE_P256, CURVE_P256K1, CURVE_P384, CURVE_P521, EF_ATT_CHAIN, EF_EA_ENABLED,
    EF_EA_RPIDS, EF_EE_DEV, EF_MINPINLEN, EF_PIN, FLAG_AT, FLAG_ED, FLAG_UV, LARGE_BLOB_EXT,
    MAX_CREDBLOB_LENGTH, MAX_CREDENTIAL_LIST_LEN, MAX_EA_RPIDS, MAX_MIN_PIN_RPIDS,
    MAX_RESIDENT_CREDENTIALS,
};
use crate::credential::{
    CRED_BOX_MAX, CRED_PUBKEY_MAX, CRED_REC_MAX, CRED_RESIDENT_LEN, CredExt, CredInput, Credential,
    RECORD_PREFIX, RP_ID_MAX, USER_ID_MAX, USER_NAME_MAX, cred_record_box, credential_create,
    credential_load, credential_store, derive_large_blob_key, derive_resident, resident_key_input,
    slot_map, truncate_utf8,
};
use crate::ec::{CredKey, MAX_SIG_LEN, P256Key};
use crate::error::{CtapError, CtapResult};
use crate::hmacsecret::{self, HmacSecretReq, SALT_ENC_MAX};
use crate::journal;
use crate::keyderiv::fido_load_key;
use crate::largeblobext::{self, McInput};
#[cfg(feature = "preview-sign")]
use crate::previewsign;
use crate::seed::{AttKey, read_att_key};
use crate::state::PERM_MC;
use crate::{Ctx, Rng};

#[path = "makecredential_attestation.rs"]
mod attestation;
use attestation::Statement;

const MAX_EXCLUDE: usize = MAX_CREDENTIAL_LIST_LEN;

/// authData fixed prefix: rpIdHash(32) ‖ flags(1) ‖ signCount(4) ‖ aaguid(16) ‖
/// credIdLen(2).
const AUTH_DATA_HEADER: usize = 32 + 1 + 4 + 16 + 2;
/// Ceiling of `encode_mc_extensions`' output (its scratch buffer, below).
#[cfg(not(feature = "preview-sign"))]
const MC_EXT_MAX: usize = 192;
#[cfg(feature = "preview-sign")]
const MC_EXT_MAX: usize = 192 + previewsign::MC_EXT_MAX;
/// The AKP map adds 10 bytes: map header (1), kty (1+1), alg (1+2) and
/// key −1 with its byte-string header (1+3). ML-DSA-87 contributes 2592 bytes
/// and the composite suite appends a 97-byte uncompressed P-384 point.
const COSE_AKP_MAX: usize = 1 + (1 + 1) + (1 + 2) + (1 + 3) + MAX_PUBLIC;
/// authData scratch, sized for the ML-DSA-87-ES384 worst case (a non-resident box at
/// `CRED_BOX_MAX` + the AKP COSE key + full extensions) plus the 32-byte
/// clientDataHash appended in place for the attestation signature.
const AD_BUF: usize = 3840;
const _: () = assert!(
    AUTH_DATA_HEADER + CRED_BOX_MAX + COSE_AKP_MAX + MC_EXT_MAX + 32 <= AD_BUF,
    "authData buffer too small for the ML-DSA-87-ES384 worst case",
);

/// The largest basic makeCredential response **minus** its certificate chain: every
/// byte the chain must share `maxMsgSize` with. [`cert::ATT_CHAIN_MAX`] subtracts
/// this from the transport ceiling, so growing any term here shrinks the chain the
/// device accepts rather than letting it mint a response CTAPHID cannot carry.
/// ML-DSA-87's 2592-byte key is what made this tight: at ML-DSA-65 there were 640
/// bytes of slack and the arithmetic never had to be written down.
pub(crate) const MC_RESPONSE_SANS_CHAIN: usize = 1 // response map header
    + 8 // 1: fmt "packed"
    + 4 // 2: key + authData byte-string header
    + AUTH_DATA_HEADER + CRED_BOX_MAX + COSE_AKP_MAX + MC_EXT_MAX
    + 1 + 1 // 3: key + attStmt map header
    + 7 // "alg" + value
    + 4 + 2 + crate::ec::MAX_DER_SIG // "sig" + header + signature
    + 4 + 1 // "x5c" + array header
    + 3 * cert::ATT_CHAIN_MAX_CERTS; // one byte-string header per certificate

/// Map a requested COSE alg to the `(alg, curve)` the credential is created with,
/// or `None` if unsupported. The alg returned is the one the platform **asked
/// for**: the curve-explicit ids (`-9`/`-19`/`-51`/`-52`) share their key material
/// with the classic spelling, and WebAuthn §7.1 has the RP match the attested
/// key's alg against the list it sent, so folding one fails its own registration.
fn alg_to_curve(alg: i64) -> Option<(i64, u8)> {
    match alg {
        ALG_ES256 => Some((ALG_ES256, CURVE_P256)),
        ALG_ESP256 => Some((ALG_ESP256, CURVE_P256)),
        ALG_ES384 => Some((ALG_ES384, CURVE_P384)),
        ALG_ESP384 => Some((ALG_ESP384, CURVE_P384)),
        ALG_ES512 => Some((ALG_ES512, CURVE_P521)),
        ALG_ESP512 => Some((ALG_ESP512, CURVE_P521)),
        // The FIPS-style profile keeps secp256k1 out of new credentials
        // (existing K1 credentials still assert — creation is the policy gate).
        ALG_ES256K if cfg!(not(feature = "fips-profile")) => Some((ALG_ES256K, CURVE_P256K1)),
        ALG_EDDSA => Some((ALG_EDDSA, CURVE_ED25519)),
        ALG_ED25519 => Some((ALG_ED25519, CURVE_ED25519)),
        ALG_MLDSA44 => Some((ALG_MLDSA44, CURVE_MLDSA44)),
        ALG_MLDSA65 => Some((ALG_MLDSA65, CURVE_MLDSA65)),
        ALG_MLDSA87 => Some((ALG_MLDSA87, CURVE_MLDSA87)),
        #[cfg(not(feature = "composite-pqc"))]
        _ => None,
        #[cfg(feature = "composite-pqc")]
        _ => crate::composite::SUITES
            .iter()
            .find(|s| s.alg == alg)
            .map(|s| (alg, s.slot)),
    }
}

pub(crate) struct Request<'a> {
    client_data_hash: &'a [u8],
    rp_id: &'a str,
    /// Whether `rp.id` / `user.id` were sent AT ALL. The value alone cannot say:
    /// an absent sub-field and a present empty one both leave the default, and the
    /// reference answers them differently — `MissingParameter` for the absence,
    /// a length/parameter error for the empty value. The top-level keys need no
    /// such flag; `parse`'s ordered-key check sees those.
    rp_id_present: bool,
    user_id: &'a [u8],
    user_id_present: bool,
    user_name: &'a str,
    user_display_name: &'a str,
    /// First supported algorithm + its curve (`0` / unset = none supported, which is
    /// also what an absent or empty `pubKeyCredParams` leaves).
    sel_alg: i64,
    sel_curve: i64,
    exclude: [&'a [u8]; MAX_EXCLUDE],
    exclude_len: usize,
    rk: bool,
    /// The `up` option as supplied (absent = implicit true). `up=false` is
    /// rejected (§6.1.2); `up=true` is accepted as the default.
    up: Option<bool>,
    uv: bool,
    pin_uv_auth_param: Option<&'a [u8]>,
    /// `None` = the platform sent no pinUvAuthProtocol. A numeric `0` is a value
    /// it did send, and an unsupported one (§6.1.2 step 2).
    pin_uv_auth_protocol: Option<u64>,
    /// `None` = no credProtect extension. `Some(0)` is an out-of-range level.
    ext_cred_protect: Option<u64>,
    ext_cred_blob: &'a [u8],
    ext_min_pin_length: bool,
    ext_pin_complexity: bool,
    ext_uvm: bool,
    ext_third_party_payment: bool,
    ext_hmac_secret: bool,
    ext_large_blob_key: Option<bool>,
    /// The CTAP 2.3 `largeBlob` extension input, on a `largeblob-ext` build.
    ext_large_blob: McInput,
    /// The `previewSign` extension input, on a `preview-sign` build.
    #[cfg(feature = "preview-sign")]
    ext_preview_sign: previewsign::McInput<'a>,
    hmac_secret_mc: HmacSecretReq<'a>,
    /// enterpriseAttestation (request field 0x0A): 1 vendor-facilitated, 2
    /// platform-managed (full attestation by the device key). §6.1.2 step 9 keys
    /// on the field being **present**, so `None` and `Some(0)` differ.
    enterprise_attestation: Option<u64>,
    /// attestationFormatsPreference (request field 0x0B), already reduced to the
    /// only decision it can drive here.
    att_fmt_pref: AttFmtPref,
}

/// What `attestationFormatsPreference` asks of an authenticator that emits exactly
/// one format. CTAP 2.2: a list of exactly `["none"]` means omit attestation, while
/// the lowest-index-supported rule needs two formats to choose between — so every
/// other list, and an absent field, leave `packed`.
#[derive(PartialEq, Eq)]
enum AttFmtPref {
    Packed,
    NoneOnly,
}

fn parse(data: &[u8]) -> Result<Request<'_>, CtapError> {
    let mut d = Decoder::new(data);
    let mut req = Request {
        client_data_hash: &[],
        rp_id: "",
        rp_id_present: false,
        user_id: &[],
        user_id_present: false,
        user_name: "",
        user_display_name: "",
        sel_alg: 0,
        sel_curve: 0,
        exclude: [&[]; MAX_EXCLUDE],
        exclude_len: 0,
        rk: false,
        up: None,
        uv: false,
        pin_uv_auth_param: None,
        pin_uv_auth_protocol: None,
        ext_cred_protect: None,
        ext_cred_blob: &[],
        ext_min_pin_length: false,
        ext_pin_complexity: false,
        ext_uvm: false,
        ext_third_party_payment: false,
        ext_hmac_secret: false,
        ext_large_blob_key: None,
        ext_large_blob: McInput::Absent,
        #[cfg(feature = "preview-sign")]
        ext_preview_sign: previewsign::McInput::default(),
        hmac_secret_mc: HmacSecretReq::default(),
        enterprise_attestation: None,
        att_fmt_pref: AttFmtPref::Packed,
    };

    let n = def_map(&mut d)?;
    let mut expected = 1u64;
    for _ in 0..n {
        let key = cbor(d.u32())? as u64;
        // Keys 1..=3 are mandatory and must appear first, in order. So is key 4, but a
        // YubiKey 5.8.0 answers its absence as it answers an empty or unusable list, so
        // `make_credential` does: UNSUPPORTED_ALGORITHM, after its rp and user checks.
        if expected <= 3 && key != expected {
            return Err(CtapError::MissingParameter);
        }
        if key < expected {
            return Err(CtapError::InvalidCbor);
        }
        expected = key + 1;
        match key {
            1 => req.client_data_hash = cbor(d.bytes())?,
            2 => parse_rp_entity(&mut d, &mut req)?,
            3 => parse_user_entity(&mut d, &mut req)?,
            4 => parse_pubkey_params(&mut d, &mut req)?,
            5 => req.exclude_len = parse_credential_descriptors(&mut d, &mut req.exclude)?,
            6 => parse_extensions(&mut d, &mut req)?,
            7 => parse_options(&mut d, &mut req)?,
            8 => req.pin_uv_auth_param = Some(cbor(d.bytes())?),
            9 => req.pin_uv_auth_protocol = Some(cbor(d.u32())? as u64),
            10 => req.enterprise_attestation = Some(cbor(d.u32())? as u64),
            11 => req.att_fmt_pref = parse_att_fmt_pref(&mut d)?,
            _ => skip_value(&mut d)?,
        }
    }
    // The twin of `get_assertion`'s: the ordered check needs a LATER key to compare
    // against, so `{}`, `{1}` and `{1,2}` walked out unjudged and were answered
    // downstream by the empty values they left. Those answers happened to read
    // `MissingParameter` too, which is why nothing showed — until the guard below
    // stopped saying it for every shape at once. `{1,2,3}` is key 4's absence (above).
    if expected <= 3 {
        return Err(CtapError::MissingParameter);
    }
    Ok(req)
}

/// Reduce `attestationFormatsPreference` (request key 0x0B) to the decision this
/// authenticator can act on. The array is walked whole either way — the caller's key
/// walk resumes immediately after it, so a partly-read value would desynchronise it.
fn parse_att_fmt_pref(d: &mut Decoder<'_>) -> Result<AttFmtPref, CtapError> {
    let n = def_arr(d)?;
    let mut first = "";
    for i in 0..n {
        let fmt = cbor(d.str())?;
        if i == 0 {
            first = fmt;
        }
    }
    Ok(if n == 1 && first == ATT_FMT_NONE {
        AttFmtPref::NoneOnly
    } else {
        AttFmtPref::Packed
    })
}

/// Parse the `rp` PublicKeyCredentialRpEntity (request key 2) into `req`.
fn parse_rp_entity<'a>(d: &mut Decoder<'a>, req: &mut Request<'a>) -> Result<(), CtapError> {
    let m = def_map(d)?;
    for _ in 0..m {
        match cbor(d.str())? {
            "id" => {
                req.rp_id_present = true;
                req.rp_id = cbor(d.str())?;
            }
            // rp.name must be a text string when present (conformance
            // MakeCredential Req-2 F-2); read-as-text so a non-text value
            // surfaces as CBOR_UNEXPECTED_TYPE.
            "name" => {
                let _: &str = cbor(d.str())?;
            }
            _ => skip_value(d)?,
        }
    }
    Ok(())
}

/// Parse the `user` PublicKeyCredentialUserEntity (request key 3) into `req`.
fn parse_user_entity<'a>(d: &mut Decoder<'a>, req: &mut Request<'a>) -> Result<(), CtapError> {
    let m = def_map(d)?;
    for _ in 0..m {
        match cbor(d.str())? {
            "id" => {
                req.user_id_present = true;
                req.user_id = cbor(d.bytes())?;
            }
            "name" => req.user_name = cbor(d.str())?,
            "displayName" => req.user_display_name = cbor(d.str())?,
            _ => skip_value(d)?,
        }
    }
    Ok(())
}

/// Parse `pubKeyCredParams` (request key 4), selecting the first supported
/// algorithm — §6.1.2 step 3: the platform's list order IS its preference order,
/// and every element is still validated after one is chosen.
fn parse_pubkey_params(d: &mut Decoder<'_>, req: &mut Request<'_>) -> Result<(), CtapError> {
    let a = def_arr(d)?;
    for _ in 0..a {
        let m = def_map(d)?;
        let (mut ty, mut alg, mut ty_present, mut alg_present) = ("", 0i64, false, false);
        for _ in 0..m {
            match cbor(d.str())? {
                "type" => {
                    ty = cbor(d.str())?;
                    ty_present = true;
                }
                "alg" => {
                    alg = cbor(d.i64())?;
                    alg_present = true;
                }
                _ => skip_value(d)?,
            }
        }
        // Every entry is a PublicKeyCredentialParameters and must carry both
        // "type" and "alg" (conformance MakeCredential Req-4 F-4).
        if !ty_present || !alg_present {
            return Err(CtapError::InvalidCbor);
        }
        if ty == "public-key"
            && req.sel_alg == 0
            && let Some((ca, cv)) = alg_to_curve(alg)
        {
            req.sel_alg = ca;
            req.sel_curve = cv as i64;
        }
    }
    Ok(())
}

/// Parse the makeCredential `extensions` map (request key 6) into `req`.
fn parse_extensions<'a>(d: &mut Decoder<'a>, req: &mut Request<'a>) -> Result<(), CtapError> {
    let m = def_map(d)?;
    for _ in 0..m {
        match cbor(d.str())? {
            "credProtect" => req.ext_cred_protect = Some(cbor(d.u32())? as u64),
            "credBlob" => req.ext_cred_blob = cbor(d.bytes())?,
            "minPinLength" => req.ext_min_pin_length = cbor(d.bool())?,
            "pinComplexityPolicy" => req.ext_pin_complexity = cbor(d.bool())?,
            "uvm" => req.ext_uvm = cbor(d.bool())?,
            "thirdPartyPayment" => req.ext_third_party_payment = cbor(d.bool())?,
            "hmac-secret" => req.ext_hmac_secret = cbor(d.bool())?,
            "hmac-secret-mc" => req.hmac_secret_mc = hmacsecret::parse(d)?,
            // Only one of the two large-blob designs is a recognized extension in
            // a given build (§12.4); the other falls through to the skip arm like
            // any unknown one, so its downstream checks stay inert.
            "largeBlobKey" if !LARGE_BLOB_EXT => req.ext_large_blob_key = Some(cbor(d.bool())?),
            "largeBlob" if LARGE_BLOB_EXT => req.ext_large_blob = largeblobext::parse_mc(d)?,
            #[cfg(feature = "preview-sign")]
            previewsign::NAME => req.ext_preview_sign = previewsign::parse_mc(d)?,
            _ => skip_value(d)?,
        }
    }
    Ok(())
}

/// Parse the `options` map (request key 7: rk / up / uv) into `req`.
fn parse_options(d: &mut Decoder<'_>, req: &mut Request<'_>) -> Result<(), CtapError> {
    let m = def_map(d)?;
    for _ in 0..m {
        match cbor(d.str())? {
            "rk" => req.rk = cbor(d.bool())?,
            "up" => req.up = Some(cbor(d.bool())?),
            "uv" => req.uv = cbor(d.bool())?,
            _ => skip_value(d)?,
        }
    }
    Ok(())
}

/// `authenticatorMakeCredential`: write the response CBOR into `out`, returning
/// its length.
pub fn make_credential<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    data: &[u8],
    out: &mut [u8],
) -> CtapResult {
    let mut req = parse(data)?;
    // Present but unusable, which is NOT missing: an absent mandatory key is already
    // `MissingParameter` from `parse`'s ordered-key check, and measuring both sides
    // shows the reference splits what is left by WHICH field — the fixed-size ones
    // answer by length, the user entity answers by content (YubiKey 5.8.0: a 0/31/33
    // byte clientDataHash and an empty rpId are `0x03`, an empty or 65-byte user.id
    // is `0x02`; absent keys are `0x14` on both keys already).
    if !req.rp_id_present || !req.user_id_present {
        return Err(CtapError::MissingParameter);
    }
    if req.client_data_hash.len() != 32 || req.rp_id.is_empty() {
        return Err(CtapError::InvalidLength);
    }
    if req.user_id.is_empty() {
        return Err(CtapError::InvalidParameter);
    }
    // rpId (a domain) and user.id have hard maxima; reject an over-long one
    // explicitly rather than let the sealed box overflow into a vague
    // `CtapError::Other`. Together with the name truncation below this makes
    // `CRED_BOX_MAX` a true ceiling for every accepted request. Split by the same
    // rule as above — and `RP_ID_MAX` is KEPT despite the reference accepting a
    // 300-char rpId (it answers `0x27` after a ceremony): that is the reference
    // being looser, where parity does not earn a change.
    if req.rp_id.len() > RP_ID_MAX {
        return Err(CtapError::InvalidLength);
    }
    if req.user_id.len() > USER_ID_MAX {
        return Err(CtapError::InvalidParameter);
    }
    // No valid WebAuthn rpId contains whitespace — the spec requires a valid domain
    // string, and U+0020 is a forbidden host code point, so no browser can send one.
    // The trusted display is why it matters: `font::width` measures ink, so trailing
    // spaces paint NOTHING, and "bank.com " renders pixel-identically to "bank.com"
    // on the sign-in, passkey-list and delete screens while hashing to a different
    // relying party entirely. An all-whitespace id also passes the length-based
    // emptiness checks here and in `Label::is_empty`, so the ceremony paints a blank
    // relying-party line with the attacker's `user.name` beneath it (audit run-36).
    if req.rp_id.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(CtapError::InvalidParameter);
    }
    // CTAP 2.1 §6.1.2: overlong user.name / user.displayName are truncated,
    // not an error.
    req.user_name = truncate_utf8(req.user_name, USER_NAME_MAX);
    req.user_display_name = truncate_utf8(req.user_display_name, USER_NAME_MAX);
    // §6.1.2 step 5: "pinUvAuthParam and the 'uv' option are processed as mutually
    // exclusive with pinUvAuthParam taking precedence" — a token request that also
    // carries uv:true is NOT an error, the option is simply treated as false.
    if req.pin_uv_auth_param.is_some() {
        req.uv = false;
    }
    // up is implicitly true, and an explicit up=true is accepted (conformance
    // MakeCredential Req-6: P-3 up=true succeeds, F-1 up=false fails). `uv` is an
    // error only when there is no built-in user verification method, or it is not
    // presently configured — on a screenless build, always.
    //
    // Judged ABOVE step 2's protocol, which is where the oracle puts it and not
    // where §6.1.2's numbering does: a YubiKey 5.7.4 answers INVALID_OPTION to
    // up:false and to a bare uv:true whatever `pinUvAuthProtocol` says, and only
    // the request map's own shape beats them there.
    if req.up == Some(false) {
        return Err(CtapError::InvalidOption);
    }
    if req.uv && !builtin_uv_enabled(ctx.fs, ctx.presence) {
        return Err(CtapError::InvalidOption);
    }
    // §6.1.2 step 2 ahead of every check below — where the oracle puts it: a
    // present-but-unsupported protocol outranks a bad algorithm, an unchoosable
    // `pubKeyCredParams`, the remaining options and the selection gesture. An
    // absent one is `enforce_pin`'s business.
    let proto = crate::clientpin::checked_proto(req.pin_uv_auth_protocol)?;
    // §6.1.2 step 3 chose nothing: no algorithm this build supports was offered, or
    // `pubKeyCredParams` is absent or empty. A YubiKey 5.8.0 (measured 2026-09-30)
    // answers all three UNSUPPORTED_ALGORITHM, after the rp and user checks above.
    if req.sel_alg == 0 {
        return Err(CtapError::UnsupportedAlgorithm);
    }
    // largeBlobKey may not be requested as false and requires a resident key.
    if req.ext_large_blob_key == Some(false) || (req.ext_large_blob_key == Some(true) && !req.rk) {
        return Err(CtapError::InvalidOption);
    }
    // hmac-secret-mc requires the hmac-secret flag to also be set.
    if req.hmac_secret_mc.present && !req.ext_hmac_secret {
        return Err(CtapError::MissingParameter);
    }
    // hmac-secret-mc carries the same salt fields as getAssertion's hmac-secret, so
    // an absent one is refused in the same place and with the same code. A
    // zero-length one was sent, and is the length gate's business.
    if req.hmac_secret_mc.present
        && (req.hmac_secret_mc.salt_enc.is_none() || req.hmac_secret_mc.salt_auth.is_none())
    {
        return Err(CtapError::MissingParameter);
    }
    // credProtect (§12.1) defines only levels 1/2/3 and names no error for anything
    // else, so the oracle decides: a YubiKey 5.7.4 refuses 0, 4 and 255 alike with
    // CTAP1_ERR_INVALID_PARAMETER. A level of `0` is a value the platform sent.
    if let Some(level) = req.ext_cred_protect
        && !(CRED_PROT_UV_OPTIONAL..=CRED_PROT_UV_REQUIRED).contains(&level)
    {
        return Err(CtapError::InvalidParameter);
    }
    // previewSign is judged with the other extensions: ahead of the PIN/UV gate and
    // the touch, which is where a YubiKey 5.8.0 refuses it.
    #[cfg(feature = "preview-sign")]
    let preview = previewsign::negotiate(&req.ext_preview_sign, req.sel_curve)?;
    // Enterprise attestation (§6.1.2 step 9) keys on the field being PRESENT: with
    // EA disabled every present value is INVALID_PARAMETER — `0` included, measured
    // — and with it enabled only 1/2 pass. Whether attestation is actually performed
    // (and the `ep` flag set) is decided later: type 2 for any RP, type 1 only for a
    // vendor-listed RP — see `rp_eligible_for_vendor_ea` in `make_credential_inner`.
    if let Some(level) = req.enterprise_attestation {
        if !ctx.fs.has_data(EF_EA_ENABLED) {
            return Err(CtapError::InvalidParameter);
        }
        if level != 1 && level != 2 {
            return Err(CtapError::InvalidOption);
        }
    }

    let rp_id_hash = sha256(req.rp_id.as_bytes());
    let verified = enforce_pin(ctx, &req, &rp_id_hash, proto)?;

    let mut seed = ctx.load_keydev().ok_or(CtapError::Other)?;
    let result = make_credential_inner(
        ctx,
        &req,
        &rp_id_hash,
        seed.expose(),
        verified,
        #[cfg(feature = "preview-sign")]
        preview,
        out,
    );
    seed.wipe();
    result
}

/// Whether the RP is on the vendor-facilitated (type 1) enterprise attestation
/// list — `EF_EA_RPIDS`, written by `config::set_ea_rpids`. An absent record is an
/// empty list, so a device that has never been provisioned (or upgraded from a
/// firmware without the record) qualifies no RP and type-1 EA never fires.
/// The `ea-conformance-rpid` feature adds the FIDO Conformance Tool's fixed test
/// RPID so its Enterprise-Attestation type-1 case can be exercised with no
/// provisioning step; it is never enabled in a shipped image.
fn rp_eligible_for_vendor_ea<S: Storage>(fs: &mut Fs<S>, rp_id_hash: &[u8; 32]) -> bool {
    #[cfg(feature = "ea-conformance-rpid")]
    if *rp_id_hash == sha256(EA_CONFORMANCE_RPID.as_bytes()) {
        return true;
    }
    let mut buf = [0u8; 32 * MAX_EA_RPIDS];
    // `Fs::read` answers the record's FULL length; a list written under a wider
    // `MAX_EA_RPIDS` reads back longer than this buffer. Clamped rather than
    // refused, because a shorter allowlist only ever DECLINES type-1 EA.
    let n = fs.read(EF_EA_RPIDS, &mut buf).unwrap_or(0);
    buf.get(..n)
        .unwrap_or(&buf)
        .as_chunks::<32>()
        .0
        .iter()
        .any(|h| h == rp_id_hash)
}

/// The FIDO Conformance Tool's fixed Enterprise-Attestation RPID.
#[cfg(feature = "ea-conformance-rpid")]
const EA_CONFORMANCE_RPID: &str = "enterprisetest.certinfra.fidoalliance.org";

/// CTAP2.1 PIN/UV enforcement (§6.1.2 steps 6–11): verifies a `pinUvAuthParam`
/// against the token, or runs built-in UV, and reports what the response carries.
fn enforce_pin<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    req: &Request,
    rp_id_hash: &[u8; 32],
    proto: Option<PinProto>,
) -> Result<UvOutcome, CtapError> {
    // A probe the flash could not serve must not read as "no PIN configured": that
    // is the arm that makes a discoverable credential on user presence alone.
    let pin_set = ctx.fs.try_exists(EF_PIN).map_err(|_| CtapError::Other)?;
    match req.pin_uv_auth_param {
        // Zero-length probe: a selection gesture — wait for a touch, then report
        // the PIN state. With no button configured this confirms instantly. CTAP 2.1
        // §6.1.2 step 1 fixes the codes: PIN set → PIN_INVALID, unset → PIN_NOT_SET.
        // A platform managing device selection (e.g. Chrome) advances from this
        // touch to PIN entry off PIN_INVALID; PIN_AUTH_INVALID strands the ceremony.
        Some(&[]) => {
            ctx.require_presence(crate::Confirm::titled("Use this key?"))?;
            Err(if pin_set {
                CtapError::PinInvalid
            } else {
                CtapError::PinNotSet
            })
        }
        Some(param) => {
            let proto = proto.ok_or(CtapError::MissingParameter)?;
            if !ctx.state.verify_token(proto, req.client_data_hash, param)
                || ctx.state.paut.permissions & PERM_MC == 0
                || (ctx.state.paut.has_rp_id && ctx.state.paut.rp_id_hash != *rp_id_hash)
                || !ctx.state.user_verified()
            {
                return Err(CtapError::PinAuthInvalid);
            }
            ctx.state.mark_token_used(ctx.now_ms);
            if !ctx.state.paut.has_rp_id {
                ctx.state.paut.rp_id_hash = *rp_id_hash;
                ctx.state.paut.has_rp_id = true;
            }
            Ok(UvOutcome::token(ctx.state.paut.uv_method))
        }
        None => {
            let always_uv = crate::config::always_uv_enabled(ctx.fs);
            // §6.1.2 step 6.3: with alwaysUv on and a configured pad, a token-less
            // request is UPGRADED to built-in UV rather than refused. Step 11.2 then
            // runs the ceremony for either route.
            if req.uv || (always_uv && builtin_uv_enabled(ctx.fs, ctx.presence)) {
                return builtin_uv_step(ctx);
            }
            // alwaysUv without a way to verify (§6.1.2 steps 6.2/6.4): clientPin is
            // always an advertised option ID here, so the code is PUAT_REQUIRED.
            if always_uv {
                return Err(CtapError::PuatRequired);
            }
            // makeCredUvNotRqd (§6.1.2 steps 7/10): with a PIN configured a
            // DISCOVERABLE credential still needs a token; a non-discoverable one is
            // created on user presence alone, `uv` clear (issue #51).
            if pin_set && req.rk {
                return Err(CtapError::PuatRequired);
            }
            Ok(UvOutcome::NONE)
        }
    }
}

fn make_credential_inner<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    req: &Request,
    rp_id_hash: &[u8; 32],
    seed: &[u8; 32],
    verified: UvOutcome,
    #[cfg(feature = "preview-sign")] preview: Option<previewsign::KeyRequest>,
    out: &mut [u8],
) -> CtapResult {
    let uv = verified.uv;
    // A count past the array is the parser's own refusal of a list that long.
    let exclude = req
        .exclude
        .get(..req.exclude_len)
        .ok_or(CtapError::LimitExceeded)?;
    // excludeList: refuse if any listed credential is already ours and visible
    // (a UV-required credProtect credential is invisible without UV — §12.1).
    for &id in exclude {
        let refusal = match exclude_hit(ctx.fs, seed, rp_id_hash, id, uv) {
            Ok(false) => continue,
            Ok(true) => CtapError::CredentialExcluded,
            // A record the flash would not serve may be the match: answered after the
            // same touch, or the fault would sort stored ids from others without one.
            Err(e) => e,
        };
        // §6.1.2 step 12 requires a user-presence gesture BEFORE disclosing the
        // match, so the device isn't a silent credential-existence oracle
        // (matches the getAssertion no-match poll and a real YubiKey) — unless
        // built-in UV already provided it, and step 12 then terminates without
        // waiting. No `needs_confirm` here: this card is title-only, so unlike
        // the registration card below it names nothing a display would owe the
        // user. `up` is implicit, so the test spends the token here too and acfg
        // can't ride it (GHSA-wqjm class).
        let ask = (!verified.up_collected).then(|| crate::Confirm::titled("Use this key?"));
        let _up = ctx.user_presence_test(req, ask)?;
        return Err(refusal);
    }

    // Seal the credential.
    let mut iv = [0u8; 12];
    ctx.rng.fill(&mut iv);
    let input = CredInput {
        rp_id: req.rp_id,
        user_id: req.user_id,
        user_name: req.user_name,
        user_display_name: req.user_display_name,
        use_sign_count: true,
        rk: req.rk,
        created_ms: ctx.now_ms,
        alg: req.sel_alg,
        curve: req.sel_curve,
        ext: CredExt {
            cred_protect: req.ext_cred_protect.unwrap_or(0),
            cred_blob: req.ext_cred_blob,
            hmac_secret: req.ext_hmac_secret,
            large_blob_key: req.ext_large_blob_key == Some(true),
            third_party_payment: req.ext_third_party_payment,
        },
    };
    let mut cred_box = [0u8; CRED_BOX_MAX];
    let box_len = credential_create(seed, &ctx.dev, &input, rp_id_hash, &iv, &mut cred_box)
        .map_err(|_| CtapError::Other)?;
    let cred_box = cred_box.get(..box_len).ok_or(CtapError::Other)?;

    // Compute the resident id up front (resident keys only): the signing key,
    // hmac-secret and largeBlobKey all derive from `key_input` — the STABLE
    // resident id for a resident credential, the box for a non-resident one — so
    // they survive an updateUserInformation reseal (see `resident_key_input`). It
    // must be the same input the assertion / enumeration paths use, and the same
    // id echoed into authData below.
    let resident = req.rk.then(|| derive_resident(cred_box, &ctx.dev));
    let key_input = resident_key_input(cred_box, resident.as_ref().map(|r| &r[..]));

    // Derive the credential keypair for the selected curve.
    let mut raw = fido_load_key(seed, key_input).ok_or(CtapError::Other)?;
    let key = CredKey::from_raw(req.sel_curve, raw.expose()).ok_or(CtapError::Other)?;
    raw.wipe();

    // Cache the public point in the resident record so enumeration emits it
    // instead of recomputing d·G per call. `key` already holds it (it is the
    // point encoded into authData below); empty for an uncacheable curve.
    let mut cached_pubkey = [0u8; CRED_PUBKEY_MAX];
    let cached_pubkey_len = key.public_point(&mut cached_pubkey).unwrap_or(0);

    // previewSign's signing key keys off `key_input` like every per-credential key,
    // so a resident credential's survives an updateUserInformation reseal.
    #[cfg(feature = "preview-sign")]
    let preview_key = match preview {
        Some(request) => Some(previewsign::generate(
            seed, key_input, rp_id_hash, request, ctx.rng,
        )?),
        None => None,
    };

    // hmac-secret-mc output (an hmac-secret evaluation at registration time).
    let mut hs = [0u8; SALT_ENC_MAX];
    let hs_len = if req.hmac_secret_mc.present {
        let ephemeral = *ctx.state.ephemeral_scalar();
        hmacsecret::eval(
            &req.hmac_secret_mc,
            &ephemeral,
            seed,
            key_input,
            uv,
            ctx.rng,
            &mut hs,
        )?
    } else {
        0
    };

    // §6.1.2 user presence: makeCredential's `up` is implicitly true and cannot
    // be disabled, so a configured button is ALWAYS polled before creating the
    // credential — matching getAssertion — even on the no-PIN path (e.g. an SSH
    // `ed25519-sk` enrollment with no FIDO PIN set). The zero-length
    // pinUvAuthParam probe already took its own touch in `enforce_pin` and
    // returned early, so it never reaches here. No button → instant. A
    // CTAPHID_CANCEL during the wait surfaces as KEEPALIVE_CANCEL.
    // The trusted screen (display build) names the relying party being registered;
    // the `Register` kind picks the "Save new passkey?" layout. §6.1.2 step 13: a
    // built-in UV ceremony IS the evidence of user interaction, so it sets `up`
    // without asking a second time — except where that card is the only screen
    // naming the rp being registered ([`needs_confirm`]). The test spends the
    // pinUvAuthToken ([`crate::up`]); on the no-PIN path none is in use.
    let ask = verified
        .needs_confirm(ctx.presence.shows_confirm())
        .then(|| crate::Confirm::register(req.rp_id.as_bytes(), req.user_name.as_bytes()));
    let up = ctx.user_presence_test(req, ask)?;

    // authData extension output (credBlob / credProtect / hmac-secret / minPinLength / hmac-secret-mc).
    let mut ext = [0u8; MC_EXT_MAX];
    let hmac_mc = hs.get(..hs_len).ok_or(CtapError::Other)?;
    let ext_len = encode_mc_extensions(
        ctx.fs,
        req,
        rp_id_hash,
        hmac_mc,
        verified.method,
        up.bits() != 0,
        #[cfg(feature = "preview-sign")]
        preview_key.as_ref(),
        &mut ext,
    )?;
    let ed = if ext_len > 0 { FLAG_ED } else { 0 };

    // authData = rpIdHash | flags | counter | aaguid | credIdLen | credId | COSEpubkey | ext.
    // A new credential's signature counter starts at 0 (CTAP2 counters are
    // per-credential now; `credential_store` seeds this credential's counter so its
    // first assertion reports 1). Non-resident credentials keep no on-device state
    // and stay at 0 forever.
    let ctr = 0u32;
    let mut ad = [0u8; AD_BUF];
    let mut p = 0;
    let flags = FLAG_AT | up.bits() | ed | if uv { FLAG_UV } else { 0 };
    copy_at(&mut ad, &mut p, rp_id_hash)?;
    copy_at(&mut ad, &mut p, &[flags])?;
    copy_at(&mut ad, &mut p, &ctr.to_be_bytes())?;
    copy_at(&mut ad, &mut p, &AAGUID)?;
    if let Some(rid) = &resident {
        let id_len = u16::try_from(rid.len()).map_err(|_| CtapError::Other)?;
        copy_at(&mut ad, &mut p, &id_len.to_be_bytes())?;
        copy_at(&mut ad, &mut p, rid)?;
    } else {
        let id_len = u16::try_from(box_len).map_err(|_| CtapError::Other)?;
        copy_at(&mut ad, &mut p, &id_len.to_be_bytes())?;
        copy_at(&mut ad, &mut p, cred_box)?;
    }
    let cose_len = {
        let mut enc = Encoder::new(Cursor::new(ad.get_mut(p..).ok_or(CtapError::Other)?));
        key.cose_public(req.sel_alg, &mut enc)
            .map_err(|_| CtapError::Other)?;
        enc.writer().position()
    };
    p += cose_len;
    copy_at(&mut ad, &mut p, ext.get(..ext_len).ok_or(CtapError::Other)?)?;
    let ad_len = p;

    // Attestation over authData ‖ clientDataHash.
    ad.get_mut(ad_len..ad_len + 32)
        .ok_or(CtapError::Other)?
        .copy_from_slice(req.client_data_hash);
    // Platform-managed (type 2), or vendor-facilitated (type 1) for an RP on the
    // stored list (`EF_EA_RPIDS`); type 1 for any other RP is not enterprise (CTAP2.1
    // §6.1.3, conformance Enterprise-Attestation F-6).
    let ea_requested = req.enterprise_attestation == Some(2)
        || (req.enterprise_attestation == Some(1) && rp_eligible_for_vendor_ea(ctx.fs, rp_id_hash));
    let mut att = AttBufs::new();
    #[cfg(feature = "pqc-attestation")]
    let issued = ea_requested
        && ctx
            .fs
            .try_exists(crate::consts::EF_PQ_ATT_CERT)
            .map_err(|_| CtapError::Other)?;
    #[cfg(not(feature = "pqc-attestation"))]
    let issued = false;
    #[cfg(feature = "preview-sign")]
    if issued && preview_key.is_some() {
        return Err(CtapError::UnsupportedOption);
    }
    let mut org = if ea_requested && !issued {
        org_attestation(ctx, &mut att)?
    } else {
        OrgAtt::None
    };
    // A truncated P-256 chain falls back to the device certificate without `ep`.
    let ea_performed = ea_requested && !matches!(org, OrgAtt::Cut);
    let statement = Statement::select(
        &req.att_fmt_pref,
        req.enterprise_attestation.is_some(),
        ea_performed,
        req.sel_alg,
        &key,
    );
    #[cfg(feature = "pqc-attestation")]
    let statement = if issued { Statement::Issued } else { statement };
    let signed = ad.get(..ad_len + 32).ok_or(CtapError::Other)?;
    let (sig_len, chain_len, certs) = match statement {
        Statement::None => (0, 0, 0),
        Statement::Basic => make_attestation(ctx, seed, signed, &org, &mut att)?,
        #[cfg(feature = "pqc-attestation")]
        Statement::Issued => {
            drop(key);
            crate::pq_attestation::attest(ctx, signed, &mut att.chain, &mut att.sig)?
        }
        Statement::SelfSigned { capacity, .. } => {
            let sl = key.sign(signed, ctx.rng, &mut att.sig);
            (1..=capacity.unwrap_or(att.sig.len()))
                .contains(&sl)
                .then_some((sl, 0, 0))
                .ok_or(CtapError::Other)?
        }
    };
    // The signing key's attestation object is `none`, as a YubiKey 5.8.0 answers it,
    // unless enterprise attestation was performed: then the credential's signer and chain.
    #[cfg(feature = "preview-sign")]
    let preview_att = match &preview_key {
        Some(key) => {
            let signer = if ea_performed {
                Some(attestation_key(seed, &org)?)
            } else {
                None
            };
            Some(previewsign::attest(
                key,
                rp_id_hash,
                flags,
                req.client_data_hash,
                signer.as_ref(),
            )?)
        }
        None => None,
    };
    org.wipe();

    // largeBlobKey response field (0x05) — resident credentials only.
    let large_blob_key = if req.ext_large_blob_key == Some(true) && req.rk {
        Some(derive_large_blob_key(seed, key_input))
    } else {
        None
    };

    // §12.4 makeCredential: this device gives every DISCOVERABLE credential
    // large-blob capability (the spec's "MAY choose to always create new
    // credentials with large blob capability"), because the blob hangs off the
    // resident record. A non-discoverable credential keeps no on-device state at
    // all, so `support: "required"` is refused rather than silently unmet — and
    // an absent input returns nothing, the "MUST NOT return unsolicited output".
    let large_blob_supported = match req.ext_large_blob {
        McInput::Absent => false,
        _ if req.rk => true,
        McInput::Required => return Err(CtapError::LargeBlobStorageFull),
        McInput::Preferred => false,
    };

    let resp_len = encode_mc_response(
        out,
        ad.get(..ad_len).ok_or(CtapError::Other)?,
        &att,
        AttShape {
            sig_len,
            chain_len,
            certs,
            ea_performed,
            statement,
        },
        large_blob_key,
        large_blob_supported,
        #[cfg(feature = "preview-sign")]
        preview_att.as_ref(),
    )?;

    if req.rk
        && let Err(err) = credential_store(
            seed,
            &ctx.dev,
            ctx.fs,
            ctx.rng,
            cred_box,
            rp_id_hash,
            req.rp_id,
            req.user_id,
            cached_pubkey
                .get(..cached_pubkey_len)
                .ok_or(CtapError::Other)?,
        )
    {
        // A full store and a medium that would not answer are different answers to
        // the platform: `KeyStoreFull` tells it to delete passkeys, which cannot
        // help a flash fault and destroys data to no end.
        return Err(match err {
            cfbk_sdk::error::Error::MemoryFatal => CtapError::Other,
            _ => CtapError::KeyStoreFull,
        });
    }
    journal::append(ctx, journal::EV_MAKE_CRED, 0, &rp_id_hash[..8]);
    Ok(resp_len)
}

/// Copy `bytes` into `buf` at `*p` and advance `p` past them: the authData writer.
/// No room is `Other`, as it is for the COSE key encoded into the same buffer.
fn copy_at(buf: &mut [u8], p: &mut usize, bytes: &[u8]) -> Result<(), CtapError> {
    let end = *p + bytes.len();
    buf.get_mut(*p..end)
        .ok_or(CtapError::Other)?
        .copy_from_slice(bytes);
    *p = end;
    Ok(())
}

/// The signing algorithm and lengths selected before encoding the response.
struct AttShape {
    sig_len: usize,
    chain_len: usize,
    certs: u8,
    /// Enterprise attestation was actually performed, so `ep` (field 4) is set.
    ea_performed: bool,
    statement: Statement,
}

/// Encode the makeCredential response: `{1: fmt, 2: authData, 3: attStmt
/// [, 4: ep] [, 5: largeBlobKey] [, 6: unsignedExtensionOutputs]}`.
///
/// A packed self statement omits x5c. An explicit none statement still has
/// field 3, with an empty map. Both use the same canonical field order as basic.
fn encode_mc_response(
    out: &mut [u8],
    ad: &[u8],
    att: &AttBufs,
    shape: AttShape,
    large_blob_key: Option<[u8; 32]>,
    large_blob_supported: bool,
    #[cfg(feature = "preview-sign")] preview: Option<&previewsign::Attested<'_>>,
) -> CtapResult {
    #[cfg(any(feature = "pqc-self-attestation", feature = "pqc-attestation"))]
    let budget = match shape.statement {
        Statement::SelfSigned { capacity, .. } => capacity,
        #[cfg(feature = "pqc-attestation")]
        Statement::Issued => Some(cfbk_crypto::MLDSA44_SIG_LEN),
        Statement::None | Statement::Basic => None,
    };
    #[cfg(any(feature = "pqc-self-attestation", feature = "pqc-attestation"))]
    if let Some(capacity) = budget {
        let budget = AttShape {
            sig_len: capacity,
            ..shape
        };
        let needed = crate::encoded_len::encoded_len(|e| {
            write_mc_response(
                e,
                ad,
                att,
                &budget,
                large_blob_key,
                large_blob_supported,
                #[cfg(feature = "preview-sign")]
                preview,
            )
        })?;
        // process_cbor reserves one byte for the status before dispatch.
        let ceiling = match shape.statement {
            #[cfg(feature = "pqc-attestation")]
            Statement::Issued => crate::consts::MAX_EA_RESPONSE,
            _ => crate::consts::MAX_MSG_SIZE,
        };
        if needed >= ceiling || needed > out.len() as u64 {
            return Err(CtapError::LimitExceeded);
        }
    }
    let mut enc = Encoder::new(Cursor::new(out));
    write_mc_response(
        &mut enc,
        ad,
        att,
        &shape,
        large_blob_key,
        large_blob_supported,
        #[cfg(feature = "preview-sign")]
        preview,
    )?;
    Ok(enc.writer().position())
}

fn encode_packed<W: Write>(
    enc: &mut Encoder<W>,
    att: &AttBufs,
    len: usize,
    alg: i64,
    with_chain: bool,
) -> Result<(), CtapError> {
    let sig = att.sig.get(..len).ok_or(CtapError::Other)?;
    enc.map(if with_chain { 3 } else { 2 })
        .and_then(|e| e.str("alg")?.i64(alg))
        .and_then(|e| e.str("sig")?.bytes(sig))
        .map_err(|_| CtapError::Other)?;
    Ok(())
}

fn write_mc_response<W: Write>(
    enc: &mut Encoder<W>,
    ad: &[u8],
    att: &AttBufs,
    shape: &AttShape,
    large_blob_key: Option<[u8; 32]>,
    large_blob_supported: bool,
    #[cfg(feature = "preview-sign")] preview: Option<&previewsign::Attested<'_>>,
) -> Result<(), CtapError> {
    #[cfg(feature = "preview-sign")]
    let unsigned_outputs = large_blob_supported || preview.is_some();
    #[cfg(not(feature = "preview-sign"))]
    let unsigned_outputs = large_blob_supported;
    enc.map(
        3 + u64::from(shape.ea_performed)
            + u64::from(large_blob_key.is_some())
            + u64::from(unsigned_outputs),
    )
    .and_then(|e| {
        e.u8(1)?.str(if matches!(shape.statement, Statement::None) {
            ATT_FMT_NONE
        } else {
            ATT_FMT_PACKED
        })
    })
    .and_then(|e| e.u8(2)?.bytes(ad))
    .and_then(|e| e.u8(3))
    .map_err(|_| CtapError::Other)?;
    match shape.statement {
        Statement::None => {
            enc.map(0).map_err(|_| CtapError::Other)?;
        }
        #[cfg(feature = "pqc-attestation")]
        Statement::Issued => {
            encode_packed(enc, att, shape.sig_len, ALG_MLDSA44, true)?;
            let chain = att.chain.get(..shape.chain_len).ok_or(CtapError::Other)?;
            encode_x5c(enc, chain, shape.certs)?;
        }
        Statement::Basic => {
            encode_packed(enc, att, shape.sig_len, ALG_ES256, true)?;
            let chain = att.chain.get(..shape.chain_len).ok_or(CtapError::Other)?;
            encode_x5c(enc, chain, shape.certs)?;
        }
        Statement::SelfSigned { alg, .. } => {
            encode_packed(enc, att, shape.sig_len, alg, false)?;
        }
    }
    if shape.ea_performed {
        enc.u8(4)
            .and_then(|e| e.bool(true)) // ep: enterprise attestation used
            .map_err(|_| CtapError::Other)?;
    }
    if let Some(lbk) = large_blob_key {
        enc.u8(5)
            .and_then(|e| e.bytes(&lbk))
            .map_err(|_| CtapError::Other)?;
    }
    #[cfg(not(feature = "preview-sign"))]
    if large_blob_supported {
        enc.u8(6).map_err(|_| CtapError::Other)?;
        largeblobext::write_mc_output(enc).map_err(|_| CtapError::Other)?;
    }
    #[cfg(feature = "preview-sign")]
    if unsigned_outputs {
        encode_unsigned_outputs(enc, large_blob_supported, preview, att, shape)?;
    }
    Ok(())
}

/// Field 6, `unsignedExtensionOutputs`, on a `preview-sign` build: largeBlob's
/// entry, then previewSign's — canonical, the shorter key first.
#[cfg(feature = "preview-sign")]
fn encode_unsigned_outputs<W: Write>(
    enc: &mut Encoder<W>,
    large_blob_supported: bool,
    preview: Option<&previewsign::Attested<'_>>,
    att: &AttBufs,
    shape: &AttShape,
) -> Result<(), CtapError> {
    let entries = u64::from(large_blob_supported) + u64::from(preview.is_some());
    enc.u8(6)
        .and_then(|e| e.map(entries))
        .map_err(|_| CtapError::Other)?;
    if large_blob_supported {
        largeblobext::write_mc_entry(enc).map_err(|_| CtapError::Other)?;
    }
    if let Some(preview) = preview {
        let chain = att.chain.get(..shape.chain_len).ok_or(CtapError::Other)?;
        let len = crate::encoded_len::encoded_len(|e| {
            encode_preview_att_obj(e, preview, chain, shape.certs)
        })?;
        previewsign::write_unsigned_head(enc, len)?;
        encode_preview_att_obj(enc, preview, chain, shape.certs)?;
    }
    Ok(())
}

/// The signing key's attestation object as previewSign carries it: `{1: fmt, 2:
/// authData, 3: attStmt}` with integer keys (v4 CDDL), `packed` with the same
/// ES256 statement and chain as the credential's, or `none` and an empty one.
#[cfg(feature = "preview-sign")]
fn encode_preview_att_obj<W: Write>(
    enc: &mut Encoder<W>,
    preview: &previewsign::Attested<'_>,
    chain: &[u8],
    certs: u8,
) -> Result<(), CtapError> {
    let sig = previewsign::attestation_sig(preview)?;
    let fmt = if sig.is_some() {
        ATT_FMT_PACKED
    } else {
        ATT_FMT_NONE
    };
    enc.map(3)
        .and_then(|e| e.u8(1)?.str(fmt)?.u8(2))
        .map_err(|_| CtapError::Other)?;
    previewsign::write_attested_auth_data(enc, preview)?;
    enc.u8(3).map_err(|_| CtapError::Other)?;
    match sig {
        None => {
            enc.map(0).map_err(|_| CtapError::Other)?;
        }
        Some(sig) => {
            enc.map(3)
                .and_then(|e| e.str("alg")?.i64(ALG_ES256))
                .and_then(|e| e.str("sig")?.bytes(sig))
                .map_err(|_| CtapError::Other)?;
            encode_x5c(enc, chain, certs)?;
        }
    }
    Ok(())
}

/// The key [`make_attestation`] signs with, off the same [`OrgAtt`]: the org key
/// when its chain was read whole, else the device key.
#[cfg(feature = "preview-sign")]
fn attestation_key(seed: &[u8; 32], org: &OrgAtt) -> Result<P256Key, CtapError> {
    let key = match org {
        OrgAtt::Chain { key, .. } => P256Key::from_scalar(key.expose()),
        OrgAtt::None | OrgAtt::Cut => P256Key::from_scalar(seed),
    };
    key.ok_or(CtapError::Other)
}

/// The fields that can ride beside the attestation: `ep` (4), largeBlobKey (5), and
/// largeBlob's `{"supported": true}` entry in field 6.
const MC_OPTIONAL_FIELDS_MAX: usize = (1 + 1) + (1 + 2 + 32) + (10 + 1 + 10 + 1);

#[cfg(feature = "composite-pqc")]
const SELF_TRAD_SIG_MAX: usize = crate::composite::MAX_TRAD_SIG;
#[cfg(not(feature = "composite-pqc"))]
const SELF_TRAD_SIG_MAX: usize = 0;

// Standard builds only. ML-DSA-87 self-attestation needs an exact check
// before storing the credential, including extensions and the status byte.
const _: () = assert!(
    (MC_RESPONSE_SANS_CHAIN
        + cfbk_crypto::MLDSA65_SIG_LEN
        + SELF_TRAD_SIG_MAX
        + MC_OPTIONAL_FIELDS_MAX) as u64
        <= crate::consts::MAX_MSG_SIZE,
    "packed self attestation exceeds the CTAPHID message ceiling",
);

/// With previewSign, the response carries a second attestation object on the
/// same chain — room only a classic credential leaves, which is why an ML-DSA
/// one refuses the extension (`previewsign::negotiate`).
#[cfg(feature = "preview-sign")]
const _: () = assert!(
    (MC_RESPONSE_SANS_CHAIN - COSE_AKP_MAX
        + previewsign::COSE_EC2_MAX
        + cert::ATT_CHAIN_MAX
        + MC_OPTIONAL_FIELDS_MAX
        + previewsign::UNSIGNED_SANS_CHAIN_MAX
        + cert::ATT_CHAIN_MAX) as u64
        <= crate::consts::MAX_MSG_SIZE,
    "a classic credential with previewSign no longer fits the CTAPHID message ceiling",
);

/// The `x5c` array of the packed attestation statement, sliced out of the stored
/// chain record one DER cert at a time.
fn encode_x5c<W: Write>(enc: &mut Encoder<W>, chain: &[u8], certs: u8) -> Result<(), CtapError> {
    enc.str("x5c")
        .and_then(|e| e.array(u64::from(certs)))
        .map_err(|_| CtapError::Other)?;
    for i in 0..certs {
        let c = cert::att_chain_cert(chain, i).ok_or(CtapError::Other)?;
        enc.bytes(c).map_err(|_| CtapError::Other)?;
    }
    Ok(())
}

/// Output buffers for [`make_attestation`]: the raw signature and the packed x5c
/// chain, filled in place and then sliced by the returned lengths.
struct AttBufs {
    sig: [u8; MAX_SIG_LEN],
    chain: [u8; ATT_SCRATCH],
}

#[cfg(feature = "pqc-attestation")]
const ATT_SCRATCH: usize = crate::pq_attestation::RECORD;
#[cfg(not(feature = "pqc-attestation"))]
const ATT_SCRATCH: usize = cert::ATT_CHAIN_REC_MAX;

impl AttBufs {
    fn new() -> Self {
        Self {
            sig: [0u8; MAX_SIG_LEN],
            chain: [0u8; ATT_SCRATCH],
        }
    }
}

/// What an enterprise request is attested with: the installed org key, its chain
/// already read into the [`AttBufs`]; no org key; or one that will not open or whose
/// chain is missing or not whole, which the device's own attestation stands in for.
enum OrgAtt {
    None,
    Chain { key: Secret<[u8; 32]>, len: usize },
    Cut,
}

impl OrgAtt {
    fn wipe(&mut self) {
        match self {
            OrgAtt::Chain { key, len: _ } => key.wipe(),
            OrgAtt::None | OrgAtt::Cut => {}
        }
    }
}

/// Read the org key and its chain into `att` for an enterprise request. Whole, not
/// merely present: a chain an older build stored over this build's cap does not fit
/// the buffer. A key or chain read the flash failed stays an error the host can retry.
fn org_attestation<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    att: &mut AttBufs,
) -> Result<OrgAtt, CtapError> {
    let key = match read_att_key(&ctx.dev, ctx.fs).map_err(|_| CtapError::Other)? {
        AttKey::Loaded(key) => key,
        AttKey::Absent => return Ok(OrgAtt::None),
        // Installed and not openable here: nothing to attest with, so no `ep` either.
        AttKey::Unopenable => return Ok(OrgAtt::Cut),
    };
    // Storage can return the original length even if the buffer truncated the record.
    let chain = &mut att.chain[..cert::ATT_CHAIN_REC_MAX];
    let read = ctx.fs.try_read(EF_ATT_CHAIN, chain);
    Ok(match read.map_err(|_| CtapError::Other)? {
        Some(len) if chain.get(..len).is_some_and(cert::att_chain_intact) => {
            OrgAtt::Chain { key, len }
        }
        _ => OrgAtt::Cut,
    })
}

/// Sign `signed` (authData ‖ clientDataHash) into `att`: the org key and its chain
/// for [`OrgAtt::Chain`], else the device key and its self-signed EF_EE_DEV cert
/// (the pair U2F register uses). Returns `(sig_len, chain_len, cert_count)`.
fn make_attestation<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    seed: &[u8; 32],
    signed: &[u8],
    org: &OrgAtt,
    att: &mut AttBufs,
) -> Result<(usize, usize, u8), CtapError> {
    if let OrgAtt::Chain { key, len } = org {
        let k = P256Key::from_scalar(key.expose()).ok_or(CtapError::Other)?;
        let sl = k.sign_der(signed, &mut att.sig);
        let count = cert::att_chain_count(att.chain.get(..*len).ok_or(CtapError::Other)?);
        Ok((sl, *len, count))
    } else {
        let device_key = P256Key::from_scalar(seed).ok_or(CtapError::Other)?;
        let sl = device_key.sign_der(signed, &mut att.sig);
        // Read straight into the chain buffer past its 3-byte header — this runs on
        // every makeCredential now, so a 512-byte scratch cert would be stack the
        // ML-DSA paths cannot spare.
        let room = cert::ATT_CHAIN_REC_MAX - 3;
        let cl = match ctx
            .fs
            .read(EF_EE_DEV, &mut att.chain[3..cert::ATT_CHAIN_REC_MAX])
        {
            Some(n) if n > 0 => n.min(room),
            _ => return Err(CtapError::Other),
        };
        // Wrap the single self-signed cert in the packed-chain layout so the
        // x5c encode has one shape.
        att.chain[0] = 1;
        let len = u16::try_from(cl).map_err(|_| CtapError::Other)?;
        att.chain[1..3].copy_from_slice(&len.to_le_bytes());
        Ok((sl, 3 + cl, 1))
    }
}

/// Is `id` an existing credential for this rp that is *visible* now? A
/// UV-required credProtect credential is hidden without UV, so it does not
/// count as an excludeList hit (§12.1). `Err` when a record the flash would not
/// serve could be it: a miss would let a resident request replace that passkey.
fn exclude_hit<S: Storage>(
    fs: &mut Fs<S>,
    seed: &[u8; 32],
    rp_id_hash: &[u8; 32],
    id: &[u8],
    uv: bool,
) -> Result<bool, CtapError> {
    let visible = |c: &Credential| c.ext.cred_protect != CRED_PROT_UV_REQUIRED || uv;
    let mut scratch = [0u8; CRED_REC_MAX];
    // A resident id is exactly 42 bytes, matched against the stored records; fall
    // back to the non-resident box path for anything else — and for a 42-byte id
    // not stored as a resident — so no cleartext marker is needed.
    if id.len() == CRED_RESIDENT_LEN {
        let mut rec = [0u8; CRED_REC_MAX];
        let mut unread = false;
        let mut same_rp = 0usize;
        let mut occupied = [false; MAX_RESIDENT_CREDENTIALS as usize];
        slot_map(fs, crate::consts::EF_CRED, &mut occupied);
        for (i, used) in (0..MAX_RESIDENT_CREDENTIALS).zip(occupied) {
            if !used {
                continue;
            }
            let n = match fs.try_read(crate::consts::EF_CRED + i, &mut rec) {
                Ok(Some(n)) => n.min(rec.len()),
                Ok(None) => continue,
                Err(_) => {
                    unread = true;
                    continue;
                }
            };
            if n < RECORD_PREFIX || rec[..32] != *rp_id_hash {
                continue;
            }
            same_rp += 1;
            if rec[32..RECORD_PREFIX] == *id {
                // Unloadable, as a record whose box does not open.
                let Some(record) = rec.get(..n) else {
                    return Ok(false);
                };
                return Ok(credential_load(
                    seed,
                    cred_record_box(record),
                    rp_id_hash,
                    &mut scratch,
                )
                .map(|c| visible(&c))
                .unwrap_or(false));
            }
        }
        // As for the store's refusal: an unread record is this rp's only if its
        // EF_RP count says more credentials than the walk found.
        if unread
            && crate::credential::rp_count(fs, rp_id_hash).map_err(|_| CtapError::Other)? > same_rp
        {
            return Err(CtapError::Other);
        }
    }
    Ok(credential_load(seed, id, rp_id_hash, &mut scratch)
        .map(|c| visible(&c))
        .unwrap_or(false))
}

/// Build the makeCredential authData extension map (credBlob bool / credProtect /
/// hmac-secret / minPinLength / hmac-secret-mc) into `out`; returns its length
/// (0 if none apply). `hmac_mc` is the already-evaluated hmac-secret-mc output.
#[allow(
    clippy::too_many_arguments,
    reason = "extension output binds the requested inputs to the actual ceremony factors"
)]
fn encode_mc_extensions<S: Storage>(
    fs: &mut Fs<S>,
    req: &Request,
    rp_id_hash: &[u8; 32],
    hmac_mc: &[u8],
    method: crate::uvm::Method,
    up: bool,
    #[cfg(feature = "preview-sign")] preview: Option<&previewsign::GeneratedKey>,
    out: &mut [u8],
) -> Result<usize, CtapError> {
    let blob_present = !req.ext_cred_blob.is_empty();
    let min_pin = if req.ext_min_pin_length || req.ext_pin_complexity {
        rp_min_pin_len(fs, rp_id_hash)
    } else {
        0
    };
    let complexity = if req.ext_pin_complexity && min_pin > 0 {
        Some(
            crate::pinpolicy::Policy::read(fs)
                .map_err(|_| CtapError::Other)?
                .complexity,
        )
    } else {
        None
    };
    let l = u64::from(req.ext_uvm)
        + u64::from(complexity.is_some())
        + u64::from(blob_present)
        + u64::from(req.ext_cred_protect.is_some())
        + u64::from(req.ext_hmac_secret)
        + u64::from(req.ext_min_pin_length && min_pin > 0)
        + u64::from(!hmac_mc.is_empty());
    #[cfg(feature = "preview-sign")]
    let l = l + u64::from(preview.is_some());
    if l == 0 {
        return Ok(0);
    }
    let mut enc = Encoder::new(Cursor::new(out));
    enc.map(l).map_err(|_| CtapError::Other)?;
    if req.ext_uvm {
        crate::uvm::write(&mut enc, method, up).map_err(|_| CtapError::Other)?;
    }
    if blob_present {
        // The flag reports whether the blob was short enough to seal — inclusive of
        // the advertised maxCredBlobLength, matching `CredExt::cred_blob_ok`.
        enc.str("credBlob")
            .and_then(|e| e.bool(req.ext_cred_blob.len() <= MAX_CREDBLOB_LENGTH))
            .map_err(|_| CtapError::Other)?;
    }
    if let Some(level) = req.ext_cred_protect {
        enc.str("credProtect")
            .and_then(|e| e.u64(level))
            .map_err(|_| CtapError::Other)?;
    }
    if req.ext_hmac_secret {
        enc.str("hmac-secret")
            .and_then(|e| e.bool(true))
            .map_err(|_| CtapError::Other)?;
    }
    // Canonical: "previewSign" sorts after "hmac-secret", its length's other key.
    #[cfg(feature = "preview-sign")]
    if let Some(key) = preview {
        previewsign::write_mc_ext(&mut enc, key).map_err(|_| CtapError::Other)?;
    }
    if req.ext_min_pin_length && min_pin > 0 {
        enc.str("minPinLength")
            .and_then(|e| e.u8(min_pin))
            .map_err(|_| CtapError::Other)?;
    }
    if !hmac_mc.is_empty() {
        enc.str("hmac-secret-mc")
            .and_then(|e| e.bytes(hmac_mc))
            .map_err(|_| CtapError::Other)?;
    }
    if let Some(enabled) = complexity {
        enc.str("pinComplexityPolicy")
            .and_then(|e| e.bool(enabled))
            .map_err(|_| CtapError::Other)?;
    }
    Ok(enc.writer().position())
}

/// The per-RP minimum PIN length from EF_MINPINLEN (`[len, flags, rpIdHash…]`), or
/// 0 if this rp is not in the authorised list (set via authenticatorConfig).
fn rp_min_pin_len<S: Storage>(fs: &mut Fs<S>, rp_id_hash: &[u8; 32]) -> u8 {
    let mut buf = [0u8; 2 + 32 * MAX_MIN_PIN_RPIDS];
    let Some(n) = fs.read(EF_MINPINLEN, &mut buf) else {
        return 0;
    };
    let n = n.min(buf.len());
    // A record too short to hold the `[len, force]` head lists no rp.
    let listed = buf
        .get(2..n)
        .is_some_and(|rps| rps.as_chunks::<32>().0.iter().any(|h| h == rp_id_hash));
    if listed { buf[0] } else { 0 }
}

/// The phase-4 trace reader (`formal/TraceSecurity.tla`).
#[cfg(any(test, kani, feature = "assurance-trace"))]
#[path = "makecredential_assurance.rs"]
pub mod assurance;

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation,
    reason = "a test's fixture is its own bound, and a panic is its failure report"
)]
#[path = "makecredential_tests.rs"]
mod tests;
