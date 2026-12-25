// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! `authenticatorClientPIN`: getPINRetries (1), getKeyAgreement (2), setPIN
//! (3), changePIN (4), getPinToken (5) and
//! getPinUvAuthTokenUsingPinWithPermissions (9). The trusted-display build adds
//! built-in user verification — getPinUvAuthTokenUsingUvWithPermissions (6) and
//! getUVRetries (7), where the user types the PIN on the device's own pad so it
//! never reaches the host. The PIN/UV-auth state lives in
//! [`crate::state::FidoState`]. PIN commands never touch the seed's at-rest
//! format (UP-only operations must keep working across power cycles); a
//! successful verify only migrates legacy PIN-wrapped blobs back to plain
//! ([`migrate_keydev_pin`]).

// Host bytes: a panic here is a board that answers nothing until unplugged.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

use minicbor::encode::write::Cursor;
use minicbor::{Decoder, Encoder};
use cfbk_secret::Secret;

use cfbk_crypto::pinproto::{self, PinProto};
use cfbk_crypto::{Device, sha256};
use cfbk_fs::{Fs, Storage};

use crate::cbordec::{cbor, def_map, skip_value};
use crate::consts::{
    CP_GET_PIN_TOKEN, CP_GET_PIN_UV_TOKEN_USING_PIN, EF_DEVICE_PIN, EF_MINPINLEN, EF_PIN,
    MAX_MIN_PIN_RPIDS, MAX_PIN_RETRIES, MIN_PIN_LENGTH, PIN_MISMATCH_LIMIT,
};
use crate::cose::cose_key_ecdh;
use crate::error::{CtapError, CtapResult};
use crate::journal;
use crate::seed::{clear_ppuat, ensure_ppuat, migrate_keydev_pin};
use crate::state::{PERM_ACFG, PERM_BE, PERM_GA, PERM_MC, PERM_PCMR};
use crate::{Ctx, PinEntry, Rng, UserPresence};

pub(crate) const PIN_FILE_LEN: usize = 35; // retries(1) + len(1) + format(1) + verifier(32)
pub(crate) const PADDED_PIN_LEN: usize = 64;
/// The longest PIN the host clientPIN path can represent: CTAP pads the PIN into a
/// 64-byte buffer that must keep a trailing zero, so 63 bytes is the ceiling (the host
/// rejects a 64th non-zero byte). The device-local set enforces the same cap so a PIN
/// chosen on the panel always stays verifiable over USB too.
pub const MAX_PIN_LENGTH: usize = PADDED_PIN_LEN - 1;

#[derive(Default)]
struct Req<'a> {
    proto: u64,
    subcommand: u64,
    key_agreement: bool,
    kax: &'a [u8],
    kay: &'a [u8],
    pin_uv_auth_param: Option<&'a [u8]>,
    new_pin_enc: Option<&'a [u8]>,
    pin_hash_enc: Option<&'a [u8]>,
    permissions: u64,
    rp_id: Option<&'a str>,
}

fn parse(data: &[u8]) -> Result<Req<'_>, CtapError> {
    let mut d = Decoder::new(data);
    let mut req = Req::default();
    let n = def_map(&mut d)?;
    let mut expected = 1u64;
    for _ in 0..n {
        let key = cbor(d.u32())? as u64;
        // Keys 1 (pinUvAuthProtocol) and 2 (subCommand) are mandatory and first.
        if expected <= 2 && key != expected {
            return Err(CtapError::MissingParameter);
        }
        if key < expected {
            return Err(CtapError::InvalidCbor);
        }
        expected = key + 1;
        match key {
            1 => req.proto = cbor(d.u32())? as u64,
            2 => req.subcommand = cbor(d.u32())? as u64,
            3 => {
                req.key_agreement = true;
                let m = def_map(&mut d)?;
                for _ in 0..m {
                    match cbor(d.i32())? {
                        -2 => req.kax = cbor(d.bytes())?,
                        -3 => req.kay = cbor(d.bytes())?,
                        // kty (1), crv (-1) and alg (3) are the platform's to get
                        // right: a YubiKey 5.7.4 reads none of the three, and
                        // answers SUCCESS to kty=6, crv=6 and alg=-7 alike.
                        _ => skip_value(&mut d)?,
                    }
                }
            }
            4 => req.pin_uv_auth_param = Some(cbor(d.bytes())?),
            5 => req.new_pin_enc = Some(cbor(d.bytes())?),
            6 => req.pin_hash_enc = Some(cbor(d.bytes())?),
            9 => req.permissions = cbor(d.u32())? as u64,
            10 => req.rp_id = Some(cbor(d.str())?),
            _ => skip_value(&mut d)?,
        }
    }
    Ok(req)
}

/// A COSE P-256 coordinate: exactly 32 bytes, never left-padded. A short one used
/// to be right-aligned, which rescued a platform whose bignum strips a leading
/// zero — but a YubiKey 5.7.4 refuses 31 *and* 33 bytes with INVALID_PARAMETER at
/// both COSE-parse sites, so the lenience only bought a divergence.
fn coord(src: &[u8]) -> Result<[u8; 32], CtapError> {
    src.try_into().map_err(|_| CtapError::InvalidParameter)
}

/// CTAP 2.1 §6.1.2 / §6.2.2 step 2's protocol gate, shared by makeCredential and
/// getAssertion. A *present* `pinUvAuthProtocol` must name a protocol this build
/// supports — `0` is such a value, not an absence — and a YubiKey 5.7.4 judges it
/// ahead of step 1's selection gesture, with or without a `pinUvAuthParam`.
pub(crate) fn checked_proto(proto: Option<u64>) -> Result<Option<PinProto>, CtapError> {
    proto
        .map(|p| PinProto::from_u64(p).ok_or(CtapError::InvalidParameter))
        .transpose()
}

/// `authenticatorClientPIN`: dispatch the subcommand, writing the response CBOR
/// into `out` and returning its length (0 for set/changePIN, which reply with
/// only the status byte).
pub fn client_pin<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    data: &[u8],
    out: &mut [u8],
) -> CtapResult {
    let req = parse(data)?;
    ctx.state.ensure_initialized(ctx.rng);

    // One owner, ahead of the subcommand: a YubiKey 5.7.4 answers INVALID_PARAMETER
    // to an unsupported protocol — `0` included — on getPINRetries, on subcommand
    // `0` and on an undefined subcommand alike, i.e. before it has looked at which
    // one was asked for. The parser has already made key 1 mandatory, so an absent
    // protocol never reaches here.
    let proto = PinProto::from_u64(req.proto).ok_or(CtapError::InvalidParameter)?;

    match req.subcommand {
        0x0 => Err(CtapError::MissingParameter),
        0x1 => get_pin_retries(ctx, out),
        0x2 => get_key_agreement(ctx, out),
        0x3 => set_pin(ctx, &req, proto, out),
        0x4 => change_pin(ctx, &req, proto, out),
        CP_GET_PIN_TOKEN | CP_GET_PIN_UV_TOKEN_USING_PIN => get_pin_token(ctx, &req, proto, out),
        // Built-in UV (0x06 token / 0x07 retries) exists only where the firmware can
        // collect a PIN on its own UI; elsewhere it is a subcommand this build does
        // not implement, which §8.1 covers along with every undefined value.
        0x6 if ctx.presence.uv_available() => get_uv_token(ctx, &req, proto, out),
        0x7 if ctx.presence.uv_available() => get_uv_retries(ctx, out),
        _ => Err(CtapError::InvalidSubcommand),
    }
}

fn get_pin_retries<S: Storage, R: Rng>(ctx: &mut Ctx<S, R>, out: &mut [u8]) -> CtapResult {
    let retries = pin_retries(ctx);
    let pc = ctx.state.needs_power_cycle;
    let len = encode(out, |e| {
        e.map(if pc { 2 } else { 1 })?.u8(3)?.u8(retries)?;
        if pc {
            e.u8(4)?.bool(true)?;
        }
        Ok(())
    })?;
    Ok(len)
}

fn get_key_agreement<S: Storage, R: Rng>(ctx: &mut Ctx<S, R>, out: &mut [u8]) -> CtapResult {
    let (x, y) = ctx.state.ephemeral_public().ok_or(CtapError::Other)?;
    let len = encode(out, |e| {
        e.map(1)?.u8(1)?;
        cose_key_ecdh(e, &x, &y)
    })?;
    Ok(len)
}

/// Refines `CfbKeySecurityState!NoTokenAfterInvalidation` — SEC-FIDO-003.
fn set_pin<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    req: &Req,
    proto: PinProto,
    out: &mut [u8],
) -> CtapResult {
    let _ = out;
    require_pin_inputs(req, true, false)?;
    // The newPinEnc gate comes before a PIN already set, both protocols alike, as on a
    // YubiKey 5.8.0 (measured 2026-09-30): an over-long PIN is a policy violation there
    // (FIDO ClientPin*-Policy F-2). The padded PIN's own length waits for the MAC.
    if let Some(new_pin_enc) = req.new_pin_enc {
        new_pin_enc_gate(new_pin_enc)?;
    }
    // Only changePIN replaces a PIN. The YubiKey answers NOT_ALLOWED, newPinEnc or none,
    // where §6.5.5.5 names PIN_AUTH_INVALID. Not `has_data`: a faulted probe read as "no
    // PIN" let an unauthenticated host install its own PIN over the owner's.
    if ctx.fs.try_exists(EF_PIN).map_err(|_| CtapError::Other)? {
        return Err(CtapError::NotAllowed);
    }
    let new_pin_enc = req.new_pin_enc.ok_or(CtapError::MissingParameter)?;
    let mut shared = Secret::<[u8; 64]>::zeroed();
    let slen = derive_shared(ctx, req, proto, shared.expose_mut())?;
    let secret = shared_secret(shared.expose(), slen)?;

    let pin_uv_auth_param = req.pin_uv_auth_param.ok_or(CtapError::MissingParameter)?;
    if !pinproto::verify(proto, secret, new_pin_enc, pin_uv_auth_param) {
        shared.wipe();
        return Err(CtapError::PinAuthInvalid);
    }
    // §6.5.5.5: a paddedNewPin that is not 64 bytes is INVALID_PARAMETER. Protocol
    // two's IV alone is one, which re-enumerates a YubiKey 5.8.0 when its MAC is
    // good; it is answered here as its neighbours are.
    if new_pin_enc.len() != PADDED_PIN_LEN + proto.iv_overhead() {
        shared.wipe();
        return Err(CtapError::InvalidParameter);
    }
    let mut padded = Secret::<[u8; PADDED_PIN_LEN]>::zeroed();
    let dec = pinproto::decrypt(proto, secret, new_pin_enc, padded.expose_mut());
    shared.wipe();
    if dec.is_err() {
        return Err(CtapError::PinAuthInvalid);
    }
    // No PIN was set, so no `pcmr` grant can be outstanding — except one a build
    // whose wipe still deferred EF_PAUTHTOKEN left behind. Establishing a PIN over
    // that leftover would hand the old holder the credentials created next.
    clear_ppuat(ctx.fs).map_err(|_| CtapError::Other)?;
    let res = store_new_pin(ctx, padded.expose());
    padded.wipe();
    res?;
    journal::append(ctx, journal::EV_PIN_SET, 0, &[]);
    Ok(0)
}

/// Refines `CfbKeySecurityState!NoTokenAfterInvalidation` — SEC-FIDO-003.
fn change_pin<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    req: &Req,
    proto: PinProto,
    out: &mut [u8],
) -> CtapResult {
    let _ = out;
    require_pin_inputs(req, true, true)?;
    let pin_hash_enc = req.pin_hash_enc.ok_or(CtapError::MissingParameter)?;
    let new_pin_enc = req.new_pin_enc.ok_or(CtapError::MissingParameter)?;
    pin_set_and_unblocked(ctx)?;
    // A YubiKey 5.8.0 (measured 2026-09-30) puts `set_pin`'s newPinEnc gate ahead of
    // every refusal below, a pinHashEnc of the wrong length included; the padded PIN's
    // own length is judged after the current PIN, by the new PIN's decrypt.
    new_pin_enc_gate(new_pin_enc)?;
    // pinHashEnc's own gate, before the MAC and so before any retry: one block, bare or
    // behind protocol two's IV, whichever protocol this is (the decrypt below judges it).
    if !PIN_HASH_ENC_LENGTHS.contains(&pin_hash_enc.len()) {
        return Err(CtapError::InvalidParameter);
    }
    if ctx.state.needs_power_cycle {
        return Err(CtapError::PinAuthBlocked);
    }
    let mut shared = Secret::<[u8; 64]>::zeroed();
    let slen = derive_shared(ctx, req, proto, shared.expose_mut())?;
    let secret = shared_secret(shared.expose(), slen)?;

    // The MAC covers newPinEnc ‖ pinHashEnc (≤ 80 + 32 for protocol 2).
    let mut macd = [0u8; 112];
    let macd = macd
        .get_mut(..new_pin_enc.len() + pin_hash_enc.len())
        .ok_or(CtapError::InvalidParameter)?;
    for (dst, &b) in macd.iter_mut().zip(new_pin_enc.iter().chain(pin_hash_enc)) {
        *dst = b;
    }
    if !pinproto::verify(
        proto,
        secret,
        macd,
        req.pin_uv_auth_param.ok_or(CtapError::MissingParameter)?,
    ) {
        shared.wipe();
        return Err(CtapError::PinAuthInvalid);
    }
    // Verify the old PIN (decrements the counter; mismatch path regenerates). Past the
    // gate, a hash of the other protocol's length is PIN_AUTH_INVALID, with no retry.
    let mut old_hash = Secret::<[u8; PADDED_PIN_LEN]>::zeroed();
    if pinproto::decrypt(proto, secret, pin_hash_enc, old_hash.expose_mut()) != Ok(PIN_HASH_LEN) {
        shared.wipe();
        return Err(CtapError::PinAuthInvalid);
    }
    if let Err(e) = spend_and_verify_pin_hash(ctx, &old_hash.expose()[..16]) {
        shared.wipe();
        old_hash.wipe();
        return Err(e);
    }
    // The verify migrated any legacy PIN-wrapped seed; the seed itself is
    // PIN-independent, so changing the PIN only swaps the verifier.
    old_hash.wipe();

    // Decrypt + install the new PIN; anything but 64 bytes of it is §6.5.5.6's 0x02.
    let mut padded = Secret::<[u8; PADDED_PIN_LEN]>::zeroed();
    let dec = pinproto::decrypt(proto, secret, new_pin_enc, padded.expose_mut());
    shared.wipe();
    if dec != Ok(PADDED_PIN_LEN) {
        return Err(CtapError::InvalidParameter);
    }
    // §6.5.5.6: under a pending forced change the new PIN must actually differ —
    // otherwise re-entering the old one would clear the flag and satisfy nothing.
    if force_change_pending(ctx) {
        let pin_len = padded
            .expose()
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(PADDED_PIN_LEN);
        let pin = padded
            .expose()
            .get(..pin_len)
            .ok_or(CtapError::PinPolicyViolation)?;
        if pin_verifier_matches(ctx, pin)? {
            padded.wipe();
            return Err(CtapError::PinPolicyViolation);
        }
    }
    // §6.5.5.6 step 15 calls resetPersistentPinUvAuthToken. Revoke *before* the new
    // verifier lands: a power cut the other way round would leave the old holder's
    // `pcmr` grant live against a PIN they no longer know. A rejected change then
    // costs a re-fetch, which is the cheap direction.
    clear_ppuat(ctx.fs).map_err(|_| CtapError::Other)?;
    let res = store_new_pin(ctx, padded.expose());
    padded.wipe();
    res?;
    // The new PIN met minPINLength (store_new_pin), so the change satisfies a
    // pending forced-PIN-change policy.
    clear_force_change(ctx.fs)?;
    ctx.state.reset_pin_uv_auth_token(ctx.rng);
    ctx.state.needs_power_cycle = false;
    journal::append(ctx, journal::EV_PIN_CHANGE, 0, &[]);
    Ok(0)
}

fn get_pin_token<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    req: &Req,
    proto: PinProto,
    out: &mut [u8],
) -> CtapResult {
    require_pin_inputs(req, false, true)?;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "bits past the low byte name no permission and have always been dropped \
                  here; a checked form would refuse a request this door serves"
    )]
    let permissions = req.permissions as u8;
    if req.subcommand == CP_GET_PIN_TOKEN {
        if req.permissions != 0 || req.rp_id.is_some() {
            return Err(CtapError::InvalidParameter);
        }
    } else {
        // 0x9: getPinUvAuthTokenUsingPinWithPermissions.
        if req.permissions == 0 {
            return Err(CtapError::InvalidParameter);
        }
        if permissions & PERM_BE != 0 {
            return Err(CtapError::UnauthorizedPermission);
        }
        if permissions & PERM_PCMR != 0 && permissions != PERM_PCMR {
            return Err(CtapError::UnauthorizedPermission);
        }
    }
    pin_set_and_unblocked(ctx)?;
    if ctx.state.needs_power_cycle {
        return Err(CtapError::PinAuthBlocked);
    }
    let mut shared = Secret::<[u8; 64]>::zeroed();
    let slen = derive_shared(ctx, req, proto, shared.expose_mut())?;
    // A YubiKey 5.8.0 (measured 2026-09-30) refuses a pinHashEnc of neither protocol's
    // length before the PIN is tried; here before the consent too, so it paints nothing.
    let pin_hash_enc = req.pin_hash_enc.ok_or(CtapError::MissingParameter)?;
    if !PIN_HASH_ENC_LENGTHS.contains(&pin_hash_enc.len()) {
        shared.wipe();
        return Err(CtapError::InvalidParameter);
    }
    // §6.5.5.7.1/.2 place the display's consent between the key agreement and the
    // PIN check, so a decline costs no retry.
    if let Err(e) = consent_for_permissions(ctx, permissions) {
        shared.wipe();
        return Err(e);
    }
    let secret = shared_secret(shared.expose(), slen)?;

    let mut pin_hash = Secret::<[u8; PADDED_PIN_LEN]>::zeroed();
    if pinproto::decrypt(proto, secret, pin_hash_enc, pin_hash.expose_mut()).is_err() {
        shared.wipe();
        return Err(CtapError::PinAuthInvalid);
    }
    if let Err(e) = spend_and_verify_pin_hash(ctx, &pin_hash.expose()[..16]) {
        shared.wipe();
        pin_hash.wipe();
        return Err(e);
    }

    pin_hash.wipe();

    // CTAP 2.1 forced PIN change: while EF_MINPINLEN's force bit is set, a successful PIN
    // check still refuses the token until changePIN lifts the flag. The FIDO
    // conformance ClientPin forcePINChange tests assert a DIFFERENT code per
    // subcommand: legacy getPinToken (0x05) → CTAP2_ERR_PIN_INVALID (0x31)
    // (ClientPin1-NewPin F-1 / ClientPin2-GetPinToken F-5); the permissions-based
    // getPinUvAuthTokenUsingPinWithPermissions (0x09) → CTAP2_ERR_PIN_POLICY_VIOLATION
    // (0x37) (ClientPin2-GetPinUvAuthTokenUsingPinWithPermissions F-1). The PIN
    // verify above already succeeded, so the retry counter is untouched either way.
    if force_change_pending(ctx) {
        return Err(if req.subcommand == CP_GET_PIN_TOKEN {
            CtapError::PinInvalid
        } else {
            CtapError::PinPolicyViolation
        });
    }

    // The legacy getPinToken (0x05) grants the fixed mc|ga permission set; the
    // permissions-based variant (0x09) uses exactly what was requested.
    let permissions = if req.subcommand == CP_GET_PIN_TOKEN {
        PERM_MC | PERM_GA
    } else {
        permissions
    };
    let res = issue_token(
        ctx,
        proto,
        secret,
        permissions,
        req.rp_id,
        crate::uvm::Method::PasscodeExternal,
        out,
    );
    shared.wipe();
    res
}

/// Build the requested pinUvAuthToken, encrypt it under the ECDH `secret`, and
/// write the clientPIN response. Shared by the PIN (0x05/0x09) and the built-in-UV
/// (0x06) token paths once verification has already succeeded — the token itself
/// is identical; only *how* the user verified differs.
/// Refines `CfbKeySecurityState!NoLiveTokenWithoutPinRecord` — SEC-FIDO-008.
#[allow(
    clippy::too_many_arguments,
    reason = "the token carries its verifier provenance alongside permissions and RP binding"
)]
fn issue_token<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    proto: PinProto,
    secret: &[u8],
    permissions: u8,
    rp_id: Option<&str>,
    method: crate::uvm::Method,
    out: &mut [u8],
) -> CtapResult {
    // §6.5.5.7.2 step 12 / .3 step 11: a `pcmr` request is answered with the
    // persistent token and stops there — it neither mints nor begins using a
    // session token. Handing it over *is* the permission assignment; the record is
    // minted at provisioning, and `ensure_ppuat` re-mints one a PIN change dropped.
    let mut pdata = if permissions & PERM_PCMR != 0 {
        ensure_ppuat(&ctx.dev, ctx.fs, ctx.rng).map_err(|_| CtapError::Other)?
    } else {
        ctx.state.reset_pin_uv_auth_token(ctx.rng);
        // §6.5.5.7.3 steps 13/14 are an either/or, and their Note says which one
        // applies "can vary between authenticators": always 14 here, because a
        // `true` would make §6.1.2 step 14 skip the presence request — which on a
        // display build is the screen that names the rp. Step 14's Note allows it.
        ctx.state.begin_using_token(false, ctx.now_ms);
        ctx.state.paut.uv_method = method;
        ctx.state.paut.permissions = permissions;
        match rp_id {
            Some(rp) => {
                ctx.state.paut.rp_id_hash = sha256(rp.as_bytes());
                ctx.state.paut.has_rp_id = true;
            }
            None => ctx.state.paut.has_rp_id = false,
        }
        Secret::new(ctx.state.paut.token)
    };

    let mut token_enc = [0u8; 32 + 16];
    // A random IV, as CTAP 2.1 §6.5.7 requires and the `hmac-secret` sibling
    // already did. The hard-coded zero was mostly masked because the token is
    // freshly random per issuance — but not on the `PERM_PCMR` branch, whose token
    // outlives the power cycle, so repeated issuances under one shared secret
    // encrypted identically and were linkable on the wire (audit run-34 #37).
    let mut iv = [0u8; 16];
    ctx.rng.fill(&mut iv);
    let enc = pinproto::encrypt(proto, secret, &iv, pdata.expose(), &mut token_enc);
    pdata.wipe();
    let enc_len = enc.map_err(|_| CtapError::Other)?;
    ctx.state.needs_power_cycle = false;
    let token_enc = token_enc.get(..enc_len).ok_or(CtapError::Other)?;
    let len = encode(out, |e| {
        e.map(1)?.u8(2)?.bytes(token_enc)?;
        Ok(())
    })?;
    Ok(len)
}

/// `getPinUvAuthTokenUsingUvWithPermissions` (0x06): the built-in-UV counterpart of
/// the permissions-based PIN token (0x09). Instead of the host sending the PIN, the
/// user verifies on the device's own UI (the trusted-display PIN pad) — the PIN
/// never crosses the host — and the same EF_PIN verifier is checked locally. Only
/// reached on a build that advertises `options.uv` (gated in the dispatch).
fn get_uv_token<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    req: &Req,
    proto: PinProto,
    out: &mut [u8],
) -> CtapResult {
    require_pin_inputs(req, false, false)?;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "bits past the low byte name no permission and have always been dropped \
                  here; a checked form would refuse a request this door serves"
    )]
    let permissions = req.permissions as u8;
    // WithPermissions: a non-zero permission set is mandatory; bio-enrollment (be)
    // is unsupported, and pcm-readonly (pcmr) may not be combined with anything else.
    if req.permissions == 0 {
        return Err(CtapError::InvalidParameter);
    }
    // §6.5.5.7.3 maps each permission to its own option ID on this path: `be` needs
    // uvBioEnroll and `acfg` needs **uvAcfg** — neither of which this device
    // advertises, so both are unauthorized here even though `authnrCfg` (which gates
    // acfg on the host-PIN path, 0x09) is true.
    if permissions & (PERM_BE | PERM_ACFG) != 0 {
        return Err(CtapError::UnauthorizedPermission);
    }
    if permissions & PERM_PCMR != 0 && permissions != PERM_PCMR {
        return Err(CtapError::UnauthorizedPermission);
    }
    // Readiness first, then consent, then the pad — the order §6.5.5.7.3 lists them
    // in, so a device with no PIN answers NOT_ALLOWED without painting a screen.
    // `builtin_uv` re-checks readiness for its other caller (makeCredential /
    // getAssertion), which reaches it without passing through here.
    builtin_uv_ready(ctx)?;
    consent_for_permissions(ctx, permissions)?;
    builtin_uv(ctx)?;

    // A pending forced PIN change still blocks token issuance (changePIN first).
    if force_change_pending(ctx) {
        return Err(CtapError::PinPolicyViolation);
    }

    let mut shared = Secret::<[u8; 64]>::zeroed();
    let slen = derive_shared(ctx, req, proto, shared.expose_mut())?;
    let res = issue_token(
        ctx,
        proto,
        shared_secret(shared.expose(), slen)?,
        permissions,
        req.rp_id,
        crate::uvm::Method::PasscodeInternal,
        out,
    );
    shared.wipe();
    res
}

/// The outcome of the CTAP 2.1 §6.1.2 / §6.2.2 user-verification step: whether the
/// response carries the `uv` flag, and whether the built-in UV ceremony already
/// supplied evidence of user interaction — §6.1.2 step 13 / §6.2.2 step 8 then set
/// `up` without asking for a second gesture.
#[derive(Clone, Copy)]
pub(crate) struct UvOutcome {
    pub uv: bool,
    pub up_collected: bool,
    pub method: crate::uvm::Method,
}

impl UvOutcome {
    /// No user verification was performed.
    pub const NONE: Self = Self {
        uv: false,
        up_collected: false,
        method: crate::uvm::Method::None,
    };
    /// A `pinUvAuthParam` verified against the pinUvAuthToken.
    pub fn token(method: crate::uvm::Method) -> Self {
        Self {
            uv: true,
            up_collected: false,
            method,
        }
    }
    /// Built-in UV ran on the device's own pad.
    pub const BUILTIN: Self = Self {
        uv: true,
        up_collected: true,
        method: crate::uvm::Method::PasscodeInternal,
    };

    /// Whether the ceremony still owes its `Confirm` screen. Built-in UV supplies the
    /// *gesture* (§6.1.2 step 13 / §6.2.2 step 8), but on a backend that paints what it
    /// is asking about it cannot supply the *disclosure*: `collect_pin` takes no
    /// `Confirm`, and `PinPad.title` is trusted `&'static str` by construction, so the
    /// pad can never name a relying party. Skipping the card there would let a host
    /// trade one context-free PIN entry for an assertion over an rp the user never saw
    /// (audit run-28). The spec permits the second screen — it only excuses the second
    /// *gesture* — so paint it whenever the backend has one.
    pub fn needs_confirm(self, shows_confirm: bool) -> bool {
        !self.up_collected || shows_confirm
    }
}

/// Run [`builtin_uv`] as the ceremonies' UV step (§6.1.2 step 11.2, §6.2.2 step
/// 6.2) and map its outcome. The spec's error ladder collapses here: `clientPin`
/// is true whenever the pad is configured (built-in UV verifies the same EF_PIN),
/// so every remaining failure — a wrong PIN, an exhausted budget — is
/// PUAT_REQUIRED. A CTAPHID_CANCEL keeps its transport-level code.
///
/// ONE deliberate divergence: an explicit Deny on the pad ([`PinEntry::Declined`],
/// the only source of `OperationDenied` here) keeps that code instead of becoming
/// PUAT_REQUIRED. The ladder would tell the platform to collect the PIN over USB
/// instead, turning the trusted display's refusal into a prompt the user just
/// declined — the panel's veto has to be final, or it is not a veto.
pub(crate) fn builtin_uv_step<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
) -> Result<UvOutcome, CtapError> {
    match builtin_uv(ctx) {
        Ok(()) => Ok(UvOutcome::BUILTIN),
        Err(
            e @ (CtapError::UserActionTimeout
            | CtapError::KeepAliveCancel
            | CtapError::OperationDenied),
        ) => Err(e),
        Err(_) => Err(CtapError::PuatRequired),
    }
}

/// Whether built-in UV can run at all, in the dialect §6.5.5.7.3 uses: a method that
/// is supported but not configured is `NOT_ALLOWED`, and an exhausted budget is
/// `UV_BLOCKED` — where the host-PIN path reports PIN_NOT_SET / PIN_BLOCKED for the
/// very same states. Built-in UV shares EF_PIN and its counter with clientPIN.
fn builtin_uv_ready<S: Storage, R: Rng>(ctx: &mut Ctx<S, R>) -> Result<(), CtapError> {
    if !ctx.fs.exists(EF_PIN) {
        return Err(CtapError::NotAllowed);
    }
    if pin_retries(ctx) == 0 || ctx.state.needs_power_cycle {
        return Err(CtapError::UvBlocked);
    }
    Ok(())
}

/// §6.5.5.7: "If the authenticator has a display, request user consent for the
/// requested permissions. If this is not approved, return CTAP2_ERR_OPERATION_DENIED."
/// Gated on `shows_confirm` — the same "has a display" test `authenticatorReset` uses
/// for its §6.6 exemption — so a screenless build never polls its button here.
///
/// `pcmr` is named on the card because it is not a session grant: it mints a flash record
/// that outlives every power cycle until a PIN change or a reset, and on the built-in-UV
/// path (0x06) the host sends no PIN, so this screen is the whole disclosure. One title
/// for both would have the user approve it exactly as they approve a ten-minute `mc|ga`
/// token (audit run-37).
fn consent_for_permissions<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    permissions: u8,
) -> Result<(), CtapError> {
    let title = if permissions & PERM_PCMR != 0 {
        "Always list passkeys?"
    } else {
        "Allow host access?"
    };
    if ctx.presence.shows_confirm() && !ctx.check_user_presence(crate::Confirm::titled(title)) {
        return Err(CtapError::OperationDenied);
    }
    Ok(())
}

/// The `uv` option ID (CTAP 2.1 §6.4): the backend has a PIN pad of its own AND a
/// PIN is configured, i.e. built-in user verification is both capable and
/// "presently configured". `false` on every screenless build.
pub(crate) fn builtin_uv_enabled<S: Storage>(fs: &mut Fs<S>, presence: &dyn UserPresence) -> bool {
    presence.uv_available() && fs.exists(EF_PIN)
}

/// `performBuiltInUv(internalRetry = true)` — the spec's built-in user
/// verification ceremony, shared by clientPIN 0x06 and the makeCredential /
/// getAssertion `uv` option (§6.1.2 step 11.2, §6.2.2 step 6.2). Built-in UV
/// verifies the same EF_PIN as clientPIN and shares its retry budget. A short
/// entry (below minPINLength) is refused by the pad without a verify, so it can't
/// burn a retry; an actual mismatch does, exactly like a host PIN.
fn builtin_uv<S: Storage, R: Rng>(ctx: &mut Ctx<S, R>) -> Result<(), CtapError> {
    builtin_uv_ready(ctx)?;
    if force_change_pending(ctx) {
        return Err(CtapError::PinPolicyViolation);
    }
    let min = min_pin_length(ctx.fs) as usize;
    let mut pin = Secret::<[u8; PADDED_PIN_LEN]>::zeroed();
    let entry = ctx.presence.collect_pin(min, pin.expose_mut());
    let verified = perform_builtin_uv(ctx, entry, pin.expose());
    pin.wipe();
    verified
}

/// Verify a PIN entered via built-in UV against EF_PIN, mapping the entry outcome
/// and translating the host-PIN error dialect of [`spend_and_verify_pin_hash`] into the
/// built-in-UV codes a platform expects (UV_INVALID / UV_BLOCKED). A non-entry
/// (decline / timeout / cancel) returns before the verify, so it never spends a
/// retry; only a real mismatch does.
fn perform_builtin_uv<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    entry: PinEntry,
    pin: &[u8],
) -> Result<(), CtapError> {
    let len = match entry {
        PinEntry::Entered(len) => len,
        PinEntry::Declined => return Err(CtapError::OperationDenied),
        PinEntry::Timeout => return Err(CtapError::UserActionTimeout),
        PinEntry::Cancelled => return Err(CtapError::KeepAliveCancel),
        PinEntry::Unsupported => return Err(CtapError::UnsupportedOption),
    };
    let mut dhash = Secret::new(sha256(pin.get(..len).unwrap_or(pin)));
    let res = spend_and_verify_pin_hash(ctx, &dhash.expose()[..16]);
    dhash.wipe();
    res.map_err(|e| match e {
        CtapError::PinInvalid => CtapError::UvInvalid,
        CtapError::PinBlocked | CtapError::PinAuthBlocked => CtapError::UvBlocked,
        other => other,
    })
}

/// `getUVRetries` (0x07): the built-in-UV retry budget. Built-in UV verifies the
/// same EF_PIN as clientPIN and shares its counter, so this mirrors getPINRetries
/// (response key 0x05 `uvRetries`, plus 0x04 `powerCycleState` while soft-locked).
fn get_uv_retries<S: Storage, R: Rng>(ctx: &mut Ctx<S, R>, out: &mut [u8]) -> CtapResult {
    let retries = pin_retries(ctx);
    let pc = ctx.state.needs_power_cycle;
    let len = encode(out, |e| {
        e.map(if pc { 2 } else { 1 })?.u8(5)?.u8(retries)?;
        if pc {
            e.u8(4)?.bool(true)?;
        }
        Ok(())
    })?;
    Ok(len)
}

// --- helpers --------------------------------------------------------------

/// The retry counter from EF_PIN, or the full budget if no PIN is set.
fn pin_retries<S: Storage, R: Rng>(ctx: &mut Ctx<S, R>) -> u8 {
    let mut buf = [0u8; PIN_FILE_LEN];
    match ctx.fs.read(EF_PIN, &mut buf) {
        Some(n) if n >= 1 => buf[0],
        _ => MAX_PIN_RETRIES,
    }
}

fn pin_set_and_unblocked<S: Storage, R: Rng>(ctx: &mut Ctx<S, R>) -> Result<(), CtapError> {
    if !ctx.fs.exists(EF_PIN) {
        return Err(CtapError::PinNotSet);
    }
    if pin_retries(ctx) == 0 {
        return Err(CtapError::PinBlocked);
    }
    Ok(())
}

/// Common presence checks for set/change/getToken. `need_auth` (set/change) requires
/// `pinUvAuthParam`; their newPinEnc is theirs to require, because setPIN answers a PIN
/// already set ahead of a newPinEnc that is missing.
fn require_pin_inputs(req: &Req, need_auth: bool, need_pin_hash: bool) -> Result<(), CtapError> {
    let missing = !req.key_agreement
        || req.kax.is_empty()
        || req.kay.is_empty()
        || (need_auth && req.pin_uv_auth_param.is_none())
        || (need_pin_hash && req.pin_hash_enc.is_none());
    if missing {
        return Err(CtapError::MissingParameter);
    }
    Ok(())
}

fn derive_shared<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    req: &Req,
    proto: PinProto,
    out: &mut [u8; 64],
) -> Result<usize, CtapError> {
    let kax = coord(req.kax)?;
    let kay = coord(req.kay)?;
    pinproto::ecdh(proto, ctx.state.ephemeral_scalar(), &kax, &kay, out)
        .map_err(|_| CtapError::InvalidParameter)
}

/// The `len`-byte secret [`derive_shared`] wrote. A length past the buffer is the
/// `BadLength` its ECDH already answers `InvalidParameter` for.
fn shared_secret(shared: &[u8; 64], len: usize) -> Result<&[u8], CtapError> {
    shared.get(..len).ok_or(CtapError::InvalidParameter)
}

/// Compare a candidate 16-byte PIN hash against the stored verifier. Decrements
/// the retry counter first; on mismatch applies the lockout ladder.
/// Refines `CfbKeySecurityState!NoAuthorizationBypass` — SEC-FIDO-001.
fn spend_and_verify_pin_hash<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    pin_hash: &[u8],
) -> Result<(), CtapError> {
    let mut pin_data = [0u8; PIN_FILE_LEN];
    let n = ctx
        .fs
        .read(EF_PIN, &mut pin_data)
        .ok_or(CtapError::PinNotSet)?;
    if n != PIN_FILE_LEN {
        return Err(CtapError::Other);
    }
    // Self-defend the decrement rather than trusting the external
    // pin_set_and_unblocked() gate: release builds have no overflow-checks, so a
    // future caller reaching here at 0 would wrap the retry budget to 255. The
    // sibling spend_and_verify_pin_at has the same in-function guard.
    if pin_data[0] == 0 {
        return Err(CtapError::PinBlocked);
    }
    pin_data[0] -= 1;
    ctx.fs
        .put(EF_PIN, &pin_data)
        .map_err(|_| CtapError::Other)?;
    // Read the decremented counter back before trusting it. This single flash
    // write is the anti-bruteforce gate; a glitch or partial program during put()
    // could persist the old (higher) count while RAM marches on, silently widening
    // the retry budget. If the stored value doesn't match, fail closed (treat as
    // blocked) rather than continue on an unverified count — the same read-back the
    // OTP fuse writes already do (firmware/src/otp_keys.rs).
    let mut readback = [0u8; PIN_FILE_LEN];
    match ctx.fs.read(EF_PIN, &mut readback) {
        Some(PIN_FILE_LEN) if readback[0] == pin_data[0] => {}
        _ => return Err(CtapError::PinBlocked),
    }
    let retries = pin_data[0];

    let cand = ctx.dev.pin_derive_verifier(pin_hash);
    let mut matched = pinproto_ct_eq(cand.expose(), &pin_data[3..PIN_FILE_LEN]);
    let mut migrated = false;
    if !matched && ctx.dev.otp_key.is_some() {
        // Kbase-migration fallback: a verifier stored before the OTP key was
        // provisioned. A match under the pre-OTP arm is the correct PIN — the
        // seed migrates below before the verifier is rewritten, so a crash
        // between the two re-runs this path on the next verify.
        let cand_old = ctx.dev.without_otp().pin_derive_verifier(pin_hash);
        if pinproto_ct_eq(cand_old.expose(), &pin_data[3..PIN_FILE_LEN]) {
            pin_data[3..PIN_FILE_LEN].copy_from_slice(cand.expose());
            matched = true;
            migrated = true;
        }
    }
    if !matched {
        ctx.state.regenerate(ctx.rng);
        // A YubiKey 5.7.4 drops any outstanding pinUvAuthToken here too, through
        // all three doors (0x05, 0x09, changePIN's old-PIN check) — measured ×4
        // each, with getKeyAgreement / getPINRetries / idle as the controls that
        // leave it alive. CTAP 2.0 §5.6.6 and 2.1 name only the key
        // regeneration, so this is the card's rule, and the safe direction: a
        // token minted before someone started guessing stops working, and a
        // platform can always mint another.
        ctx.state.reset_pin_uv_auth_token(ctx.rng);
        if retries == 0 {
            // The transition into the hard lockout (later attempts are turned
            // away before the verify, so this records exactly once).
            journal::append(ctx, journal::EV_PIN_LOCKOUT, 0, &[]);
            return Err(CtapError::PinBlocked);
        }
        ctx.state.new_pin_mismatches += 1;
        if ctx.state.new_pin_mismatches >= PIN_MISMATCH_LIMIT {
            ctx.state.needs_power_cycle = true;
            journal::append(ctx, journal::EV_PIN_LOCKOUT, 1, &[]);
            return Err(CtapError::PinAuthBlocked);
        }
        return Err(CtapError::PinInvalid);
    }

    // The records below supersede copies keyed under the pre-OTP arm, i.e. under
    // HKDF("NO-OTP", serial_hash) — derivable from the public chip serial. The
    // one-shot at-rest lap has already run by now, so re-arm it or those copies
    // stay in the flash ring as an offline dictionary target (cfbk-fs
    // `EF_HARDENED` invariant). BEFORE the writes, and not after: the two are
    // separate appends, so a reset in between keeps whichever landed, and this
    // order loses only the re-key — one idempotent lap over a record still in
    // force — where the other loses the re-arm and no later boot ever laps again.
    // Gated on it too: a medium that refuses the re-arm reaches the losing state
    // with no reset at all, and the flash failures below already answer `Other`.
    let rearmed = cfbk_fs::request_rescrub_if(ctx.fs, migrated).map_err(|_| CtapError::Other)?;
    // Correct PIN: migrate a legacy PIN-wrapped seed to the plain format (the
    // only moment its outer layer is open), then reset the counter.
    migrate_keydev_pin(&ctx.dev, ctx.fs, pin_hash).map_err(|_| CtapError::Other)?;
    pin_data[0] = MAX_PIN_RETRIES;
    ctx.state.new_pin_mismatches = 0;
    ctx.fs
        .put_over(EF_PIN, &pin_data, rearmed.as_ref())
        .map_err(|_| CtapError::Other)?;
    Ok(())
}

/// Hash the PIN, derive its device-sealed verifier, and persist it to `EF_PIN` with a
/// fresh retry budget — the storage core shared by the host set/change path
/// ([`store_new_pin`]) and the device-local set ([`store_local_pin`]). It enforces no
/// policy and touches no CTAP session state; the callers do. The seed is not touched —
/// it stays kbase-only so UP-only operations keep working.
///
/// Establishing a clientPIN also runs §6.5.5.6 step 15's `resetPersistentPinUvAuthToken`,
/// here rather than in each caller: the `pcmr` grant is a flash record that no PIN
/// derives, so a writer that forgot left it authorizing credential-directory reads for
/// ever — which is what the on-pad change did (audit run-37). `EF_DEVICE_PIN` is a
/// different credential and grants nothing, so it revokes nothing.
fn write_pin_verifier<S: Storage>(
    fid: u16,
    dev: &Device,
    fs: &mut Fs<S>,
    pin: &[u8],
    code_points: usize,
) -> Result<(), CtapError> {
    // Before the new verifier lands, never after: a power cut the other way round
    // leaves the old holder's grant live against a PIN they no longer know.
    if fid == EF_PIN {
        clear_ppuat(fs).map_err(|_| CtapError::Other)?;
    }
    let mut dhash = Secret::new(sha256(pin));
    let mut pin_data = [0u8; PIN_FILE_LEN];
    pin_data[0] = MAX_PIN_RETRIES;
    // PINCodePointLength (§6.5.5.5) — what `setMinPINLength` compares its new floor
    // against, so it must be code points like the floor itself.
    pin_data[1] = u8::try_from(code_points).map_err(|_| CtapError::Other)?;
    pin_data[2] = 1; // verifier format 1
    pin_data[3..].copy_from_slice(dev.pin_derive_verifier(&dhash.expose()[..16]).expose());
    dhash.wipe();
    fs.put(fid, &pin_data).map_err(|_| CtapError::Other)
}

/// Whether `pin` is the PIN currently stored in EF_PIN. Unlike
/// [`spend_and_verify_pin_hash`] this costs no retry and has no session side effects —
/// it exists only for §6.5.5.6's "the new PIN must differ" check, where a match is a
/// policy violation rather than an authentication attempt.
fn pin_verifier_matches<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    pin: &[u8],
) -> Result<bool, CtapError> {
    let mut pin_data = [0u8; PIN_FILE_LEN];
    // An unread verifier cannot establish that a forced replacement differs.
    if ctx
        .fs
        .try_read(EF_PIN, &mut pin_data)
        .map_err(|_| CtapError::Other)?
        != Some(PIN_FILE_LEN)
    {
        return Err(CtapError::Other);
    }
    let mut dhash = Secret::new(sha256(pin));
    let cand = ctx.dev.pin_derive_verifier(&dhash.expose()[..16]);
    dhash.wipe();
    Ok(pinproto_ct_eq(cand.expose(), &pin_data[3..PIN_FILE_LEN]))
}

/// The PIN's length in Unicode code points — the unit `minPINLength` (getInfo 0x0D)
/// and `PINCodePointLength` are defined in. `None` when the bytes are not UTF-8, so
/// the caller can refuse rather than fall back to a byte count that over-measures
/// every non-ASCII PIN.
fn pin_code_points(pin: &[u8]) -> Option<usize> {
    Some(core::str::from_utf8(pin).ok()?.chars().count())
}

/// PINs this profile refuses by shape, none of which the four structural rules below
/// already reach. Two families: straight lines and diagonals on the 3x3 keypad
/// (`159753`, `147258`, `258369`, `789456`, `147852`, `123654`), where the smudge
/// pattern IS the PIN, and the mirror/stutter/Fibonacci runs people reach for when
/// told "not 123456" (`123321`, `112233`, `112358`, `102030`). Six code points each:
/// matched exactly; shorter PINs are judged by the structural rules.
const PIN_DENYLIST: [&str; 10] = [
    "159753", "147258", "258369", "789456", "147852", "123654", "123321", "112233", "112358",
    "102030",
];

/// A trivially guessable PIN, refused when the complexity policy is enabled atop
/// the length floor. `pub` so the trusted-display PIN pad rejects them at entry too.
///
/// Four rules, every one over **code points** rather than bytes. The floor next door
/// counts code points (getInfo 0x0D), and a rule that disagreed with it about what a
/// character is would let a PIN clear one and fail the other for a reason no message
/// could explain:
///
/// * **Periodic** — some prefix of length `p <= n/2` repeated fills the whole PIN.
///   `p == 1` is the old repeated-code-point rule (`000000`); `p > 1` is what it
///   missed (`121212`, `123123`, `12121`).
/// * **A ±1 run**, ascending or descending (`123456` / `654321`).
/// * **Two or fewer distinct code points.** Not a length argument — a two-symbol PIN
///   leaves exactly two smudges on the glass, and the search space a shoulder or a
///   fingerprint leaves is then the orderings of two marks, whatever the length.
/// * **On the denylist** below — shapes the three rules above cannot express.
///
/// Not UTF-8 is refused rather than measured, the same call the host path makes one
/// step earlier: a byte count over-measures every non-ASCII PIN, and guessing is the
/// wrong direction to fail in.
///
/// A `pinplus` build answers with the Token2 PIN+ rule instead
/// (`crate::pinplus::refuses`), which takes precedence over `strong-pin`.
pub fn pin_is_trivial(pin: &[u8]) -> bool {
    if cfg!(feature = "pinplus") {
        crate::pinplus::refuses(pin)
    } else {
        shape_is_trivial(pin)
    }
}

fn shape_is_trivial(pin: &[u8]) -> bool {
    let Ok(text) = core::str::from_utf8(pin) else {
        return true;
    };
    let mut code_points = Secret::new(['\0'; PADDED_PIN_LEN]);
    let mut n = 0;
    for c in text.chars() {
        let Some(slot) = code_points.expose_mut().get_mut(n) else {
            return true; // longer than a PIN can be; refuse rather than measure a prefix
        };
        *slot = c;
        n += 1;
    }
    let Some(cp) = code_points.expose().get(..n) else {
        return true;
    };
    if n < 2 {
        return true;
    }

    // A length-`p` prefix fills the PIN exactly when each code point repeats the one `p` back.
    let periodic = (1..=n / 2).any(|p| cp.iter().skip(p).zip(cp).all(|(a, b)| a == b));
    let step = |d: i32| {
        cp.iter()
            .zip(cp.iter().skip(1))
            .all(|(&a, &b)| (a as i32).checked_add(d) == Some(b as i32))
    };
    let distinct = cp
        .iter()
        .enumerate()
        .filter(|&(i, c)| !cp.iter().take(i).any(|seen| seen == c))
        .count();

    periodic || step(1) || step(-1) || distinct <= 2 || PIN_DENYLIST.contains(&text)
}

/// Validate the padded new PIN and store the EF_PIN verifier (the host setPIN/changePIN
/// path).
fn store_new_pin<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    padded: &[u8; PADDED_PIN_LEN],
) -> Result<(), CtapError> {
    if padded[PADDED_PIN_LEN - 1] != 0 {
        return Err(CtapError::PinPolicyViolation);
    }
    let pin_len = padded
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(PADDED_PIN_LEN);
    let pin = padded.get(..pin_len).ok_or(CtapError::PinPolicyViolation)?;
    // minPINLength is counted in Unicode code points (getInfo 0x0D), not UTF-8 bytes:
    // measuring bytes lets a 2-character CJK PIN clear a floor of 4. A PIN that is not
    // UTF-8 cannot be counted at all — refused under §6.5.5.5's "arbitrary, additional
    // constraints" allowance.
    let cps = pin_code_points(pin).ok_or(CtapError::PinPolicyViolation)?;
    let policy = crate::pinpolicy::Policy::read(ctx.fs).map_err(|_| CtapError::Other)?;
    if cps < policy.min as usize {
        return Err(CtapError::PinPolicyViolation);
    }
    if policy.complexity && pin_is_trivial(pin) {
        return Err(CtapError::PinPolicyViolation);
    }
    write_pin_verifier(EF_PIN, &ctx.dev, ctx.fs, pin, cps)?;
    ctx.state.needs_power_cycle = false;
    Ok(())
}

/// The configured minimum PIN length (`EF_MINPINLEN[0]`), or the CTAP default when no
/// policy is set. Takes `Fs` directly (not a `Ctx`) so the trusted-display set-PIN flow
/// can read the floor it must enforce without a `Ctx` it does not hold.
///
/// Collapsing, and only for the sites that *show* the floor or size a pad buffer from
/// it. Every site that ENFORCES it takes the private `try_min_pin_length` below.
pub fn min_pin_length<S: Storage>(fs: &mut Fs<S>) -> u8 {
    try_min_pin_length(fs).unwrap_or(MIN_PIN_LENGTH)
}

/// [`min_pin_length`] with the failed read kept apart from the absence. The collapsed
/// answer is the build's [`MIN_PIN_LENGTH`], which sits below any floor an owner
/// configured, so a faulted probe stored a PIN the policy forbids — and the stored
/// verifier is what every later authentication uses.
fn try_min_pin_length<S: Storage>(fs: &mut Fs<S>) -> cfbk_sdk::error::Result<u8> {
    Ok(crate::pinpolicy::Policy::read(fs)?.min)
}

/// Whether the FIDO PIN pad must reject trivial PINs; unread policy stays restrictive.
pub fn pin_complexity_enabled<S: Storage>(fs: &mut Fs<S>) -> bool {
    crate::pinpolicy::Policy::read(fs).map_or(true, |policy| policy.complexity)
}

/// The pending forced-PIN-change flag (`EF_MINPINLEN[1]` bit 0).
///
/// A probe the medium could not answer reads as PENDING, for the same reason as
/// [`pin_is_set`]: every caller spends `false` to let something through — a token
/// issued, a changePIN allowed to reuse the old value — so the collapsed answer
/// waived the gate rather than raising it.
fn force_change_pending<S: Storage, R: Rng>(ctx: &mut Ctx<S, R>) -> bool {
    let mut buf = [0u8; 2];
    match ctx.fs.try_read(EF_MINPINLEN, &mut buf) {
        Ok(v) => matches!(v, Some(n) if n >= 2 && buf[1] & crate::pinpolicy::FORCE_CHANGE != 0),
        Err(_) => true,
    }
}

/// A successful changePIN satisfies the policy: drop the flag, keep the
/// minimum and the RP-id hash list (EF_MINPINLEN = [min, flags, hashes…]).
fn clear_force_change<S: Storage>(fs: &mut Fs<S>) -> Result<(), CtapError> {
    let mut buf = [0u8; 2 + 32 * MAX_MIN_PIN_RPIDS];
    // The collapsing probe stands: a faulted read leaves the flag SET — the
    // restrictive answer — for one repeat changePIN, onto a third value (§6.5.5.6
    // refuses the current one). Measured: propagating instead reports a FAILED
    // change over the new PIN `store_new_pin` has already committed.
    // `n <= buf.len()` because `Fs::read` answers the record's FULL length and a
    // record written under a wider `MAX_MIN_PIN_RPIDS` outlives the narrowing.
    // Skipped rather than clamped: `&buf[..buf.len()]` would write the record back
    // shortened, dropping RP ids the owner set. Leaving the flag costs one more
    // PIN change, which is the restrictive side this site already chose.
    if let Some(n) = fs.read(EF_MINPINLEN, &mut buf)
        && (2..=buf.len()).contains(&n)
        && buf[1] & crate::pinpolicy::FORCE_CHANGE != 0
    {
        buf[1] &= !crate::pinpolicy::FORCE_CHANGE;
        if let Some(rec) = buf.get(..n) {
            fs.put(EF_MINPINLEN, rec).map_err(|_| CtapError::Other)?;
        }
    }
    Ok(())
}

fn pinproto_ct_eq(a: &[u8], b: &[u8]) -> bool {
    cfbk_crypto::ct_eq(a, b)
}

/// Outcome of a device-local PIN verify ([`spend_and_verify_local_pin`]).
pub enum LocalPin {
    /// Correct PIN; the retry counter was reset to the full budget.
    Ok,
    /// Wrong PIN; `retries_left` attempts remain before the hard lock.
    Wrong { retries_left: u8 },
    /// No PIN set, the retry budget is spent, or a flash glitch was caught on
    /// read-back — the gated action must not proceed.
    Blocked,
}

/// Why a device-local PIN set/change ([`store_local_pin`]) was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SetPinError {
    /// The new PIN is shorter than the configured `minPINLength`; `min` is that floor.
    TooShort { min: u8 },
    /// The new PIN is longer than [`MAX_PIN_LENGTH`] — the host clientPIN path could not
    /// represent it, so it is refused here too; `max` is that ceiling.
    TooLong { max: u8 },
    /// The enabled FIDO PIN complexity policy refuses this PIN.
    TooWeak,
    /// A flash error — the `EF_PIN` write, or the `minPINLength` read the floor check
    /// needs. No PIN was stored either way.
    Storage,
}

/// Whether a clientPIN is set. The trusted display gates a destructive local
/// action behind the PIN only when one exists (otherwise the hold gesture alone
/// stands in for user verification).
///
/// A probe the medium could not answer reads as SET, for the same reason as
/// [`device_pin_is_set`]: `local_pin_gate` returns `true` outright when no PIN of the
/// scope exists, so the collapsed `false` waived the gate rather than raising it.
pub fn pin_is_set<S: Storage>(fs: &mut Fs<S>) -> bool {
    fs.try_exists(EF_PIN).unwrap_or(true)
}

/// The PIN's remaining retry budget (the `EF_PIN` counter), or `None` when no PIN is
/// set. Read-only — unlike [`spend_and_verify_local_pin`] it never decrements — so the trusted
/// display can show "N tries remaining" up front on the unlock pad without spending a
/// try. It is the same persistent counter the host clientPIN path enforces.
pub fn pin_retries_left<S: Storage>(fs: &mut Fs<S>) -> Option<u8> {
    retries_left_at(EF_PIN, fs)
}

/// Whether the trusted-display **device PIN** ([`EF_DEVICE_PIN`]) is set. The display
/// boot-locks and gates its destructive on-device actions on this, not the FIDO clientPIN.
///
/// A probe the medium could not answer reads as SET — the display's own gates all
/// treat `true` as "ask for the PIN first", so the failed probe must not unlock them.
pub fn device_pin_is_set<S: Storage>(fs: &mut Fs<S>) -> bool {
    try_device_pin_is_set(fs).unwrap_or(true)
}

/// [`device_pin_is_set`] with a failed probe kept apart from an absence. The vendor
/// `pin_gate` decides on this whether the seed export needs a second factor at all,
/// and `Fs::has_data` answers the same `false` for "no device PIN" and "I could not
/// look".
pub fn try_device_pin_is_set<S: Storage>(fs: &mut Fs<S>) -> Result<bool, cfbk_sdk::error::Error> {
    fs.try_exists(EF_DEVICE_PIN)
}

/// The device PIN's remaining retry budget (read-only, like [`pin_retries_left`]).
pub fn device_pin_retries_left<S: Storage>(fs: &mut Fs<S>) -> Option<u8> {
    retries_left_at(EF_DEVICE_PIN, fs)
}

/// Read the retry counter from a PIN record (`fid`'s byte 0) without decrementing it.
fn retries_left_at<S: Storage>(fid: u16, fs: &mut Fs<S>) -> Option<u8> {
    let mut pin_data = Secret::<[u8; PIN_FILE_LEN]>::zeroed();
    let out = match fs.read(fid, pin_data.expose_mut()) {
        Some(PIN_FILE_LEN) => Some(pin_data.expose()[0]),
        _ => None,
    };
    pin_data.wipe();
    out
}

/// Verify a PIN typed on the device's own pad for a display-initiated action (a
/// local Passkeys delete — there is no host and no CTAP session). It reuses
/// `spend_and_verify_pin_hash`'s persistent anti-bruteforce gate verbatim — the EF_PIN
/// retry counter is decremented before the compare and read back fail-closed, a
/// correct PIN resets it and migrates a legacy PIN-wrapped seed, a wrong attempt
/// at zero is a hard block — but deliberately omits the CTAP-session side effects
/// (`state.regenerate`, the RAM 3-strikes power-cycle lock, the journal) that are
/// meaningless off the host path and need a `Ctx` the display task does not hold.
/// The persistent 8-try counter is the real gate and is identical here, so this
/// opens no faster path to grind the PIN than USB already does. The caller
/// zeroizes `pin`.
pub fn spend_and_verify_local_pin<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    pin: &[u8],
) -> LocalPin {
    spend_and_verify_pin_at(EF_PIN, dev, fs, pin, true)
}

/// Verify the trusted-display **device PIN** ([`EF_DEVICE_PIN`]) — the same fail-closed
/// retry-counter gate as [`spend_and_verify_local_pin`], but against the device PIN's own record and
/// **without** the seed migration (the device PIN never wraps the seed; that is the FIDO
/// clientPIN's job). Used by the display lock / on-device delete / factory-reset gates.
pub fn spend_and_verify_device_pin<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    pin: &[u8],
) -> LocalPin {
    spend_and_verify_pin_at(EF_DEVICE_PIN, dev, fs, pin, false)
}

/// Shared core for the device-local PIN verifies. Reads `fid`'s `[retries, len, format,
/// verifier]` record, decrements the counter **before** the compare and reads it back
/// fail-closed, resets it on a match, and (only when `migrate_seed`) migrates a legacy
/// PIN-wrapped seed — the EF_PIN path keeps that; the device PIN does not. The caller
/// zeroizes `pin`.
fn spend_and_verify_pin_at<S: Storage>(
    fid: u16,
    dev: &Device,
    fs: &mut Fs<S>,
    pin: &[u8],
    migrate_seed: bool,
) -> LocalPin {
    let mut pin_data = [0u8; PIN_FILE_LEN];
    let Some(n) = fs.read(fid, &mut pin_data) else {
        return LocalPin::Blocked;
    };
    if n != PIN_FILE_LEN || pin_data[0] == 0 {
        return LocalPin::Blocked;
    }
    pin_data[0] -= 1;
    if fs.put(fid, &pin_data).is_err() {
        return LocalPin::Blocked;
    }
    // Trust the decremented counter only after reading it back — the same
    // fail-closed anti-glitch gate `spend_and_verify_pin_hash` applies (a torn program could
    // otherwise persist the old, higher count while RAM marched on).
    let mut readback = [0u8; PIN_FILE_LEN];
    match fs.read(fid, &mut readback) {
        Some(PIN_FILE_LEN) if readback[0] == pin_data[0] => {}
        _ => return LocalPin::Blocked,
    }
    let retries = pin_data[0];

    let mut pin_hash = Secret::new(sha256(pin));
    let cand = dev.pin_derive_verifier(&pin_hash.expose()[..16]);
    let mut matched = pinproto_ct_eq(cand.expose(), &pin_data[3..PIN_FILE_LEN]);
    let mut migrated = false;
    if !matched && dev.otp_key.is_some() {
        // Pre-OTP verifier fallback, identical to `spend_and_verify_pin_hash`.
        let cand_old = dev
            .without_otp()
            .pin_derive_verifier(&pin_hash.expose()[..16]);
        if pinproto_ct_eq(cand_old.expose(), &pin_data[3..PIN_FILE_LEN]) {
            pin_data[3..PIN_FILE_LEN].copy_from_slice(cand.expose());
            matched = true;
            migrated = true;
        }
    }
    if !matched {
        pin_hash.wipe();
        if retries == 0 {
            return LocalPin::Blocked;
        }
        return LocalPin::Wrong {
            retries_left: retries,
        };
    }

    // See `spend_and_verify_pin_hash`: the pre-OTP verifier the writes below
    // supersede is derivable from the public chip serial, the one-shot at-rest lap
    // has already run, and the re-arm goes BEFORE them and gates them — a reset in
    // the window then costs an idempotent lap, and a medium that refuses the re-arm
    // is turned away instead of superseding under a marker nothing will clear.
    let Ok(rearmed) = cfbk_fs::request_rescrub_if(fs, migrated) else {
        pin_hash.wipe();
        return LocalPin::Blocked;
    };
    // Correct PIN: for the FIDO clientPIN, migrate a legacy PIN-wrapped seed (only
    // openable now) before resetting the counter; the device PIN has no seed to migrate.
    // Fail closed if a required flash write fails.
    if migrate_seed {
        let seed_ok = migrate_keydev_pin(dev, fs, &pin_hash.expose()[..16]).is_ok();
        pin_hash.wipe();
        if !seed_ok {
            return LocalPin::Blocked;
        }
    } else {
        pin_hash.wipe();
    }
    pin_data[0] = MAX_PIN_RETRIES;
    if fs.put_over(fid, &pin_data, rearmed.as_ref()).is_err() {
        return LocalPin::Blocked;
    }
    LocalPin::Ok
}

/// Set or replace the device PIN from the trusted display (the on-device Set / Change
/// PIN flow). Writes the same `EF_PIN` verifier the host setPIN/changePIN path stores —
/// device-sealed, format 1, with a fresh retry budget — so the host afterwards sees a
/// clientPIN exactly as if it had been set over USB. It enforces both `minPINLength` and
/// the host-representable [`MAX_PIN_LENGTH`] ceiling (so a panel-set PIN stays usable over
/// USB). The flash-backed `pcmr` grant dies with the old PIN inside
/// `write_pin_verifier`. What is left to the caller is the RAM session token: `FidoState`
/// lives in the worker and outlives every dispatch, so a token minted under the old PIN
/// would keep `PERM_CM` authority (and `deleteCredential` takes no touch) for up to
/// `PUAT_MAX_USAGE_PERIOD_MS` after the owner believes they locked the host out. The
/// firmware caller MUST signal that — see `firmware::display::note_local_pin_changed`. It
/// does not journal the change either (no [`Ctx`]). The CALLER verifies the
/// *current* PIN first when one is set (so a change still proves knowledge of the old
/// PIN) and zeroizes `pin`. A pending forced-PIN-change flag is cleared best-effort
/// since a satisfied new PIN meets the policy.
pub fn store_local_pin<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    pin: &[u8],
) -> Result<(), SetPinError> {
    let policy = crate::pinpolicy::Policy::read(fs).map_err(|_| SetPinError::Storage)?;
    let min = policy.min;
    // Counted in code points, like the host path — the pad types ASCII digits today,
    // but the floor is defined that way and the two must not drift apart.
    let cps = pin_code_points(pin).ok_or(SetPinError::TooShort { min })?;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a PIN past 255 code points wraps here and can answer TooShort where TooLong \
                  is meant; no caller's pad holds that many, and a checked form would move \
                  that answer"
    )]
    if (cps as u8) < min {
        return Err(SetPinError::TooShort { min });
    }
    if pin.len() > MAX_PIN_LENGTH {
        return Err(SetPinError::TooLong {
            max: u8::try_from(MAX_PIN_LENGTH).unwrap_or(u8::MAX),
        });
    }
    if policy.complexity && pin_is_trivial(pin) {
        return Err(SetPinError::TooWeak);
    }
    write_pin_verifier(EF_PIN, dev, fs, pin, cps).map_err(|_| SetPinError::Storage)?;
    // The new PIN meets the policy, so drop any pending forced-change marker. The PIN is
    // already stored, so a flash hiccup here is benign (a stale flag only re-prompts a
    // change on the host) — don't fail the set over it.
    let _ = clear_force_change(fs);
    Ok(())
}

/// Set or replace the trusted-display **device PIN** ([`EF_DEVICE_PIN`]) — the same
/// device-sealed, format-1 verifier with a fresh retry budget as the FIDO clientPIN, but
/// in its own record and **independent** of it (no `minPINLength` policy, no forced-change
/// flag — those are FIDO-side; the device PIN's floor is the fixed [`MIN_PIN_LENGTH`]).
/// The caller verifies the *current* device PIN first when one is set, and zeroizes `pin`.
pub fn store_device_pin<S: Storage>(
    dev: &Device,
    fs: &mut Fs<S>,
    pin: &[u8],
) -> Result<(), SetPinError> {
    let cps = pin_code_points(pin).ok_or(SetPinError::TooShort {
        min: MIN_PIN_LENGTH,
    })?;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a PIN past 255 code points wraps here and can answer TooShort where TooLong \
                  is meant; no caller's pad holds that many, and a checked form would move \
                  that answer"
    )]
    if (cps as u8) < MIN_PIN_LENGTH {
        return Err(SetPinError::TooShort {
            min: MIN_PIN_LENGTH,
        });
    }
    if pin.len() > MAX_PIN_LENGTH {
        return Err(SetPinError::TooLong {
            max: u8::try_from(MAX_PIN_LENGTH).unwrap_or(u8::MAX),
        });
    }
    write_pin_verifier(EF_DEVICE_PIN, dev, fs, pin, cps).map_err(|_| SetPinError::Storage)
}

fn encode<F>(out: &mut [u8], f: F) -> Result<usize, CtapError>
where
    F: FnOnce(
        &mut Encoder<Cursor<&mut [u8]>>,
    ) -> Result<(), minicbor::encode::Error<minicbor::encode::write::EndOfSlice>>,
{
    let mut enc = Encoder::new(Cursor::new(out));
    f(&mut enc).map_err(|_| CtapError::Other)?;
    Ok(enc.writer().position())
}

// --- the encrypted PIN inputs' lengths (a YubiKey 5.8.0's, measured 2026-09-30) ---

/// newPinEnc is ciphertext, so it is counted in AES blocks.
const AES_BLOCK: usize = 16;
/// The longest newPinEnc past the gate, whatever the protocol: protocol two's IV and
/// the padded PIN.
const NEW_PIN_ENC_MAX: usize = pinproto::IV_SIZE + PADDED_PIN_LEN;

/// setPIN's and changePIN's gate ahead of the MAC: a newPinEnc that is not a whole
/// number of blocks, from one to [`NEW_PIN_ENC_MAX`], is a policy violation, for both
/// protocols alike, as on a YubiKey 5.8.0.
fn new_pin_enc_gate(new_pin_enc: &[u8]) -> Result<(), CtapError> {
    let len = new_pin_enc.len();
    if len == 0 || !len.is_multiple_of(AES_BLOCK) || len > NEW_PIN_ENC_MAX {
        return Err(CtapError::PinPolicyViolation);
    }
    Ok(())
}

/// LEFT(SHA-256(PIN), 16), which pinHashEnc carries.
const PIN_HASH_LEN: usize = 16;
/// pinHashEnc's lengths past its gate, whatever the protocol: the hash bare, or behind
/// protocol two's IV. A YubiKey 5.8.0 refuses every other before the PIN is tried.
const PIN_HASH_ENC_LENGTHS: [usize; 2] = [PIN_HASH_LEN, pinproto::IV_SIZE + PIN_HASH_LEN];

/// The phase-4 trace reader (`formal/TraceSecurity.tla`).
#[cfg(any(test, kani, feature = "assurance-trace"))]
#[path = "clientpin_assurance.rs"]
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
#[path = "clientpin_tests.rs"]
mod tests;
