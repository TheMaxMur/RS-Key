// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! `authenticatorGetAssertion`: resolve the credential from the allowList
//! (resident-id lookup or a non-resident box) or, if the allowList is absent, by
//! scanning resident credentials for the rp; sign authData ‖ clientDataHash
//! with the credential key. A verified `pinUvAuthParam` sets the `uv` flag
//! (`enforce_pin`); credProtect visibility is enforced in `Best::consider`.
//! When resident discovery finds more than one credential, the sorted EF_CRED
//! slots are saved so [`get_next_assertion`] can return the rest one at a time.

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

use cfbk_crypto::pinproto::PinProto;
use cfbk_crypto::sha256;
use cfbk_fs::Storage;

use crate::cbordec::{cbor, def_map, parse_credential_descriptors, skip_value};
use crate::clientpin::{UvOutcome, builtin_uv_enabled, builtin_uv_step};
use crate::consts::{
    CRED_PROT_UV_OPTIONAL_WITH_LIST, CRED_PROT_UV_REQUIRED, CURVE_P256, EF_CRED, EF_PIN, FLAG_ED,
    FLAG_UP, FLAG_UV, LARGE_BLOB_EXT, MAX_CREDENTIAL_LIST_LEN, MAX_RESIDENT_CREDENTIALS,
    STATEFUL_WALK_IDLE_MS,
};
use crate::credential::{
    CRED_BOX_MAX, CRED_REC_MAX, CRED_RESIDENT_LEN, Credential, RECORD_PREFIX, USER_ID_MAX,
    USER_NAME_MAX, cred_record_box, credential_load, derive_large_blob_key, resident_key_input,
    slot_map,
};
use crate::ec::{CredKey, MAX_SIG_LEN};
use crate::error::{CtapError, CtapResult};
use crate::hmacsecret::{self, HmacSecretReq, SALT_AUTH_MAX, SALT_ENC_MAX};
use crate::journal;
use crate::keyderiv::{KEY_HANDLE_LEN, fido_load_key, verify_key};
use crate::largeblobext::{self, GaInput};
#[cfg(feature = "preview-sign")]
use crate::previewsign;
use crate::seed::{bump_sign_counter, report_sign_counter, set_cred_sign_counter};
use crate::state::{AssertionState, MAX_ASSERTION_CREDS, PERM_GA};
use crate::{Ctx, Rng};

const MAX_ALLOW: usize = MAX_CREDENTIAL_LIST_LEN;
/// Sized by the create-side ceiling so no creatable box is ever skipped
/// (`Best::consider` drops longer candidates). It sits on the getAssertion
/// frame — the ML-DSA keypair already lives off-stack.
const MAX_CRED_ID: usize = CRED_BOX_MAX;
/// The stored user.id is capped at create, so echoing this many is lossless.
const MAX_USER_ID: usize = USER_ID_MAX;
/// Ceiling of getAssertion's authData extension map: credBlob, hmac-secret and
/// thirdPartyPayment together, plus previewSign's signature on a `preview-sign` build.
#[cfg(not(feature = "preview-sign"))]
const GA_EXT_MAX: usize = 320;
#[cfg(feature = "preview-sign")]
const GA_EXT_MAX: usize = 320 + previewsign::GA_EXT_MAX;

pub(crate) struct Request<'a> {
    rp_id: &'a str,
    client_data_hash: &'a [u8],
    allow: [&'a [u8]; MAX_ALLOW],
    allow_len: usize,
    /// Whether key 3 was sent at all. Distinct from `allow_len > 0`: a list that
    /// is present but yields no usable descriptor still scopes the request, so it
    /// must fail with NoCredentials rather than fall through to resident
    /// discovery and answer with some other credential.
    allow_present: bool,
    rk_option: bool,
    uv: bool,
    /// The `up` option (default true). `up:false` is the platform's silent
    /// pre-flight probe; honoring it (no touch, UP flag 0) is what keeps a
    /// WebAuthn login to a single touch. See the presence check in
    /// `get_assertion_inner` and the `strict-up` feature.
    pub(crate) up: bool,
    pin_uv_auth_param: Option<&'a [u8]>,
    /// `None` = the platform sent no pinUvAuthProtocol. A numeric `0` is a value
    /// it did send, and an unsupported one (§6.2.2 step 2).
    pin_uv_auth_protocol: Option<u64>,
    ext_uvm: bool,
    ext_cred_blob: bool,
    ext_third_party_payment: bool,
    ext_large_blob_key: Option<bool>,
    /// The CTAP 2.3 `largeBlob` extension input, on a `largeblob-ext` build.
    ext_large_blob: GaInput<'a>,
    /// The `previewSign` extension input, on a `preview-sign` build.
    #[cfg(feature = "preview-sign")]
    ext_preview_sign: previewsign::GaInput<'a>,
    hmac_secret: HmacSecretReq<'a>,
}

fn parse(data: &[u8]) -> Result<Request<'_>, CtapError> {
    let mut d = Decoder::new(data);
    let mut req = Request {
        rp_id: "",
        client_data_hash: &[],
        allow: [&[]; MAX_ALLOW],
        allow_len: 0,
        allow_present: false,
        rk_option: false,
        uv: false,
        up: true,
        pin_uv_auth_param: None,
        pin_uv_auth_protocol: None,
        ext_uvm: false,
        ext_cred_blob: false,
        ext_third_party_payment: false,
        ext_large_blob_key: None,
        ext_large_blob: GaInput::Absent,
        #[cfg(feature = "preview-sign")]
        ext_preview_sign: previewsign::GaInput::default(),
        hmac_secret: HmacSecretReq::default(),
    };
    let n = def_map(&mut d)?;
    let mut expected = 1u64;
    for _ in 0..n {
        let key = cbor(d.u32())? as u64;
        // Keys 1..=2 (rpId, clientDataHash) are mandatory and ordered first.
        if expected <= 2 && key != expected {
            return Err(CtapError::MissingParameter);
        }
        if key < expected {
            return Err(CtapError::InvalidCbor);
        }
        expected = key + 1;
        match key {
            1 => req.rp_id = cbor(d.str())?,
            2 => req.client_data_hash = cbor(d.bytes())?,
            3 => {
                req.allow_present = true;
                req.allow_len = parse_credential_descriptors(&mut d, &mut req.allow)?;
            }
            5 => parse_options(&mut d, &mut req)?,
            4 => parse_extensions(&mut d, &mut req)?,
            6 => req.pin_uv_auth_param = Some(cbor(d.bytes())?),
            7 => req.pin_uv_auth_protocol = Some(cbor(d.u32())? as u64),
            _ => skip_value(&mut d)?,
        }
    }
    // The ordered check above only fires when a LATER key arrives to be compared,
    // so a request that simply STOPS before a mandatory one walked out of the loop
    // unjudged — `{1: rpId}` with no key 2 at all. It reached the caller's guard and
    // was answered there by the empty value it left behind, which read as the right
    // answer only while that guard also said `MissingParameter`. It is the absence
    // that is missing, not the length, so it is named here.
    if expected <= 2 {
        return Err(CtapError::MissingParameter);
    }
    Ok(req)
}

/// Parse the getAssertion `extensions` map (request key 4) into `req`.
fn parse_extensions<'a>(d: &mut Decoder<'a>, req: &mut Request<'a>) -> Result<(), CtapError> {
    let m = def_map(d)?;
    for _ in 0..m {
        match cbor(d.str())? {
            "uvm" => req.ext_uvm = cbor(d.bool())?,
            "credBlob" => req.ext_cred_blob = cbor(d.bool())?,
            "thirdPartyPayment" => req.ext_third_party_payment = cbor(d.bool())?,
            // Only one of the two large-blob designs is a recognized extension in
            // a given build (§12.4); the other falls through to the skip arm like
            // any unknown one, so its downstream checks stay inert.
            "largeBlobKey" if !LARGE_BLOB_EXT => req.ext_large_blob_key = Some(cbor(d.bool())?),
            "largeBlob" if LARGE_BLOB_EXT => req.ext_large_blob = largeblobext::parse_ga(d)?,
            #[cfg(feature = "preview-sign")]
            previewsign::NAME => req.ext_preview_sign = previewsign::parse_ga(d)?,
            "hmac-secret" => req.hmac_secret = hmacsecret::parse(d)?,
            // A name this device ADVERTISES is type-checked wherever it appears,
            // including on the command it does not apply to; an unknown name is
            // ignored at any type. That is the reference's rule, measured on a
            // YubiKey 5.8.0 over both: `credProtect` takes a uint, `minPinLength` a
            // bool and `hmac-secret-mc` a map or a boolean on getAssertion too, and
            // each answers CBOR_UNEXPECTED_TYPE to anything else, while `zz-nope`
            // is ignored as an int, a string or an array. Read for the type and
            // dropped — none of the three decides anything here.
            "credProtect" => {
                let _: u32 = cbor(d.u32())?;
            }
            "minPinLength" | "pinComplexityPolicy" => {
                let _: bool = cbor(d.bool())?;
            }
            "hmac-secret-mc" => {
                let _ = hmacsecret::parse(d)?;
            }
            _ => skip_value(d)?,
        }
    }
    Ok(())
}

/// Parse the `options` map (request key 5: rk / uv / up) into `req`.
fn parse_options(d: &mut Decoder<'_>, req: &mut Request<'_>) -> Result<(), CtapError> {
    let m = def_map(d)?;
    for _ in 0..m {
        match cbor(d.str())? {
            "rk" => req.rk_option = cbor(d.bool())?,
            "uv" => req.uv = cbor(d.bool())?,
            "up" => req.up = cbor(d.bool())?,
            _ => skip_value(d)?,
        }
    }
    Ok(())
}

/// Max user name / displayName length echoed in an assertion — the create-side
/// truncation cap, so a stored name always fits verbatim.
const MAX_USER_NAME: usize = USER_NAME_MAX;

/// The newest matching credential found so far.
struct Best {
    id: [u8; MAX_CRED_ID],
    len: usize,
    created: u64,
    resident: bool,
    /// For a resident credential, its STORED 42-byte resident id — the stable
    /// credentialId returned to the platform. Kept verbatim rather than
    /// re-derived from the box so it survives an updateUserInformation reseal.
    resident_id: [u8; CRED_RESIDENT_LEN],
    /// The winning credential's EF_CRED slot, keying its per-credential signature
    /// counter. `None` for a non-resident (allowList box) credential, which keeps
    /// no on-device state and reports signCount 0.
    slot: Option<u16>,
    user: [u8; MAX_USER_ID],
    user_len: usize,
    // name / displayName, returned only on a multi-credential resident discovery.
    name: [u8; MAX_USER_NAME],
    name_len: usize,
    display: [u8; MAX_USER_NAME],
    display_len: usize,
    found: u32,
    any: bool,
}

impl Best {
    fn new() -> Self {
        Self {
            id: [0; MAX_CRED_ID],
            len: 0,
            created: 0,
            resident: false,
            resident_id: [0; CRED_RESIDENT_LEN],
            slot: None,
            user: [0; MAX_USER_ID],
            user_len: 0,
            name: [0; MAX_USER_NAME],
            name_len: 0,
            display: [0; MAX_USER_NAME],
            display_len: 0,
            found: 0,
            any: false,
        }
    }

    /// Load `cand` and, if it decrypts for this rp and is visible, fold it in
    /// (keeping the newest). Returns the credential's creation time when it
    /// counted. A credProtect-hidden credential is skipped (returns `None`) so it
    /// neither signs nor counts toward `numberOfCredentials`.
    #[allow(clippy::too_many_arguments)]
    fn consider(
        &mut self,
        seed: &[u8; 32],
        rp_id_hash: &[u8; 32],
        cand: &[u8],
        resident_id: Option<&[u8]>,
        slot: Option<u16>,
        uv: bool,
        has_allow: bool,
        scratch: &mut [u8],
    ) -> Option<u64> {
        if cand.len() > self.id.len() {
            return None;
        }
        let c = credential_load(seed, cand, rp_id_hash, scratch)?;
        // credProtect visibility (§7): a UV-required
        // credential is invisible without UV; a UV-optional-with-list credential
        // is invisible during resident discovery (no allowList) without UV.
        let hidden = (c.ext.cred_protect == CRED_PROT_UV_REQUIRED && !uv)
            || (c.ext.cred_protect == CRED_PROT_UV_OPTIONAL_WITH_LIST && !has_allow && !uv);
        if hidden || !crate::ec::supports_curve(c.curve) {
            return None;
        }
        self.found += 1;
        if !self.any || c.created >= self.created {
            self.any = true;
            self.created = c.created;
            // A resident candidate carries its stored 42-byte id + EF_CRED slot; a
            // non-resident (allowList box) carries neither.
            self.resident = resident_id.is_some();
            self.slot = slot;
            if let Some(rid) = resident_id {
                copy_prefix(&mut self.resident_id, rid);
            }
            self.len = cand.len();
            copy_prefix(&mut self.id, cand);
            self.user_len = copy_prefix(&mut self.user, c.user_id);
            self.name_len = copy_prefix(&mut self.name, c.user_name.as_bytes());
            self.display_len = copy_prefix(&mut self.display, c.user_display_name.as_bytes());
        }
        Some(c.created)
    }
}

/// Copy as much of `src` as `dst` holds; the count copied.
fn copy_prefix(dst: &mut [u8], src: &[u8]) -> usize {
    for (d, s) in dst.iter_mut().zip(src) {
        *d = *s;
    }
    src.len().min(dst.len())
}

/// `authenticatorGetAssertion`: write the response CBOR into `out`, returning its
/// length.
pub fn get_assertion<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    data: &[u8],
    out: &mut [u8],
) -> CtapResult {
    let mut req = parse(data)?;
    // Present but unusable — the twin of `make_credential`'s guard, and the same
    // measured rule: an ABSENT key 1 or 2 is `MissingParameter` from `parse`'s
    // ordered-key check above, so everything reaching here carries a value the
    // fixed sizes reject. A YubiKey 5.8.0 answers `0x03` to all four shapes.
    if req.rp_id.is_empty() || req.client_data_hash.len() != 32 {
        return Err(CtapError::InvalidLength);
    }
    // Same rule as `make_credential`: whitespace paints no ink on the trusted
    // display, so it cannot be allowed to reach a ceremony (audit run-36). No
    // credential can exist under such an id once registration refuses it either.
    if req.rp_id.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(CtapError::InvalidParameter);
    }
    // §6.2.2 step 4: "pinUvAuthParam and the 'uv' option are processed as mutually
    // exclusive with pinUvAuthParam taking precedence" — uv:true alongside a token
    // is not an error, the option is simply treated as false. Otherwise `uv` is an
    // error only when there is no built-in user verification method, or it is not
    // presently configured — on a screenless build, always.
    //
    // Judged above step 2's protocol, where the oracle puts it: a bare uv:true is
    // INVALID_OPTION there whatever `pinUvAuthProtocol` says. `rk` is NOT in that
    // class and stays below — measured, it loses to the protocol on that card.
    if req.pin_uv_auth_param.is_some() {
        req.uv = false;
    }
    if req.uv && !builtin_uv_enabled(ctx.fs, ctx.presence) {
        return Err(CtapError::InvalidOption);
    }
    // …and moot on an `up:false` probe: built-in UV is a modal PIN entry, so one
    // here turns a silent probe into a ceremony nobody asked for (#107). Dropped,
    // not refused — omitting `uv` already gets this answer, and the UV flag stays 0.
    if !req.up {
        req.uv = false;
    }
    // §6.2.2 step 2 ahead of every check below — where the oracle puts it: a
    // present-but-unsupported protocol outranks `options.rk`, an hmac-secret
    // missing its salts and the selection gesture. An absent one is
    // `enforce_pin`'s business.
    let proto = crate::clientpin::checked_proto(req.pin_uv_auth_protocol)?;
    if req.rk_option {
        return Err(CtapError::UnsupportedOption);
    }
    // largeBlobKey may only be requested as `true`.
    if req.ext_large_blob_key == Some(false) {
        return Err(CtapError::InvalidOption);
    }
    // §12.5's saltEnc / saltAuth are mandatory when the extension is present, and a
    // YubiKey 5.7.4 answers MISSING_PARAMETER for an absent one ahead of its own
    // up-rule. A zero-length one was sent, and is the length gate's business.
    if req.hmac_secret.present
        && (req.hmac_secret.salt_enc.is_none() || req.hmac_secret.salt_auth.is_none())
    {
        return Err(CtapError::MissingParameter);
    }
    // hmac-secret is never served on an `up:false` probe — the output is
    // per-credential secret material and the probe has no consent (audit run-32).
    // §12.5 names UNSUPPORTED_OPTION; a YubiKey 5.8.0 answers UP_REQUIRED.
    if req.hmac_secret.present && !req.up {
        return Err(CtapError::UpRequired);
    }
    // previewSign's credential-free refusals, ahead of the PIN/UV gate.
    #[cfg(feature = "preview-sign")]
    previewsign::check_ga(&req.ext_preview_sign, req.allow_len)?;

    let rp_id_hash = sha256(req.rp_id.as_bytes());
    let verified = enforce_pin(ctx, &req, &rp_id_hash, proto)?;
    // §6.2.2 step 8: a built-in UV ceremony IS the evidence of user interaction, so
    // the response asserts presence. Normalising `up` here carries that through the
    // UP flag and the getNextAssertion legs; the poll itself is skipped below.
    req.up |= verified.up_collected;

    let mut seed = ctx.load_keydev().ok_or(CtapError::Other)?;
    let result = get_assertion_inner(ctx, &req, &rp_id_hash, seed.expose(), verified, out);
    seed.wipe();
    if result.is_ok() {
        // A slot is earned by the gesture: the silent `up:false` pre-flight is ungated
        // and drivable on demand, so a run of those costs one entry rather than one
        // each ([`journal::append_run`]) and cannot flush the evidence window.
        if want_up(&req) {
            journal::append(ctx, journal::EV_GET_ASSERT, 0, &rp_id_hash[..8]);
        } else {
            journal::append_run(ctx, journal::EV_GET_ASSERT, 0, &rp_id_hash[..8]);
        }
    } else {
        // getNextAssertion performs no presence check of its own — it may only
        // continue a getAssertion whose presence gate SUCCEEDED (CTAP 2.1 §6.3).
        // The multi-credential queue is armed during resident discovery, before
        // that gate; if the ceremony then fails (declined / timed-out / cancelled
        // touch, or any later error) the queue must be torn down, or the next
        // getNextAssertion would emit a UP=1 assertion the user never approved.
        ctx.state.gna.reset();
    }
    result
}

/// Whether this getAssertion asserts user presence: honor `up:false` (the
/// platform's silent pre-flight) unless the `strict-up` build forces a touch on
/// every assertion. Shared by the alwaysUv gate and `get_assertion_inner`.
fn want_up(req: &Request) -> bool {
    cfg!(feature = "strict-up") || req.up
}

/// CTAP2.1 PIN/UV enforcement (§6.2.2 steps 5–6): verifies a `pinUvAuthParam`
/// against the token, or runs built-in UV, and reports what the response carries.
/// Unlike makeCredential, an absent param is allowed (the assertion just lacks UV).
fn enforce_pin<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    req: &Request,
    rp_id_hash: &[u8; 32],
    proto: Option<PinProto>,
) -> Result<UvOutcome, CtapError> {
    match req.pin_uv_auth_param {
        // Zero-length probe (selection gesture): touch, then report PIN state.
        // With no button configured this confirms instantly. CTAP 2.1 §6.2.2 step 1
        // (mirrors makeCredential): PIN set → PIN_INVALID, unset → PIN_NOT_SET — the
        // code a selection-managing platform reads to move on to PIN entry.
        Some(&[]) => {
            ctx.require_presence(crate::Confirm::titled("Use this key?"))?;
            Err(if ctx.fs.exists(EF_PIN) {
                CtapError::PinInvalid
            } else {
                CtapError::PinNotSet
            })
        }
        Some(param) => {
            let proto = proto.ok_or(CtapError::MissingParameter)?;
            if !ctx.state.verify_token(proto, req.client_data_hash, param)
                || !ctx.state.user_verified()
                || ctx.state.paut.permissions & PERM_GA == 0
                || (ctx.state.paut.has_rp_id && ctx.state.paut.rp_id_hash != *rp_id_hash)
            {
                return Err(CtapError::PinAuthInvalid);
            }
            ctx.state.mark_token_used(ctx.now_ms);
            // Bind an unscoped token to this rpId on first use (CTAP 2.1 §6.2.2),
            // as makeCredential does — else it stays reusable across RPs.
            if !ctx.state.paut.has_rp_id {
                ctx.state.paut.rp_id_hash = *rp_id_hash;
                ctx.state.paut.has_rp_id = true;
            }
            Ok(UvOutcome::token(ctx.state.paut.uv_method))
        }
        // alwaysUv forces UV only for an assertion that asserts presence; the
        // platform's silent up:false pre-flight (credential discovery, e.g.
        // ssh-sk) is exempt — CTAP 2.1 §6.2.2 step 5 guards this whole block on
        // the `up` option being present and true. Without the exemption the probe
        // fails and OpenSSH reports "device not found". Key this on the raw `up`,
        // NOT want_up: strict-up adds a button poll on the probe (below) but must
        // not turn the probe into a refusal — that re-broke ssh-sk whenever
        // always-uv and strict-up combined (issue #34 follow-up).
        None => {
            let always_uv = req.up && crate::config::always_uv_enabled(ctx.fs);
            // §6.2.2 steps 5.4 / 6.2: an explicit uv:true, or alwaysUv with a
            // configured pad, runs built-in UV instead of refusing the request.
            if req.uv || (always_uv && builtin_uv_enabled(ctx.fs, ctx.presence)) {
                return builtin_uv_step(ctx);
            }
            // §6.2.2 steps 5.1/5.5: clientPin is always an advertised option ID
            // here, so the code is PUAT_REQUIRED.
            if always_uv {
                return Err(CtapError::PuatRequired);
            }
            Ok(UvOutcome::NONE)
        }
    }
}

/// Populate `best` with the newest visible credential for this rp — from the
/// allowList (resident-id lookup or a non-resident box) or, if it is absent, by
/// scanning resident credentials. On a multi-credential resident discovery, arm
/// getNextAssertion (newest first) so it can return the rest one at a time.
#[allow(clippy::too_many_arguments)]
fn resolve_credential<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    req: &Request,
    rp_id_hash: &[u8; 32],
    seed: &[u8; 32],
    uv: bool,
    best: &mut Best,
) -> Result<(), CtapError> {
    if req.allow_present {
        resolve_from_allowlist(ctx, req, rp_id_hash, seed, uv, best)
    } else {
        resolve_by_discovery(ctx, req, rp_id_hash, seed, uv, best)
    }
}

/// allowList resolution: for each descriptor, look up a resident-id box (by its
/// 42-byte id across the live EF_CRED slots) or decrypt a non-resident box, and
/// fold the newest visible match into `best`.
fn resolve_from_allowlist<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    req: &Request,
    rp_id_hash: &[u8; 32],
    seed: &[u8; 32],
    uv: bool,
    best: &mut Best,
) -> Result<(), CtapError> {
    let mut scratch = [0u8; CRED_REC_MAX];
    let mut rec = [0u8; CRED_REC_MAX];
    let mut occupied = [false; MAX_RESIDENT_CREDENTIALS as usize];
    slot_map(ctx.fs, EF_CRED, &mut occupied);
    let Some(allow) = req.allow.get(..req.allow_len) else {
        return Err(CtapError::LimitExceeded);
    };
    for &id in allow {
        // A resident id is exactly 42 bytes, matched against the stored records;
        // fall back to the non-resident box path for anything else — and for a
        // 42-byte id not stored as a resident — so no cleartext marker is needed.
        let mut resident_hit = false;
        if id.len() == CRED_RESIDENT_LEN {
            for (i, &live) in (0..MAX_RESIDENT_CREDENTIALS).zip(&occupied) {
                if !live {
                    continue;
                }
                let Some(n) = ctx.fs.read(EF_CRED + i, &mut rec) else {
                    continue;
                };
                let n = n.min(rec.len());
                if n >= RECORD_PREFIX && rec[..32] == *rp_id_hash && rec[32..RECORD_PREFIX] == *id {
                    best.consider(
                        seed,
                        rp_id_hash,
                        cred_record_box(rec.get(..n).unwrap_or(&rec)),
                        Some(&rec[32..RECORD_PREFIX]),
                        Some(i),
                        uv,
                        true,
                        &mut scratch,
                    );
                    resident_hit = true;
                    break;
                }
            }
        }
        if !resident_hit {
            best.consider(seed, rp_id_hash, id, None, None, uv, true, &mut scratch);
        }
    }
    Ok(())
}

/// Resident discovery (no allowList): fold every stored credential for this rp
/// into `best`, and — when more than one matches — arm getNextAssertion with the
/// sorted EF_CRED slots so the rest can be walked one at a time.
fn resolve_by_discovery<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    req: &Request,
    rp_id_hash: &[u8; 32],
    seed: &[u8; 32],
    uv: bool,
    best: &mut Best,
) -> Result<(), CtapError> {
    let mut scratch = [0u8; CRED_REC_MAX];
    let mut rec = [0u8; CRED_REC_MAX];
    let mut occupied = [false; MAX_RESIDENT_CREDENTIALS as usize];
    slot_map(ctx.fs, EF_CRED, &mut occupied);
    // Collect the matching EF_CRED slots so getNextAssertion can walk them.
    let mut cands: [(u16, u64); MAX_ASSERTION_CREDS] = [(0, 0); MAX_ASSERTION_CREDS];
    let mut ncand = 0usize;
    for (i, &live) in (0..MAX_RESIDENT_CREDENTIALS).zip(&occupied) {
        if !live {
            continue;
        }
        let Some(n) = ctx.fs.read(EF_CRED + i, &mut rec) else {
            continue;
        };
        let n = n.min(rec.len());
        if n >= RECORD_PREFIX
            && rec[..32] == *rp_id_hash
            && let Some(created) = best.consider(
                seed,
                rp_id_hash,
                cred_record_box(rec.get(..n).unwrap_or(&rec)),
                Some(&rec[32..RECORD_PREFIX]),
                Some(i),
                uv,
                false,
                &mut scratch,
            )
        {
            if let Some(cand) = cands.get_mut(ncand) {
                *cand = (i, created);
                ncand += 1;
            } else if let Some(oldest) = cands.iter_mut().min_by_key(|c| (c.1, c.0))
                && created >= oldest.1
            {
                // Ascending slots make the new candidate win equal creation times.
                *oldest = (i, created);
            }
        }
    }
    // Arm getNextAssertion when more than one credential matched (newest first).
    if ncand > 1 {
        arm_get_next_assertion(
            &mut ctx.state.gna,
            cands.get_mut(..ncand).ok_or(CtapError::Other)?,
            req,
            rp_id_hash,
            uv,
            ctx.now_ms,
            ctx.state.channel,
        )?;
    }
    Ok(())
}

/// Arm getNextAssertion for a multi-credential resident discovery: sort the
/// matching EF_CRED slots newest-first and stash them (with the request's uv/up
/// and extension inputs) so [`get_next_assertion`] can return the rest one at a
/// time. `cands` is the `(slot, created)` list; only its length matters after.
fn arm_get_next_assertion(
    gna: &mut AssertionState,
    cands: &mut [(u16, u64)],
    req: &Request,
    rp_id_hash: &[u8; 32],
    uv: bool,
    now_ms: u64,
    channel: u32,
) -> Result<(), CtapError> {
    cands.sort_unstable_by_key(|c| core::cmp::Reverse((c.1, c.0)));
    gna.active = true;
    gna.channel = channel;
    gna.rp_id_hash = *rp_id_hash;
    gna.client_data_hash.copy_from_slice(req.client_data_hash);
    gna.uv = uv;
    // Carry the request's RAW `up` (not want_up) so every getNextAssertion leg emits
    // the same inert UP=0 as the Begin leg for an up:false pre-flight under strict-up.
    gna.up = req.up;
    gna.total = u8::try_from(cands.len()).map_err(|_| CtapError::Other)?;
    gna.counter = 1;
    gna.started_ms = now_ms;
    for (k, &(slot, _)) in cands.iter().enumerate() {
        *gna.slots.get_mut(k).ok_or(CtapError::Other)? = slot;
    }
    // Carry the request's extension inputs so getNextAssertion re-evaluates them
    // (hmac-secret included) per credential.
    gna.hmac_present = req.hmac_secret.present;
    if req.hmac_secret.present {
        gna.hmac_proto = req.hmac_secret.proto;
        gna.hmac_peer_x = req.hmac_secret.peer_x;
        gna.hmac_peer_y = req.hmac_secret.peer_y;
        let salt_enc = req.hmac_secret.salt_enc.unwrap_or_default();
        let se = copy_prefix(&mut gna.hmac_salt_enc, salt_enc);
        gna.hmac_salt_enc_len = u8::try_from(se).map_err(|_| CtapError::Other)?;
        let salt_auth = req.hmac_secret.salt_auth.unwrap_or_default();
        let sa = copy_prefix(&mut gna.hmac_salt_auth, salt_auth);
        gna.hmac_salt_auth_len = u8::try_from(sa).map_err(|_| CtapError::Other)?;
    }
    gna.ext_cred_blob = req.ext_cred_blob;
    gna.ext_third_party_payment = req.ext_third_party_payment;
    Ok(())
}

fn get_assertion_inner<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    req: &Request,
    rp_id_hash: &[u8; 32],
    seed: &[u8; 32],
    verified: UvOutcome,
    out: &mut [u8],
) -> CtapResult {
    let uv = verified.uv;
    // Presence POLL decision: honor `up:false` (the silent pre-flight) unless
    // `strict-up` forces a touch. The emitted UP flag follows raw `up` (below), NOT
    // this — so a polled up:false probe stays inert (UP=0), preserving alwaysUv.
    // §6.2.2 step 8 skips the poll once built-in UV has run — but only where the
    // skipped screen carried nothing: on a backend that paints the ceremony, the card
    // below is the only thing that names the rp, and the PIN pad cannot ([`needs_confirm`]).
    let want_up = want_up(req) && verified.needs_confirm(ctx.presence.shows_confirm());
    let mut best = Best::new();
    resolve_credential(ctx, req, rp_id_hash, seed, uv, &mut best)?;

    if !best.any {
        // Poll presence BEFORE disclosing no-match so the device isn't a silent
        // credential-existence oracle (matches YubiKey; §6.2.2 discloses first, but
        // requiring the gesture is spec-permitted). up:false pre-flight stays silent.
        // A no-match ceremony asserting `up` spends the token like the success path,
        // keyed on the raw `up` ([`crate::up`]): no acfg token survives it untouched.
        let ask = want_up.then(|| crate::Confirm::new("Sign in?", req.rp_id.as_bytes(), &[]));
        let _up = ctx.user_presence_test(req, ask)?;
        return Err(CtapError::NoCredentials);
    }

    // Re-load the selected credential for its stored extension data + curve.
    let cred_box = best.id.get(..best.len).ok_or(CtapError::Other)?;
    let mut sel_scratch = [0u8; CRED_REC_MAX];
    let sel = credential_load(seed, cred_box, rp_id_hash, &mut sel_scratch);
    let sel_large_blob = sel.as_ref().map(|c| c.ext.large_blob_key).unwrap_or(false);
    let curve = sel.as_ref().map_or(CURVE_P256 as i64, |c| c.curve);

    // The signing / hmac-secret / largeBlobKey key-derivation input: a v2 resident
    // credential keys off its STABLE resident id (so an updateUserInformation
    // reseal doesn't rotate the keys), everything else off the box — the same
    // choice makeCredential made when it issued the RP's pubkey.
    let key_input = resident_key_input(cred_box, best.resident.then_some(&best.resident_id[..]));

    // hmac-secret output (needs the clientPIN ephemeral key + the RNG for the IV).
    let mut hs = [0u8; SALT_ENC_MAX];
    let hs_len = if req.hmac_secret.present {
        let ephemeral = *ctx.state.ephemeral_scalar();
        hmacsecret::eval(
            &req.hmac_secret,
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

    // previewSign's signature, made here like the hmac-secret output: ahead of the
    // touch, released only with the assertion. `req.up` and `uv` are what its
    // authData will say.
    #[cfg(feature = "preview-sign")]
    let preview = previewsign::sign(
        &req.ext_preview_sign,
        seed,
        key_input,
        rp_id_hash,
        req.up,
        uv,
    )?;

    // largeBlobKey response field (0x07) — only when the request and the stored
    // credential both opted in.
    let large_blob_key = if req.ext_large_blob_key == Some(true) && sel_large_blob {
        Some(derive_large_blob_key(seed, key_input))
    } else {
        None
    };

    // A U2F/CTAP1 key handle (loaded via the credential_load fallback) signs with
    // its path-as-is scalar (keyderiv::verify_key); fido_load_key rewrites the
    // first path entry for CTAP2 creds.
    let key = if sel.as_ref().is_some_and(|c| c.u2f) {
        let kh = <&[u8; KEY_HANDLE_LEN]>::try_from(cred_box).map_err(|_| CtapError::Other)?;
        let mut scalar = verify_key(seed, rp_id_hash, kh).ok_or(CtapError::Other)?;
        let key = CredKey::from_raw(CURVE_P256 as i64, scalar.expose()).ok_or(CtapError::Other)?;
        scalar.wipe();
        key
    } else {
        let mut raw = fido_load_key(seed, key_input).ok_or(CtapError::Other)?;
        let key = CredKey::from_raw(curve, raw.expose()).ok_or(CtapError::Other)?;
        raw.wipe();
        key
    };

    // §6.2 user presence. `up` defaults to true; the platform sets up:false for
    // its silent pre-flight (credential discovery), which a spec-compliant key
    // answers with NO touch and the UP flag clear — that is what keeps a WebAuthn
    // login to one touch. The `strict-up` build opts out: it polls the button on
    // every assertion, so an allowList login asks for two touches (one for the
    // pre-flight probe, one for the real assertion). No button configured → the
    // poll confirms instantly. A CTAPHID_CANCEL during the wait surfaces as
    // KEEPALIVE_CANCEL. The test spends the pinUvAuthToken ([`crate::up`]).
    //
    // The trusted screen (display build) names the relying party AND the account of
    // the credential being used — the anti-phishing payload: a tap can't approve a
    // hidden rp, and the user sees which stored credential signs in. Empty for a
    // credential with no stored user name (older / U2F).
    let account = sel.as_ref().map(|c| c.user_name.as_bytes()).unwrap_or(&[]);
    // A previewSign signature is over bytes the host chose, and this touch releases
    // it: the screen asks to sign data. Titles stay literals for cfbk-ui's census.
    #[cfg(feature = "preview-sign")]
    let ask = want_up.then(|| {
        if preview.is_some() {
            crate::Confirm::new("Sign data?", req.rp_id.as_bytes(), account)
        } else {
            crate::Confirm::new("Sign in?", req.rp_id.as_bytes(), account)
        }
    });
    #[cfg(not(feature = "preview-sign"))]
    let ask = want_up.then(|| crate::Confirm::new("Sign in?", req.rp_id.as_bytes(), account));
    let interaction = ask.is_some() || verified.up_collected;
    let up = ctx.user_presence_test(req, ask)?;
    if ctx.state.gna.active {
        ctx.state.gna.ext_uvm = req.ext_uvm;
        ctx.state.gna.uv_method = verified.method;
        ctx.state.gna.uvm_up = interaction;
    }

    // authData extension output (credBlob / hmac-secret / thirdPartyPayment).
    let mut ext = [0u8; GA_EXT_MAX];
    let ext_len = encode_ga_extensions(
        req.ext_uvm.then_some((verified.method, interaction)),
        req.ext_cred_blob,
        req.ext_third_party_payment,
        sel.as_ref(),
        hs.get(..hs_len).ok_or(CtapError::Other)?,
        #[cfg(feature = "preview-sign")]
        preview.as_ref(),
        &mut ext,
    )?;
    let ed = if ext_len > 0 { FLAG_ED } else { 0 };

    // CTAP 2.3 §12.4 largeBlob, run here so the gesture the assertion asked for is
    // already spent before any flash is touched. The rules themselves live with the
    // extension.
    let large_blob = largeblobext::process_ga(
        ctx,
        seed,
        req.ext_large_blob,
        &best.resident_id,
        best.slot,
        req.allow_len > 0,
        req.up,
    );

    // authData = rpIdHash | flags([UP][,UV][,ED]) | counter [| ext] — no attestedCredentialData.
    // Per-credential signature counter: a resident credential reports (and then
    // advances) its own EF_CRED_CTR entry, so an RP can't correlate this key's
    // usage with any OTHER credential. A credential from before EF_CRED_CTR existed
    // has no entry yet and seeds from the frozen global counter (never decreasing).
    // A non-resident credential keeps no on-device state and reports 0.
    let ctr = match best.slot {
        Some(slot) => report_sign_counter(ctx.fs, slot).map_err(|_| CtapError::Other)?,
        // A U2F registration counts on the counter U2F AUTHENTICATE advances, read and
        // advanced here before anything is signed, as there: one sequence on both paths.
        None if sel.as_ref().is_some_and(|c| c.u2f) => {
            bump_sign_counter(ctx.fs).map_err(|_| CtapError::Other)?
        }
        None => 0,
    };
    let mut ad = [0u8; 37 + GA_EXT_MAX + 32];
    ad[..32].copy_from_slice(rp_id_hash);
    // UP follows the request's raw `up`, NOT want_up: strict-up still polls the button
    // (above) but an up:false pre-flight must stay inert (UP=0), else the alwaysUv
    // exemption yields a signable assertion (CTAP 2.1 §6.2.2; ssh-sk unaffected).
    ad[32] = up.bits() | ed | if uv { FLAG_UV } else { 0 };
    ad[33..37].copy_from_slice(&ctr.to_be_bytes());
    let (Some(ad_ext), Some(ext_out)) = (ad.get_mut(37..37 + ext_len), ext.get(..ext_len)) else {
        return Err(CtapError::Other);
    };
    ad_ext.copy_from_slice(ext_out);
    let ad_len = 37 + ext_len;
    let ad_cdh = ad.get_mut(ad_len..ad_len + 32).ok_or(CtapError::Other)?;
    ad_cdh.copy_from_slice(req.client_data_hash);
    let mut sig = [0u8; MAX_SIG_LEN];
    let signed = ad.get(..ad_len + 32).ok_or(CtapError::Other)?;
    let signature = sign_assertion(&key, signed, ctx.rng, &mut sig)?;

    // Response: { 1: {id,type}, 2: authData, 3: sig [, 4: user] [, 5: count]
    // [, 7: largeBlobKey] [, 8: unsignedExtensionOutputs] }. Fields 7 and 8 are
    // the two mutually exclusive large-blob designs, so at most one appears.
    // A resident credential's id is its STORED 42-byte resident id (stable across
    // updateUserInformation); a non-resident's is the box itself.
    let cred_id: &[u8] = if best.resident {
        &best.resident_id
    } else {
        cred_box
    };
    // numberOfCredentials and the full user identity are a resident-discovery
    // feature: with an allowList present, CTAP2.1 returns exactly one assertion
    // and no count. `multi` also gates name/displayName.
    let multi = best.found > 1 && req.allow_len == 0;
    let mut fields = 3u64;
    if best.resident {
        fields += 1; // user
    }
    if multi {
        fields += 1; // numberOfCredentials
    }
    if large_blob_key.is_some() {
        fields += 1; // largeBlobKey
    }
    fields += u64::from(large_blob.emits()); // unsignedExtensionOutputs

    let auth_data = ad.get(..ad_len).ok_or(CtapError::Other)?;
    let mut enc = Encoder::new(Cursor::new(&mut *out));
    enc.map(fields)
        .and_then(|e| e.u8(1)?.map(2))
        .and_then(|e| e.str("id")?.bytes(cred_id))
        .and_then(|e| e.str("type")?.str("public-key"))
        .and_then(|e| e.u8(2)?.bytes(auth_data))
        .and_then(|e| e.u8(3)?.bytes(signature))
        .map_err(|_| CtapError::Other)?;
    if best.resident {
        // name / displayName are user-identifiable info: returned only on a
        // multi-credential discovery AND only when the user is verified (§6.2.2
        // privacy rule / conformance Discoverable P-2). Without uv → id only.
        let with_name = multi && uv && best.name_len > 0;
        let with_display = multi && uv && best.display_len > 0;
        let entries = 1 + u64::from(with_name) + u64::from(with_display);
        let user = best.user.get(..best.user_len).ok_or(CtapError::Other)?;
        enc.u8(4)
            .and_then(|e| e.map(entries))
            .and_then(|e| e.str("id")?.bytes(user))
            .map_err(|_| CtapError::Other)?;
        if with_name {
            let name = best.name.get(..best.name_len).ok_or(CtapError::Other)?;
            let s = core::str::from_utf8(name).unwrap_or("");
            enc.str("name")
                .and_then(|e| e.str(s))
                .map_err(|_| CtapError::Other)?;
        }
        if with_display {
            let display = best
                .display
                .get(..best.display_len)
                .ok_or(CtapError::Other)?;
            let s = core::str::from_utf8(display).unwrap_or("");
            enc.str("displayName")
                .and_then(|e| e.str(s))
                .map_err(|_| CtapError::Other)?;
        }
    }
    if multi {
        // Clamp to what the getNextAssertion queue can actually serve
        // (MAX_ASSERTION_CREDS): over-reporting strands the excess credentials
        // behind a premature NOT_ALLOWED.
        let served = u32::try_from(MAX_ASSERTION_CREDS).unwrap_or(u32::MAX);
        enc.u8(5)
            .and_then(|e| e.u32(best.found.min(served)))
            .map_err(|_| CtapError::Other)?;
    }
    if let Some(lbk) = large_blob_key {
        enc.u8(7)
            .and_then(|e| e.bytes(&lbk))
            .map_err(|_| CtapError::Other)?;
    }
    largeblobext::write_ga_output(&mut enc, &large_blob, &ctx.state.lba.temp)
        .map_err(|_| CtapError::Other)?;
    let resp_len = enc.writer().position();

    // Advance the per-credential counter AFTER building the response (so a torn
    // write leaves the old value and never double-reports) — resident only.
    if let Some(slot) = best.slot {
        set_cred_sign_counter(ctx.fs, slot, ctr.wrapping_add(1)).map_err(|_| CtapError::Other)?;
    }
    Ok(resp_len)
}

/// Build the getAssertion authData extension map (credBlob bytes / hmac-secret /
/// thirdPartyPayment) into `out`; returns its length (0 if none apply). `hmac` is
/// the already-evaluated hmac-secret output (empty when not requested). Echoes the
/// selected credential's stored extension data.
fn encode_ga_extensions(
    uvm: Option<(crate::uvm::Method, bool)>,
    get_cred_blob: bool,
    third_party_payment: bool,
    sel: Option<&Credential>,
    hmac: &[u8],
    #[cfg(feature = "preview-sign")] preview: Option<&previewsign::DerSig>,
    out: &mut [u8],
) -> Result<usize, CtapError> {
    let l = u64::from(uvm.is_some())
        + u64::from(get_cred_blob)
        + u64::from(!hmac.is_empty())
        + u64::from(third_party_payment);
    #[cfg(feature = "preview-sign")]
    let l = l + u64::from(preview.is_some());
    if l == 0 {
        return Ok(0);
    }
    let mut enc = Encoder::new(Cursor::new(out));
    enc.map(l).map_err(|_| CtapError::Other)?;
    if let Some((method, up)) = uvm {
        crate::uvm::write(&mut enc, method, up).map_err(|_| CtapError::Other)?;
    }
    if get_cred_blob {
        // Echo the stored credBlob (empty byte string if the credential has none).
        let blob = sel.map(|c| c.ext.cred_blob).unwrap_or(&[]);
        enc.str("credBlob")
            .and_then(|e| e.bytes(blob))
            .map_err(|_| CtapError::Other)?;
    }
    if !hmac.is_empty() {
        enc.str("hmac-secret")
            .and_then(|e| e.bytes(hmac))
            .map_err(|_| CtapError::Other)?;
    }
    // Canonical: "previewSign" sorts after "hmac-secret", its length's other key.
    #[cfg(feature = "preview-sign")]
    if let Some(sig) = preview {
        previewsign::write_ga_ext(&mut enc, sig)?;
    }
    if third_party_payment {
        let tpp = sel.map(|c| c.ext.third_party_payment).unwrap_or(false);
        enc.str("thirdPartyPayment")
            .and_then(|e| e.bool(tpp))
            .map_err(|_| CtapError::Other)?;
    }
    Ok(enc.writer().position())
}

/// `authenticatorGetNextAssertion`: return the next credential from a
/// multi-credential `getAssertion`, walking the saved EF_CRED slots.
/// `NotAllowed` if there is no carry-over, it is exhausted, or the 30 s window
/// elapsed.
pub fn get_next_assertion<S: Storage, R: Rng>(ctx: &mut Ctx<S, R>, out: &mut [u8]) -> CtapResult {
    // The walk belongs to the channel that opened it (`AssertionState::channel`):
    // its legs are signed over that request's clientDataHash and ride its
    // presence/UV decision, so a second process must not be able to continue it.
    if !ctx.state.gna.active
        || ctx.state.gna.channel != ctx.state.channel
        || ctx.state.gna.counter >= ctx.state.gna.total
    {
        return Err(CtapError::NotAllowed);
    }
    if ctx.now_ms.saturating_sub(ctx.state.gna.started_ms) > STATEFUL_WALK_IDLE_MS {
        ctx.state.gna.reset();
        return Err(CtapError::NotAllowed);
    }
    let idx = ctx.state.gna.counter as usize;
    let Some(&slot) = ctx.state.gna.slots.get(idx) else {
        return Err(CtapError::NotAllowed);
    };
    let rp_id_hash = ctx.state.gna.rp_id_hash;
    let client_data_hash = ctx.state.gna.client_data_hash;
    let uv = ctx.state.gna.uv;
    let up = ctx.state.gna.up;

    // Re-read the credential record; the resident id is its stored 42-byte prefix.
    let mut rec = [0u8; CRED_REC_MAX];
    let n = match ctx.fs.read(EF_CRED + slot, &mut rec) {
        Some(n) if n.min(rec.len()) >= RECORD_PREFIX => n.min(rec.len()),
        _ => {
            ctx.state.gna.reset();
            return Err(CtapError::NoCredentials);
        }
    };
    if rec[..32] != rp_id_hash {
        ctx.state.gna.reset();
        return Err(CtapError::NoCredentials);
    }
    let mut resident_id = [0u8; CRED_RESIDENT_LEN];
    resident_id.copy_from_slice(&rec[32..RECORD_PREFIX]);

    let mut seed = ctx.load_keydev().ok_or(CtapError::Other)?;
    let result = next_assertion_response(
        ctx,
        cred_record_box(rec.get(..n).unwrap_or(&rec)),
        &resident_id,
        slot,
        &rp_id_hash,
        &client_data_hash,
        uv,
        up,
        seed.expose(),
        out,
    );
    seed.wipe();
    let resp_len = result?;

    // §6.3 "Reset the timer": the 30-second budget is per leg, not for the whole
    // walk — a platform drawing an account picker must not run out of it halfway.
    ctx.state.gna.started_ms = ctx.now_ms;
    ctx.state.gna.counter += 1;
    if ctx.state.gna.counter >= ctx.state.gna.total {
        ctx.state.gna.reset();
    }
    Ok(resp_len)
}

#[allow(clippy::too_many_arguments)]
fn next_assertion_response<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    cred_box: &[u8],
    resident_id: &[u8],
    slot: u16,
    rp_id_hash: &[u8; 32],
    client_data_hash: &[u8; 32],
    uv: bool,
    up: bool,
    seed: &[u8; 32],
    out: &mut [u8],
) -> CtapResult {
    let mut scratch = [0u8; CRED_REC_MAX];
    let cred = credential_load(seed, cred_box, rp_id_hash, &mut scratch)
        .ok_or(CtapError::NoCredentials)?;
    let curve = cred.curve;
    // getNextAssertion only walks resident discovery, so a v2 credential keys off
    // its stable resident id here too (matching the first assertion's key).
    let key_input = resident_key_input(cred_box, Some(resident_id));

    // getNextAssertion only ever walks a multi-credential resident discovery;
    // name / displayName are user-identifiable and returned only when the user
    // is verified (§6.3 privacy rule), otherwise id only.
    let mut user = [0u8; MAX_USER_ID];
    let user_len = copy_prefix(&mut user, cred.user_id);
    let mut name = [0u8; MAX_USER_NAME];
    let name_len = copy_prefix(&mut name, cred.user_name.as_bytes());
    let mut display = [0u8; MAX_USER_NAME];
    let display_len = copy_prefix(&mut display, cred.user_display_name.as_bytes());

    // Re-evaluate hmac-secret for this credential from the carried request.
    let mut hs = [0u8; SALT_ENC_MAX];
    let hs_len = if ctx.state.gna.hmac_present {
        let g = &ctx.state.gna;
        let (se, sa) = (g.hmac_salt_enc_len as usize, g.hmac_salt_auth_len as usize);
        let (mut salt_enc, mut salt_auth) = ([0u8; SALT_ENC_MAX], [0u8; SALT_AUTH_MAX]);
        // A carried length past its buffer is one `eval` would refuse as a salt length.
        let (Some(enc), Some(auth), Some(carried_enc), Some(carried_auth)) = (
            salt_enc.get_mut(..se),
            salt_auth.get_mut(..sa),
            g.hmac_salt_enc.get(..se),
            g.hmac_salt_auth.get(..sa),
        ) else {
            return Err(CtapError::InvalidLength);
        };
        enc.copy_from_slice(carried_enc);
        auth.copy_from_slice(carried_auth);
        let req = HmacSecretReq {
            present: true,
            // The replay only exists because the first assertion got past `eval`,
            // which refuses an absent keyAgreement — so the stored coordinates are
            // the ones that worked, not the zero default.
            peer_present: true,
            proto: g.hmac_proto,
            peer_x: g.hmac_peer_x,
            peer_y: g.hmac_peer_y,
            salt_enc: Some(enc),
            salt_auth: Some(auth),
        };
        let ephemeral = *ctx.state.ephemeral_scalar();
        hmacsecret::eval(&req, &ephemeral, seed, key_input, uv, ctx.rng, &mut hs)?
    } else {
        0
    };

    // authData extension output (credBlob / hmac-secret / thirdPartyPayment).
    let mut ext = [0u8; 320];
    // previewSign never reaches here: it needs an allowList, and this walk has none.
    let ext_len = encode_ga_extensions(
        ctx.state
            .gna
            .ext_uvm
            .then_some((ctx.state.gna.uv_method, ctx.state.gna.uvm_up)),
        ctx.state.gna.ext_cred_blob,
        ctx.state.gna.ext_third_party_payment,
        Some(&cred),
        hs.get(..hs_len).ok_or(CtapError::Other)?,
        #[cfg(feature = "preview-sign")]
        None,
        &mut ext,
    )?;
    let ed = if ext_len > 0 { FLAG_ED } else { 0 };

    let mut raw = fido_load_key(seed, key_input).ok_or(CtapError::Other)?;
    let key = CredKey::from_raw(curve, raw.expose()).ok_or(CtapError::Other)?;
    raw.wipe();

    // getNextAssertion only ever walks resident discovery, so every credential
    // here has an EF_CRED slot and its own signature counter (a legacy credential
    // seeds from the frozen global). See [`get_assertion_inner`].
    let ctr = report_sign_counter(ctx.fs, slot).map_err(|_| CtapError::Other)?;
    let mut ad = [0u8; 37 + 320];
    ad[..32].copy_from_slice(rp_id_hash);
    let up_flag = if up { FLAG_UP } else { 0 };
    ad[32] = up_flag | ed | if uv { FLAG_UV } else { 0 };
    ad[33..37].copy_from_slice(&ctr.to_be_bytes());
    let (Some(ad_ext), Some(ext_out)) = (ad.get_mut(37..37 + ext_len), ext.get(..ext_len)) else {
        return Err(CtapError::Other);
    };
    ad_ext.copy_from_slice(ext_out);
    let ad_len = 37 + ext_len;
    let auth_data = ad.get(..ad_len).ok_or(CtapError::Other)?;
    let mut signed = [0u8; 37 + 320 + 32];
    let signed_ad = signed.get_mut(..ad_len).ok_or(CtapError::Other)?;
    signed_ad.copy_from_slice(auth_data);
    let signed_cdh = signed
        .get_mut(ad_len..ad_len + 32)
        .ok_or(CtapError::Other)?;
    signed_cdh.copy_from_slice(client_data_hash);
    let mut sig = [0u8; MAX_SIG_LEN];
    let signed = signed.get(..ad_len + 32).ok_or(CtapError::Other)?;
    let signature = sign_assertion(&key, signed, ctx.rng, &mut sig)?;

    // Response: { 1: {id,type}, 2: authData, 3: sig, 4: {id[,name,displayName]} } (no count).
    let with_name = uv && name_len > 0;
    let with_display = uv && display_len > 0;
    let entries = 1 + u64::from(with_name) + u64::from(with_display);
    let user_id = user.get(..user_len).ok_or(CtapError::Other)?;
    let mut enc = Encoder::new(Cursor::new(&mut *out));
    enc.map(4)
        .and_then(|e| e.u8(1)?.map(2))
        .and_then(|e| e.str("id")?.bytes(resident_id))
        .and_then(|e| e.str("type")?.str("public-key"))
        .and_then(|e| e.u8(2)?.bytes(auth_data))
        .and_then(|e| e.u8(3)?.bytes(signature))
        .and_then(|e| e.u8(4)?.map(entries))
        .and_then(|e| e.str("id")?.bytes(user_id))
        .map_err(|_| CtapError::Other)?;
    if with_name {
        let name = name.get(..name_len).ok_or(CtapError::Other)?;
        let s = core::str::from_utf8(name).unwrap_or("");
        enc.str("name")
            .and_then(|e| e.str(s))
            .map_err(|_| CtapError::Other)?;
    }
    if with_display {
        let display = display.get(..display_len).ok_or(CtapError::Other)?;
        let s = core::str::from_utf8(display).unwrap_or("");
        enc.str("displayName")
            .and_then(|e| e.str(s))
            .map_err(|_| CtapError::Other)?;
    }
    let resp_len = enc.writer().position();
    set_cred_sign_counter(ctx.fs, slot, ctr.wrapping_add(1)).map_err(|_| CtapError::Other)?;
    Ok(resp_len)
}

fn sign_assertion<'a>(
    key: &CredKey,
    signed: &[u8],
    rng: &mut impl Rng,
    out: &'a mut [u8; MAX_SIG_LEN],
) -> Result<&'a [u8], CtapError> {
    let len = key.sign(signed, rng, out);
    out.get(..len)
        .filter(|sig| !sig.is_empty())
        .ok_or(CtapError::Other)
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
#[path = "getassertion_tests.rs"]
mod tests;
