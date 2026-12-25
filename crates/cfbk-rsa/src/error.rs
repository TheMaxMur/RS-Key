// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Why an RSA operation refused.
//!
//! This crate cannot name `cfbk_sdk::Sw`: the status word is the *applets'* wire
//! surface and `cfbk-sdk` sits two tiers above an algorithm crate. So each
//! variant below names the status word its callers must answer with, and
//! `cfbk-openpgp` (`keys::rsa_sw`) and `cfbk-piv` (`rsa_sw`) each reproduce that
//! table at their APDU boundary, pinned arm by arm by a test.
//!
//! The orphan rule is not what forces those two copies: `Sw` is `cfbk-sdk`'s own
//! type, so `impl From<RsaError> for Sw` compiles there, and the edge it needs
//! (`cfbk-sdk` → `cfbk-rsa`) points *downward*. What rules it out is who pays —
//! `cfbk-sdk` is the seam every applet depends on, so that impl would put the RSA
//! crate in FIDO's, OATH's and OTP's dependency closure. Handing `RsaError` a
//! raw `sw_code()` instead only moves the same four wire numbers down here, into
//! the crate whose `lib.rs` opens by saying it names none.

/// Why an RSA operation refused. The variants are exhaustive on purpose — a new
/// one must break both applets' mappings rather than fall into a `_` arm and
/// answer some other status word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaError {
    /// A width does not fit: an output buffer too small for the result, a field
    /// wider than its slot, a prime width the fixed-width CRT core cannot take, or a
    /// modulus too narrow for the block — or wider than this crate handles.
    /// Applets answer `Sw::WRONG_LENGTH`.
    BadWidth,
    /// The caller's block is not a valid input for this modulus — the wrong length,
    /// not below it, or padding that does not decode. Applets answer `Sw::WRONG_DATA`,
    /// but OpenPGP PSO:DECIPHER answers every refusal `Sw::MEMORY_FAILURE`, as a YubiKey.
    BadBlock,
    /// A stored key blob matches no known layout, or its primes do not form a
    /// key. Applets answer `Sw::MEMORY_FAILURE`.
    BadBlob,
    /// The operation itself failed: the Bellcore fault check, absent CRT
    /// parameters, or a keygen that cannot run. Applets answer `Sw::EXEC_ERROR`.
    Failed,
}
