// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! The randomness seam the private-key paths need.
//!
//! Declared here rather than borrowed from `cfbk-sdk`: that crate sits two tiers
//! up and an algorithm crate reaching for it would invert the dependency. So the
//! tree carries two `Rng` traits — this one and the applet tier's
//! `cfbk_sdk::Rng` — and the callers bridge them (`cfbk_openpgp::keys::RsaRng`,
//! `cfbk_piv::RsaRng`, `firmware`'s `core1::SdkRng`). Measured alternative:
//! `cfbk-sdk` re-exporting this would put `cfbk-rsa` (and `num-bigint-dig`) into
//! the closure of all 14 of its dependents, 10 of which do no RSA.

/// Random-byte source. `firmware` backs this with the RP2350 TRNG; tests use a
/// deterministic counter.
pub trait Rng {
    fn fill(&mut self, buf: &mut [u8]);
}
