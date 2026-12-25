// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! The records the store keeps in its counter partition, written down once.
//!
//! A counter is rewritten on every operation that bumps it, so the store keeps
//! it in a partition of its own and its churn never reclaims a page that holds a
//! key or a credential. [`COUNTER_FIDS`] names the public counter records;
//! authenticated backends can also own private, generation-bound buckets.
//! A FID on the wrong side reads absent while its old value stays live in the
//! other ring, and the set has drifted twice while it was spelled out in more
//! than one place — so it is spelled here only, and each counter is a
//! [`CounterFid`], not a `u16`: the plaintext [`Fs::put`](crate::Fs::put) cannot
//! write one, and the typed [`Fs::put_counter`](crate::Fs::put_counter) is the
//! route in (this must NOT build):
//!
//! ```compile_fail,E0308
//! # fn f<S: cfbk_fs::Storage>(fs: &mut cfbk_fs::Fs<S>) {
//! let _ = fs.put(cfbk_fs::counter::EF_COUNTER, &[0; 4]);
//! # }
//! ```
//!
//! and its twin does:
//!
//! ```
//! # fn f<S: cfbk_fs::Storage>(fs: &mut cfbk_fs::Fs<S>) {
//! let _ = fs.put_counter(cfbk_fs::counter::EF_COUNTER, &[0; 4]);
//! # }
//! ```

/// A FID the store routes to its counter partition. The field is private, so
/// the constants below are the only values; [`COUNTER_FIDS`] lists every one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CounterFid(u16);

impl CounterFid {
    /// The underlying 16-bit FID — an explicit, greppable escape hatch.
    #[inline]
    pub const fn get(self) -> u16 {
        self.0
    }
}

/// FIDO's global signature counter: U2F's, and the seed of each credential's own.
pub const EF_COUNTER: CounterFid = CounterFid(0xC000);
/// FIDO's per-credential signature counters, rewritten on every getAssertion.
pub const EF_CRED_CTR: CounterFid = CounterFid(0xC001);
/// OpenPGP's digital-signature counter, DO 0x93.
pub const EF_SIG_COUNT: CounterFid = CounterFid(0x0093);
/// The vendor interface's test counter.
pub const COUNTER_FID: CounterFid = CounterFid(0xCC01);

/// Every counter record. One declared above and left out of this list is read
/// from and written to the main partition, a split nothing else would notice.
pub const COUNTER_FIDS: [CounterFid; 4] = [EF_COUNTER, EF_CRED_CTR, EF_SIG_COUNT, COUNTER_FID];

/// Main-file owners whose retry bytes may use the authenticated counter journal.
pub const PIV_RETRIES: u16 = 0xD1FE;
pub const OPENPGP_RETRIES: u16 = 0x10C4;
pub const FIDO_PIN: u16 = 0x1080;
pub const DEVICE_PIN: u16 = 0xCE20;
pub const OATH_PIN: u16 = 0x10A0;
/// Credential owners for the independently sealed HOTP moving factors.
pub const OATH_FIRST: u16 = 0xBA00;
pub const OATH_SLOTS: u16 = 255;

#[cfg(test)]
#[path = "counter_tests.rs"]
mod tests;
