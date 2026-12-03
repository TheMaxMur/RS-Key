// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Piantor input, split framing, layout and device-local PIN capture.

#![cfg_attr(not(test), no_std)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

pub mod bridge;
pub mod capture;
pub mod layout;
pub mod link;
pub mod piantor;

pub const HALF_KEYS: usize = 18;
pub const KEYS: usize = HALF_KEYS * 2;
pub const HALF_MASK: u32 = (1 << HALF_KEYS) - 1;
pub const KEY_MASK: u64 = (1 << KEYS) - 1;
pub const PRIVATE: u64 = 1 << 63;
pub const SCAN_MS: u64 = 1;
pub const DEBOUNCE_MS: u64 = 5;

/// A state change is accepted only after an uninterrupted debounce interval.
pub struct Debounce {
    candidate: u32,
    stable: u32,
    since: [u64; HALF_KEYS],
}

impl Default for Debounce {
    fn default() -> Self {
        Self::new()
    }
}

impl Debounce {
    pub const fn new() -> Self {
        Self {
            candidate: 0,
            stable: 0,
            since: [0; HALF_KEYS],
        }
    }

    pub fn sample(&mut self, raw: u32, now: u64) -> u32 {
        let raw = raw & HALF_MASK;
        for (index, since) in self.since.iter_mut().enumerate() {
            let bit = 1 << index;
            if (raw ^ self.candidate) & bit != 0 {
                *since = now;
            }
            if now.saturating_sub(*since) >= DEBOUNCE_MS {
                self.stable = (self.stable & !bit) | (raw & bit);
            }
        }
        self.candidate = raw;
        self.stable
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

#[cfg(kani)]
#[path = "kani.rs"]
mod proofs;
