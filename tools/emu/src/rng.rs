// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! The emulator's randomness: the same [`HmacDrbg`] the firmware runs, seeded
//! from the host OS or from a fixed `--seed` so
//! a test run is reproducible.
//!
//! A `--seed` run makes every key the emulator mints predictable. That is the
//! point for tests, and the reason the banner says so out loud.

use std::io;

use cfbk_crypto::HmacDrbg;

#[cfg(windows)]
pub fn os_entropy(bytes: &mut [u8]) -> io::Result<()> {
    getrandom::fill(bytes).map_err(|error| io::Error::other(error.to_string()))
}

#[cfg(not(windows))]
pub fn os_entropy(bytes: &mut [u8]) -> io::Result<()> {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")?.read_exact(bytes)
}

pub struct EmuRng {
    drbg: HmacDrbg,
}

impl EmuRng {
    /// Seed from 48 bytes of OS entropy — 32 B of security strength plus a 16 B
    /// nonce, the split SP 800-90A 10.1.2.3 asks for and the firmware uses.
    pub fn from_os() -> io::Result<Self> {
        let mut seed = [0u8; 48];
        os_entropy(&mut seed)?;
        Ok(Self {
            drbg: HmacDrbg::new(&seed),
        })
    }

    /// Seed from a caller-supplied value: same input, same keys, every run.
    pub fn from_seed(seed: &[u8]) -> Self {
        Self {
            drbg: HmacDrbg::new(seed),
        }
    }

    fn draw(&mut self, buf: &mut [u8]) {
        self.drbg.fill(buf);
    }
}

// One impl for every applet, exactly as `firmware`'s `FidoRng` does — the
// randomness seam is `cfbk-sdk`'s, declared once for the whole applet tier.
impl cfbk_sdk::Rng for EmuRng {
    fn fill(&mut self, buf: &mut [u8]) {
        self.draw(buf);
    }
}
