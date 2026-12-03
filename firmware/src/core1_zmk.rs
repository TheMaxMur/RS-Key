// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! ZMK owns Core1; RSA key generation uses the existing single-core algorithm.

use embassy_rp::{
    Peri,
    multicore::{Stack, spawn_core1},
    peripherals::CORE1,
};
use rsk_rsa::{IncrementalSieve, Rng, RsaKey, RsaKeygen, RsaStep};
use static_cell::StaticCell;
extern crate alloc;
use alloc::boxed::Box;

pub fn spawn(core1: Peri<'static, CORE1>) {
    static MONITOR: StaticCell<Stack<4096>> = StaticCell::new();
    let stack = MONITOR.init_with(Stack::new);
    let floor = stack.mem.as_ptr() as u32;
    let top = floor + 4096;
    crate::trustzone::prepare_secondary();
    spawn_core1(core1, stack, move || {
        // SAFETY: this core exclusively owns MONITOR, bounded before entering NS.
        unsafe { cortex_m::register::msplim::write(floor) };
        crate::trustzone::secondary(top)
    });
}

pub fn with_xip_idle<R>(_action: impl FnOnce() -> R) -> Option<R> {
    None
}
pub fn scrub() {
    embassy_rp::multicore::pause_core1();
    crate::trustzone::zmk::scrub();
}
#[cfg(feature = "core1-stats")]
pub fn stats() -> [u8; 32] {
    [0; 32]
}

struct SdkRng<'a>(&'a mut dyn rsk_sdk::Rng);
impl Rng for SdkRng<'_> {
    fn fill(&mut self, bytes: &mut [u8]) {
        self.0.fill(bytes);
    }
}

pub fn run_rsa_search(nbits: usize, rng: &mut dyn rsk_sdk::Rng) -> Option<Box<RsaKey>> {
    let mut keygen = RsaKeygen::new(nbits);
    let mut sieve = IncrementalSieve::new();
    let mut rng = SdkRng(rng);
    loop {
        match keygen.step(&mut sieve, &mut rng) {
            RsaStep::More => {}
            RsaStep::Done(key) => {
                sieve.scrub();
                return Some(key);
            }
            RsaStep::Failed => {
                sieve.scrub();
                return None;
            }
        }
    }
}
