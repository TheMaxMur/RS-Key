// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! One emulated RP2350 board. picoem runs the two Cortex-M33 cores and the bus;
//! the chip models here are what the bootrom and the image lean on beyond it.

mod bootram;
pub mod chip;
pub mod desc;
pub mod elf;
pub mod enumerate;
pub mod flash;
pub mod hc;
mod ioqspi;
pub mod otp;
pub mod panel;
mod psm;
mod qspi;
mod sha256;
pub mod stacks;
pub mod touch;
pub mod trng;
pub mod uf2;
pub mod usb;
mod watchdog;
mod xip;

use std::sync::{Arc, Mutex};

use rp2350_emu::peripherals::apply_alias_rmw;

/// What the chip models noticed, stamped with the cycle: printed under `--trace`.
pub type Log = Arc<Mutex<Vec<(u64, String)>>>;

/// Plain read/write registers for the parts of a block nothing depends on.
#[derive(Default)]
struct Regs(Vec<u32>);

impl Regs {
    fn read(&self, offset: u32) -> u32 {
        self.0.get(offset as usize / 4).copied().unwrap_or(0)
    }

    fn write(&mut self, offset: u32, value: u32, alias: u32) {
        let at = offset as usize / 4;
        if at >= self.0.len() {
            self.0.resize(at + 1, 0);
        }
        apply_alias_rmw(&mut self.0[at], value, alias);
    }
}
