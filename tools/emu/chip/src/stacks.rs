// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! SRAM bounds and the high-water marks of the stacks an ELF names.

#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

pub const SRAM_BASE: u32 = 0x2000_0000;
pub const SRAM_LEN: u32 = 520 * 1024;
pub const PAINT: u8 = 0xA5;

#[derive(Clone)]
pub struct Stack {
    pub low: u32,
    pub top: u32,
    pub initial_sp: u32,
    pub min_sp: u32,
}

pub struct Stacks {
    pub secure: [Stack; 2],
    pub nonsecure: Option<Stack>,
}

impl Stack {
    pub fn checked(
        low: u32,
        top: u32,
        sp: u32,
        symbol_low: u32,
        name: &str,
    ) -> Result<Self, String> {
        if !(SRAM_BASE..SRAM_BASE + SRAM_LEN).contains(&low)
            || low < symbol_low
            || top > SRAM_BASE + SRAM_LEN
            || !(low..=top).contains(&sp)
        {
            return Err(format!("{name} is outside its ELF stack: {sp:#x}"));
        }
        Ok(Self {
            low,
            top,
            initial_sp: sp,
            min_sp: sp,
        })
    }

    pub fn sample(&mut self, sp: u32) {
        self.min_sp = self.min_sp.min(sp);
    }
}

#[cfg(test)]
#[path = "stacks_tests.rs"]
mod tests;
