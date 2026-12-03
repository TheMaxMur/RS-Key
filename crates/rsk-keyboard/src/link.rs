// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Fixed-size right-half snapshots. The CRC detects line errors, not an attacker.

use crate::HALF_MASK;

pub const FRAME_SIZE: usize = 8;
pub const SEND_MS: u64 = 5;
pub const TIMEOUT_MS: u64 = 50;
const SYNC: u8 = 0xa5;
const VERSION: u8 = 1;

fn crc(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |mut value, byte| {
        value ^= byte;
        for _ in 0..8 {
            value = if value & 0x80 != 0 {
                (value << 1) ^ 0x07
            } else {
                value << 1
            };
        }
        value
    })
}

pub fn frame(sequence: u16, keys: u32) -> [u8; FRAME_SIZE] {
    let [lo, hi] = sequence.to_le_bytes();
    let [a, b, c, _] = (keys & HALF_MASK).to_le_bytes();
    let body = [SYNC, VERSION, lo, hi, a, b, c];
    let [s, v, lo, hi, a, b, c] = body;
    [s, v, lo, hi, a, b, c, crc(&body)]
}

pub struct Receiver {
    bytes: [u8; FRAME_SIZE],
    used: usize,
    sequence: Option<u16>,
    last: u64,
    keys: u32,
    armed: bool,
}

impl Default for Receiver {
    fn default() -> Self {
        Self::new()
    }
}

impl Receiver {
    pub const fn new() -> Self {
        Self {
            bytes: [0; FRAME_SIZE],
            used: 0,
            sequence: None,
            last: 0,
            keys: 0,
            armed: false,
        }
    }

    pub fn push(&mut self, byte: u8, now: u64) {
        if self.used == 0 && byte != SYNC {
            return;
        }
        let Some(slot) = self.bytes.get_mut(self.used) else {
            self.used = 0;
            return;
        };
        *slot = byte;
        self.used += 1;
        if self.used != FRAME_SIZE {
            return;
        }
        let [sync, version, lo, hi, a, b, c, check] = self.bytes;
        if sync != SYNC
            || version != VERSION
            || c & !0x03 != 0
            || crc(&[sync, version, lo, hi, a, b, c]) != check
        {
            self.bytes.copy_within(1.., 0);
            self.used -= 1;
            return;
        }
        self.used = 0;
        if now.saturating_sub(self.last) >= TIMEOUT_MS {
            self.disconnect();
        }
        let sequence = u16::from_le_bytes([lo, hi]);
        if self.sequence.is_some_and(|previous| {
            let distance = sequence.wrapping_sub(previous);
            distance == 0 || distance >= 0x8000
        }) {
            return;
        }
        self.sequence = Some(sequence);
        self.last = now;
        let keys = u32::from_le_bytes([a, b, c, 0]);
        if keys == 0 {
            self.armed = true;
        }
        self.keys = if self.armed { keys } else { 0 };
    }

    pub fn state(&mut self, now: u64) -> u32 {
        if now.saturating_sub(self.last) >= TIMEOUT_MS {
            self.disconnect();
        }
        self.keys
    }

    pub fn disconnect(&mut self) {
        self.sequence = None;
        self.keys = 0;
        self.armed = false;
    }
}

#[cfg(test)]
#[path = "link_tests.rs"]
mod tests;
