// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use crate::image::elf::Symbol;

#[test]
fn polling_needs_a_busy_flash_and_fresh_status_reads_from_rom() {
    let mut wait = DisplayWait::new(&Elf {
        segments: vec![],
        symbols: vec![],
    });
    assert_eq!(wait.budget(ROM_END, 1, 200), 0);
    assert_eq!(wait.budget(0x20, 1, 150), 0);
    assert_eq!(wait.budget(0x20, 2, 100), 100);
    assert_eq!(wait.budget(0x20, 2, 50), 0);
    assert_eq!(wait.budget(0x20, 3, 0), 0);
}

#[test]
fn delay_needs_repeated_samples_in_the_same_function() {
    let mut wait = DisplayWait::new(&Elf {
        segments: vec![],
        symbols: vec![Symbol {
            name: "embassy_time::delay::block_for".into(),
            value: 0x1000_0001,
            size: 12,
        }],
    });
    assert_eq!(wait.budget(0x1000_0000, 0, 0), 0);
    assert_eq!(wait.budget(0x1000_000a, 0, 0), u64::MAX);
    assert_eq!(wait.budget(0x1000_000c, 0, 0), 0);
    assert_eq!(wait.budget(0x1000_0000, 0, 0), 0);
}
