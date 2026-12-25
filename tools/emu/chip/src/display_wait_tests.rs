// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

const PC: u32 = 0x1000_0000;

fn at(pc: u32, us: u32) -> Sample {
    Sample {
        pc,
        regs: [0; 15],
        effects: [0; 3],
        us,
    }
}

/// A loop that holds the time in r3 and the time left to its deadline in r2.
fn watching(us: u32) -> Sample {
    let mut s = at(PC + 2 * (us % 8), us);
    s.regs[3] = us;
    s.regs[2] = us.wrapping_sub(16_000);
    s.regs[12] = 16_000;
    s
}

#[test]
fn polling_needs_a_busy_flash_and_fresh_status_reads_from_rom() {
    let mut wait = DisplayWait::default();
    assert_eq!(wait.budget(at(ROM_END, 0), 1, 200), 0);
    assert_eq!(wait.budget(at(0x20, 3), 1, 150), 0);
    assert_eq!(wait.budget(at(0x20, 6), 2, 100), 100);
    assert_eq!(wait.budget(at(0x20, 9), 2, 50), 0);
    assert_eq!(wait.budget(at(0x20, 12), 3, 0), 0);
}

#[test]
fn a_clock_wait_needs_two_samples_and_survives_the_skipped_time() {
    let mut wait = DisplayWait::default();
    assert_eq!(wait.budget(watching(10), 0, 0), 0);
    assert_eq!(wait.budget(watching(13), 0, 0), u64::MAX);
    assert_eq!(wait.budget(watching(141), 0, 0), u64::MAX);
}

#[test]
fn the_clock_may_wrap_and_the_register_may_be_a_tick_old() {
    for (value, waits) in [(2, true), (1, true), (0, false)] {
        let mut wait = DisplayWait::default();
        assert!(!wait.watches_the_clock(watching(u32::MAX - 1)));
        let mut late = watching(2);
        late.regs[3] = value;
        assert_eq!(wait.watches_the_clock(late), waits);
    }
}

#[test]
fn a_register_may_hold_the_time_in_one_phase_and_something_else_in_another() {
    let mut wait = DisplayWait::default();
    let high_word = |us| {
        let mut s = watching(us);
        s.regs[2] = 0;
        s
    };
    assert!(!wait.watches_the_clock(watching(10)));
    assert!(!wait.watches_the_clock(high_word(13)));
    assert!(wait.watches_the_clock(watching(16)));
    assert!(wait.watches_the_clock(high_word(19)));
}

#[test]
fn work_is_not_a_clock_wait() {
    let far = |s: &mut Sample| s.pc += 2 * LOOP_BYTES;
    let counted = |s: &mut Sample| s.regs[5] = 40;
    let idle = |s: &mut Sample| s.regs = watching(10).regs;
    let stored = |s: &mut Sample| s.effects[0] = 1;
    let sio = |s: &mut Sample| s.effects[1] = 1;
    let ppb = |s: &mut Sample| s.effects[2] = 1;
    for work in [far, counted, idle, stored, sio, ppb] {
        let mut wait = DisplayWait::default();
        assert!(!wait.watches_the_clock(watching(10)));
        let mut now = watching(13);
        work(&mut now);
        assert!(!wait.watches_the_clock(now));
    }
}
