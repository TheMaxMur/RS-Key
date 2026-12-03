// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! QWERTY with home-row modifiers and thumb-held numbers/navigation and symbols.

use crate::{KEY_MASK, KEYS, PRIVATE};

pub const HOLD_MS: u64 = 200;
pub const REPORT_SIZE: usize = 8;
const ROLLOVER: u8 = 1;

#[derive(Clone, Copy)]
enum Action {
    Key(u8),
    Shifted(u8),
    Dual(u8, Hold),
}

#[derive(Clone, Copy)]
enum Hold {
    Mod(u8),
    Layer(u8),
}

#[derive(Clone, Copy)]
struct Down {
    action: Action,
    since: u64,
    held: bool,
}

const fn key(code: u8) -> Action {
    Action::Key(code)
}
const fn dual(code: u8, modifier: u8) -> Action {
    Action::Dual(code, Hold::Mod(modifier))
}
const BASE: [Action; KEYS] = [
    key(20),
    key(26),
    key(8),
    key(21),
    key(23),
    dual(4, 8),
    dual(22, 4),
    dual(7, 2),
    dual(9, 1),
    key(10),
    key(29),
    key(27),
    key(6),
    key(25),
    key(5),
    dual(41, 8),
    Action::Dual(44, Hold::Layer(1)),
    dual(43, 2),
    key(28),
    key(24),
    key(12),
    key(18),
    key(19),
    key(11),
    dual(13, 16),
    dual(14, 32),
    dual(15, 64),
    dual(51, 128),
    key(17),
    key(16),
    key(54),
    key(55),
    key(56),
    Action::Dual(40, Hold::Layer(2)),
    key(42),
    key(76),
];
const LOWER: [u8; KEYS] = [
    30, 31, 32, 33, 34, 41, 43, 73, 74, 75, 58, 59, 60, 61, 62, 41, 0, 43, 35, 36, 37, 38, 39, 80,
    81, 82, 79, 78, 63, 64, 65, 66, 67, 40, 42, 76,
];
const SYMBOL: [Action; KEYS] = [
    Action::Shifted(30),
    Action::Shifted(31),
    Action::Shifted(32),
    Action::Shifted(33),
    Action::Shifted(34),
    key(45),
    key(46),
    key(47),
    key(48),
    key(49),
    key(53),
    key(51),
    key(52),
    key(54),
    key(55),
    dual(41, 8),
    Action::Dual(44, Hold::Layer(1)),
    dual(43, 2),
    Action::Shifted(35),
    Action::Shifted(36),
    Action::Shifted(37),
    Action::Shifted(38),
    Action::Shifted(39),
    Action::Shifted(45),
    Action::Shifted(46),
    Action::Shifted(47),
    Action::Shifted(48),
    Action::Shifted(49),
    Action::Shifted(53),
    Action::Shifted(51),
    Action::Shifted(52),
    Action::Shifted(54),
    key(56),
    Action::Dual(40, Hold::Layer(2)),
    key(42),
    key(76),
];
const ADJUST: [u8; KEYS] = [
    58, 59, 60, 61, 62, 68, 69, 70, 71, 72, 57, 83, 101, 73, 76, 41, 0, 43, 63, 64, 65, 66, 67, 80,
    81, 82, 79, 77, 74, 78, 75, 42, 41, 0, 42, 76,
];

pub struct Layout {
    down: [Option<Down>; KEYS],
    previous: u64,
    taps: [u8; KEYS],
    tap_count: usize,
    tap_release: bool,
    chord: bool,
}

impl Default for Layout {
    fn default() -> Self {
        Self::new()
    }
}

impl Layout {
    pub const fn new() -> Self {
        Self {
            down: [None; KEYS],
            previous: 0,
            taps: [0; KEYS],
            tap_count: 0,
            tap_release: false,
            chord: false,
        }
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }

    pub fn update(&mut self, state: u64, now: u64) -> [u8; REPORT_SIZE] {
        if state & PRIVATE != 0 {
            self.reset();
            return [0; REPORT_SIZE];
        }
        let state = state & KEY_MASK;
        if state & u64::from(crate::capture::CHORD) == u64::from(crate::capture::CHORD) {
            self.reset();
            self.chord = true;
        }
        if self.chord {
            if state == 0 {
                self.chord = false;
            }
            return [0; REPORT_SIZE];
        }
        let presses = state & !self.previous;
        for (index, slot) in self.down.iter_mut().enumerate() {
            if let Some(down) = slot
                && matches!(down.action, Action::Dual(..))
                && (now.saturating_sub(down.since) >= HOLD_MS || presses & !(1 << index) != 0)
            {
                down.held = true;
            }
        }
        for (index, slot) in self.down.iter_mut().enumerate() {
            if state & (1 << index) == 0
                && let Some(down) = slot.take()
                && let Action::Dual(code, _) = down.action
                && !down.held
                && let Some(tap) = self.taps.get_mut(self.tap_count)
            {
                *tap = code;
                self.tap_count += 1;
            }
        }
        // Resolve newly held thumbs before other keys arriving in this same scan.
        for (index, slot) in self.down.iter_mut().enumerate() {
            if presses & (1 << index) != 0
                && let Some(action @ Action::Dual(_, Hold::Layer(_))) = BASE.get(index).copied()
            {
                *slot = Some(Down {
                    action,
                    since: now,
                    held: presses & !(1 << index) != 0,
                });
            }
        }
        let mut layer = 0;
        for down in self.down.iter().flatten() {
            match down.action {
                Action::Dual(_, Hold::Layer(value)) if down.held => layer |= value,
                Action::Key(_) | Action::Shifted(_) | Action::Dual(..) => {}
            }
        }
        for (index, slot) in self.down.iter_mut().enumerate() {
            if presses & (1 << index) == 0 {
                continue;
            }
            let Some(base) = BASE.get(index).copied() else {
                continue;
            };
            if matches!(base, Action::Dual(_, Hold::Layer(_))) {
                continue;
            }
            let action = match layer {
                1 => LOWER
                    .get(index)
                    .copied()
                    .filter(|code| *code != 0)
                    .map_or(base, key),
                2 => SYMBOL.get(index).copied().unwrap_or(base),
                3 => ADJUST
                    .get(index)
                    .copied()
                    .filter(|code| *code != 0)
                    .map_or(base, key),
                _ => base,
            };
            *slot = Some(Down {
                action,
                since: now,
                held: presses & !(1 << index) != 0,
            });
        }
        self.previous = state;
        let mut report = [0; REPORT_SIZE];
        let mut count = 0;
        for down in self.down.iter().flatten() {
            match down.action {
                Action::Key(code) => add(&mut report, &mut count, code),
                Action::Shifted(code) => {
                    modifier(&mut report, 2);
                    add(&mut report, &mut count, code);
                }
                Action::Dual(_, Hold::Mod(value)) if down.held => modifier(&mut report, value),
                Action::Dual(..) => {}
            }
        }
        if self.tap_release {
            self.tap_release = false;
        } else if self.tap_count != 0 {
            if let Some(tap) = self.taps.first().copied() {
                add(&mut report, &mut count, tap);
            }
            self.taps.copy_within(1.., 0);
            self.tap_count -= 1;
            self.tap_release = true;
        }
        report
    }
}

fn modifier(report: &mut [u8; REPORT_SIZE], value: u8) {
    if let Some(modifiers) = report.first_mut() {
        *modifiers |= value;
    }
}

fn add(report: &mut [u8; REPORT_SIZE], count: &mut usize, code: u8) {
    if code == 0 || report.get(2..).is_some_and(|keys| keys.contains(&code)) {
        return;
    }
    if *count >= REPORT_SIZE - 2 {
        if let Some(keys) = report.get_mut(2..) {
            keys.fill(ROLLOVER);
        }
        return;
    }
    if let Some(slot) = report.get_mut(2 + *count) {
        *slot = code;
        *count += 1;
    }
}

#[cfg(test)]
#[path = "layout_tests.rs"]
mod tests;
