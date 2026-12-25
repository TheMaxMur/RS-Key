// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Bound the work spent interpreting polling loops on the bundled display board.

use std::collections::VecDeque;

use super::{BURST, Chip, Qmi, ROM_END, RUN_QUANTUM};

// Give timers, the USB controller and the second core a chance to wake
// the chip at least eight times per USB frame.
const SLICE_NS: u64 = 125_000;
pub(super) const SAMPLE_EVERY: u64 = 8;

/// No wait loop is longer; two samples of one lie this close.
const LOOP_BYTES: u32 = 64;
/// Samples of a loop to compare with.
const PHASES: usize = 4;

/// What a loop could have changed between two samples of a core.
struct Sample {
    pc: u32,
    regs: [u32; 15],
    /// Stores to SRAM and accesses to SIO and the PPB so far.
    effects: [u64; 3],
    us: u32,
}

impl Sample {
    fn of(chip: &Chip) -> Self {
        let regs = &chip.emu.core(0).regs;
        let counters = chip.emu.core_counters(0);
        Self {
            pc: regs.pc(),
            regs: std::array::from_fn(|i| regs.r[i]),
            effects: [
                counters.sram_writes,
                counters.sio_accesses,
                counters.ppb_accesses,
            ],
            us: (chip.now_ns() / 1000) as u32,
        }
    }

    /// Whether the core can still be in the loop it was in at `before`.
    fn same_loop(&self, before: &Self) -> bool {
        self.pc.abs_diff(before.pc) < LOOP_BYTES && self.effects == before.effects
    }

    /// Whether register `i` moved since `before` exactly as the clock did.
    fn follows_clock(&self, before: &Self, i: usize) -> bool {
        let elapsed = self.us.wrapping_sub(before.us);
        let moved = self.regs[i].wrapping_sub(before.regs[i]);
        moved != 0 && moved.abs_diff(elapsed) <= 1
    }
}

/// A UF2 names no functions, so a wait is known by what the core does: it stores
/// nothing, and each register holds an earlier value or one that moved with time.
#[derive(Default)]
pub(super) struct DisplayWait {
    /// The loop's samples so far; a register can have a role in each phase of it.
    seen: VecDeque<Sample>,
    polls: u64,
}

impl DisplayWait {
    fn watches_the_clock(&mut self, now: Sample) -> bool {
        if !self.seen.back().is_some_and(|last| now.same_loop(last)) {
            self.seen.clear();
        }
        let follows = |i| self.seen.iter().any(|s| now.follows_clock(s, i));
        let kept = |i: usize| self.seen.iter().any(|s| now.regs[i] == s.regs[i]);
        let registers = 0..now.regs.len();
        let watches =
            registers.clone().any(follows) && registers.clone().all(|i| kept(i) || follows(i));
        if self.seen.len() == PHASES {
            self.seen.pop_front();
        }
        self.seen.push_back(now);
        watches
    }

    fn budget(&mut self, now: Sample, polls: u64, busy: u64) -> u64 {
        let polling = std::mem::replace(&mut self.polls, polls) < polls;
        let in_rom = now.pc < ROM_END;
        if self.watches_the_clock(now) {
            u64::MAX
        } else if in_rom && polling {
            busy
        } else {
            0
        }
    }
}

impl Chip {
    pub fn step_display(&mut self, steps: u64, parked: bool) -> Result<(), String> {
        let painting = self.panel.as_ref().is_some_and(|p| !p.idle());
        if painting && (parked || self.emu.core(0).waits_on_dma()) {
            self.wait.seen.clear();
            return self.advance(BURST, true);
        }
        if !parked && !steps.is_multiple_of(SAMPLE_EVERY) {
            return self.advance(RUN_QUANTUM, true);
        }
        if painting || self.panel.is_none() {
            self.wait.seen.clear();
            return self.advance(RUN_QUANTUM, true);
        }
        let slice = self.cycles_in(SLICE_NS);
        if parked {
            self.wait.seen.clear();
            return self.advance(u32::try_from(slice).unwrap_or(u32::MAX), true);
        }
        let peer = self.emu.core(1);
        if !peer.is_halted() && !peer.is_wfe_waiting() {
            self.wait.seen.clear();
            return self.advance(RUN_QUANTUM, true);
        }
        let now = Sample::of(self);
        let qmi = self
            .emu
            .bus
            .mmio_device::<Qmi>(self.h_qmi)
            .ok_or("missing QMI")?;
        let budget = self.wait.budget(
            now,
            qmi.flash.stats.status_polls,
            qmi.flash.busy_cycles(self.cycles()),
        );
        if budget == 0 {
            return self.advance(RUN_QUANTUM, true);
        }
        // Hold only the polling core. The ROM still tests WIP,
        // and block_for still decides when its delay has elapsed.
        self.emu.bus.atomics.set_halted(0);
        let result = self.advance(u32::try_from(slice.min(budget)).unwrap_or(u32::MAX), true);
        self.emu.bus.atomics.clear_halted(0);
        result
    }
}

#[cfg(test)]
#[path = "display_wait_tests.rs"]
mod tests;
