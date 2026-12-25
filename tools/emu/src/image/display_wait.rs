// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Bound the work spent interpreting polling loops on the bundled display board.

use super::{Chip, Elf, Qmi, ROM_END, RUN_QUANTUM};

// Give timers, the USB controller and the second core a chance to wake
// the chip at least eight times per USB frame.
const SLICE_NS: u64 = 125_000;
pub(super) const SAMPLE_EVERY: u64 = 8;

pub(super) struct DisplayWait {
    delay: Option<(u32, u32)>,
    in_delay: bool,
    polls: u64,
}

impl DisplayWait {
    pub(super) fn new(elf: &Elf) -> Self {
        Self {
            delay: elf
                .symbol(&["embassy_time", "delay", "block_for"])
                .map(|s| (s.value & !1, s.size)),
            in_delay: false,
            polls: 0,
        }
    }

    fn budget(&mut self, pc: u32, polls: u64, busy: u64) -> u64 {
        let delay = self
            .delay
            .is_some_and(|(start, len)| pc.wrapping_sub(start) < len);
        let settling = self.in_delay && delay;
        self.in_delay = delay;
        let polling = polls > self.polls;
        self.polls = polls;
        if settling {
            u64::MAX
        } else if pc < ROM_END && polling {
            busy
        } else {
            0
        }
    }
}

impl Chip {
    pub fn step_display(&mut self, steps: u64, parked: bool) -> Result<(), String> {
        if !parked && !steps.is_multiple_of(SAMPLE_EVERY) {
            return self.advance(RUN_QUANTUM, true);
        }
        if !self.panel.as_ref().is_some_and(|p| p.idle()) {
            self.wait.in_delay = false;
            return self.advance(RUN_QUANTUM, true);
        }
        let slice = self.cycles_in(SLICE_NS);
        if parked {
            self.wait.in_delay = false;
            return self.advance(u32::try_from(slice).unwrap_or(u32::MAX), true);
        }
        let peer = self.emu.core(1);
        if !peer.is_halted() && !peer.is_wfe_waiting() {
            self.wait.in_delay = false;
            return self.advance(RUN_QUANTUM, true);
        }
        let qmi = self
            .emu
            .bus
            .mmio_device::<Qmi>(self.h_qmi)
            .ok_or("missing QMI")?;
        let budget = self.wait.budget(
            self.emu.core(0).regs.pc(),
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
