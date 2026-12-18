// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

// Compiled inside picoem's bus module. Reuse its IRQ routing and reset gates.
// The CPU, DMA, PIO and flash must never retire work for missing host time.
impl Bus {
    pub fn advance_usb_timers(&mut self, elapsed_us: u32) {
        if !self.is_held_in_reset_bit(RESET_TIMER0) {
            self.timer0.advance_us(elapsed_us);
            let bits = self.timer0.poll_alarms();
            self.raise_timer_irqs(bits);
        }
        if !self.is_held_in_reset_bit(RESET_TIMER1) {
            self.timer1.advance_us(elapsed_us);
            let bits = self.timer1.poll_alarms();
            self.raise_timer_irqs(bits);
        }
    }
}
