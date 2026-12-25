// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! ST7789 GRAM behind the board's PIO serial pins.

use rp2350_emu::{Emulator, pio::PioBlock};

use crate::chip::{BURST, RUN_QUANTUM};

const CLK: u64 = 1 << 10;
const MOSI: u64 = 1 << 11;
const CS: u64 = 1 << 13;
const DC: u64 = 1 << 14;
const RESET: u64 = 1 << 15;
const SLPIN: u8 = 0x10;
const SLPOUT: u8 = 0x11;
const NORON: u8 = 0x13;
const INVOFF: u8 = 0x20;
const INVON: u8 = 0x21;
const DISPOFF: u8 = 0x28;
const DISPON: u8 = 0x29;
const CASET: u8 = 0x2A;
const RASET: u8 = 0x2B;
const RAMWR: u8 = 0x2C;
const MADCTL: u8 = 0x36;
const COLMOD: u8 = 0x3A;
const RGB565: u8 = 0x55;
const MV: u8 = 1 << 5;
const MX: u8 = 1 << 6;
const MY: u8 = 1 << 7;
pub const WIDTH: usize = 240;
pub const HEIGHT: usize = 320;

pub struct Panel {
    pub pixels: Vec<u16>,
    pub sleeping: bool,
    pub enabled: bool,
    pub inverted: bool,
    pub writes: u64,
    pub bytes: u64,
    previous: u64,
    bits: u8,
    shift: u8,
    command: u8,
    params: Vec<u8>,
    columns: (usize, usize),
    rows: (usize, usize),
    cursor: (usize, usize),
    high: Option<u8>,
    /// Cycles the cores are ahead of the shifter.
    owed: u32,
    format: u8,
    madctl: u8,
    pub error: Option<String>,
}

impl Default for Panel {
    fn default() -> Self {
        Self {
            pixels: vec![0; WIDTH * HEIGHT],
            sleeping: true,
            enabled: false,
            inverted: false,
            writes: 0,
            bytes: 0,
            previous: 0,
            bits: 0,
            shift: 0,
            command: 0,
            params: Vec::new(),
            columns: (0, WIDTH - 1),
            rows: (0, HEIGHT - 1),
            cursor: (0, 0),
            high: None,
            owed: 0,
            format: 0,
            madctl: 0,
            error: None,
        }
    }
}

/// Whether SM0 is the shifter `firmware/src/display_panel.rs` loads, wherever in
/// instruction memory it landed.
fn shifts_a_bit_every_two_cycles(pio: &mut PioBlock) -> bool {
    const OUT_PINS_1_SIDE_0: u16 = 0x6001;
    const NOP_SIDE_1: u16 = 0xB042;
    const CLKDIV: u32 = 0x0c8;
    const EXECCTRL: u32 = 0x0cc;
    const SHIFTCTRL: u32 = 0x0d0;
    const PINCTRL: u32 = 0x0dc;
    const SIDE_EN_OR_PINDIR: u32 = 3 << 29;
    const AUTOPULL_LEFT_BYTE: u32 = (8 << 25) | (1 << 17);
    const PULL_THRESH_DIR_AUTO: u32 = (0x1f << 25) | (1 << 19) | (1 << 17);
    // SIDESET_COUNT, OUT_COUNT, SIDESET_BASE and OUT_BASE.
    const PIN_FIELDS: u32 = 0xe3f0_7c1f;
    const PINS: u32 = (1 << 29) | (1 << 20) | (CLK.trailing_zeros() << 10) | MOSI.trailing_zeros();
    let exec = pio.read32(EXECCTRL);
    let (bottom, top) = ((exec >> 7 & 0x1f) as usize, (exec >> 12 & 0x1f) as usize);
    top == bottom + 1
        && exec & SIDE_EN_OR_PINDIR == 0
        && pio.instr_mem()[bottom..=top] == [OUT_PINS_1_SIDE_0, NOP_SIDE_1]
        && pio.read32(CLKDIV) == 1 << 16
        && pio.read32(SHIFTCTRL) & PULL_THRESH_DIR_AUTO == AUTOPULL_LEFT_BYTE
        && pio.read32(PINCTRL) & PIN_FIELDS == PINS
}

/// The shifter's clocks for one byte.
const BYTE_CYCLES: u32 = 2 * u8::BITS;

/// Cycles the shifter can be stepped ahead of the cores.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Batch {
    /// It waits for a word, its clock low.
    Starved(u32),
    /// It has whole bytes of pixels to shift.
    Bytes(u32),
}

impl Panel {
    pub fn idle(&self) -> bool {
        self.previous & CS != 0 || self.previous & RESET == 0
    }

    // SM0 runs OUT side 0 / NOP side 1, with one TX word per byte.
    // Any other program keeps the exact path.
    // Only batch the middle of RAMWR. Keep two words in reserve so
    // neither the last edge nor the firmware's flush can fall in a batch.
    fn batch(&self, pio: &mut PioBlock, remaining: u32) -> Option<Batch> {
        const FLEVEL: u32 = 0x00c;
        const EXECCTRL: u32 = 0x0cc;
        const STALLED: u32 = 1 << 31;
        if remaining < BYTE_CYCLES
            || pio.sm_enabled_mask() != 1
            || pio.gpio_base() != 0
            || u64::from(pio.pad_oe) & (CLK | MOSI) != CLK | MOSI
            || !shifts_a_bit_every_two_cycles(pio)
        {
            return None;
        }
        let queued = pio.read32(FLEVEL) & 0xf;
        // Selected or not, no clock edge can come before the FIFO gets a word.
        if self.previous & (RESET | CLK) == RESET
            && queued == 0
            && u64::from(pio.pad_out) & CLK == 0
            && pio.read32(EXECCTRL) & STALLED != 0
        {
            return Some(Batch::Starved(remaining));
        }
        if self.previous & (RESET | CS | DC) == RESET | DC && self.command == RAMWR && queued > 2 {
            return Some(Batch::Bytes(remaining.min((queued - 2) * BYTE_CYCLES)));
        }
        None
    }

    /// Shift pixels for up to `most` cycles while DMA keeps the FIFO filled, and
    /// return the cycles that took. Stops where [`Self::batch`] would.
    fn shift(&mut self, emu: &mut Emulator, most: u32) -> u32 {
        let control = self.previous & !(CLK | MOSI);
        let mut done = 0;
        let mut fed = true;
        while let Some(Batch::Bytes(n)) = self.batch(&mut emu.bus.pio[0], most - done) {
            let pio = &mut emu.bus.pio[0];
            // Whole bytes from one byte's start end at the next one's.
            let n = if self.bits == 0 {
                n - n % BYTE_CYCLES
            } else {
                n
            };
            let mut left = n;
            while left > 0 {
                if left >= BYTE_CYCLES
                    && self.bits == 0
                    && let Some(byte) = pio.shift_byte(0)
                {
                    self.byte(true, byte);
                    self.previous = control | (u64::from(pio.pad_out) & (CLK | MOSI));
                    left -= BYTE_CYCLES;
                    continue;
                }
                pio.step_with_pins(0);
                self.sample(control | (u64::from(pio.pad_out) & (CLK | MOSI)));
                left -= 1;
            }
            done += n;
            // The end of a transfer wakes a core: it has to come at its own time.
            if !fed || done >= most {
                break;
            }
            fed = emu.bus.refill_from_dma();
        }
        done
    }

    pub fn step_batch(&mut self, emu: &mut Emulator, remaining: u32) -> Result<bool, String> {
        let quantum = remaining.min(RUN_QUANTUM);
        let Some(batch) = self.batch(&mut emu.bus.pio[0], quantum) else {
            return Ok(false);
        };
        let asleep = |c| {
            let core = emu.core(c);
            core.is_halted() || core.is_wfe_waiting() || core.waits_on_dma()
        };
        let mut owed = 0;
        let n = match batch {
            Batch::Starved(n) => {
                // A CPU write during this quantum becomes visible on the next
                // one, after we have sampled chip select and D/C.
                emu.bus.pio[0].step_n_with_pins(n, 0);
                n
            }
            Batch::Bytes(_) if asleep(0) && asleep(1) => self.shift(emu, remaining),
            // First what the shifter owes for the cores' last burst.
            Batch::Bytes(_) => {
                let shifted = self.shift(emu, quantum + self.owed);
                owed = self.owed.saturating_sub(shifted.saturating_sub(quantum));
                shifted.min(quantum)
            }
        };
        // The CPU and DMA still see the FIFO. Gate the already clocked
        // state machine for this step only, preserving its output latches.
        let pio = &mut emu.bus.pio[0];
        let pads = (pio.pad_out, pio.pad_oe);
        pio.set_sm_enabled(0, false);
        (pio.pad_out, pio.pad_oe) = pads;
        emu.step_quantum = n;
        emu.burst = BURST;
        let result = emu.step();
        emu.bus.pio[0].set_sm_enabled(0, true);
        result.map_err(|e| e.to_string())?;
        self.owed = (owed + emu.elapsed - n).min(BURST);
        Ok(true)
    }

    pub fn quantum(&self, remaining: u32, parked: bool, reset_idle: bool) -> u32 {
        if (self.previous & RESET == 0 && reset_idle) || (self.previous & CS != 0 && parked) {
            return remaining;
        }
        // RS-Key selects CS, sets D/C and then pushes the PIO FIFO. Check
        // again before its first rising edge. Sample every selected cycle.
        const SELECT_SETUP: u32 = 4;
        if self.previous & (CS | CLK) == CS {
            remaining.min(SELECT_SETUP)
        } else {
            1
        }
    }

    pub fn sample(&mut self, pins: u64) {
        if pins & RESET == 0 {
            if self.previous & RESET != 0 {
                *self = Self::default();
            }
        } else if pins & CS != 0 {
            self.bits = 0;
            self.shift = 0;
        } else if pins & CLK != 0 && self.previous & CLK == 0 {
            self.shift = (self.shift << 1) | u8::from(pins & MOSI != 0);
            self.bits += 1;
            if self.bits == 8 {
                self.byte(pins & DC != 0, self.shift);
                self.bits = 0;
                self.shift = 0;
            }
        }
        self.previous = pins;
    }

    fn byte(&mut self, data: bool, byte: u8) {
        if self.error.is_some() {
            return;
        }
        self.bytes += 1;
        if !data {
            let expected = match self.command {
                CASET | RASET => 4,
                MADCTL | COLMOD => 1,
                _ => 0,
            };
            if self.params.len() != expected || self.high.is_some() {
                self.error = Some("incomplete ST7789 command or pixel".into());
            }
            self.command = byte;
            self.params.clear();
            self.high = None;
            match byte {
                SLPIN => self.sleeping = true,
                SLPOUT => self.sleeping = false,
                INVOFF => self.inverted = false,
                INVON => self.inverted = true,
                DISPOFF => self.enabled = false,
                DISPON => self.enabled = true,
                RAMWR => self.cursor = (self.columns.0, self.rows.0),
                NORON | CASET | RASET | MADCTL | COLMOD => {}
                _ => self.error = Some(format!("unsupported ST7789 command {byte:#04x}")),
            }
            return;
        }
        if self.command != RAMWR {
            let expected = match self.command {
                MADCTL | COLMOD => 1,
                CASET | RASET => 4,
                _ => 0,
            };
            if self.params.len() >= expected {
                self.error = Some("excess ST7789 parameter".into());
                return;
            }
            self.params.push(byte);
        }
        match self.command {
            MADCTL => {
                self.madctl = byte;
                if byte & !(MV | MX | MY) != 0 {
                    self.error = Some("unsupported ST7789 scan/color order".into());
                }
            }
            COLMOD => self.format = byte,
            CASET | RASET => {
                if let Ok(bytes) = <&[u8; 4]>::try_from(self.params.as_slice()) {
                    let first = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
                    let last = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
                    let bound = match (self.command, self.madctl & MV != 0) {
                        (CASET, false) | (RASET, true) => WIDTH,
                        _ => HEIGHT,
                    };
                    if first > last || last >= bound {
                        self.error = Some("ST7789 window leaves the panel".into());
                        return;
                    }
                    if self.command == CASET {
                        self.columns = (first, last);
                    } else {
                        self.rows = (first, last);
                    }
                }
            }
            RAMWR => {
                if self.format != RGB565 {
                    self.error = Some("ST7789 pixel format is not RGB565".into());
                    return;
                }
                if let Some(high) = self.high.take() {
                    self.pixel(u16::from_be_bytes([high, byte]));
                } else {
                    self.high = Some(byte);
                }
            }
            _ => self.error = Some("unexpected ST7789 parameter".into()),
        }
    }

    fn pixel(&mut self, color: u16) {
        let (mut x, mut y) = self.cursor;
        if self.madctl & MV != 0 {
            core::mem::swap(&mut x, &mut y);
        }
        if x >= WIDTH || y >= HEIGHT || self.columns.0 > self.columns.1 || self.rows.0 > self.rows.1
        {
            self.error = Some("ST7789 window leaves the panel".into());
            return;
        }
        if self.madctl & MX != 0 {
            x = WIDTH - 1 - x;
        }
        if self.madctl & MY != 0 {
            y = HEIGHT - 1 - y;
        }
        self.pixels[y * WIDTH + x] = color;
        self.writes += 1;
        if self.cursor.0 < self.columns.1 {
            self.cursor.0 += 1;
        } else {
            self.cursor.0 = self.columns.0;
            self.cursor.1 = if self.cursor.1 < self.rows.1 {
                self.cursor.1 + 1
            } else {
                self.rows.0
            };
        }
    }

    pub fn status(&self) -> String {
        format!(
            "width={WIDTH} height={HEIGHT} sleeping={} enabled={} inverted={} madctl={} writes={} bytes={}",
            self.sleeping, self.enabled, self.inverted, self.madctl, self.writes, self.bytes
        )
    }

    pub fn read(&self) -> String {
        use std::fmt::Write;
        let mut output = String::with_capacity(WIDTH * HEIGHT * 4);
        for pixel in &self.pixels {
            write!(output, "{pixel:04x}").unwrap();
        }
        output
    }
}

#[cfg(test)]
#[path = "panel_tests.rs"]
mod tests;
