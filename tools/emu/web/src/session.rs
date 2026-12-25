// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! One board on the page: the chip, its screen and pointer, and the computer it is
//! plugged into. Nothing here reads a clock; the page says how far to run.

use std::sync::Arc;

use rsk_emu_chip::chip::{Chip, SCRATCH_REGS, Stop};
use rsk_emu_chip::elf::Elf;
use rsk_emu_chip::flash::{Flash, MAX_FLASH_SIZE, SECTOR};
use rsk_emu_chip::hc::Hc;
use rsk_emu_chip::touch::SharedTouch;
use rsk_emu_chip::trng::next_boot_seed;
use rsk_emu_chip::{otp, uf2};

use super::ctap::Request;
use super::finger::Pointer;
use super::host::Host;

/// The board's flash. A UF2 does not say how much the image expects.
pub const FLASH: usize = MAX_FLASH_SIZE;
/// While a core runs, the chip-level checks happen every this many steps.
const CHECK_EVERY: u64 = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Power {
    On,
    /// In the bootrom's USB bootloader, with what it said about the image.
    Bootloader(String),
    Dead(String),
}

/// What the last frame was drawn from.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Shown {
    writes: u64,
    lit: bool,
    duty: (u32, u32),
}

pub struct Session {
    rom: Vec<u8>,
    elf: Arc<Elf>,
    seed: Vec<u8>,
    flash: Flash,
    chip: Chip,
    touch: SharedTouch,
    pointer: Pointer,
    hc: Hc,
    host: Host,
    power: Power,
    /// Rebooted on the way into the bootloader, with BOOTSEL held for the bootrom.
    bootsel: bool,
    steps: u64,
    next: u64,
    shown: Option<Shown>,
}

fn boot(
    (rom, elf): (&[u8], &Arc<Elf>),
    seed: &[u8],
    flash: &Flash,
    rows: Vec<u32>,
    scratch: Option<[u32; SCRATCH_REGS]>,
    touch: &SharedTouch,
) -> Result<Chip, String> {
    let mut chip = Chip::power_up(rom, elf.clone(), seed, flash, rows, scratch)?;
    chip.enable_panel(touch.clone())?;
    Ok(chip)
}

impl Session {
    /// `flash` and `rows` are what an earlier session kept; `serial` is the chip ID
    /// a new board gets.
    pub fn new(
        rom: Vec<u8>,
        image: &[u8],
        seed: Vec<u8>,
        serial: [u8; 8],
        flash: Option<Vec<u8>>,
        rows: Option<Vec<u32>>,
    ) -> Result<Self, String> {
        let elf = Arc::new(uf2::parse(image, FLASH)?);
        let bytes = flash.unwrap_or_else(|| vec![0xFF; FLASH]);
        if bytes.len() != FLASH {
            return Err("the kept flash is not this board's size".into());
        }
        let rows = rows.unwrap_or_else(|| otp::factory_rows(serial));
        if rows.len() != otp::ROWS {
            return Err("the kept OTP is not this chip's size".into());
        }
        let flash = Flash::load(bytes, &elf)?;
        let pointer = Pointer::default();
        let touch = SharedTouch::default();
        touch.lock().unwrap().pad = Some(pointer.finger());
        let chip = boot((&rom, &elf), &seed, &flash, rows, None, &touch)?;
        let hc = Hc::new(chip.usb.clone());
        Ok(Self {
            rom,
            elf,
            seed,
            flash,
            chip,
            touch,
            pointer,
            hc,
            host: Host::default(),
            power: Power::On,
            bootsel: false,
            steps: 0,
            next: 0,
            shown: None,
        })
    }

    /// Run until `ns` of emulated time or `steps` steps have passed, and say how
    /// many ns did.
    pub fn run(&mut self, ns: u64, steps: u32) -> u64 {
        let mut ran = 0;
        let mut from = self.chip.now_ns();
        for _ in 0..steps {
            if matches!(self.power, Power::Dead(_)) || ran + (self.chip.now_ns() - from) >= ns {
                break;
            }
            match self.step() {
                Ok(None) => {}
                Ok(Some(Stop::Reboot { bootsel })) => {
                    ran += self.chip.now_ns() - from;
                    let scratch = self.chip.scratch();
                    self.bootsel = bootsel;
                    self.restart(Some(scratch));
                    from = self.chip.now_ns();
                }
                Ok(Some(Stop::Nsboot(why))) => {
                    self.chip.press_bootsel(false);
                    let why = if std::mem::take(&mut self.bootsel) {
                        "the firmware asked for it".into()
                    } else {
                        format!("the bootrom launched no image: {why}")
                    };
                    self.power = Power::Bootloader(why);
                }
                Ok(Some(Stop::Dead(why))) | Err(why) => self.died(why),
            }
        }
        ran += self.chip.now_ns() - from;
        if let Err(why) = self.chip.sync_flash(&mut self.flash) {
            self.died(why);
        }
        ran
    }

    fn died(&mut self, why: String) {
        self.host.unplugged();
        self.power = Power::Dead(why);
    }

    fn step(&mut self) -> Result<Option<Stop>, String> {
        let parked = self.chip.parked();
        self.chip.step_display(self.steps, parked)?;
        self.steps += 1;
        if (parked || self.steps.is_multiple_of(CHECK_EVERY))
            && let Some(stop) = self.chip.check()
        {
            return Ok(Some(stop));
        }
        let now = self.chip.now_ns();
        if now >= self.next {
            self.host.poll(&mut self.hc, now, self.chip.cycles());
            self.next = self.hc.next_event();
        }
        Ok(None)
    }

    /// Unplug the board and plug it back in.
    pub fn power_cycle(&mut self) {
        self.bootsel = false;
        self.restart(None);
    }

    fn restart(&mut self, scratch: Option<[u32; SCRATCH_REGS]>) {
        self.host.unplugged();
        self.touch.lock().unwrap().reboot(self.chip.now_ns());
        // Replaying one entropy stream can regenerate the key a reset just deleted.
        self.seed = next_boot_seed(&self.seed).to_vec();
        let rows = self.chip.otp_rows();
        let chip = self.chip.sync_flash(&mut self.flash).and_then(|()| {
            let parts = (self.rom.as_slice(), &self.elf);
            boot(parts, &self.seed, &self.flash, rows, scratch, &self.touch)
        });
        match chip {
            Ok(chip) => self.chip = chip,
            Err(why) => return self.power = Power::Dead(why),
        }
        self.chip.press_bootsel(self.bootsel);
        self.hc = Hc::new(self.chip.usb.clone());
        self.power = Power::On;
        self.next = 0;
        self.shown = None;
    }

    pub fn power(&self) -> &Power {
        &self.power
    }

    pub fn host(&mut self) -> &mut Host {
        &mut self.host
    }

    pub fn pointer(&self) -> &Pointer {
        &self.pointer
    }

    pub fn press_button(&mut self, down: bool) {
        self.chip.press_wake(down);
    }

    pub fn start(&mut self, request: Request, scalar: [u8; 32]) -> Result<(), String> {
        self.host.start(&mut self.hc, request, scalar)?;
        self.next = 0;
        Ok(())
    }

    pub fn cancel(&mut self) {
        self.host.cancel(&mut self.hc);
        self.next = 0;
    }

    /// The screen as RGBA through its backlight, when it changed since the last call.
    pub fn frame(&mut self) -> Option<Vec<u8>> {
        let duty = self.chip.backlight();
        let panel = self.chip.panel.as_ref()?;
        let shown = Shown {
            writes: panel.writes,
            lit: panel.enabled && !panel.sleeping,
            duty,
        };
        if self.shown == Some(shown) {
            return None;
        }
        self.shown = Some(shown);
        let scale = |value: u16, max: u32| {
            if !shown.lit {
                return 0;
            }
            let level = u32::from(value) * duty.0.min(duty.1) / duty.1.max(1);
            (level * 255 / max) as u8
        };
        let rgba = panel.pixels.iter().flat_map(|&c| {
            [
                scale(c >> 11, 31),
                scale((c >> 5) & 63, 63),
                scale(c & 31, 31),
                255,
            ]
        });
        Some(rgba.collect())
    }

    pub fn take_dirty(&mut self) -> Vec<usize> {
        self.flash.take_dirty()
    }

    pub fn sector(&self, index: usize) -> &[u8] {
        let from = index.saturating_mul(SECTOR);
        self.flash
            .bytes()
            .get(from..from.saturating_add(SECTOR))
            .unwrap_or_default()
    }

    pub fn fuses(&self) -> Vec<u32> {
        self.chip.otp_rows()
    }

    /// The fuses, when the firmware burned one since the last call.
    pub fn burned(&mut self) -> Option<Vec<u32>> {
        self.chip.otp_burned()
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
