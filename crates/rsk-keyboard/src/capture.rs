// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Secure-only input. A completed or cancelled entry stays shielded until exit.

use crate::{HALF_MASK, PRIVATE};
use rsk_secret::Secret;

pub const PIN_CAPACITY: usize = 127;
pub const CHORD: u32 = (1 << 15) | (1 << 17);
pub const CHORD_MS: u64 = 500;
const BACKSPACE: usize = 14;
const CANCEL: usize = 13;
const PREVIOUS_PAGE: usize = 15;
const NEXT_PAGE: usize = 16;
const ENTER: usize = 17;
const PAGES: [&[u8]; 8] = [
    b"1234567890-_.",
    b"abcdefghijklm",
    b"nopqrstuvwxyz",
    b"ABCDEFGHIJKLM",
    b"NOPQRSTUVWXYZ",
    b" !\"#$%&'()*+,",
    b"-./:;<=>?@[\\]",
    b"^_`{|}~",
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scope {
    Touch,
    Fido,
    OpenPgp,
    OpenPgpAdmin,
    Piv,
    Device,
}

impl Scope {
    fn selector(self) -> Option<usize> {
        match self {
            Self::Touch => None,
            Self::Fido => Some(0),
            Self::OpenPgp => Some(1),
            Self::OpenPgpAdmin => Some(2),
            Self::Piv => Some(3),
            Self::Device => Some(4),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Typing,
    Await(Scope),
    Select(Scope),
    Release(Scope),
    Pin(Scope),
    Shield,
    Exit,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    Waiting,
    Confirmed,
    Entered(usize),
    Declined,
    Timeout,
    Cancelled,
}

pub struct Capture {
    mode: Mode,
    private: bool,
    armed: bool,
    chord_since: Option<u64>,
    previous: u32,
    result: Outcome,
    pin: Secret<[u8; PIN_CAPACITY]>,
    len: usize,
    min: usize,
    max: usize,
    page: usize,
}

impl Default for Capture {
    fn default() -> Self {
        Self::new()
    }
}

impl Capture {
    pub const fn new() -> Self {
        Self {
            mode: Mode::Typing,
            private: false,
            armed: false,
            chord_since: None,
            previous: 0,
            result: Outcome::Waiting,
            pin: Secret::zeroed(),
            len: 0,
            min: 0,
            max: PIN_CAPACITY,
            page: 0,
        }
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }
    pub fn private(&self) -> bool {
        self.private
    }
    pub fn page(&self) -> usize {
        self.page
    }

    pub fn begin(&mut self, scope: Scope, min: usize, max: usize) {
        self.pin.wipe();
        self.len = 0;
        self.min = min;
        self.max = max.min(PIN_CAPACITY);
        self.page = 0;
        self.armed = false;
        self.chord_since = None;
        self.result = Outcome::Waiting;
        self.mode = Mode::Await(scope);
        self.private = true;
    }

    pub fn cancel(&mut self, timeout: bool) {
        let pending = matches!(
            self.mode,
            Mode::Await(_) | Mode::Select(_) | Mode::Release(_) | Mode::Pin(_)
        ) || self.result != Outcome::Waiting;
        self.pin.wipe();
        self.len = 0;
        self.result = if !pending {
            Outcome::Waiting
        } else if timeout {
            Outcome::Timeout
        } else {
            Outcome::Cancelled
        };
        self.mode = if self.private {
            Mode::Shield
        } else {
            Mode::Typing
        };
        self.armed = false;
        self.chord_since = None;
    }

    pub fn snapshot(&self, local: u32, remote: u32) -> u64 {
        if self.private {
            PRIVATE
        } else {
            u64::from(local & HALF_MASK) | (u64::from(remote & HALF_MASK) << crate::HALF_KEYS)
        }
    }

    pub fn sample(&mut self, local: u32, remote: u32, now: u64) {
        let local = local & HALF_MASK;
        let pressed = local & !self.previous;
        self.previous = local;
        if local == 0 {
            self.armed = true;
            self.chord_since = None;
        }
        match self.mode {
            Mode::Typing => {
                if self.armed && local == CHORD {
                    self.private = true;
                    self.mode = Mode::Shield;
                    self.armed = false;
                }
            }
            Mode::Await(scope) => {
                if pressed == 1 << CANCEL {
                    self.decline();
                } else if self.chord(local, now) {
                    self.armed = false;
                    self.chord_since = None;
                    if scope == Scope::Touch {
                        self.result = Outcome::Confirmed;
                        self.mode = Mode::Shield;
                    } else {
                        self.mode = Mode::Select(scope);
                    }
                }
            }
            Mode::Select(scope) => {
                if self.armed && scope.selector().is_some_and(|index| pressed == 1 << index) {
                    self.mode = Mode::Release(scope);
                    self.armed = false;
                } else if pressed == 1 << CANCEL {
                    self.decline();
                }
            }
            Mode::Release(scope) => {
                if local == 0 {
                    self.mode = Mode::Pin(scope);
                }
            }
            Mode::Pin(_) => self.type_pin(pressed),
            Mode::Shield => {
                if self.result == Outcome::Waiting && self.chord(local, now) {
                    self.mode = Mode::Exit;
                }
            }
            Mode::Exit => {
                if local == 0 && remote == 0 {
                    self.mode = Mode::Typing;
                    self.private = false;
                    self.armed = false;
                }
            }
        }
    }

    fn type_pin(&mut self, pressed: u32) {
        if pressed.count_ones() != 1 {
            return;
        }
        let Ok(index) = usize::try_from(pressed.trailing_zeros()) else {
            return;
        };
        match index {
            CANCEL => self.decline(),
            BACKSPACE => {
                if self.len != 0 {
                    self.len -= 1;
                    if let Some(byte) = self.pin.expose_mut().get_mut(self.len) {
                        *byte = 0;
                    }
                }
            }
            PREVIOUS_PAGE => self.page = (self.page + PAGES.len() - 1) % PAGES.len(),
            NEXT_PAGE => self.page = (self.page + 1) % PAGES.len(),
            ENTER if self.len >= self.min => {
                self.result = Outcome::Entered(self.len);
                self.mode = Mode::Shield;
                self.armed = false;
            }
            ENTER => {}
            _ => {
                if self.len < self.max
                    && let Some(byte) = PAGES.get(self.page).and_then(|page| page.get(index))
                    && let Some(slot) = self.pin.expose_mut().get_mut(self.len)
                {
                    *slot = *byte;
                    self.len += 1;
                }
            }
        }
    }

    fn chord(&mut self, local: u32, now: u64) -> bool {
        if !self.armed || local != CHORD {
            self.chord_since = None;
            return false;
        }
        self.private = true;
        let since = self.chord_since.get_or_insert(now);
        now.saturating_sub(*since) >= CHORD_MS
    }

    fn decline(&mut self) {
        self.pin.wipe();
        self.len = 0;
        self.result = Outcome::Declined;
        self.mode = Mode::Shield;
        self.armed = false;
    }

    pub fn take(&mut self, out: &mut [u8]) -> Outcome {
        let result = self.result;
        if result == Outcome::Waiting {
            return result;
        }
        self.result = Outcome::Waiting;
        let result = match result {
            Outcome::Entered(len) if len <= out.len() => {
                if let Some((source, target)) = self.pin.expose().get(..len).zip(out.get_mut(..len))
                {
                    target.copy_from_slice(source);
                    Outcome::Entered(len)
                } else {
                    Outcome::Cancelled
                }
            }
            Outcome::Entered(_) => Outcome::Cancelled,
            Outcome::Waiting
            | Outcome::Confirmed
            | Outcome::Declined
            | Outcome::Timeout
            | Outcome::Cancelled => result,
        };
        self.pin.wipe();
        self.len = 0;
        result
    }
}

/// Sanitize the keyboard endpoint even if Non-secure disregards capture state.
pub fn guard_report(private: bool, report: &mut [u8]) -> bool {
    if report.len() != crate::layout::REPORT_SIZE {
        return false;
    }
    if private {
        report.fill(0);
    }
    true
}

#[cfg(test)]
#[path = "capture_tests.rs"]
mod tests;
