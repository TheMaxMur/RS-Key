// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Bounded board operations and single-producer/single-consumer UART queues.

use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};

pub const UART_READ: u32 = 0;
pub const UART_WRITE: u32 = 1;
pub const FLASH_READ: u32 = 2;
pub const FLASH_WRITE: u32 = 3;
pub const FLASH_ERASE: u32 = 4;
pub const FLASH_PAGE: usize = 256;
pub const FLASH_SECTOR: u32 = 4096;
pub const SETTINGS_BYTES: u32 = 64 * 1024;
const UART_BYTES: usize = 256;

pub fn keyboard_endpoint(allocated: u32, size: u16, otp_enabled: bool, zmk: bool) -> bool {
    allocated < u32::from(otp_enabled) + u32::from(zmk)
        && (usize::from(size) == BOOT_REPORT_BYTES || zmk)
}

pub struct UartQueue {
    bytes: [AtomicU8; UART_BYTES],
    write: AtomicU32,
    read: AtomicU32,
}

impl Default for UartQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl UartQueue {
    pub const fn new() -> Self {
        Self {
            bytes: [const { AtomicU8::new(0) }; UART_BYTES],
            write: AtomicU32::new(0),
            read: AtomicU32::new(0),
        }
    }

    pub fn push(&self, byte: u8) -> bool {
        let write = self.write.load(Ordering::Relaxed);
        let next = (write + 1) & 255;
        if next == self.read.load(Ordering::Acquire) {
            return false;
        }
        let Some(slot) = usize::try_from(write).ok().and_then(|i| self.bytes.get(i)) else {
            return false;
        };
        slot.store(byte, Ordering::Relaxed);
        self.write.store(next, Ordering::Release);
        true
    }

    pub fn pop(&self) -> Option<u8> {
        let read = self.read.load(Ordering::Relaxed);
        if read == self.write.load(Ordering::Acquire) {
            return None;
        }
        let byte = self
            .bytes
            .get(usize::try_from(read).ok()?)?
            .load(Ordering::Relaxed);
        self.read.store((read + 1) & 255, Ordering::Release);
        Some(byte)
    }
}

pub fn flash_span(offset: u32, length: usize) -> bool {
    u32::try_from(length)
        .ok()
        .and_then(|length| offset.checked_add(length))
        .is_some_and(|end| end <= SETTINGS_BYTES)
}

pub const KEYBOARD_REPORT_ID: u8 = 1;
pub const CONSUMER_REPORT_ID: u8 = 2;
pub const MOUSE_REPORT_ID: u8 = 3;
pub const BOOT_REPORT_BYTES: usize = 8;
pub const KEYBOARD_REPORT_BYTES: usize = 9;
pub const CONSUMER_REPORT_BYTES: usize = 13;
pub const MOUSE_REPORT_BYTES: usize = 10;

pub fn guard_report(private: bool, bytes: &mut [u8]) -> bool {
    if bytes.len() == BOOT_REPORT_BYTES {
        if private {
            bytes.fill(0);
        }
        return true;
    }
    let (id, length) = match bytes.first() {
        Some(&KEYBOARD_REPORT_ID) => (KEYBOARD_REPORT_ID, KEYBOARD_REPORT_BYTES),
        Some(&CONSUMER_REPORT_ID) => (CONSUMER_REPORT_ID, CONSUMER_REPORT_BYTES),
        Some(&MOUSE_REPORT_ID) => (MOUSE_REPORT_ID, MOUSE_REPORT_BYTES),
        _ => return false,
    };
    if bytes.len() != length {
        return false;
    }
    if private {
        bytes.fill(0);
        if let Some(first) = bytes.first_mut() {
            *first = id;
        }
    }
    true
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum MailboxState {
    Idle,
    Posted,
    Processing,
    Complete,
}

pub struct Mailbox {
    state: AtomicU32,
}
impl Default for Mailbox {
    fn default() -> Self {
        Self::new()
    }
}
impl Mailbox {
    pub const fn new() -> Self {
        Self {
            state: AtomicU32::new(MailboxState::Idle as u32),
        }
    }
    pub fn state(&self) -> MailboxState {
        match self.state.load(Ordering::Acquire) {
            0 => MailboxState::Idle,
            1 => MailboxState::Posted,
            2 => MailboxState::Processing,
            _ => MailboxState::Complete,
        }
    }
    pub fn advance(&self, from: MailboxState, to: MailboxState) -> bool {
        if !matches!(
            (from, to),
            (MailboxState::Idle, MailboxState::Posted)
                | (MailboxState::Posted, MailboxState::Processing)
                | (MailboxState::Processing, MailboxState::Complete)
                | (MailboxState::Complete, MailboxState::Idle)
        ) {
            return false;
        }
        self.state
            .compare_exchange(from as u32, to as u32, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

#[cfg(test)]
#[path = "bridge_tests.rs"]
mod tests;

pub const RIGHT_MASK: u64 = 0xe3e0f83e0;
pub const RESYNC_MS: u64 = 100;
pub const RESYNC_KEY_MS: u64 = 5;
pub const LINK_TIMEOUT_MS: u64 = 500;

pub struct RemoteState {
    raw: u64,
    seen: u64,
    forwarded: u64,
    last: u64,
    blocked: bool,
}
impl Default for RemoteState {
    fn default() -> Self {
        Self::new()
    }
}
impl RemoteState {
    pub const fn new() -> Self {
        Self {
            raw: 0,
            seen: 0,
            forwarded: 0,
            last: 0,
            blocked: true,
        }
    }
    fn reconcile(&mut self, now: u64, private: bool) {
        if now.saturating_sub(self.last) >= LINK_TIMEOUT_MS {
            self.raw = 0;
            self.seen = 0;
            self.blocked = true;
        }
        if private {
            self.blocked = true;
        }
        if !private && self.seen == RIGHT_MASK && self.raw == 0 {
            self.blocked = false;
        }
    }
    pub fn event(&mut self, position: u32, pressed: bool, now: u64, private: bool) -> bool {
        let Some(bit) = 1u64.checked_shl(position) else {
            return false;
        };
        if bit & RIGHT_MASK == 0 {
            return false;
        }
        self.reconcile(now, private);
        self.last = now;
        self.seen |= bit;
        self.raw = if pressed {
            self.raw | bit
        } else {
            self.raw & !bit
        };
        self.reconcile(now, private);
        if pressed && self.blocked {
            return false;
        }
        let changed = (self.forwarded & bit != 0) != pressed;
        self.forwarded = if pressed {
            self.forwarded | bit
        } else {
            self.forwarded & !bit
        };
        changed
    }

    pub fn releases(&mut self, now: u64, private: bool) -> u64 {
        self.reconcile(now, private);
        if self.blocked {
            let released = self.forwarded;
            self.forwarded = 0;
            released
        } else {
            0
        }
    }
}

pub fn idle_report(bytes: &mut [u8]) {
    if bytes.len() == MOUSE_REPORT_BYTES
        && bytes.first() == Some(&MOUSE_REPORT_ID)
        && let Some(relative_axes) = bytes.get_mut(2..)
    {
        relative_axes.fill(0);
    }
}
