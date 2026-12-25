// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! The visitor's pointer as a finger on the panel. The page runs below real time,
//! so a quick click can start and end between two controller reads: each contact
//! and each lift is held until the firmware has had time to see it.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use rsk_emu_chip::panel::{HEIGHT, WIDTH};
use rsk_emu_chip::touch::Finger;

/// Longer than the 16 ms a modal screen polls at, and than its debounce.
const MIN_NS: u64 = 60_000_000;
/// A redraw can keep the firmware from the controller for longer than that, so it
/// must also have read each state often enough to debounce it.
const MIN_READS: u32 = 4;
/// Contacts waiting to be played; a PIN typed ahead of a slow host fits, a minute of clicks does not.
const QUEUE: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Edge {
    Down(u16, u16),
    Up,
}

#[derive(Default)]
struct State {
    edges: VecDeque<Edge>,
    /// Where the pointer is now, for a drag within the last contact.
    pointer: Option<(u16, u16)>,
    contact: Option<(u16, u16)>,
    since_ns: u64,
    reads: u32,
}

#[derive(Clone, Default)]
pub struct Pointer(Arc<Mutex<State>>);

impl Pointer {
    /// The pointer is pressed at a panel pixel, or has moved there while pressed.
    pub fn press(&self, x: u16, y: u16) {
        if usize::from(x) >= WIDTH || usize::from(y) >= HEIGHT {
            return;
        }
        let mut s = self.0.lock().unwrap();
        if s.pointer.replace((x, y)).is_none() {
            if s.edges.len() < QUEUE {
                s.edges.push_back(Edge::Down(x, y));
            } else {
                s.pointer = None;
            }
        }
    }

    pub fn release(&self) {
        let mut s = self.0.lock().unwrap();
        if s.pointer.take().is_some() {
            s.edges.push_back(Edge::Up);
        }
    }

    pub fn finger(&self) -> Box<dyn Finger> {
        Box::new(self.clone())
    }
}

impl Finger for Pointer {
    fn read(&mut self, now_ns: u64) -> Option<(u16, u16)> {
        let mut s = self.0.lock().unwrap();
        let settled = now_ns.saturating_sub(s.since_ns) >= MIN_NS && s.reads >= MIN_READS;
        s.reads = s.reads.saturating_add(1);
        match s.edges.front().copied() {
            Some(edge) if settled => {
                s.edges.pop_front();
                s.since_ns = now_ns;
                s.reads = 1;
                s.contact = match edge {
                    Edge::Down(x, y) => Some((x, y)),
                    Edge::Up => None,
                };
            }
            None if s.contact.is_some() => s.contact = s.pointer,
            _ => {}
        }
        s.contact
    }

    fn reboot(&mut self, _now_ns: u64) {
        *self.0.lock().unwrap() = State::default();
    }
}

#[cfg(test)]
#[path = "finger_tests.rs"]
mod tests;
