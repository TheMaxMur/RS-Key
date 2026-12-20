// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Optional board input over the private owner pipe. One board per emulator process.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use rsk_device::presence::{Arbiter, Board, ButtonWait, Outcome};

use crate::signals::Signals;

static LEVEL: AtomicBool = AtomicBool::new(false);
static CANCEL: AtomicBool = AtomicBool::new(false);

pub fn enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var("RSK_EMU_BUTTON").as_deref() == Ok("1")
            && std::env::var("RSK_EMU_EVENTS").as_deref() == Ok("2")
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum Edge {
    Down,
    Up,
    Cancel,
}

pub fn edge(line: &str) -> Option<Edge> {
    match line {
        "button down" => Some(Edge::Down),
        "button up" => Some(Edge::Up),
        "button cancel" => Some(Edge::Cancel),
        _ => None,
    }
}

pub fn acknowledge(down: bool) {
    println!(r#"{{"button":{down}}}"#);
}

pub fn input(line: &str) -> bool {
    let Some(change) = edge(line) else {
        return false;
    };
    if change == Edge::Cancel {
        CANCEL.store(true, Ordering::Release);
    }
    let down = change == Edge::Down;
    LEVEL.store(down, Ordering::Release);
    acknowledge(down);
    true
}

pub fn level() -> bool {
    LEVEL.load(Ordering::Acquire)
}

pub fn cancelled() -> bool {
    CANCEL.swap(false, Ordering::AcqRel)
}

struct Native<'a> {
    start: Instant,
    signals: &'a Signals,
    lines: &'a Receiver<String>,
    arbiter: &'a Arbiter,
    answer: Option<bool>,
}

impl Board for Native<'_> {
    fn pressed(&mut self) -> bool {
        if self.answer == Some(true) {
            self.answer = None;
            true
        } else {
            level()
        }
    }

    fn now_us(&self) -> u64 {
        self.start.elapsed().as_micros() as u64
    }

    fn block_for_ms(&mut self, ms: u64) {
        match self.lines.recv_timeout(Duration::from_millis(ms)) {
            Ok(line) if crate::presence::current(&line) => {
                self.answer = Some(line.starts_with("touch "));
            }
            Err(RecvTimeoutError::Disconnected) => self.arbiter.set_cancel_requested(true),
            _ => {}
        }
        if self.signals.cancelled() || self.answer == Some(false) {
            self.arbiter.set_cancel_requested(true);
        }
    }
}

pub fn wait(
    button: &mut ButtonWait,
    signals: &Signals,
    lines: &Receiver<String>,
) -> Result<Outcome, ()> {
    let arbiter = Arbiter::new();
    let mut board = Native {
        start: Instant::now(),
        signals,
        lines,
        arbiter: &arbiter,
        answer: None,
    };
    if signals.cancelled() {
        return Ok(Outcome::Cancelled);
    }
    let outcome = button.wait(&arbiter, &mut board);
    if board.answer == Some(false) {
        return Err(());
    }
    Ok(outcome)
}

#[cfg(test)]
#[path = "button_tests.rs"]
mod tests;
