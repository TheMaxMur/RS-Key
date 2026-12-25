// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Opt-in laboratory control, separate from the USB device the image exposes.

#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{self, Sender};

use super::sockets::Request;

pub use crate::commands::{Command, SRAM_BASE, SRAM_LEN, parse};
pub const PAINT: u8 = 0xA5;
const MAX_LINE: u64 = 4096;

pub fn listen(listener: TcpListener, chip: Sender<Request>) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let chip = chip.clone();
        std::thread::spawn(move || {
            if let Err(e) = serve(stream, &chip) {
                eprintln!("emu: inspection client: {e}");
            }
        });
    }
}

fn serve(mut stream: TcpStream, chip: &Sender<Request>) -> std::io::Result<()> {
    let mut line = String::new();
    BufReader::new(stream.try_clone()?)
        .take(MAX_LINE + 1)
        .read_line(&mut line)?;
    let result = if line.len() as u64 > MAX_LINE || !line.ends_with('\n') {
        Err("inspection request too long or unterminated".into())
    } else {
        parse(&line).and_then(|command| {
            let (reply, rx) = mpsc::channel();
            chip.send(Request::Inspect { command, reply })
                .map_err(|_| "chip is gone")?;
            rx.recv().map_err(|_| String::from("chip is gone"))?
        })
    };
    match result {
        Ok(body) => writeln!(stream, "ok {body}"),
        Err(e) => writeln!(stream, "error {e}"),
    }
}

#[derive(Clone)]
pub struct Stack {
    pub low: u32,
    pub top: u32,
    pub initial_sp: u32,
    pub min_sp: u32,
}

pub struct Stacks {
    pub secure: [Stack; 2],
    pub nonsecure: Option<Stack>,
}

impl Stack {
    pub fn checked(
        low: u32,
        top: u32,
        sp: u32,
        symbol_low: u32,
        name: &str,
    ) -> Result<Self, String> {
        if !(SRAM_BASE..SRAM_BASE + SRAM_LEN).contains(&low)
            || low < symbol_low
            || top > SRAM_BASE + SRAM_LEN
            || !(low..=top).contains(&sp)
        {
            return Err(format!("{name} is outside its ELF stack: {sp:#x}"));
        }
        Ok(Self {
            low,
            top,
            initial_sp: sp,
            min_sp: sp,
        })
    }

    pub fn sample(&mut self, sp: u32) {
        self.min_sp = self.min_sp.min(sp);
    }
}

#[cfg(test)]
#[path = "inspect_tests.rs"]
mod tests;
