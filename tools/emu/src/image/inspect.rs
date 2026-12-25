// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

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
use rsk_emu_chip::stacks;
// The command grammar also builds in the native worker, without the board crate.
const _: () = assert!(SRAM_BASE == stacks::SRAM_BASE && SRAM_LEN == stacks::SRAM_LEN);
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

#[cfg(test)]
#[path = "inspect_tests.rs"]
mod tests;
