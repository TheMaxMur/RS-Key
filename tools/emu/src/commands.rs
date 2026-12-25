// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Shared panel and inspection command grammar.

#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

pub const SRAM_BASE: u32 = 0x2000_0000;
pub const SRAM_LEN: u32 = 520 * 1024;
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Panel,
    PanelRead,
    PanelTouch { x: u16, y: u16, hold_ms: u64 },
    PanelRelease,
    PanelWake(bool),
    Status,
    Where,
    Begin,
    End,
    TransportBegin,
    TransportEnd,
    UsbReset,
    UsbDisconnect,
    UsbConnect,
    UsbControl([u8; 8]),
    Scan(Vec<u8>),
    Read { address: u32, length: u32 },
    Plant { address: u32, bytes: Vec<u8> },
    CutCycles(u64),
    CutProgram(u64),
    CutProgramCycles(u64),
}

pub fn parse(line: &str) -> Result<Command, String> {
    let args: Vec<_> = line.split_whitespace().collect();
    let number = |s: &str| s.parse::<u64>().map_err(|_| "invalid unsigned count");
    match args.as_slice() {
        ["panel"] => Ok(Command::Panel),
        ["panel-read"] => Ok(Command::PanelRead),
        ["panel-release"] => Ok(Command::PanelRelease),
        ["panel-wake", "down"] => Ok(Command::PanelWake(true)),
        ["panel-wake", "up"] => Ok(Command::PanelWake(false)),
        ["panel-touch", x, y, hold] => {
            let x = u16::try_from(number(x)?).map_err(|_| "touch X leaves panel")?;
            let y = u16::try_from(number(y)?).map_err(|_| "touch Y leaves panel")?;
            let hold_ms = number(hold)?;
            if usize::from(x) >= cfbk_ui::PANEL_W as usize || usize::from(y) >= cfbk_ui::PANEL_H as usize || hold_ms == 0 || hold_ms > 60_000 {
                return Err("touch leaves panel or hold is outside 1..60000 ms".into());
            }
            Ok(Command::PanelTouch { x, y, hold_ms })
        }
        ["status"] => Ok(Command::Status),
        ["where"] => Ok(Command::Where),
        ["begin"] => Ok(Command::Begin),
        ["end"] => Ok(Command::End),
        ["transport-begin"] => Ok(Command::TransportBegin),
        ["transport-end"] => Ok(Command::TransportEnd),
        ["usb-reset"] => Ok(Command::UsbReset),
        ["usb-disconnect"] => Ok(Command::UsbDisconnect),
        ["usb-connect"] => Ok(Command::UsbConnect),
        ["usb-control", hex] => {
            let setup = pattern(hex)?.try_into().map_err(|_| "SETUP needs 8 bytes")?;
            Ok(Command::UsbControl(setup))
        }
        ["scan", hex] => Ok(Command::Scan(pattern(hex)?)),
        ["read", addr, n] => {
            let address = u32::from_str_radix(addr.trim_start_matches("0x"), 16)
                .map_err(|_| "invalid SRAM address")?;
            let length = u32::try_from(number(n)?).map_err(|_| "read leaves SRAM")?;
            if length == 0
                || address < SRAM_BASE
                || u64::from(address) + u64::from(length) > u64::from(SRAM_BASE + SRAM_LEN)
            {
                return Err("read leaves SRAM".into());
            }
            Ok(Command::Read { address, length })
        }
        ["plant", addr, hex] => {
            let address = u32::from_str_radix(addr.trim_start_matches("0x"), 16)
                .map_err(|_| "invalid SRAM address")?;
            let bytes = pattern(hex)?;
            if address < SRAM_BASE
                || u64::from(address) + bytes.len() as u64 > u64::from(SRAM_BASE + SRAM_LEN)
            {
                return Err("plant leaves SRAM".into());
            }
            Ok(Command::Plant { address, bytes })
        }
        ["cut-cycles", n] => Ok(Command::CutCycles(number(n)?)),
        ["cut-program", n] => Ok(Command::CutProgram(number(n)?)),
        ["cut-program-cycles", n] => Ok(Command::CutProgramCycles(number(n)?)),
        _ => Err("expected panel, panel-read, panel-touch X Y HOLD_MS, panel-release, panel-wake up|down, status, where, begin, end, transport-begin, transport-end, usb-reset, usb-disconnect, usb-connect, usb-control SETUP_HEX, scan HEX, read ADDRESS N, plant ADDRESS HEX, cut-cycles N, cut-program N or cut-program-cycles N".into()),
    }
}

fn pattern(hex: &str) -> Result<Vec<u8>, String> {
    if hex.len() < 2 || hex.len() > 512 || !hex.len().is_multiple_of(2) {
        return Err("pattern needs 1..256 bytes in hex".into());
    }
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let s = std::str::from_utf8(pair).map_err(|_| "invalid hex")?;
            u8::from_str_radix(s, 16).map_err(|_| "invalid hex".into())
        })
        .collect()
}
