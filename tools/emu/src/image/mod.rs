// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! `--image`: the firmware's own ELF on an emulated RP2350, behind the ports the
//! applet stack serves. The board itself is `rsk-emu-chip`; this is its host.

mod board;
pub(crate) mod inspect;
mod sockets;
mod taps;
mod transport;
#[cfg(feature = "raw-sdl")]
mod window;

pub(crate) use rsk_emu_chip::elf;
use rsk_emu_chip::{flash, otp};

pub use board::{Clock, Options, run};

pub(crate) fn valid_store_size(bytes: u64, otp_bytes: u64) -> bool {
    flash::valid_size(bytes) && otp_bytes == (otp::ROWS * 4) as u64
}
