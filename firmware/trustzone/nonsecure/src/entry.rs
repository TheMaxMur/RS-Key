// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

#![no_std]
#![no_main]

#[cfg(feature = "zmk")]
compile_error!("the ZMK runtime is a static library; use scripts/build.sh --features zmk");

#[cortex_m_rt::entry]
fn main() -> ! {
    firmware_ns::run()
}
