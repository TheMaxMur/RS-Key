// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Key-scan-only Piantor right half: no USB, store, OTP reads or applet state.

#![no_std]
#![no_main]

use embassy_rp::gpio::{Input, Level, Output, Pull};
use embassy_rp::uart::{Config, Uart};
use embassy_time::{Instant, Timer};
use panic_halt as _;
use rsk_keyboard::{Debounce, SCAN_MS, link, piantor};

macro_rules! inputs {
    ($pins:ident; $($pin:ident=$number:literal),*) => {
        [$(Input::new($pins.$pin, Pull::Up)),*]
    };
}

#[embassy_executor::main]
async fn main(_spawner: embassy_executor::Spawner) {
    let p = embassy_rp::init(Default::default());
    let mut config = Config::default();
    config.baudrate = piantor::BAUD;
    let mut uart = Uart::new_blocking(p.UART0, p.PIN_0, p.PIN_1, config);
    let inputs = rsk_keyboard::right_pin_map!(inputs, p);
    let _led = Output::new(p.PIN_25, Level::Low);
    let mut debounce = Debounce::new();
    let mut sequence = 0u16;
    let mut sent = 0;
    loop {
        let now = Instant::now().as_millis();
        let raw = inputs.iter().enumerate().fold(0, |keys, (index, pin)| {
            keys | (u32::from(pin.is_low()) << index)
        });
        let keys = debounce.sample(raw, now);
        if now.saturating_sub(sent) >= link::SEND_MS {
            if uart.blocking_write(&link::frame(sequence, keys)).is_ok() {
                sequence = sequence.wrapping_add(1);
            }
            sent = now;
        }
        Timer::after_millis(SCAN_MS).await;
    }
}
