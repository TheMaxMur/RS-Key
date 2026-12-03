// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Secure GPIO sampling and local PIN input for Piantor 36.

#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

use core::cell::RefCell;
use embassy_rp::gpio::Input;
use embassy_rp::peripherals::UART0;
use embassy_rp::uart::{Blocking, Uart};
use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use embassy_time::{Duration, Instant, Timer, block_for};
use rsk_keyboard::{
    Debounce, HALF_KEYS, SCAN_MS,
    capture::{Capture, Mode, Outcome, Scope},
    link, piantor,
};
use rsk_sdk::presence::PinPurpose;
use rsk_sdk::{PinEntry, Presence, UserPresence};

struct State {
    capture: Capture,
    local: u32,
    remote: u32,
    receiver: link::Receiver,
}

static STATE: Mutex<CriticalSectionRawMutex, RefCell<State>> = Mutex::new(RefCell::new(State {
    capture: Capture::new(),
    local: 0,
    remote: 0,
    receiver: link::Receiver::new(),
}));

fn with_state<T>(f: impl FnOnce(&mut State) -> T) -> T {
    STATE.lock(|state| f(&mut state.borrow_mut()))
}

pub fn snapshot() -> u64 {
    with_state(|state| state.capture.snapshot(state.local, state.remote))
}

pub fn private() -> bool {
    with_state(|state| state.capture.private())
}

pub fn revoke() {
    with_state(|state| {
        state.capture.cancel(false);
        state.receiver.disconnect();
        state.remote = 0;
    });
}

pub fn indicator(now: u64) -> Option<bool> {
    with_state(|state| match state.capture.mode() {
        Mode::Typing => Some(false),
        Mode::Await(_) => Some(now % 1_000 < 100),
        Mode::Select(_) | Mode::Release(_) => Some(now % 1_000 < 300),
        Mode::Pin(_) => {
            let pulse = now % 2_500;
            Some(pulse / 250 < (state.capture.page() as u64 + 1) && pulse % 250 < 100)
        }
        Mode::Shield | Mode::Exit => Some(true),
    })
}

macro_rules! inputs {
    ($pins:ident; $($pin:ident=$number:literal),*) => {
        [$(embassy_rp::gpio::Input::new($pins.$pin, embassy_rp::gpio::Pull::Up)),*]
    };
}
pub(crate) use inputs;

fn sample(inputs: &[Input<'static>; HALF_KEYS]) -> u32 {
    inputs.iter().enumerate().fold(0, |keys, (index, pin)| {
        keys | (u32::from(pin.is_low()) << index)
    })
}

#[cfg(not(feature = "zmk"))]
#[embassy_executor::task]
pub async fn scan(inputs: [Input<'static>; HALF_KEYS], mut uart: Uart<'static, Blocking>) {
    let mut debounce = Debounce::new();
    loop {
        let now = Instant::now().as_millis();
        let local = debounce.sample(sample(&inputs), now);
        // Bound each poll even when a faulty peer continuously drives RX.
        for _ in 0..32 {
            if rp_pac::UART0.uartfr().read().rxfe() {
                break;
            }
            let mut byte = [0];
            match uart.blocking_read(&mut byte) {
                Ok(()) => with_state(|state| {
                    state
                        .receiver
                        .push(byte.into_iter().next().unwrap_or(0), now)
                }),
                Err(_) => with_state(|state| state.receiver.disconnect()),
            }
        }
        with_state(|state| {
            state.local = local;
            state.remote = state.receiver.state(now);
            state.capture.sample(local, state.remote, now);
        });
        Timer::after_millis(SCAN_MS).await;
    }
}

pub struct KeyboardPresence {
    button: crate::presence::ButtonPresence,
}

impl KeyboardPresence {
    pub fn new(button: crate::presence::ButtonPresence) -> Self {
        Self { button }
    }
    pub fn poll_pressed(&mut self) -> bool {
        self.button.poll_pressed()
    }

    fn wait(&mut self, scope: Scope, min: usize, out: &mut [u8]) -> Outcome {
        let started = Instant::now();
        let timeout = Duration::from_millis(u64::from(crate::presence::presence_timeout_ms()));
        crate::presence::set_up_pending(true);
        with_state(|state| state.capture.begin(scope, min, out.len()));
        let result = loop {
            crate::trustzone::usb::observe();
            if crate::presence::cancel_requested() || !crate::trustzone::usb::admitted() {
                with_state(|state| state.capture.cancel(false));
            } else if started.elapsed() >= timeout {
                with_state(|state| state.capture.cancel(true));
            }
            let result = with_state(|state| state.capture.take(out));
            if result != Outcome::Waiting {
                break result;
            }
            block_for(Duration::from_millis(SCAN_MS));
        };
        crate::presence::set_up_pending(false);
        crate::presence::set_cancel_requested(false);
        result
    }

    fn collect(&mut self, scope: Scope, min: usize, out: &mut [u8]) -> PinEntry {
        match self.wait(scope, min, out) {
            Outcome::Entered(len) => PinEntry::Entered(len),
            Outcome::Timeout => PinEntry::Timeout,
            Outcome::Declined => PinEntry::Declined,
            Outcome::Cancelled | Outcome::Waiting | Outcome::Confirmed => PinEntry::Cancelled,
        }
    }
}

impl UserPresence for KeyboardPresence {
    fn request(&mut self, confirm: rsk_sdk::Confirm<'_>) -> Presence {
        let _ = confirm;
        match self.wait(Scope::Touch, 0, &mut []) {
            Outcome::Confirmed => Presence::Confirmed,
            Outcome::Declined => Presence::Declined,
            Outcome::Waiting | Outcome::Entered(_) | Outcome::Cancelled | Outcome::Timeout => {
                Presence::Timeout
            }
        }
    }

    fn request_ceremony(&mut self, _confirm: rsk_sdk::Confirm<'_>) -> Presence {
        match self.wait(Scope::Touch, 0, &mut []) {
            Outcome::Confirmed => Presence::Confirmed,
            Outcome::Timeout => Presence::Timeout,
            Outcome::Declined => Presence::Declined,
            Outcome::Waiting | Outcome::Entered(_) | Outcome::Cancelled => Presence::Cancelled,
        }
    }

    fn uv_available(&self) -> bool {
        true
    }
    fn collect_pin(&mut self, min: usize, out: &mut [u8]) -> PinEntry {
        self.collect(Scope::Fido, min, out)
    }
    fn collect_device_pin(&mut self, min: usize, out: &mut [u8]) -> PinEntry {
        self.collect(Scope::Device, min, out)
    }
    fn collect_app_pin(&mut self, purpose: PinPurpose, min: usize, out: &mut [u8]) -> PinEntry {
        let scope = match purpose {
            PinPurpose::OpenPgpSign | PinPurpose::OpenPgp => Scope::OpenPgp,
            PinPurpose::OpenPgpAdmin => Scope::OpenPgpAdmin,
            PinPurpose::Piv => Scope::Piv,
        };
        self.collect(scope, min, out)
    }
}

pub fn uart(
    p: embassy_rp::Peri<'static, UART0>,
    tx: embassy_rp::Peri<'static, embassy_rp::peripherals::PIN_0>,
    rx: embassy_rp::Peri<'static, embassy_rp::peripherals::PIN_1>,
) -> Uart<'static, Blocking> {
    let mut config = embassy_rp::uart::Config::default();
    config.baudrate = if cfg!(feature = "zmk") {
        115_200
    } else {
        piantor::BAUD
    };
    Uart::new_blocking(p, tx, rx, config)
}

#[cfg(feature = "zmk")]
pub static RX: rsk_keyboard::bridge::UartQueue = rsk_keyboard::bridge::UartQueue::new();
#[cfg(feature = "zmk")]
pub static TX: rsk_keyboard::bridge::UartQueue = rsk_keyboard::bridge::UartQueue::new();

#[cfg(feature = "zmk")]
#[embassy_executor::task]
pub async fn scan(inputs: [Input<'static>; HALF_KEYS], mut uart: Uart<'static, Blocking>) {
    let mut debounce = Debounce::new();
    loop {
        let now = Instant::now().as_millis();
        let local = debounce.sample(sample(&inputs), now);
        for _ in 0..32 {
            if rp_pac::UART0.uartfr().read().rxfe() {
                break;
            }
            let mut byte = [0];
            if uart.blocking_read(&mut byte).is_ok() {
                let [byte] = byte;
                let _ = RX.push(byte);
            }
        }
        for _ in 0..32 {
            if rp_pac::UART0.uartfr().read().txff() {
                break;
            }
            let Some(byte) = TX.pop() else {
                break;
            };
            let _ = uart.blocking_write(&[byte]);
        }
        let snapshot = with_state(|state| {
            state.local = local;
            state.remote = 0;
            state.capture.sample(local, 0, now);
            state.capture.snapshot(local, 0)
        });
        crate::trustzone::zmk::publish(snapshot);
        Timer::after_millis(SCAN_MS).await;
    }
}

#[cfg(feature = "zmk")]
pub fn settings(operation: u32, offset: u32, bytes: &mut [u8]) -> u32 {
    crate::flash_storage::zmk_settings(operation, offset, bytes)
}
