// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

use core::cell::RefCell;
use embassy_sync::{
    blocking_mutex::{Mutex, raw::CriticalSectionRawMutex},
    signal::Signal,
};
use embassy_usb::{
    class::hid::{ReportId, RequestHandler},
    control::OutResponse,
};
use rsk_otp::hid::{OtpHid, REPORT_SIZE};

use crate::{abi, exchange, rsk_tz_control};
use {crate::Drv, embassy_usb::class::hid::HidWriter};

static HID: Mutex<CriticalSectionRawMutex, RefCell<OtpHid>> =
    Mutex::new(RefCell::new(OtpHid::new()));
static REQUEST: Signal<CriticalSectionRawMutex, ()> = Signal::new();
#[cfg(all(feature = "split-keyboard", not(feature = "zmk")))]
static REPORT: Mutex<CriticalSectionRawMutex, RefCell<[u8; 8]>> = Mutex::new(RefCell::new([0; 8]));
#[cfg(all(feature = "split-keyboard", not(feature = "zmk")))]
static PROTOCOL: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
#[cfg(all(feature = "split-keyboard", not(feature = "zmk")))]
static IDLE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(u32::MAX);
pub struct Handler;

impl RequestHandler for Handler {
    #[cfg(all(feature = "split-keyboard", not(feature = "zmk")))]
    fn get_protocol(&self) -> embassy_usb::class::hid::HidProtocolMode {
        if PROTOCOL.load(core::sync::atomic::Ordering::Relaxed) {
            embassy_usb::class::hid::HidProtocolMode::Boot
        } else {
            embassy_usb::class::hid::HidProtocolMode::Report
        }
    }

    #[cfg(all(feature = "split-keyboard", not(feature = "zmk")))]
    fn set_protocol(&mut self, protocol: embassy_usb::class::hid::HidProtocolMode) -> OutResponse {
        PROTOCOL.store(
            protocol == embassy_usb::class::hid::HidProtocolMode::Boot,
            core::sync::atomic::Ordering::Relaxed,
        );
        OutResponse::Accepted
    }

    #[cfg(all(feature = "split-keyboard", not(feature = "zmk")))]
    fn set_idle_ms(&mut self, _id: Option<ReportId>, duration: u32) {
        IDLE.store(duration, core::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(all(feature = "split-keyboard", not(feature = "zmk")))]
    fn get_idle_ms(&mut self, _id: Option<ReportId>) -> Option<u32> {
        Some(IDLE.load(core::sync::atomic::Ordering::Relaxed))
    }

    fn set_report(&mut self, id: ReportId, data: &[u8]) -> OutResponse {
        if !matches!(id, ReportId::Feature(_)) {
            return OutResponse::Accepted;
        }
        let result = HID.lock(|cell| cell.borrow_mut().set_report(data));
        if result.ends_touch_wait() {
            // SAFETY: Secure owns the scope and only cancels its OTP presence wait.
            unsafe {
                rsk_tz_control(abi::CANCEL_OTP, 0);
            }
        }
        if result == rsk_otp::hid::SetOutcome::Frame {
            REQUEST.signal(());
        }
        OutResponse::Accepted
    }
    fn get_report(&mut self, id: ReportId, out: &mut [u8]) -> Option<usize> {
        #[cfg(all(feature = "split-keyboard", not(feature = "zmk")))]
        if matches!(id, ReportId::In(0)) {
            let out = out.get_mut(..8)?;
            REPORT.lock(|report| out.copy_from_slice(&*report.borrow()));
            return Some(8);
        }
        if !matches!(id, ReportId::Feature(_)) {
            return None;
        }
        let out = out.get_mut(..REPORT_SIZE)?;
        // SAFETY: this gateway returns only the pending-touch status bit.
        let pending = unsafe { rsk_tz_control(abi::OTP_PENDING, 0) != 0 };
        let status = super::session::control(abi::OTP_STATUS, 0);
        if status == abi::INVALID {
            return None;
        }
        let [sequence, slots, pad, idle] = status.to_le_bytes();
        let (major, minor, patch) = rsk_otp::VERSION;
        let status = [0, major, minor, patch, sequence, slots, pad, idle];
        let mut report = [0u8; REPORT_SIZE];
        HID.lock(|cell| {
            let mut hid = cell.borrow_mut();
            hid.set_status(status);
            hid.get_report(&mut report, pending);
        });
        out.copy_from_slice(&report);
        Some(REPORT_SIZE)
    }
}

#[embassy_executor::task]
pub async fn commands() {
    loop {
        REQUEST.wait().await;
        let Some((slot, payload)) = HID.lock(|cell| cell.borrow_mut().take_request()) else {
            continue;
        };
        let mut request = rsk_secret::Secret::<[u8; abi::OTP_REQUEST_LEN]>::zeroed();
        let [command, data @ ..] = request.expose_mut();
        *command = slot;
        data.copy_from_slice(payload.expose());
        let mut buffer = [0u8; 128];
        let mut response = rsk_secret::WipeGuard::new(&mut buffer);
        let reply =
            exchange::<{ super::FIDO_REPLY_BYTES }>(abi::OTP, 0, request.expose(), &mut response)
                .await;
        if let Some((status, body)) = response
            .get(..reply.len)
            .and_then(|b| b.split_first_chunk::<REPORT_SIZE>())
        {
            HID.lock(|cell| cell.borrow_mut().finish_response(*status, body));
        }
    }
}

pub(crate) fn take_character() -> u32 {
    // SAFETY: Secure returns only an authorized OTP byte and consumes its queue slot.
    unsafe { rsk_tz_control(abi::KEYBOARD_CHAR, 0) }
}

#[embassy_executor::task]
#[cfg(any(not(feature = "split-keyboard"), feature = "zmk"))]
pub async fn run(mut writer: HidWriter<'static, Drv, 8>) {
    loop {
        let epoch = super::session::epoch();
        #[cfg(feature = "zmk")]
        if !crate::zmk::typing_idle() {
            embassy_time::Timer::after_millis(1).await;
            continue;
        }
        let character = take_character();
        if character & abi::KEY_PRESENT != 0 {
            let Ok(byte) = u8::try_from(character & 0xff) else {
                continue;
            };
            if let Some(press) = rsk_usb::kbd::keystroke(byte, character & abi::KEY_ENCODE != 0) {
                super::usb::bind_response_epoch(super::usb::Transport::Keyboard, epoch);
                let _ = writer.write(&press).await;
                embassy_time::Timer::after_millis(10).await;
                let _ = writer.write(&[0; 8]).await;
            }
        }
        embassy_time::Timer::after_millis(10).await;
    }
}

#[cfg(all(feature = "split-keyboard", not(feature = "zmk")))]
#[embassy_executor::task]
pub async fn run(mut writer: HidWriter<'static, Drv, 8>) {
    let mut layout = rsk_keyboard::layout::Layout::new();
    let mut last = [0; 8];
    let mut epoch = super::session::epoch();
    let mut otp = None;
    let mut next_otp = embassy_time::Instant::now();
    let mut sent = embassy_time::Instant::now();
    loop {
        let current_epoch = super::session::epoch();
        if current_epoch != epoch {
            layout.reset();
            otp = None;
            last = [0xff; 8];
            epoch = current_epoch;
            PROTOCOL.store(false, core::sync::atomic::Ordering::Relaxed);
            IDLE.store(u32::MAX, core::sync::atomic::Ordering::Relaxed);
            REPORT.lock(|report| *report.borrow_mut() = [0; 8]);
        }
        let mut bytes = [0; 8];
        let snapshot =
            if super::usb::transfer(rsk_usb::usb_abi::KEYBOARD_STATE, epoch, &mut bytes) == 8 {
                u64::from_le_bytes(bytes)
            } else {
                rsk_keyboard::PRIVATE
            };
        let now = embassy_time::Instant::now();
        let mut report = layout.update(snapshot, now.as_millis());
        if snapshot != 0 || report != [0; 8] {
            otp = None;
        } else if now >= next_otp {
            if otp.take().is_none() {
                let character = take_character();
                if character & abi::KEY_PRESENT != 0
                    && let Ok(byte) = u8::try_from(character & 0xff)
                {
                    otp = rsk_usb::kbd::keystroke(byte, character & abi::KEY_ENCODE != 0);
                }
                report = otp.unwrap_or([0; 8]);
            }
            next_otp = now + embassy_time::Duration::from_millis(10);
        } else if let Some(press) = otp {
            report = press;
        }
        let idle = IDLE.load(core::sync::atomic::Ordering::Relaxed);
        if report != last || (idle != u32::MAX && sent.elapsed().as_millis() >= u64::from(idle)) {
            super::usb::bind_response_epoch(super::usb::Transport::Keyboard, epoch);
            if writer.write(&report).await.is_ok() {
                last = report;
                sent = embassy_time::Instant::now();
                REPORT.lock(|value| *value.borrow_mut() = report);
            }
        }
        embassy_time::Timer::after_millis(1).await;
    }
}
