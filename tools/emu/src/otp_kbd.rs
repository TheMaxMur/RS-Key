// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! The keyboard interface's OTP frame protocol, over USB/IP.
//!
//! The 8-byte feature-report transport `ykman otp` speaks, and the reason the
//! keyboard interface exists at all beyond holding index 0. The protocol's state
//! machine is [`cfbk_otp::hid::OtpHid`] — the device's own — so what is here is the
//! board's half rewritten for this build: a plain mutex instead of a
//! critical-section one, and a task that hands each frame to the device thread
//! instead of a worker awaiting a `Signal`.
//!
//! Gesture tickets have a separate, opt-in queue for isolated guests.

use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use embassy_usb::class::hid::{ReportId, RequestHandler};
use embassy_usb::control::OutResponse;

use cfbk_otp::hid::{OtpHid, PAYLOAD_SIZE, REPORT_SIZE, SetOutcome, status_frame};

use crate::device::{Job, Jobs};
use crate::signals::Signals;

/// The state machine plus whatever is waiting on it. One mutex, because the USB
/// thread's control pipe and the task that runs commands are the only two
/// touchers and neither holds it across an await.
#[derive(Default)]
struct Shared {
    hid: OtpHid,
    /// Parked in `OtpKbd::next_request`; woken when a whole frame lands.
    waker: Option<Waker>,
}

/// A handle on the transport, cloneable into the request handler and the task.
#[derive(Clone, Default)]
pub struct OtpKbd(Arc<Mutex<Shared>>);

impl OtpKbd {
    pub fn reset(&self) {
        reset_keyboard();
        let mut s = self.0.lock().expect("otp mutex poisoned");
        let _ = s.hid.take_request();
        s.hid.scrub();
        // The dummy write returns the reader to idle and keeps the slot status.
        s.hid.set_report(&[0xff; REPORT_SIZE]);
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// The `RequestHandler` the keyboard interface is built with.
    pub fn handler(&self, signals: Arc<Signals>) -> OtpHandler {
        OtpHandler {
            shared: self.0.clone(),
            signals,
        }
    }

    /// Wait for the next complete frame the host wrote.
    async fn next_request(&self) -> (u8, [u8; PAYLOAD_SIZE]) {
        std::future::poll_fn(|cx: &mut Context<'_>| {
            let mut s = self.0.lock().expect("otp mutex poisoned");
            match s.hid.take_request() {
                Some((slot, payload)) => Poll::Ready((slot, *payload.expose())),
                None => {
                    s.waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        })
        .await
    }
}

/// Marshals the frame protocol's feature transfers in and out of the state
/// machine. Synchronous, because `embassy-usb` calls it from the control pipe.
pub struct OtpHandler {
    shared: Arc<Mutex<Shared>>,
    signals: Arc<Signals>,
}

impl RequestHandler for OtpHandler {
    fn set_report(&mut self, id: ReportId, data: &[u8]) -> OutResponse {
        // Only feature reports carry the frame protocol; accept (ignore) the LED
        // output report a host may send.
        if !matches!(id, ReportId::Feature(_)) {
            return OutResponse::Accepted;
        }
        let mut s = self.shared.lock().expect("otp mutex poisoned");
        let outcome = s.hid.set_report(data);
        // The host moved on — a new command, or the dummy write. A YubiKey lets
        // either supersede a challenge still waiting for its touch, and not
        // honouring that is what made KeePassXC treat the key as broken.
        if outcome.ends_touch_wait() {
            self.signals.cancel_otp();
        }
        if outcome == SetOutcome::Frame
            && let Some(w) = s.waker.take()
        {
            w.wake();
        }
        OutResponse::Accepted
    }

    fn get_report(&mut self, id: ReportId, buf: &mut [u8]) -> Option<usize> {
        if !matches!(id, ReportId::Feature(_)) || buf.len() < REPORT_SIZE {
            return None;
        }
        let mut out = [0u8; REPORT_SIZE];
        let up = self.signals.up_pending_for(crate::signals::SCOPE_OTP);
        self.shared
            .lock()
            .expect("otp mutex poisoned")
            .hid
            .get_report(&mut out, up);
        buf[..REPORT_SIZE].copy_from_slice(&out);
        Some(REPORT_SIZE)
    }
}

/// Run frames as they arrive, forever — the emulator's half of what the board's
/// worker does when it wakes on `OTP_REQ`.
pub async fn run(otp: OtpKbd, jobs: Jobs, signals: Arc<Signals>) {
    // Seed the status frame before the host's first poll. An idle GET_REPORT is
    // the very first thing `ykman` issues, and the machine's default is a
    // plausible record rather than this device's.
    if let Some(record) = crate::usbip_stack::run_job(&jobs, Job::OtpStatus).await
        && record.len() == 7
    {
        let mut r = [0u8; 7];
        r.copy_from_slice(&record);
        otp.0
            .lock()
            .expect("otp mutex poisoned")
            .hid
            .set_status(status_frame(r));
    }
    loop {
        let (slot, payload) = otp.next_request().await;
        let epoch = crate::usbip_driver::epoch();
        // Scope the touch wait this command may start to the OTP transport, so a
        // host that abandons it cannot also end a FIDO ceremony on the same
        // presence backend.
        signals.begin_otp();
        let out = crate::usbip_stack::run_job(
            &jobs,
            Job::OtpHid {
                slot,
                payload: payload.to_vec(),
            },
        )
        .await;
        signals.end_otp();
        if crate::usbip_driver::epoch() != epoch {
            continue;
        }
        // `status ‖ body` — the device thread answers on one channel, and the
        // status frame is fixed-width, so the split is the report size.
        let Some(out) = out.filter(|v| v.len() >= REPORT_SIZE) else {
            continue;
        };
        let mut status = [0u8; REPORT_SIZE];
        status.copy_from_slice(&out[..REPORT_SIZE]);
        otp.0
            .lock()
            .expect("otp mutex poisoned")
            .hid
            .finish_response(status, &out[REPORT_SIZE..]);
    }
}

type Ticket = ([u8; cfbk_otp::ticket::MAX_TICKET], usize, bool);

struct Pending {
    bytes: cfbk_secret::Secret<[u8; cfbk_otp::ticket::MAX_TICKET]>,
    length: usize,
    encode: bool,
    position: usize,
}

static KEYBOARD: Mutex<Option<Pending>> = Mutex::new(None);

pub(super) const KEYBOARD_ENV: &str = "CFBK_EMU_KEYBOARD";

pub(super) fn requested() -> bool {
    std::env::var(KEYBOARD_ENV).as_deref() == Ok("isolated")
}

pub fn typing() -> bool {
    static TYPING: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *TYPING.get_or_init(|| crate::button::enabled() && requested())
}

fn reset_keyboard() {
    *KEYBOARD.lock().expect("keyboard mutex poisoned") = None;
}

pub fn gesture(make: impl FnOnce() -> Option<Ticket>) {
    if !typing() {
        return;
    }
    let mut queue = KEYBOARD.lock().expect("keyboard mutex poisoned");
    if queue.is_none()
        && let Some((bytes, length, encode)) = make()
    {
        *queue = Some(Pending {
            bytes: cfbk_secret::Secret::new(bytes),
            length,
            encode,
            position: 0,
        });
    }
}

fn next_key(queue: &mut Option<Pending>) -> Option<[u8; cfbk_usb::kbd::KEYBOARD_REPORT_SIZE]> {
    let pending = queue.as_mut()?;
    let result = pending
        .bytes
        .expose()
        .get(pending.position)
        .and_then(|byte| cfbk_usb::kbd::keystroke(*byte, pending.encode));
    pending.position += 1;
    if pending.position >= pending.length {
        *queue = None;
    }
    result
}

pub async fn write_keys(
    writer: &mut embassy_usb::class::hid::HidWriter<'_, crate::usbip_driver::UsbIpDriver, 8>,
) {
    if !typing() {
        std::future::pending::<()>().await;
    }
    loop {
        embassy_time::Timer::after_millis(10).await;
        let key = next_key(&mut KEYBOARD.lock().expect("keyboard mutex poisoned"));
        if let Some(report) = key {
            if writer.write(&report).await.is_err() {
                reset_keyboard();
                continue;
            }
            embassy_time::Timer::after_millis(10).await;
            if writer.write(&[0; 8]).await.is_err() {
                reset_keyboard();
            }
        }
    }
}

#[cfg(test)]
#[path = "otp_kbd_tests.rs"]
mod tests;
