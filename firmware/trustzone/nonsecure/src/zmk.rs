// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! ZMK's HID reports share the existing authenticated USB transport.

use core::cell::RefCell;
use core::sync::atomic::{AtomicU32, Ordering};
use embassy_sync::{
    blocking_mutex::{Mutex, raw::CriticalSectionRawMutex},
    channel::Channel,
};
use embassy_usb::{
    class::hid::{self, HidProtocolMode, HidWriter, ReportId, RequestHandler},
    control::OutResponse,
};
use rsk_keyboard::bridge as board;
use static_cell::StaticCell;

#[derive(Clone, Copy)]
struct Report {
    length: usize,
    bytes: [u8; 64],
}
impl Report {
    const EMPTY: Self = Self {
        length: 0,
        bytes: [0; 64],
    };
}
static QUEUE: Channel<CriticalSectionRawMutex, Report, 32> = Channel::new();
const fn neutral(id: u8, length: usize) -> Report {
    let mut report = Report::EMPTY;
    let [first, ..] = &mut report.bytes;
    *first = id;
    report.length = length;
    report
}
const NEUTRAL: [Report; 4] = [
    neutral(0, board::BOOT_REPORT_BYTES),
    neutral(board::KEYBOARD_REPORT_ID, board::KEYBOARD_REPORT_BYTES),
    neutral(board::CONSUMER_REPORT_ID, board::CONSUMER_REPORT_BYTES),
    neutral(board::MOUSE_REPORT_ID, board::MOUSE_REPORT_BYTES),
];
static REPORTS: Mutex<CriticalSectionRawMutex, RefCell<[Report; 4]>> =
    Mutex::new(RefCell::new(NEUTRAL));
static PROTOCOL: AtomicU32 = AtomicU32::new(1);
static IDLE: AtomicU32 = AtomicU32::new(u32::MAX);
static STATUS: AtomicU32 = AtomicU32::new(0);
static LEDS: AtomicU32 = AtomicU32::new(0);

unsafe extern "C" {
    fn rsk_zmk_descriptor(length: *mut usize) -> *const u8;
}

pub fn descriptor() -> &'static [u8] {
    let mut length = 0;
    // SAFETY: the linked ZMK module returns its static NS descriptor and writes this local length.
    let pointer = unsafe { rsk_zmk_descriptor(&mut length) };
    assert!(!pointer.is_null() && length <= 512);
    // SAFETY: ZMK's descriptor has static lifetime in the same NS image.
    unsafe { core::slice::from_raw_parts(pointer, length) }
}

pub fn protocol() -> HidProtocolMode {
    if PROTOCOL.load(Ordering::Acquire) == 0 {
        HidProtocolMode::Boot
    } else {
        HidProtocolMode::Report
    }
}
pub fn set_protocol(protocol: HidProtocolMode) {
    PROTOCOL.store(
        u32::from(protocol == HidProtocolMode::Report),
        Ordering::Release,
    );
}
pub fn idle() -> u32 {
    IDLE.load(Ordering::Acquire)
}
pub fn set_idle(value: u32) {
    IDLE.store(value, Ordering::Release);
}
pub fn set_status(value: u32) {
    STATUS.store(value, Ordering::Release);
}
pub fn set_leds(data: &[u8]) -> OutResponse {
    let byte = match data {
        [value] | [1, value] => *value,
        _ => return OutResponse::Rejected,
    };
    LEDS.store(u32::from(byte), Ordering::Release);
    OutResponse::Accepted
}
fn snapshot() -> u64 {
    let mut bytes = [0; 8];
    if super::usb::transfer(
        rsk_usb::usb_abi::KEYBOARD_STATE,
        super::session::epoch(),
        &mut bytes,
    ) == 8
    {
        u64::from_le_bytes(bytes)
    } else {
        rsk_keyboard::PRIVATE
    }
}

pub fn typing_idle() -> bool {
    snapshot() == 0
        && REPORTS.lock(|reports| {
            reports.borrow().iter().all(|report| {
                let skip = usize::from(report.length != 8);
                report
                    .bytes
                    .get(skip..report.length)
                    .is_some_and(|body| body.iter().all(|byte| *byte == 0))
            })
        })
}

pub fn get_report(id: u8, out: &mut [u8]) -> Option<usize> {
    let private = snapshot() & rsk_keyboard::PRIVATE != 0;
    REPORTS.lock(|reports| {
        let reports = reports.borrow();
        let report = reports.get(usize::from(id))?;
        let target = out.get_mut(..report.length)?;
        target.copy_from_slice(report.bytes.get(..report.length)?);
        if private {
            let skip = usize::from(id != 0);
            target.get_mut(skip..)?.fill(0);
        }
        Some(report.length)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn rsk_zmk_protocol() -> u32 {
    PROTOCOL.load(Ordering::Acquire)
}
#[unsafe(no_mangle)]
pub extern "C" fn rsk_zmk_status() -> u32 {
    STATUS.load(Ordering::Acquire)
}
#[unsafe(no_mangle)]
pub extern "C" fn rsk_zmk_leds() -> u32 {
    LEDS.load(Ordering::Acquire)
}
#[unsafe(no_mangle)]
/// # Safety
/// `report_pointer` must address `length` live NS bytes during this call.
pub unsafe extern "C" fn rsk_zmk_send(report_pointer: *const u8, length: usize) -> i32 {
    let mut report = Report::EMPTY;
    let Some(target) = report.bytes.get_mut(..length) else {
        return -22;
    };
    if length == 0 || report_pointer.is_null() {
        return -22;
    }
    // SAFETY: the ZMK caller supplies its live NS report, bounded above by the fixed destination.
    target.copy_from_slice(unsafe { core::slice::from_raw_parts(report_pointer, length) });
    report.length = length;
    if QUEUE.try_send(report).is_err() {
        -11
    } else {
        0
    }
}

fn remember(report: Report) {
    let id = if report.length == 8 {
        0
    } else {
        usize::from(report.bytes.first().copied().unwrap_or(0))
    };
    REPORTS.lock(|reports| {
        if let Some(slot) = reports.borrow_mut().get_mut(id) {
            *slot = report;
        }
    });
}

#[embassy_executor::task]
pub async fn run(mut writer: HidWriter<'static, super::Drv, 64>) {
    let mut epoch = super::session::epoch();
    let mut private = false;
    let mut last = Report::EMPTY;
    let mut sent = embassy_time::Instant::now();
    loop {
        let current = super::session::epoch();
        if current != epoch {
            epoch = current;
            set_protocol(HidProtocolMode::Report);
            set_idle(u32::MAX);
            while QUEUE.try_receive().is_ok() {}
            REPORTS.lock(|reports| *reports.borrow_mut() = NEUTRAL);
            last = Report::EMPTY;
        }
        let mut bytes = [0; 8];
        let snapshot =
            if super::usb::transfer(rsk_usb::usb_abi::KEYBOARD_STATE, epoch, &mut bytes) == 8 {
                u64::from_le_bytes(bytes)
            } else {
                rsk_keyboard::PRIVATE
            };
        let protected = snapshot & rsk_keyboard::PRIVATE != 0;
        if protected && !private {
            last = Report::EMPTY;
            while QUEUE.try_receive().is_ok() {}
            for id in 0..4 {
                let mut release = REPORTS
                    .lock(|reports| reports.borrow().get(id).copied().unwrap_or(Report::EMPTY));
                let skip = usize::from(id != 0);
                if let Some(body) = release.bytes.get_mut(skip..) {
                    body.fill(0);
                }
                if release.length > 0 {
                    super::usb::bind_response_epoch(super::usb::Transport::Keyboard, epoch);
                    if let Some(data) = release.bytes.get(..release.length) {
                        let _ = writer.write(data).await;
                    }
                    remember(release);
                }
            }
        }
        private = protected;
        if let Ok(report) = QUEUE.try_receive()
            && !private
        {
            super::usb::bind_response_epoch(super::usb::Transport::Keyboard, epoch);
            if let Some(bytes) = report.bytes.get(..report.length)
                && writer.write(bytes).await.is_ok()
            {
                remember(report);
                last = report;
                sent = embassy_time::Instant::now();
            }
        }
        let idle = idle();
        if !private
            && idle != u32::MAX
            && last.length > 0
            && sent.elapsed().as_millis() >= u64::from(idle)
        {
            super::usb::bind_response_epoch(super::usb::Transport::Keyboard, epoch);
            let mut idle = last;
            if let Some(bytes) = idle.bytes.get_mut(..idle.length) {
                board::idle_report(bytes);
                let _ = writer.write(bytes).await;
            }
            sent = embassy_time::Instant::now();
        }
        embassy_time::Timer::after_millis(1).await;
    }
}

struct Handler;
impl RequestHandler for Handler {
    fn get_protocol(&self) -> HidProtocolMode {
        protocol()
    }
    fn set_protocol(&mut self, value: HidProtocolMode) -> OutResponse {
        set_protocol(value);
        OutResponse::Accepted
    }
    fn get_idle_ms(&mut self, _: Option<ReportId>) -> Option<u32> {
        Some(idle())
    }
    fn set_idle_ms(&mut self, _: Option<ReportId>, value: u32) {
        set_idle(value);
    }
    fn get_report(&mut self, id: ReportId, bytes: &mut [u8]) -> Option<usize> {
        let ReportId::In(id) = id else {
            return None;
        };
        if protocol() == HidProtocolMode::Boot {
            if id <= board::KEYBOARD_REPORT_ID {
                get_report(0, bytes)
            } else {
                None
            }
        } else if (board::KEYBOARD_REPORT_ID..=board::MOUSE_REPORT_ID).contains(&id) {
            get_report(id, bytes)
        } else {
            None
        }
    }
    fn set_report(&mut self, id: ReportId, bytes: &[u8]) -> OutResponse {
        if matches!(id, ReportId::Out(_)) {
            set_leds(bytes)
        } else {
            OutResponse::Rejected
        }
    }
}

pub fn build(
    builder: &mut embassy_usb::Builder<'static, super::Drv>,
) -> HidWriter<'static, super::Drv, 64> {
    static STATE: StaticCell<hid::State> = StaticCell::new();
    static HANDLER: StaticCell<Handler> = StaticCell::new();
    super::usb::allocate_for(super::usb::Transport::Keyboard);
    HidWriter::new(
        builder,
        STATE.init(hid::State::new()),
        hid::Config {
            report_descriptor: descriptor(),
            request_handler: Some(HANDLER.init(Handler)),
            poll_ms: 1,
            max_packet_size: 64,
            hid_subclass: hid::HidSubclass::Boot,
            hid_boot_protocol: hid::HidBootProtocol::Keyboard,
        },
    )
}

static REMOTE: Mutex<CriticalSectionRawMutex, RefCell<rsk_keyboard::bridge::RemoteState>> =
    Mutex::new(RefCell::new(rsk_keyboard::bridge::RemoteState::new()));

#[unsafe(no_mangle)]
pub extern "C" fn rsk_zmk_remote_event(position: u32, pressed: u32, now: u64) -> bool {
    let private = snapshot() & rsk_keyboard::PRIVATE != 0;
    REMOTE.lock(|remote| {
        remote
            .borrow_mut()
            .event(position, pressed != 0, now, private)
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn rsk_zmk_remote_releases(now: u64) -> u64 {
    let private = snapshot() & rsk_keyboard::PRIVATE != 0;
    REMOTE.lock(|remote| remote.borrow_mut().releases(now, private))
}

#[unsafe(no_mangle)]
pub extern "C" fn rsk_zmk_set_protocol(value: u32) {
    if value <= 1 {
        PROTOCOL.store(value, Ordering::Release);
    }
}
