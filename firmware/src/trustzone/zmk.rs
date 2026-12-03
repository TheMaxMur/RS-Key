// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Core1's Secure monitor copies requests; only Core0 operates board resources.

#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

use core::cell::RefCell;
use core::sync::atomic::{AtomicU32, Ordering};
use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use rsk_keyboard::bridge::{Mailbox, MailboxState::*};
use rsk_secret::Secret;
use rsk_usb::worker_abi::{INVALID, PENDING};

#[derive(Clone, Copy)]
enum Kind {
    Submit,
    Poll,
    Control,
    Usb,
    Board,
}

const CAPACITY: usize = rsk_usb::ctaphid::CTAP_MAX_MESSAGE + rsk_usb::worker_abi::REPLY_HEADER;

struct Request {
    kind: Kind,
    action: u32,
    argument: u32,
    length: usize,
    result: u32,
    bytes: Secret<[u8; CAPACITY]>,
}

static STATE: Mailbox = Mailbox::new();
static REQUEST: Mutex<CriticalSectionRawMutex, RefCell<Request>> =
    Mutex::new(RefCell::new(Request {
        kind: Kind::Control,
        action: 0,
        argument: 0,
        length: 0,
        result: INVALID,
        bytes: Secret::zeroed(),
    }));
static EPOCH: AtomicU32 = AtomicU32::new(0);
static SNAPSHOT: AtomicU32 = AtomicU32::new(0);
static PRIVATE: AtomicU32 = AtomicU32::new(1);

pub fn publish(snapshot: u64) {
    PRIVATE.store(1, Ordering::Release);
    SNAPSHOT.store(
        u32::try_from(snapshot & u64::from(u32::MAX)).unwrap_or(0),
        Ordering::Relaxed,
    );
    PRIVATE.store(
        u32::from(snapshot & rsk_keyboard::PRIVATE != 0),
        Ordering::Release,
    );
}

struct NsInterrupts(u32);
impl NsInterrupts {
    fn mask() -> Self {
        let saved;
        // SAFETY: this gateway executes only on Core1; Secure FIFO parking remains enabled.
        unsafe {
            core::arch::asm!("mrs {saved}, PRIMASK_NS", "msr PRIMASK_NS, {masked}",
                saved = out(reg) saved, masked = in(reg) 1u32, options(nostack, preserves_flags));
        }
        Self(saved)
    }
}
impl Drop for NsInterrupts {
    fn drop(&mut self) {
        // SAFETY: restore only this gateway's saved Non-secure interrupt mask on the same core.
        unsafe {
            core::arch::asm!("msr PRIMASK_NS, {saved}", saved = in(reg) self.0,
                options(nostack, preserves_flags));
        }
    }
}

#[expect(
    clippy::indexing_slicing,
    reason = "the entire request length is checked against the fixed mailbox capacity before indexing"
)]
fn transact(kind: Kind, action: u32, argument: u32, input: &[u8], output: &mut [u8]) -> u32 {
    let length = input.len().max(output.len());
    let _interrupts = NsInterrupts::mask();
    if rp_pac::SIO.cpuid().read() != 1 || length > CAPACITY {
        return INVALID;
    }
    if STATE.state() != Idle {
        return PENDING;
    }
    REQUEST.lock(|request| {
        let mut request = request.borrow_mut();
        request.kind = kind;
        request.action = action;
        request.argument = argument;
        request.length = length;
        request.bytes.wipe();
        request.bytes.expose_mut()[..input.len()].copy_from_slice(input);
    });
    assert!(STATE.advance(Idle, Posted));
    while STATE.state() != Complete {
        core::hint::spin_loop();
    }
    let result = REQUEST.lock(|request| {
        let mut request = request.borrow_mut();
        output.copy_from_slice(&request.bytes.expose()[..output.len()]);
        request.bytes.wipe();
        request.result
    });
    assert!(STATE.advance(Complete, Idle));
    result
}

#[embassy_executor::task]
pub async fn service() {
    loop {
        if STATE.advance(Posted, Processing) {
            REQUEST.lock(|request| {
                let mut request = request.borrow_mut();
                let Request {
                    kind,
                    action,
                    argument,
                    length,
                    result,
                    bytes,
                } = &mut *request;
                let Some(data) = bytes.expose_mut().get_mut(..*length) else {
                    *result = INVALID;
                    return;
                };
                *result = match *kind {
                    Kind::Submit => crate::worker::submit_owned(*action, *argument, data),
                    Kind::Poll => crate::worker::poll_owned(*action, data),
                    Kind::Control => crate::worker::rsk_tz_control_impl(*action, *argument),
                    Kind::Usb => super::usb::serialized(|| {
                        super::usb::operate(*action, *argument, data, &mut false)
                    }),
                    Kind::Board => crate::split::settings(*action, *argument, data),
                };
            });
            assert!(STATE.advance(Processing, Complete));
        }
        EPOCH.store(
            super::usb::operate(rsk_usb::usb_abi::EPOCH, 0, &mut [], &mut false),
            Ordering::Release,
        );
        embassy_time::Timer::after_millis(1).await;
    }
}

unsafe fn request(
    kind: Kind,
    action: u32,
    argument: u32,
    pointer: *mut u8,
    length: u32,
    input: bool,
    output: bool,
) -> u32 {
    let _interrupts = NsInterrupts::mask();
    if super::fault::failed() {
        return INVALID;
    }
    let Ok(count) = usize::try_from(length) else {
        return INVALID;
    };
    if count > CAPACITY
        || (count != 0 && !input && !output)
        || (count != 0
            && ((input && super::rsk_tz_readable_impl(pointer, length) == 0)
                || (output && super::rsk_tz_writable_impl(pointer, length) == 0)))
    {
        return INVALID;
    }
    if count == 0 {
        return transact(kind, action, argument, &[], &mut []);
    }
    if input && !output {
        // SAFETY: CMSE validated this whole NS input. The monitor masks NS interrupts during its copy.
        let input = unsafe { core::slice::from_raw_parts(pointer, count) };
        return transact(kind, action, argument, input, &mut []);
    }
    // SAFETY: CMSE validated this complete writable NS span; no NS pointer enters the mailbox.
    let data = unsafe { core::slice::from_raw_parts_mut(pointer, count) };
    transact(kind, action, argument, &[], data)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rsk_zmk_submit_impl(
    kind: u32,
    cid: u32,
    pointer: *const u8,
    length: u32,
) -> u32 {
    // SAFETY: request bounds and validates the input before copying it.
    unsafe {
        request(
            Kind::Submit,
            kind,
            cid,
            pointer.cast_mut(),
            length,
            true,
            false,
        )
    }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rsk_zmk_poll_impl(ticket: u32, pointer: *mut u8, length: u32) -> u32 {
    // SAFETY: request validates the full output range before publishing a copied request.
    unsafe { request(Kind::Poll, ticket, 0, pointer, length, false, true) }
}
#[unsafe(no_mangle)]
pub extern "C" fn rsk_zmk_control_impl(action: u32, ticket: u32) -> u32 {
    transact(Kind::Control, action, ticket, &[], &mut [])
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rsk_zmk_usb_impl(
    operation: u32,
    argument: u32,
    pointer: *mut u8,
    length: u32,
) -> u32 {
    use rsk_usb::usb_abi as abi;
    if operation == abi::EPOCH && length == 0 {
        return EPOCH.load(Ordering::Acquire);
    }
    if operation == abi::KEYBOARD_STATE && length == 8 {
        if super::rsk_tz_writable_impl(pointer, length) == 0 {
            return INVALID;
        }
        let state = SNAPSHOT.load(Ordering::Acquire);
        let state = if PRIVATE.load(Ordering::Acquire) != 0 {
            rsk_keyboard::PRIVATE
        } else {
            u64::from(state)
        };
        // SAFETY: the complete eight-byte NS destination passed CMSE validation.
        unsafe { core::ptr::copy_nonoverlapping(state.to_le_bytes().as_ptr(), pointer, 8) };
        return 8;
    }
    let action = operation & 0xff;
    let input = matches!(
        action,
        abi::ALLOC_IN | abi::ALLOC_OUT | abi::EP_WRITE | abi::CTRL_IN | abi::CTRL_OUT
    );
    let output = matches!(action, abi::EP_READ | abi::CTRL_POLL | abi::IDENTITY);
    if length > u32::from(abi::PACKET_SIZE_U16) || (!input && !output && length != 0) {
        return INVALID;
    }
    // SAFETY: request performs the complete span checks and bounded copy.
    unsafe {
        request(
            Kind::Usb,
            operation,
            argument,
            pointer,
            length,
            input,
            output,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rsk_zmk_board_impl(
    operation: u32,
    argument: u32,
    pointer: *mut u8,
    length: u32,
) -> u32 {
    use rsk_keyboard::bridge as board;
    match operation {
        board::UART_READ if length == 0 => crate::split::RX.pop().map_or(PENDING, u32::from),
        board::UART_WRITE if length == 0 && argument <= u32::from(u8::MAX) => {
            let Ok(byte) = u8::try_from(argument) else {
                return INVALID;
            };
            if crate::split::TX.push(byte) {
                0
            } else {
                PENDING
            }
        }
        board::FLASH_READ | board::FLASH_WRITE | board::FLASH_ERASE
            if usize::try_from(length).is_ok_and(|length| length <= board::FLASH_PAGE) =>
        {
            // SAFETY: request validates the full NS span before the Core0 flash service sees it.
            unsafe {
                request(
                    Kind::Board,
                    operation,
                    argument,
                    pointer,
                    length,
                    operation == board::FLASH_WRITE,
                    operation == board::FLASH_READ,
                )
            }
        }
        _ => INVALID,
    }
}

pub fn scrub() {
    REQUEST.lock(|request| {
        let mut request = request.borrow_mut();
        let Request {
            kind,
            action,
            argument,
            length,
            result,
            bytes,
        } = &mut *request;
        *kind = Kind::Control;
        *action = 0;
        *argument = 0;
        *length = 0;
        *result = INVALID;
        bytes.wipe();
    });
}
