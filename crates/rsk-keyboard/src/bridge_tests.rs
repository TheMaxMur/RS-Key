// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "fixed fixtures and bounded byte conversion in host tests"
)]

use super::*;

#[test]
fn fido_and_ccid_do_not_become_keyboards_when_otp_is_disabled() {
    for (otp_enabled, sizes, expected) in [
        (
            false,
            &[64, 64, 8, 16][..],
            &[true, false, false, false][..],
        ),
        (
            true,
            &[8, 64, 64, 8, 16][..],
            &[true, true, false, false, false][..],
        ),
    ] {
        let mut allocated = 0;
        for (&size, &expected) in sizes.iter().zip(expected) {
            let keyboard = keyboard_endpoint(allocated, size, otp_enabled, true);
            assert_eq!(keyboard, expected, "OTP={otp_enabled}, packet size={size}");
            allocated += u32::from(keyboard);
        }
    }
    assert!(!keyboard_endpoint(0, 8, false, false));
    assert!(keyboard_endpoint(0, 8, true, false));
    assert!(!keyboard_endpoint(1, 8, true, false));
}

#[test]
fn a_full_uart_queue_preserves_every_accepted_byte_and_wraps() {
    let queue = UartQueue::new();
    for _ in 0..3 {
        for byte in 0..255 {
            assert!(queue.push(byte));
        }
        assert!(!queue.push(255));
        for byte in 0..255 {
            assert_eq!(queue.pop(), Some(byte));
        }
        assert_eq!(queue.pop(), None);
    }
}

#[test]
fn uart_producer_and_consumer_publish_order_across_threads() {
    let queue = UartQueue::new();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for i in 0..4096u32 {
                while !queue.push(u8::try_from(i % 256).unwrap()) {
                    std::thread::yield_now();
                }
            }
        });
        for i in 0..4096u32 {
            let byte = loop {
                if let Some(byte) = queue.pop() {
                    break byte;
                }
                std::thread::yield_now();
            };
            assert_eq!(byte, u8::try_from(i % 256).unwrap());
        }
    });
}

#[test]
fn flash_access_stays_inside_the_settings_partition_even_on_overflow() {
    assert!(flash_span(SETTINGS_BYTES - 1, 1));
    assert!(flash_span(
        SETTINGS_BYTES - FLASH_SECTOR,
        FLASH_SECTOR as usize
    ));
    assert!(!flash_span(SETTINGS_BYTES - 1, 2));
    assert!(!flash_span(SETTINGS_BYTES, 1));
    assert!(!flash_span(u32::MAX, 1));
    assert!(!flash_span(0, usize::MAX));
}

#[test]
fn protected_reports_release_every_hid_usage_and_keep_the_report_id() {
    let mut boot = [255; BOOT_REPORT_BYTES];
    assert!(guard_report(true, &mut boot));
    assert_eq!(boot, [0; BOOT_REPORT_BYTES]);
    for (id, length) in [
        (KEYBOARD_REPORT_ID, KEYBOARD_REPORT_BYTES),
        (CONSUMER_REPORT_ID, CONSUMER_REPORT_BYTES),
        (MOUSE_REPORT_ID, MOUSE_REPORT_BYTES),
    ] {
        let mut bytes = vec![255; length];
        bytes[0] = id;
        let original = bytes.clone();
        assert!(guard_report(false, &mut bytes));
        assert_eq!(bytes, original);
        assert!(guard_report(true, &mut bytes));
        assert_eq!(bytes[0], id);
        assert!(bytes[1..].iter().all(|byte| *byte == 0));
    }
}

#[test]
fn malformed_reports_are_rejected_before_usb_publication() {
    for mut bytes in [vec![], vec![1], vec![2; 12], vec![3; 9], vec![4; 13]] {
        let original = bytes.clone();
        assert!(!guard_report(true, &mut bytes));
        assert_eq!(bytes, original);
    }
}

#[test]
fn mailbox_cannot_publish_half_written_requests_or_reuse_an_unconsumed_reply() {
    use MailboxState::*;
    let mailbox = Mailbox::new();
    for _ in 0..2 {
        assert_eq!(mailbox.state(), Idle);
        assert!(!mailbox.advance(Idle, Complete));
        assert!(!mailbox.advance(Posted, Processing));
        assert!(mailbox.advance(Idle, Posted));
        assert_eq!(mailbox.state(), Posted);
        assert!(!mailbox.advance(Idle, Posted));
        assert!(mailbox.advance(Posted, Processing));
        assert_eq!(mailbox.state(), Processing);
        assert!(!mailbox.advance(Processing, Idle));
        assert!(mailbox.advance(Processing, Complete));
        assert_eq!(mailbox.state(), Complete);
        assert!(!mailbox.advance(Idle, Posted));
        assert!(mailbox.advance(Complete, Idle));
    }
}

fn neutral_remote(state: &mut RemoteState, now: u64) {
    for key in 0..36 {
        if RIGHT_MASK & (1 << key) != 0 {
            assert!(!state.event(key, false, now, false));
        }
    }
}

#[test]
fn remote_duplicates_do_not_retrigger_and_lost_releases_are_recovered() {
    let mut state = RemoteState::new();
    neutral_remote(&mut state, 1);
    assert!(state.event(5, true, 2, false));
    assert!(!state.event(5, true, 3, false));
    assert!(state.event(5, false, 4, false));
    assert!(!state.event(5, false, 5, false));
    assert!(state.event(5, true, 6, false));
    assert_eq!(state.releases(6 + LINK_TIMEOUT_MS, false), 1 << 5);
    assert_eq!(state.releases(7 + LINK_TIMEOUT_MS, false), 0);
}

#[test]
fn reconnect_and_pin_exit_require_a_complete_neutral_right_half() {
    let mut state = RemoteState::new();
    assert!(!state.event(5, true, 1, false));
    for key in 6..36 {
        if RIGHT_MASK & (1 << key) != 0 {
            assert!(!state.event(key, false, 2, false));
        }
    }
    assert!(!state.event(6, true, 3, false));
    assert!(!state.event(5, false, 4, false));
    assert!(!state.event(6, false, 5, false));
    assert!(state.event(5, true, 6, false));
    assert_eq!(state.releases(7, true), 1 << 5);
    assert!(!state.event(5, true, 8, false));
    assert!(!state.event(5, false, 9, false));
    assert!(state.event(5, true, 10, false));
}

#[test]
fn invalid_peer_positions_cannot_keep_a_dead_link_alive() {
    let mut state = RemoteState::new();
    neutral_remote(&mut state, 1);
    assert!(state.event(5, true, 2, false));
    for key in [0, 4, 10, 32, 36, 64, u32::MAX] {
        assert!(!state.event(key, false, 100, false));
    }
    assert_eq!(state.releases(2 + LINK_TIMEOUT_MS, false), 1 << 5);
}

#[test]
fn idle_resends_mouse_buttons_without_repeating_relative_movement() {
    let mut mouse = [3, 5, 1, 2, 3, 4, 5, 6, 7, 8];
    idle_report(&mut mouse);
    assert_eq!(mouse, [3, 5, 0, 0, 0, 0, 0, 0, 0, 0]);
    let mut keyboard = [1; KEYBOARD_REPORT_BYTES];
    idle_report(&mut keyboard);
    assert_eq!(keyboard, [1; KEYBOARD_REPORT_BYTES]);
    let mut consumer = [2; CONSUMER_REPORT_BYTES];
    idle_report(&mut consumer);
    assert_eq!(consumer, [2; CONSUMER_REPORT_BYTES]);
}

#[test]
fn a_held_key_refresh_cannot_hide_its_release_when_pin_capture_starts() {
    let mut state = RemoteState::new();
    neutral_remote(&mut state, 1);
    assert!(state.event(5, true, 2, false));
    assert!(!state.event(5, true, 3, true));
    assert_eq!(state.releases(3, true), 1 << 5);
    assert_eq!(state.releases(4, true), 0);
}
