// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "bounded test fixtures and known PIN scopes"
)]

use super::*;

fn chord(input: &mut Capture, now: u64) {
    input.sample(0, 0, now);
    input.sample(CHORD, 0, now + 1);
    input.sample(CHORD, 0, now + 1 + CHORD_MS);
    input.sample(0, 0, now + 2 + CHORD_MS);
}

fn enter(input: &mut Capture, scope: Scope) {
    input.begin(scope, 4, PIN_CAPACITY);
    chord(input, 0);
    input.sample(1 << scope.selector().unwrap(), 0, 600);
    input.sample(0, 0, 601);
}

fn press(input: &mut Capture, index: usize, now: u64) {
    input.sample(1 << index, 0, now);
    input.sample(0, 0, now + 1);
}

#[test]
fn pin_never_reaches_a_keyboard_snapshot_and_requires_the_right_scope() {
    for scope in [
        Scope::Fido,
        Scope::OpenPgp,
        Scope::OpenPgpAdmin,
        Scope::Piv,
        Scope::Device,
    ] {
        let mut input = Capture::new();
        assert_eq!(input.snapshot(1, 2), 1 | (2 << crate::HALF_KEYS));
        input.begin(scope, 4, PIN_CAPACITY);
        assert_eq!(input.snapshot(1, 2), PRIVATE);
        chord(&mut input, 0);
        assert_eq!(input.mode(), Mode::Select(scope));
        let wrong = (scope.selector().unwrap() + 1) % 5;
        press(&mut input, wrong, 600);
        assert_eq!(input.mode(), Mode::Select(scope));
        press(&mut input, scope.selector().unwrap(), 602);
        for (i, key) in [0, 1, 2, 3].into_iter().enumerate() {
            press(&mut input, key, 700 + i as u64 * 2);
            assert_eq!(input.snapshot(1 << key, HALF_MASK), PRIVATE);
        }
        press(&mut input, ENTER, 800);
        let mut out = [0; PIN_CAPACITY];
        assert_eq!(input.take(&mut out), Outcome::Entered(4));
        assert_eq!(&out[..4], b"1234");
        assert!(input.pin.expose().iter().all(|byte| *byte == 0));
        assert_eq!(input.snapshot(1, 2), PRIVATE);
        chord(&mut input, 900);
        assert_eq!(input.mode(), Mode::Typing);
        assert!(!input.private());
    }
}

#[test]
fn a_preheld_chord_and_remote_keys_cannot_approve_a_new_request() {
    let mut input = Capture::new();
    input.sample(CHORD, 0, 0);
    input.begin(Scope::Touch, 0, 0);
    input.sample(CHORD, 0, 1_000);
    input.sample(CHORD, 0, 2_000);
    assert_eq!(input.take(&mut []), Outcome::Waiting);
    input.sample(0, 0, 2_001);
    assert_eq!(input.snapshot(0, CHORD), PRIVATE);
    assert_eq!(input.take(&mut []), Outcome::Waiting);
    chord(&mut input, 3_000);
    assert_eq!(input.take(&mut []), Outcome::Confirmed);
    input.begin(Scope::Touch, 0, 0);
    input.sample(CHORD, 0, 4_000);
    input.sample(CHORD, 0, 5_000);
    assert_eq!(input.take(&mut []), Outcome::Waiting);
}

#[test]
fn short_entries_backspace_cancel_and_small_output_do_not_expose_a_pin() {
    let mut input = Capture::new();
    enter(&mut input, Scope::Fido);
    press(&mut input, 0, 700);
    press(&mut input, ENTER, 702);
    assert_eq!(input.take(&mut [0; 64]), Outcome::Waiting);
    press(&mut input, BACKSPACE, 704);
    for (i, key) in [4, 5, 6, 7].into_iter().enumerate() {
        press(&mut input, key, 710 + i as u64 * 2);
    }
    press(&mut input, ENTER, 730);
    let mut out = [0xaa; 3];
    assert_eq!(input.take(&mut out), Outcome::Cancelled);
    assert_eq!(out, [0xaa; 3]);
    assert!(input.private());
    assert!(input.pin.expose().iter().all(|byte| *byte == 0));
}

#[test]
fn timeout_and_cancel_wipe_input_but_do_not_resume_typing() {
    for timeout in [false, true] {
        let mut input = Capture::new();
        enter(&mut input, Scope::Piv);
        press(&mut input, 0, 700);
        input.cancel(timeout);
        assert_eq!(
            input.take(&mut [0; 64]),
            if timeout {
                Outcome::Timeout
            } else {
                Outcome::Cancelled
            }
        );
        assert_eq!(input.snapshot(123, 456), PRIVATE);
        assert!(input.pin.expose().iter().all(|byte| *byte == 0));
        press(&mut input, 1, 710);
        assert_eq!(input.snapshot(2, 0), PRIVATE);
    }
}

#[test]
fn pages_cover_every_printable_ascii_character_and_capacity_is_bounded() {
    for byte in b' '..=b'~' {
        assert!(
            PAGES.iter().any(|page| page.contains(&byte)),
            "missing {byte}"
        );
    }
    let mut input = Capture::new();
    enter(&mut input, Scope::OpenPgp);
    for i in 0..PIN_CAPACITY + 10 {
        press(&mut input, 0, 700 + i as u64 * 2);
    }
    press(&mut input, ENTER, 2_000);
    let mut out = [0; PIN_CAPACITY];
    assert_eq!(input.take(&mut out), Outcome::Entered(PIN_CAPACITY));
    assert!(out.iter().all(|byte| *byte == b'1'));
}

#[test]
fn usb_reports_are_sanitized_while_capturing_and_reject_wrong_lengths() {
    let mut report = [2, 0, 4, 5, 6, 0, 0, 0];
    assert!(guard_report(false, &mut report));
    assert_eq!(report, [2, 0, 4, 5, 6, 0, 0, 0]);
    assert!(guard_report(true, &mut report));
    assert_eq!(report, [0; 8]);
    for len in 0..=64 {
        if len == 8 {
            continue;
        }
        let mut bytes = [0xaa; 64];
        assert!(!guard_report(true, &mut bytes[..len]));
        assert_eq!(bytes, [0xaa; 64]);
    }
}

#[test]
fn exiting_capture_waits_for_both_halves_to_be_released() {
    let mut input = Capture::new();
    enter(&mut input, Scope::Fido);
    input.cancel(false);
    input.take(&mut []);
    input.sample(0, 1, 900);
    input.sample(CHORD, 1, 901);
    input.sample(CHORD, 1, 901 + CHORD_MS);
    input.sample(0, 1, 902 + CHORD_MS);
    assert_eq!(input.mode(), Mode::Exit);
    assert_eq!(input.snapshot(0, 1), PRIVATE);
    input.sample(0, 0, 903 + CHORD_MS);
    assert_eq!(input.snapshot(0, 0), 0);
}

#[test]
fn the_physical_capture_gesture_shields_keys_even_without_a_host_request() {
    let mut input = Capture::new();
    input.sample(0, 0, 0);
    input.sample(CHORD, 0, 1);
    input.sample(0, 0, 2);
    assert_eq!(input.snapshot(123, 456), PRIVATE);
    assert_eq!(input.take(&mut []), Outcome::Waiting);
    assert_eq!(input.mode(), Mode::Shield);
}

#[test]
fn a_transport_reset_without_a_waiter_keeps_the_exit_gesture_available() {
    for completed in [false, true] {
        let mut input = Capture::new();
        if completed {
            input.begin(Scope::Touch, 0, 0);
            chord(&mut input, 0);
            assert_eq!(input.take(&mut []), Outcome::Confirmed);
        } else {
            input.sample(0, 0, 0);
            input.sample(CHORD, 0, 1);
        }
        input.cancel(false);
        assert_eq!(input.snapshot(123, 456), PRIVATE);
        chord(&mut input, 1_000);
        assert_eq!(input.mode(), Mode::Typing);
        assert_eq!(input.snapshot(0, 0), 0);
    }
}

#[test]
fn ordinary_typing_stays_public_and_the_gesture_uses_the_outer_left_thumbs() {
    assert_eq!(CHORD, (1 << 15) | (1 << 17));
    let mut input = Capture::new();
    for (now, local) in [0, 1, 0, 1 << 17, 0, 1 << 15, 0].into_iter().enumerate() {
        input.sample(local, 1 << 3, now as u64);
        assert_eq!(input.mode(), Mode::Typing);
        assert_eq!(input.snapshot(local, 1 << 3), u64::from(local) | (1 << 21));
    }
}

#[test]
fn printed_purpose_keys_match_their_application() {
    assert_eq!(Scope::Touch.selector(), None);
    for (scope, key) in [
        (Scope::Fido, 0),
        (Scope::OpenPgp, 1),
        (Scope::OpenPgpAdmin, 2),
        (Scope::Piv, 3),
        (Scope::Device, 4),
    ] {
        let mut input = Capture::new();
        input.begin(scope, 4, 8);
        chord(&mut input, 0);
        press(&mut input, key, 600);
        assert_eq!(input.mode(), Mode::Pin(scope));
    }
}

#[test]
fn page_navigation_wraps_and_backspace_edits_the_submitted_pin() {
    let mut input = Capture::new();
    enter(&mut input, Scope::OpenPgp);
    press(&mut input, 0, 700);
    press(&mut input, 1, 702);
    press(&mut input, 14, 704);
    press(&mut input, 15, 706);
    assert_eq!(input.page(), 7);
    press(&mut input, 0, 708);
    press(&mut input, 16, 710);
    assert_eq!(input.page(), 0);
    press(&mut input, 2, 712);
    press(&mut input, 16, 714);
    assert_eq!(input.page(), 1);
    press(&mut input, 0, 716);
    press(&mut input, 17, 718);
    let mut out = [0; 8];
    assert_eq!(input.take(&mut out), Outcome::Entered(4));
    assert_eq!(&out[..4], b"1^3a");
}

#[test]
fn requested_capacity_and_physical_cancel_are_enforced() {
    let mut input = Capture::new();
    input.begin(Scope::Piv, 4, 4);
    chord(&mut input, 0);
    press(&mut input, 3, 600);
    for key in 0..5 {
        press(&mut input, key, 700 + key as u64 * 2);
    }
    press(&mut input, 17, 720);
    let mut out = [0; 8];
    assert_eq!(input.take(&mut out), Outcome::Entered(4));
    assert_eq!(&out[..4], b"1234");
    for selected in [false, true] {
        input.begin(Scope::Fido, 4, 8);
        chord(&mut input, 1_000);
        if selected {
            press(&mut input, 0, 1_600);
            press(&mut input, 1, 1_602);
        }
        press(&mut input, 13, 1_700);
        assert_eq!(input.take(&mut out), Outcome::Declined);
        assert_eq!(input.snapshot(123, 456), PRIVATE);
        assert!(input.pin.expose().iter().all(|byte| *byte == 0));
    }
}

#[test]
fn confirmation_waits_for_the_whole_half_second_hold() {
    let mut input = Capture::new();
    input.begin(Scope::Touch, 0, 0);
    input.sample(0, 0, 0);
    input.sample((1 << 15) | (1 << 17), 0, 1);
    assert_eq!(input.take(&mut []), Outcome::Waiting);
    input.sample((1 << 15) | (1 << 17), 0, 500);
    assert_eq!(input.take(&mut []), Outcome::Waiting);
    input.sample((1 << 15) | (1 << 17), 0, 501);
    assert_eq!(input.take(&mut []), Outcome::Confirmed);
}

#[test]
fn a_request_suppresses_each_part_of_a_staggered_entry_gesture() {
    for scope in [Scope::Touch, Scope::Fido] {
        let mut input = Capture::new();
        input.sample(0, 0, 0);
        assert_eq!(input.snapshot(1, 2), 1 | (2 << crate::HALF_KEYS));
        input.begin(scope, 0, PIN_CAPACITY);
        input.sample(1 << 15, 0, 1);
        assert_eq!(input.snapshot(1 << 15, 0), PRIVATE);
        assert_eq!(input.take(&mut []), Outcome::Waiting);
        input.sample(CHORD, 0, 30);
        assert_eq!(input.snapshot(CHORD, 0), PRIVATE);
        assert_eq!(input.take(&mut []), Outcome::Waiting);
    }
}

#[test]
fn a_pending_request_can_be_declined_before_the_entry_gesture() {
    let mut input = Capture::new();
    input.begin(Scope::Fido, 4, PIN_CAPACITY);
    input.sample(0, 0, 0);
    press(&mut input, CANCEL, 1);
    assert_eq!(input.take(&mut []), Outcome::Declined);
    assert_eq!(input.snapshot(HALF_MASK, HALF_MASK), PRIVATE);
    chord(&mut input, 10);
    assert_eq!(input.mode(), Mode::Typing);
}
