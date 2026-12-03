// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

#[kani::proof]
#[kani::unwind(130)]
fn private_input_never_reaches_a_keyboard_snapshot() {
    let local: u32 = kani::any();
    let remote: u32 = kani::any();
    let mut capture = capture::Capture::new();
    capture.begin(capture::Scope::Fido, 4, 64);
    capture.sample(0, 0, 0);
    capture.sample(capture::CHORD, 0, 1);
    assert_eq!(capture.snapshot(local, remote), PRIVATE);
}

#[kani::proof]
#[kani::unwind(10)]
fn right_half_frames_round_trip_every_key_mask() {
    let keys: u32 = kani::any();
    let sequence: u16 = kani::any();
    let mut receiver = link::Receiver::new();
    for byte in link::frame(sequence, 0) {
        receiver.push(byte, 0);
    }
    for byte in link::frame(sequence.wrapping_add(1), keys) {
        receiver.push(byte, link::SEND_MS);
    }
    assert_eq!(receiver.state(link::SEND_MS), keys & HALF_MASK);
}
