// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

#![allow(
    clippy::indexing_slicing,
    reason = "bounded test fixtures and known PIN scopes"
)]

use super::*;

fn send(receiver: &mut Receiver, sequence: u16, keys: u32, now: u64) {
    for byte in frame(sequence, keys) {
        receiver.push(byte, now);
    }
}

#[test]
fn reconnect_needs_a_neutral_snapshot_and_timeout_releases_every_key() {
    let mut receiver = Receiver::new();
    send(&mut receiver, 0, 1, 0);
    assert_eq!(receiver.state(0), 0);
    send(&mut receiver, 1, 0, 5);
    send(&mut receiver, 2, HALF_MASK, 10);
    assert_eq!(receiver.state(59), HALF_MASK);
    assert_eq!(receiver.state(60), 0);
    send(&mut receiver, 0, 2, 65);
    assert_eq!(receiver.state(65), 0);
    send(&mut receiver, 1, 0, 70);
    send(&mut receiver, 2, 2, 75);
    assert_eq!(receiver.state(75), 2);
}

#[test]
fn duplicates_and_old_frames_neither_change_keys_nor_refresh_liveness() {
    let mut receiver = Receiver::new();
    send(&mut receiver, u16::MAX, 0, 0);
    send(&mut receiver, 0, 1, 5);
    send(&mut receiver, 0, 2, 10);
    send(&mut receiver, u16::MAX, 4, 15);
    assert_eq!(receiver.state(15), 1);
    assert_eq!(receiver.state(55), 0);
}

#[test]
fn every_single_bit_corruption_is_refused_and_stream_resynchronizes() {
    for bit in 0..FRAME_SIZE * 8 {
        let mut receiver = Receiver::new();
        send(&mut receiver, 0, 0, 0);
        let mut bad = frame(1, HALF_MASK);
        bad[bit / 8] ^= 1 << (bit % 8);
        for byte in bad {
            receiver.push(byte, 5);
        }
        assert_eq!(receiver.state(5), 0, "accepted corrupt bit {bit}");
        send(&mut receiver, 2, 4, 10);
        assert_eq!(receiver.state(10), 4, "failed to resync after bit {bit}");
    }
}

#[test]
fn removed_and_inserted_bytes_cannot_leave_a_key_stuck() {
    for skip in 0..FRAME_SIZE {
        let mut receiver = Receiver::new();
        send(&mut receiver, 0, 0, 0);
        for (index, byte) in frame(1, 8).into_iter().enumerate() {
            if index != skip {
                receiver.push(byte, 5);
            }
        }
        send(&mut receiver, 2, 16, 10);
        send(&mut receiver, 3, 0, 15);
        assert_eq!(receiver.state(15), 0);
        send(&mut receiver, 4, 2, 20);
        assert_eq!(receiver.state(20), 2);
    }
}

#[test]
fn crc_matches_the_polynomial_check_value() {
    assert_eq!(crc(b"123456789"), 0xf4);
}

#[test]
fn unknown_versions_and_reserved_key_bits_are_refused_even_with_a_valid_crc() {
    for (index, value) in [(1, 2), (6, 4)] {
        let mut receiver = Receiver::new();
        send(&mut receiver, 0, 0, 0);
        let mut invalid = frame(1, 1);
        invalid[index] = value;
        invalid[7] = crc(&invalid[..7]);
        for byte in invalid {
            receiver.push(byte, 5);
        }
        assert_eq!(receiver.state(5), 0);
        send(&mut receiver, 1, 2, 10);
        assert_eq!(receiver.state(10), 2);
    }
}
