// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

#![allow(
    clippy::indexing_slicing,
    reason = "bounded test fixtures and known PIN scopes"
)]

use super::*;

#[test]
fn bouncing_and_out_of_range_bits_do_not_become_presses() {
    let mut debounce = Debounce::new();
    assert_eq!(debounce.sample(1, 0), 0);
    assert_eq!(debounce.sample(0, 3), 0);
    assert_eq!(debounce.sample(1, 4), 0);
    assert_eq!(debounce.sample(1, 8), 0);
    assert_eq!(debounce.sample(1, 9), 1);
    assert_eq!(debounce.sample(1 | !HALF_MASK, 10), 1);
    assert_eq!(debounce.sample(0, 11), 1);
    assert_eq!(debounce.sample(0, 16), 0);
}

#[test]
fn board_maps_are_disjoint_from_uart_and_have_no_duplicate_inputs() {
    for pins in [piantor::LEFT_PINS, piantor::RIGHT_PINS] {
        for (index, pin) in pins.iter().enumerate() {
            assert!(!pins[..index].contains(pin));
            assert_ne!(*pin, piantor::UART_TX);
            assert_ne!(*pin, piantor::UART_RX);
            assert_ne!(*pin, piantor::LED_PIN);
        }
    }
}

#[test]
fn one_bouncing_key_does_not_delay_another_keys_release() {
    let mut debounce = Debounce::new();
    debounce.sample(1, 0);
    assert_eq!(debounce.sample(1, 5), 1);
    for now in 6..=11 {
        let state = debounce.sample(if now % 2 == 0 { 2 } else { 0 }, now);
        if now == 11 {
            assert_eq!(state, 0);
        }
    }
}

#[test]
fn every_physical_switch_can_debounce_independently() {
    for index in 0..18 {
        let mut debounce = Debounce::new();
        let key = 1 << index;
        assert_eq!(debounce.sample(key, 0), 0);
        assert_eq!(debounce.sample(key, 5), key);
        assert_eq!(debounce.sample(0, 6), key);
        assert_eq!(debounce.sample(0, 11), 0);
    }
}
