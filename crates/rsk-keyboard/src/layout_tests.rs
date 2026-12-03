// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

#[test]
fn both_halves_type_and_release_without_stale_keys() {
    let mut layout = Layout::new();
    assert_eq!(layout.update(1 | (1 << 18), 0), [0, 0, 20, 28, 0, 0, 0, 0]);
    assert_eq!(layout.update(1, 1), [0, 0, 20, 0, 0, 0, 0, 0]);
    assert_eq!(layout.update(0, 2), [0; 8]);
}

#[test]
fn home_row_taps_and_modifiers_have_distinct_release_paths() {
    let mut layout = Layout::new();
    assert_eq!(layout.update(1 << 8, 0), [0; 8]);
    assert_eq!(layout.update(0, HOLD_MS - 1), [0, 0, 9, 0, 0, 0, 0, 0]);
    assert_eq!(layout.update(0, HOLD_MS), [0; 8]);
    assert_eq!(layout.update(1 << 8, 300), [0; 8]);
    assert_eq!(layout.update((1 << 8) | 1, 301), [1, 0, 20, 0, 0, 0, 0, 0]);
    assert_eq!(layout.update(1, 302), [0, 0, 20, 0, 0, 0, 0, 0]);
}

#[test]
fn layer_release_uses_the_action_resolved_when_the_key_went_down() {
    let mut layout = Layout::new();
    layout.update(1 << 16, 0);
    assert_eq!(
        layout.update((1 << 16) | 1, HOLD_MS),
        [0, 0, 30, 0, 0, 0, 0, 0]
    );
    assert_eq!(layout.update(1, HOLD_MS + 1), [0, 0, 30, 0, 0, 0, 0, 0]);
    assert_eq!(layout.update(0, HOLD_MS + 2), [0; 8]);
}

#[test]
fn private_mode_drops_modifiers_and_pending_taps() {
    let mut layout = Layout::new();
    layout.update(1 << 8, 0);
    assert_eq!(layout.update(1 << 8, HOLD_MS), [1, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(layout.update(PRIVATE | 1, HOLD_MS + 1), [0; 8]);
    assert_eq!(layout.update(0, HOLD_MS + 2), [0; 8]);
}

#[test]
fn rollover_is_explicit_and_duplicate_keycodes_do_not_use_slots() {
    let mut layout = Layout::new();
    let state = 0b11111 | (0b11 << 18);
    assert_eq!(layout.update(state, 0), [0, 0, 1, 1, 1, 1, 1, 1]);
    assert_eq!(layout.update(1, 1), [0, 0, 20, 0, 0, 0, 0, 0]);
}

#[test]
fn simultaneous_modifier_and_layer_presses_apply_to_the_same_scan() {
    let mut layout = Layout::new();
    assert_eq!(layout.update((1 << 8) | 1, 0), [1, 0, 20, 0, 0, 0, 0, 0]);
    layout.reset();
    assert_eq!(layout.update((1 << 16) | 1, 0), [0, 0, 30, 0, 0, 0, 0, 0]);
    layout.reset();
    assert_eq!(layout.update((1 << 33) | 1, 0), [2, 0, 30, 0, 0, 0, 0, 0]);
}

#[test]
fn the_reserved_authentication_chord_and_its_release_do_not_type() {
    let mut layout = Layout::new();
    assert_eq!(layout.update(1 << 15, 0), [0; 8]);
    assert_eq!(layout.update(u64::from(crate::capture::CHORD), 1), [0; 8]);
    assert_eq!(layout.update(1 << 17, 2), [0; 8]);
    assert_eq!(layout.update(0, 3), [0; 8]);
    assert_eq!(layout.update(1, 4), [0, 0, 20, 0, 0, 0, 0, 0]);
}

#[test]
fn both_layer_thumbs_expose_the_remaining_function_and_navigation_keys() {
    let mut layout = Layout::new();
    let thumbs = (1 << 16) | (1 << 33);
    assert_eq!(
        layout.update(thumbs | (1 << 5), 0),
        [0, 0, 68, 0, 0, 0, 0, 0]
    );
    assert_eq!(layout.update(thumbs, 1), [0; 8]);
    assert_eq!(
        layout.update(thumbs | (1 << 6), 2),
        [0, 0, 69, 0, 0, 0, 0, 0]
    );
    assert_eq!(layout.update(thumbs, 3), [0; 8]);
    assert_eq!(
        layout.update(thumbs | (1 << 27), 4),
        [0, 0, 77, 0, 0, 0, 0, 0]
    );
}

#[test]
fn isolated_thumb_taps_and_repeated_home_row_taps_are_not_lost() {
    for (index, code) in [(16, 44), (33, 40), (8, 9)] {
        let mut layout = Layout::new();
        for now in [0, 20, 40] {
            assert_eq!(layout.update(1 << index, now), [0; 8]);
            assert_eq!(layout.update(0, now + 5), [0, 0, code, 0, 0, 0, 0, 0]);
            assert_eq!(layout.update(0, now + 6), [0; 8]);
        }
    }
}

#[test]
fn six_distinct_keys_fit_and_duplicate_delete_keys_use_one_slot() {
    let mut layout = Layout::new();
    assert_eq!(
        layout.update(0b11111 | (1 << 18), 0),
        [0, 0, 20, 26, 8, 21, 23, 28]
    );
    layout.reset();
    let thumbs = (1 << 16) | (1 << 33);
    assert_eq!(
        layout.update(thumbs | (1 << 14) | (1 << 35), 0),
        [0, 0, 76, 0, 0, 0, 0, 0]
    );
}
