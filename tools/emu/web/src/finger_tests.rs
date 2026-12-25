// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

const MS: u64 = 1_000_000;

/// What a controller polled every `every` ms sees, repeats dropped.
fn polled(finger: &mut Box<dyn Finger>, from: u64, every: u64, polls: u64) -> Vec<Seen> {
    let mut seen: Vec<Seen> = Vec::new();
    for i in 0..polls {
        let point = finger.read((from + every * i) * MS);
        match seen.last_mut() {
            Some(last) if last.0 == point => last.1 += 1,
            _ => seen.push((point, 1)),
        }
    }
    seen
}

type Seen = (Option<(u16, u16)>, u32);

fn click(pointer: &Pointer, x: u16) {
    pointer.press(x, 20);
    pointer.release();
}

#[test]
fn a_click_shorter_than_a_poll_is_held_for_a_debounce_and_then_lifted() {
    let pointer = Pointer::default();
    let mut finger = pointer.finger();
    polled(&mut finger, 1000, 16, 4);
    click(&pointer, 10);
    let seen = polled(&mut finger, 1064, 16, 10);
    assert_eq!(seen, [(Some((10, 20)), 4), (None, 6)]);
}

#[test]
fn a_slow_reader_still_reads_each_click_and_each_lift_often_enough() {
    let pointer = Pointer::default();
    let mut finger = pointer.finger();
    polled(&mut finger, 1000, 16, 4);
    click(&pointer, 1);
    click(&pointer, 2);
    let seen = polled(&mut finger, 2000, 200, 16);
    let expected = [Some((1, 20)), None, Some((2, 20)), None];
    assert_eq!(seen, expected.map(|p| (p, MIN_READS)));
}

#[test]
fn a_held_pointer_drags_and_never_lifts_by_itself() {
    let pointer = Pointer::default();
    let mut finger = pointer.finger();
    polled(&mut finger, 1000, 16, 4);
    pointer.press(5, 5);
    assert_eq!(finger.read(1100 * MS), Some((5, 5)));
    pointer.press(6, 7);
    assert_eq!(finger.read(1101 * MS), Some((6, 7)));
    pointer.press(WIDTH as u16, 0);
    let seen = polled(&mut finger, 2000, 1000, 50);
    assert_eq!(seen, [(Some((6, 7)), 50)], "off the glass");
}

#[test]
fn a_reboot_forgets_the_finger_and_a_flood_of_clicks_is_bounded() {
    let pointer = Pointer::default();
    let mut finger = pointer.finger();
    polled(&mut finger, 1000, 16, 4);
    for _ in 0..100 {
        click(&pointer, 1);
    }
    assert!(pointer.0.lock().unwrap().edges.len() <= QUEUE + 1);
    assert!(finger.read(1100 * MS).is_some());
    finger.reboot(1100 * MS);
    assert_eq!(polled(&mut finger, 0, 16, 20), [(None, 20)]);
}
