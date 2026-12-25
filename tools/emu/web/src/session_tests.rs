// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

const PAGE: usize = 256;
const RAM_TOP: u32 = 0x2008_0000;

/// A one-page UF2; the ROM below never reaches it.
fn image() -> Vec<u8> {
    let mut b = vec![0u8; 512];
    let words = [
        0x0A32_4655u32,
        0x9E5D_5157,
        0x2000,
        0x1000_0000,
        PAGE as u32,
        0,
        1,
        0xE48B_FF59,
    ];
    for (at, w) in words.into_iter().enumerate() {
        b[at * 4..at * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    b[508..].copy_from_slice(&0x0AB1_6F30u32.to_le_bytes());
    b
}

/// A ROM whose reset vector runs `code`.
fn rom(code: &[u16]) -> Vec<u8> {
    let mut rom = vec![0; 32 * 1024];
    rom[..4].copy_from_slice(&RAM_TOP.to_le_bytes());
    for (vector, target) in [(1, 0x101u32), (3, 0x201)] {
        rom[vector * 4..vector * 4 + 4].copy_from_slice(&target.to_le_bytes());
    }
    for (i, op) in code.iter().enumerate() {
        rom[0x100 + 2 * i..0x102 + 2 * i].copy_from_slice(&op.to_le_bytes());
    }
    rom[0x200..0x202].copy_from_slice(&LOOP.to_le_bytes());
    rom
}

const LOOP: u16 = 0xE7FE; // b .
const UNDEFINED: u16 = 0xDE00; // udf #0

fn session(code: &[u16], flash: Option<Vec<u8>>) -> Result<Session, String> {
    Session::new(rom(code), &image(), vec![7; 32], [1; 8], flash, None)
}

#[test]
fn a_run_stops_at_the_time_or_the_steps_it_was_given() {
    let mut s = session(&[LOOP], None).unwrap();
    let ran = s.run(1_000_000, u32::MAX);
    assert!((1_000_000..1_100_000).contains(&ran), "{ran}");
    assert!(s.run(u64::MAX, 10) < 1_000_000);
    assert_eq!(s.run(0, 10), 0);
    assert_eq!(s.power(), &Power::On);
}

#[test]
fn a_fault_in_an_image_without_symbols_is_reported_until_a_power_cycle() {
    let mut s = session(&[UNDEFINED], None).unwrap();
    s.run(1_000_000, u32::MAX);
    let Power::Dead(why) = s.power() else {
        panic!("still {:?}", s.power());
    };
    assert!(why.contains("HardFault"), "{why}");
    assert_eq!(s.run(1_000_000, u32::MAX), 0, "a dead board does not run");
    s.power_cycle();
    assert_eq!(s.power(), &Power::On);
}

#[test]
fn the_board_keeps_its_store_and_refuses_one_of_another_size() {
    let mut kept = vec![0xFF; FLASH];
    kept[FLASH - 1] = 0x42;
    let mut s = session(&[LOOP], Some(kept)).unwrap();
    assert_eq!(s.sector(FLASH / SECTOR - 1)[SECTOR - 1], 0x42);
    assert_eq!(s.sector(0)[..PAGE], [0; PAGE], "the image");
    assert_eq!(s.take_dirty(), [0], "only the image's sector is new");
    assert!(s.sector(usize::MAX).is_empty());
    assert_eq!(s.fuses().len(), otp::ROWS);
    assert!(session(&[LOOP], Some(vec![0; 4096])).is_err());
}

#[test]
fn a_frame_is_drawn_once_until_something_changes() {
    let mut s = session(&[LOOP], None).unwrap();
    let frame = s.frame().unwrap();
    assert_eq!(frame.len(), 240 * 320 * 4);
    assert_eq!(
        frame[..4],
        [0, 0, 0, 255],
        "a dark panel is black, not clear"
    );
    assert!(s.frame().is_none());
}

#[test]
fn a_call_before_usb_is_up_is_refused() {
    use crate::ctap::{Kind, Verify};
    let mut s = session(&[LOOP], None).unwrap();
    let call = Request {
        kind: Kind::Get,
        rp_id: "localhost".into(),
        client_data_hash: [0; 32],
        credentials: Vec::new(),
        verify: Verify::Preferred,
        ext: Default::default(),
    };
    assert!(s.start(call, [1; 32]).is_err());
    assert!(!s.host().ready());
}
