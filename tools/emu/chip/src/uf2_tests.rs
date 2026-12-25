// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

const FLASH: usize = 16 * 1024 * 1024;

fn raw(family: u32, address: u32, number: u32, total: u32, fill: u8) -> Vec<u8> {
    let mut b = vec![0u8; BLOCK];
    let words = [
        MAGIC_START[0],
        MAGIC_START[1],
        FLAG_FAMILY,
        address,
        PAGE as u32,
        number,
        total,
        family,
    ];
    for (at, w) in words.into_iter().enumerate() {
        b[at * 4..at * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    b[PAYLOAD_AT..PAYLOAD_AT + PAGE].fill(fill);
    b[BLOCK - 4..].copy_from_slice(&MAGIC_END.to_le_bytes());
    b
}

fn arm(address: u32, number: u32, total: u32) -> Vec<u8> {
    raw(RP2350_ARM_S, address, number, total, number as u8 + 1)
}

fn set(mut b: Vec<u8>, at: usize, value: u32) -> Vec<u8> {
    b[at..at + 4].copy_from_slice(&value.to_le_bytes());
    b
}

fn refused(file: &[u8], why: &str) {
    let e = parse(file, FLASH).err().expect("the file was accepted");
    assert!(e.contains(why), "{e:?} does not say {why:?}");
}

#[test]
fn adjacent_blocks_join_and_a_gap_starts_another_segment() {
    let file = [
        arm(XIP_BASE, 0, 3),
        arm(XIP_BASE + 256, 1, 3),
        arm(XIP_BASE + 0xE7_0000, 2, 3),
    ]
    .concat();
    let elf = parse(&file, FLASH).unwrap();
    assert!(elf.symbols.is_empty());
    let found: Vec<_> = elf
        .segments
        .iter()
        .map(|s| (s.paddr, s.data.len(), s.data[0], s.data[s.data.len() - 1]))
        .collect();
    assert_eq!(
        found,
        [(XIP_BASE, 512, 1, 2), (XIP_BASE + 0xE7_0000, 256, 3, 3)]
    );
}

#[test]
fn the_e10_block_is_skipped_but_no_other_absolute_block_is() {
    let e10 = raw(ABSOLUTE, E10_BLOCK, 0, 2, 0xEF);
    let image = arm(XIP_BASE, 0, 1);
    let elf = parse(&[e10.clone(), image.clone()].concat(), FLASH).unwrap();
    assert_eq!(elf.segments.len(), 1);
    refused(&e10, "no RP2350 Arm image");
    let stray = raw(ABSOLUTE, XIP_BASE, 0, 1, 0);
    refused(&[image, stray].concat(), "unsupported UF2 family");
}

#[test]
fn an_image_for_another_chip_is_named() {
    refused(&raw(RP2040, XIP_BASE, 0, 1, 0), "RP2040");
    refused(&raw(RP2350_RISCV, XIP_BASE, 0, 1, 0), "RISC-V");
    refused(&raw(0x1234_5678, XIP_BASE, 0, 1, 0), "0x12345678");
    refused(&set(arm(XIP_BASE, 0, 1), 8, 0), "names no chip family");
}

#[test]
fn a_truncated_or_damaged_file_is_refused() {
    refused(&[], "not a UF2");
    refused(&arm(XIP_BASE, 0, 1)[..511], "not a UF2");
    refused(&vec![0; BLOCK], "damaged");
    refused(&set(arm(XIP_BASE, 0, 1), BLOCK - 4, 0), "damaged");
    refused(&set(arm(XIP_BASE, 0, 1), 16, 477), "damaged");
    refused(&set(arm(XIP_BASE, 0, 1), 16, u32::MAX), "damaged");
}

#[test]
fn every_block_must_arrive_exactly_once() {
    let first = arm(XIP_BASE, 0, 2);
    refused(&first, "block 1 is missing");
    refused(&[first.clone(), first.clone()].concat(), "repeats");
    refused(
        &[first.clone(), arm(XIP_BASE + 256, 1, 3)].concat(),
        "disagrees",
    );
    refused(&arm(XIP_BASE, 1, 1), "past the block count");
    refused(&arm(XIP_BASE, 0, u32::MAX), "more blocks");
}

#[test]
fn blocks_stay_inside_the_flash_as_whole_pages() {
    refused(&arm(0x2000_0000, 0, 1), "past the end");
    refused(&arm(XIP_BASE - 256, 0, 1), "not in flash");
    refused(&arm(XIP_BASE + FLASH as u32, 0, 1), "past the end");
    refused(&arm(XIP_BASE + 1, 0, 1), "whole flash page");
    refused(&set(arm(XIP_BASE, 0, 1), 16, 255), "whole flash page");
    assert!(parse(&arm(XIP_BASE + FLASH as u32 - 256, 0, 1), FLASH).is_ok());
}
