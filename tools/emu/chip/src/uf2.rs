// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! An RP2350 UF2 as the segments a loader would program. It names no symbols, so
//! the result is an [`Elf`] whose symbol table is empty.

#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

use super::elf::{Elf, Segment};
use super::flash::XIP_BASE;

const BLOCK: usize = 512;
const MAGIC_START: [u32; 2] = [0x0A32_4655, 0x9E5D_5157];
const MAGIC_END: u32 = 0x0AB1_6F30;
const PAYLOAD_AT: usize = 32;
const PAYLOAD_MAX: usize = 476;
/// The bootrom programs whole flash pages.
const PAGE: usize = 256;
const FLAG_NOT_MAIN_FLASH: u32 = 0x1;
const FLAG_FAMILY: u32 = 0x2000;
const RP2040: u32 = 0xE48B_FF56;
const ABSOLUTE: u32 = 0xE48B_FF57;
const RP2350_ARM_S: u32 = 0xE48B_FF59;
const RP2350_RISCV: u32 = 0xE48B_FF5A;
/// The block picotool adds for RP2350-E10; it programs nothing the image needs.
const E10_BLOCK: u32 = 0x10FF_FF00;

struct Block<'a> {
    flags: u32,
    address: u32,
    number: u32,
    total: u32,
    family: u32,
    payload: &'a [u8],
}

fn word(b: &[u8], at: usize) -> Option<u32> {
    let bytes = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn block(b: &[u8]) -> Option<Block<'_>> {
    if [word(b, 0)?, word(b, 4)?] != MAGIC_START || word(b, BLOCK - 4)? != MAGIC_END {
        return None;
    }
    let size = usize::try_from(word(b, 16)?).ok()?;
    if size > PAYLOAD_MAX {
        return None;
    }
    Some(Block {
        flags: word(b, 8)?,
        address: word(b, 12)?,
        number: word(b, 20)?,
        total: word(b, 24)?,
        family: word(b, 28)?,
        payload: b.get(PAYLOAD_AT..PAYLOAD_AT + size)?,
    })
}

/// The Secure Arm image in `file`, checked to be complete and to fit `flash` bytes.
pub fn parse(file: &[u8], flash: usize) -> Result<Elf, String> {
    if file.is_empty() || !file.len().is_multiple_of(BLOCK) {
        return Err("not a UF2 file: its size is not a whole number of blocks".into());
    }
    let mut seen: Vec<bool> = Vec::new();
    let mut segments: Vec<Segment> = Vec::new();
    for (i, raw) in file.as_chunks::<BLOCK>().0.iter().enumerate() {
        let b = block(raw).ok_or_else(|| format!("UF2 block {i} is damaged"))?;
        if b.flags & FLAG_NOT_MAIN_FLASH != 0 {
            continue;
        }
        if b.flags & FLAG_FAMILY == 0 {
            return Err("the UF2 names no chip family; RS-Key images are for the RP2350".into());
        }
        match b.family {
            RP2350_ARM_S => {}
            ABSOLUTE if b.address == E10_BLOCK => continue,
            RP2040 => return Err("this UF2 is for the RP2040, not the RP2350".into()),
            RP2350_RISCV => return Err("this UF2 is for the RP2350's RISC-V cores".into()),
            other => return Err(format!("unsupported UF2 family {other:#010x}")),
        }
        place(&b, &mut seen, &mut segments, flash).map_err(|e| format!("UF2 block {i}: {e}"))?;
    }
    if seen.is_empty() {
        return Err("the UF2 holds no RP2350 Arm image".into());
    }
    if let Some(missing) = seen.iter().position(|&s| !s) {
        return Err(format!("the UF2 is incomplete: block {missing} is missing"));
    }
    Ok(Elf {
        segments,
        symbols: Vec::new(),
    })
}

fn place(
    b: &Block,
    seen: &mut Vec<bool>,
    segments: &mut Vec<Segment>,
    flash: usize,
) -> Result<(), String> {
    let total = usize::try_from(b.total).map_err(|_| "impossible block count")?;
    if total > flash / PAGE {
        return Err("more blocks than the flash holds".into());
    }
    if seen.is_empty() {
        seen.resize(total, false);
    }
    if seen.len() != total {
        return Err("its block count disagrees with the others".into());
    }
    let slot = usize::try_from(b.number)
        .ok()
        .and_then(|n| seen.get_mut(n))
        .ok_or("its number is past the block count")?;
    if std::mem::replace(slot, true) {
        return Err("its number repeats".into());
    }
    let offset = b.address.checked_sub(XIP_BASE).map(usize::try_from);
    let Some(Ok(offset)) = offset else {
        return Err(format!("{:#010x} is not in flash", b.address));
    };
    if !offset.is_multiple_of(PAGE) || b.payload.len() != PAGE {
        return Err("it is not one whole flash page".into());
    }
    if offset.saturating_add(PAGE) > flash {
        return Err(format!("{:#010x} is past the end of the flash", b.address));
    }
    match segments.last_mut() {
        Some(last) if follows(last, b.address) => last.data.extend_from_slice(b.payload),
        _ => segments.push(Segment {
            paddr: b.address,
            data: b.payload.to_vec(),
        }),
    }
    Ok(())
}

fn follows(last: &Segment, address: u32) -> bool {
    u32::try_from(last.data.len()).is_ok_and(|n| last.paddr.checked_add(n) == Some(address))
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation,
    reason = "a test's fixture is its own bound, and a panic is its failure report"
)]
#[path = "uf2_tests.rs"]
mod tests;
