// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! The Token2 PIN+ complexity rule, selected by the `pinplus` build in place of the
//! `strong-pin` shape rule. A port of `CustomFunction.java` and the `rawSetPIN` gate
//! of <https://github.com/token2/pin_plus_firmware>, measured in code points.

// Host bytes: a panic here is a board that answers nothing until unplugged.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

use crate::consts::{PINPLUS_MAX_RUN, PINPLUS_MIN_MIXED_LENGTH};

const UPPER: u8 = 1;
const LOWER: u8 = 2;
const DIGIT: u8 = 4;
const OTHER: u8 = 8;

/// The PIN+ character group of `c`, or `None` for a control character. Anything past
/// ASCII counts as a symbol, so a non-Latin PIN still needs a second group.
fn group(c: char) -> Option<u8> {
    match c {
        'A'..='Z' => Some(UPPER),
        'a'..='z' => Some(LOWER),
        '0'..='9' => Some(DIGIT),
        ' '..='~' => Some(OTHER),
        c if !c.is_ascii() => Some(OTHER),
        _ => None,
    }
}

/// True when the PIN+ rule refuses `pin`. Digits only: no constant step between
/// neighbours (`123456`, `000000`, `135791`), no palindrome, no digit more than
/// [`PINPLUS_MAX_RUN`] times in a row. Anything else: at least two of upper, lower,
/// digit and symbol, and [`PINPLUS_MIN_MIXED_LENGTH`] code points.
pub(crate) fn refuses(pin: &[u8]) -> bool {
    let Ok(text) = core::str::from_utf8(pin) else {
        return true;
    };
    let mut groups = 0u8;
    for c in text.chars() {
        match group(c) {
            Some(g) => groups |= g,
            None => return true,
        }
    }
    if groups == DIGIT {
        refuses_numeric(text)
    } else {
        groups.count_ones() < 2 || text.chars().count() < PINPLUS_MIN_MIXED_LENGTH
    }
}

fn refuses_numeric(text: &str) -> bool {
    let step = |(a, b): (char, char)| i64::from(u32::from(b)) - i64::from(u32::from(a));
    let mut steps = text.chars().zip(text.chars().skip(1)).map(step);
    let Some(first) = steps.next() else {
        return true; // under two digits: nothing a floor would let through
    };
    let constant_step = steps.all(|d| d == first);
    let mirrored = text.chars().eq(text.chars().rev());
    let mut run = 0usize;
    let mut prev = None;
    let long_run = text.chars().any(|c| {
        run = if prev == Some(c) { run + 1 } else { 1 };
        prev = Some(c);
        run > PINPLUS_MAX_RUN
    });
    constant_step || mirrored || long_run
}

#[cfg(test)]
#[path = "pinplus_tests.rs"]
mod tests;
