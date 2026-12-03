// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Five columns, three rows and three thumbs; each row reads left to right.

use crate::HALF_KEYS;

// Derived from the beekeeb PCB nets, with each breakaway column omitted.
#[macro_export]
macro_rules! left_pin_map {
    ($($factory:ident)::+, $pins:ident) => {
        $($factory)::+!($pins; PIN_4=4, PIN_11=11, PIN_15=15, PIN_3=3, PIN_2=2,
            PIN_20=20, PIN_10=10, PIN_14=14, PIN_9=9, PIN_8=8,
            PIN_19=19, PIN_6=6, PIN_7=7, PIN_13=13, PIN_12=12,
            PIN_17=17, PIN_18=18, PIN_16=16)
    };
}

#[macro_export]
macro_rules! right_pin_map {
    ($($factory:ident)::+, $pins:ident) => {
        $($factory)::+!($pins; PIN_22=22, PIN_21=21, PIN_2=2, PIN_5=5, PIN_8=8,
            PIN_20=20, PIN_19=19, PIN_3=3, PIN_6=6, PIN_9=9,
            PIN_18=18, PIN_17=17, PIN_4=4, PIN_7=7, PIN_10=10,
            PIN_15=15, PIN_14=14, PIN_16=16)
    };
}

macro_rules! numbers {
    ($pins:ident; $($pin:ident=$number:literal),*) => { [$($number),*] };
}

pub const LEFT_PINS: [u8; HALF_KEYS] = crate::left_pin_map!(numbers, pins);
pub const RIGHT_PINS: [u8; HALF_KEYS] = crate::right_pin_map!(numbers, pins);
pub const UART_TX: u8 = 0;
pub const UART_RX: u8 = 1;
pub const LED_PIN: u8 = 25;
pub const BAUD: u32 = 115_200;
