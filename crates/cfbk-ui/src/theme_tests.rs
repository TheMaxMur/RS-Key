// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

#[test]
fn palette_quantization_keeps_the_native_panel_high_bits() {
    let convert = std::hint::black_box(rgb as fn(u8, u8, u8) -> Rgb565);
    for ((red, green, blue), expected) in [
        ((0, 0, 0), Rgb565::new(0, 0, 0)),
        ((7, 3, 7), Rgb565::new(0, 0, 0)),
        ((8, 4, 8), Rgb565::new(1, 1, 1)),
        ((127, 127, 127), Rgb565::new(15, 31, 15)),
        ((128, 128, 128), Rgb565::new(16, 32, 16)),
        ((247, 251, 247), Rgb565::new(30, 62, 30)),
        ((248, 252, 248), Rgb565::new(31, 63, 31)),
        ((255, 255, 255), Rgb565::new(31, 63, 31)),
    ] {
        assert_eq!(convert(red, green, blue), expected);
    }
}

#[test]
fn persisted_theme_ids_are_independent_of_picker_order() {
    for (byte, id) in [
        (0, ThemeId::Original),
        (1, ThemeId::CatppuccinMocha),
        (2, ThemeId::Nord),
        (3, ThemeId::GruvboxDark),
        (4, ThemeId::TokyoNightDark),
        (5, ThemeId::RosePine),
        (6, ThemeId::SolarizedDark),
        (7, ThemeId::TomorrowNight),
        (8, ThemeId::CofobDark),
        (9, ThemeId::CofobLight),
    ] {
        assert_eq!(id as u8, byte);
        assert_eq!(ThemeId::from_byte(byte), id);
        assert!(ThemeId::ALL.contains(&id));
    }
}
