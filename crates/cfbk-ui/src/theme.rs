// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Static RGB565 palettes for the trusted display. The original theme retains the
//! original quantized colours and the solid equivalents of translucent overlays.
//! The offline generator supplies the other palettes.

use embedded_graphics::{
    Pixel, draw_target::DrawTarget, geometry::Dimensions, pixelcolor::Rgb565, primitives::Rectangle,
};

/// 8-bit `#rrggbb` → `Rgb565`, evaluated at compile time so every token stays a
/// `const` the renderer reads directly.
pub(crate) const fn rgb(r: u8, g: u8, b: u8) -> Rgb565 {
    Rgb565::new(r >> 3, g >> 2, b >> 3)
}

// --- Surfaces ---------------------------------------------------------------

/// Screen background. `#0A0D11`.
pub const BG: Rgb565 = rgb(0x0A, 0x0D, 0x11);
/// A lifted surface / card / list-row. `#13171D`.
pub const SURFACE: Rgb565 = rgb(0x13, 0x17, 0x1D);
/// A tappable key / control surface (PIN-pad keys, ± steppers). `#15191F`.
pub const KEY_BG: Rgb565 = rgb(0x15, 0x19, 0x1F);
/// The darker key (the backspace key on the pad). `#101317`.
pub const KEY_DARK: Rgb565 = rgb(0x10, 0x13, 0x17);
/// The service-icon chip behind an rp glyph. `#1C2127`.
pub const CHIP: Rgb565 = rgb(0x1C, 0x21, 0x27);

// --- Text tiers -------------------------------------------------------------

/// Primary text. `#EEF1F4`.
pub const TEXT: Rgb565 = rgb(0xEE, 0xF1, 0xF4);
/// Secondary text. `#C4CBD2`.
pub const TEXT_2: Rgb565 = rgb(0xC4, 0xCB, 0xD2);
/// Muted text. `#9AA3AD`.
pub const MUTED: Rgb565 = rgb(0x9A, 0xA3, 0xAD);
/// Grey text. `#8B949E`.
pub const GREY: Rgb565 = rgb(0x8B, 0x94, 0x9E);
/// Faint text / mono labels. `#7A8591`.
pub const FAINT: Rgb565 = rgb(0x7A, 0x85, 0x91);
/// Faintest text / captions. `#5F6B76`.
pub const CAPTION: Rgb565 = rgb(0x5F, 0x6B, 0x76);

// --- Accent (blue) ----------------------------------------------------------

/// Blue accent — headings, the active state, icons. `#4D9BFF`.
pub const ACCENT: Rgb565 = rgb(0x4D, 0x9B, 0xFF);
/// Blue button fill (the primary action). `#2F7DF0`.
pub const ACCENT_FILL: Rgb565 = rgb(0x2F, 0x7D, 0xF0);
/// Blue text on a dark tint. `#5AA2FF`.
pub const ACCENT_TEXT: Rgb565 = rgb(0x5A, 0xA2, 0xFF);

// --- Status colours ---------------------------------------------------------

/// Danger — text. `#FF7074`.
pub const DANGER: Rgb565 = rgb(0xFF, 0x70, 0x74);
/// Danger — fill (destructive button / hold). `#D2353A`.
pub const DANGER_FILL: Rgb565 = rgb(0xD2, 0x35, 0x3A);
/// Warning — amber. `#F0B429`.
pub const WARN: Rgb565 = rgb(0xF0, 0xB4, 0x29);
/// Success — green. `#3FB950`.
pub const SUCCESS: Rgb565 = rgb(0x3F, 0xB9, 0x50);
/// The "OK" status label (a softer green than [`SUCCESS`]). `#6EC07A`.
pub const OK: Rgb565 = rgb(0x6E, 0xC0, 0x7A);

// --- Solid equivalents of the design's rgba() overlays ----------------------

/// Card / button border (`rgba(255,255,255,.10)`). `#252C33`.
pub const BORDER_CARD: Rgb565 = rgb(0x25, 0x2C, 0x33);
/// Row divider (`rgba(255,255,255,.09)`). `#20262C`.
pub const DIVIDER: Rgb565 = rgb(0x20, 0x26, 0x2C);
/// Key border (`rgba(255,255,255,.08)`). `#1D232A`.
pub const BORDER_KEY: Rgb565 = rgb(0x1D, 0x23, 0x2A);
/// Blue tint background — outline buttons, the update card (`rgba(47,125,240,.08)`). `#11202F`.
pub const TINT_BLUE: Rgb565 = rgb(0x11, 0x20, 0x2F);
/// Blue badge — "OFFERED OVER USB" (`rgba(47,125,240,.16)`). `#1A2A40`.
pub const BADGE_BLUE: Rgb565 = rgb(0x1A, 0x2A, 0x40);
/// Input-field / dashed border (`rgba(77,155,255,.45)`). `#3A567C`.
pub const BORDER_FIELD: Rgb565 = rgb(0x3A, 0x56, 0x7C);
/// Firmware update card border (`rgba(77,155,255,.32)`). `#2A4366`.
pub const BORDER_UPDATE: Rgb565 = rgb(0x2A, 0x43, 0x66);
/// Danger outline-button background (`rgba(229,72,77,.07)`). `#1C1214`.
pub const DANGER_BG: Rgb565 = rgb(0x1C, 0x12, 0x14);
/// Danger outline-button border (`rgba(229,72,77,.50)`). `#7A3133`.
pub const DANGER_BORDER: Rgb565 = rgb(0x7A, 0x31, 0x33);
/// Warning plate background (`rgba(245,166,35,.09)`). `#1E1A12`.
pub const WARN_BG: Rgb565 = rgb(0x1E, 0x1A, 0x12);
/// Warning plate border (`rgba(245,166,35,.28)`). `#473717`.
pub const WARN_BORDER: Rgb565 = rgb(0x47, 0x37, 0x17);
/// Success circle background (`rgba(63,185,80,.12)`). `#16271A`.
pub const SUCCESS_BG: Rgb565 = rgb(0x16, 0x27, 0x1A);
/// Hold-progress overlay on a blue button (`rgba(255,255,255,.26)` over blue). `#6EA2F5`.
pub const HOLD_ON_BLUE: Rgb565 = rgb(0x6E, 0xA2, 0xF5);
/// Hold-progress overlay on a red button. `#DD6A6E`.
pub const HOLD_ON_RED: Rgb565 = rgb(0xDD, 0x6A, 0x6E);

// --- Back-compat aliases ----------------------------------------------------
// The renderer was written against the previous palette's token names; these keep it
// compiling while the screens are re-skinned onto the tokens above wave by wave.

/// Panel background. Alias of [`BG`].
pub const PANEL_BG: Rgb565 = BG;
/// List-row / card surface. Alias of [`SURFACE`].
pub const ROW_BG: Rgb565 = SURFACE;
/// Bottom-nav surface. Alias of [`KEY_DARK`].
pub const NAV_BG: Rgb565 = KEY_DARK;
/// Key edge. Alias of [`BORDER_KEY`].
pub const KEY_BORDER: Rgb565 = BORDER_KEY;
/// Affirmative / primary-action fill — now the blue primary button. Alias of [`ACCENT_FILL`].
pub const APPROVE: Rgb565 = ACCENT_FILL;
/// Decline / destructive accent. Alias of [`DANGER`].
pub const DENY: Rgb565 = DANGER;
/// Inactive bottom-nav glyph. Alias of [`CAPTION`].
pub const NAV_INACTIVE: Rgb565 = CAPTION;
/// Hairline separators. Alias of [`DIVIDER`].
pub const HAIRLINE: Rgb565 = DIVIDER;

#[path = "theme_data.rs"]
mod data;
pub use data::ThemeId;

pub struct Palette {
    pub id: ThemeId,
    pub name: &'static str,
    pub bg: Rgb565,
    pub surface: Rgb565,
    pub key_bg: Rgb565,
    pub key_dark: Rgb565,
    pub chip: Rgb565,
    pub text: Rgb565,
    pub text_2: Rgb565,
    pub muted: Rgb565,
    pub grey: Rgb565,
    pub faint: Rgb565,
    pub caption: Rgb565,
    pub accent: Rgb565,
    pub accent_fill: Rgb565,
    pub accent_text: Rgb565,
    pub danger: Rgb565,
    pub danger_fill: Rgb565,
    pub warn: Rgb565,
    pub success: Rgb565,
    pub ok: Rgb565,
    pub border_card: Rgb565,
    pub divider: Rgb565,
    pub border_key: Rgb565,
    pub tint_blue: Rgb565,
    pub badge_blue: Rgb565,
    pub border_field: Rgb565,
    pub border_update: Rgb565,
    pub danger_bg: Rgb565,
    pub danger_border: Rgb565,
    pub warn_bg: Rgb565,
    pub warn_border: Rgb565,
    pub success_bg: Rgb565,
    pub hold_on_blue: Rgb565,
    pub hold_on_red: Rgb565,
    pub on_fill: Rgb565,
    pub on_danger: Rgb565,
    pub breathe: [Rgb565; 5],
}

pub static ORIGINAL: Palette = Palette {
    id: ThemeId::Original,
    name: "cfb-Key Original",
    bg: BG,
    surface: SURFACE,
    key_bg: KEY_BG,
    key_dark: KEY_DARK,
    chip: CHIP,
    text: TEXT,
    text_2: TEXT_2,
    muted: MUTED,
    grey: GREY,
    faint: FAINT,
    caption: CAPTION,
    accent: ACCENT,
    accent_fill: ACCENT_FILL,
    accent_text: ACCENT_TEXT,
    danger: DANGER,
    danger_fill: DANGER_FILL,
    warn: WARN,
    success: SUCCESS,
    ok: OK,
    border_card: BORDER_CARD,
    divider: DIVIDER,
    border_key: BORDER_KEY,
    tint_blue: TINT_BLUE,
    badge_blue: BADGE_BLUE,
    border_field: BORDER_FIELD,
    border_update: BORDER_UPDATE,
    danger_bg: DANGER_BG,
    danger_border: DANGER_BORDER,
    warn_bg: WARN_BG,
    warn_border: WARN_BORDER,
    success_bg: SUCCESS_BG,
    hold_on_blue: HOLD_ON_BLUE,
    hold_on_red: HOLD_ON_RED,
    on_fill: TEXT,
    on_danger: TEXT,
    breathe: [
        MUTED,
        rgb(139, 148, 157),
        rgb(118, 125, 134),
        rgb(96, 103, 110),
        rgb(75, 80, 87),
    ],
};

/// Full frames, retained damage and direct updates share one immutable palette.
pub trait Themed: DrawTarget<Color = Rgb565> {
    fn palette(&self) -> &'static Palette {
        &ORIGINAL
    }
}

pub struct Direct<'a, D> {
    target: &'a mut D,
    palette: &'static Palette,
}

impl<'a, D> Direct<'a, D> {
    pub fn new(target: &'a mut D, palette: &'static Palette) -> Self {
        Self { target, palette }
    }
}

impl<D: Dimensions> Dimensions for Direct<'_, D> {
    fn bounding_box(&self) -> Rectangle {
        self.target.bounding_box()
    }
}

impl<D: DrawTarget<Color = Rgb565>> Themed for Direct<'_, D> {
    fn palette(&self) -> &'static Palette {
        self.palette
    }
}

impl<D: DrawTarget<Color = Rgb565>> DrawTarget for Direct<'_, D> {
    type Color = Rgb565;
    type Error = D::Error;

    fn draw_iter<I: IntoIterator<Item = Pixel<Rgb565>>>(
        &mut self,
        pixels: I,
    ) -> Result<(), Self::Error> {
        self.target.draw_iter(pixels)
    }

    fn fill_solid(&mut self, area: &Rectangle, color: Rgb565) -> Result<(), Self::Error> {
        self.target.fill_solid(area, color)
    }

    fn fill_contiguous<I: IntoIterator<Item = Rgb565>>(
        &mut self,
        area: &Rectangle,
        colors: I,
    ) -> Result<(), Self::Error> {
        self.target.fill_contiguous(area, colors)
    }

    fn clear(&mut self, color: Rgb565) -> Result<(), Self::Error> {
        self.target.clear(color)
    }
}

#[cfg(test)]
#[path = "theme_tests.rs"]
mod tests;
