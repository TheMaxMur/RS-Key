// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Reusable UI components with consistent spacing.

#![allow(dead_code)]

pub mod list;

use embedded_graphics::{
    draw_target::DrawTargetExt, pixelcolor::Rgb565, prelude::Point as EgPoint,
};

use super::{eg_rect, text, text_left_ellipsized_on, text_left_on, text_on};
use crate::{Glyph, PANEL_W, Point, Rect, font, glyph, theme};

/// Horizontal screen margin (both sides).
pub const MARGIN: u16 = 6;
/// Internal card padding.
pub const PAD: u16 = 12;
/// Standard row height inside cards.
pub const ROW_H: u16 = 44;
/// Gap between card rows.
pub const ROW_GAP: u16 = 4;
/// Card corner radius.
pub const CARD_RADIUS: u32 = 8;

pub(super) fn launcher<D: theme::Themed>(
    t: &mut D,
    index: u16,
    icon: Glyph,
    title: &str,
    detail: &str,
) -> Result<(), D::Error> {
    let pal = t.palette();
    let rect = crate::launcher_rect(index);
    rect_card(t, rect)?;
    let cy = rect.y + rect.h / 2;
    let tile = Rect::new(rect.x + 10, cy - 18, 36, 36);
    crate::aa::rounded_rect(t, tile, CARD_RADIUS, Some(pal.tint_blue), None, pal.surface)?;
    super::glyph_centered(t, icon, tile, 22, pal.accent, pal.tint_blue)?;
    let x = i32::from(rect.x + 56);
    text_left_on(
        t,
        title,
        EgPoint::new(x, i32::from(cy - 10)),
        font::Role::Strong,
        pal.text,
        pal.surface,
    )?;
    text_left_on(
        t,
        detail,
        EgPoint::new(x, i32::from(cy + 11)),
        font::Role::Body,
        pal.muted,
        pal.surface,
    )?;
    glyph::draw(
        t,
        Glyph::Chevron,
        Point::new(rect.x + rect.w - 24, cy - 7),
        14,
        pal.grey,
        pal.surface,
    )
}

/// Draw a full-width rounded card surface.
pub fn card<D: theme::Themed>(t: &mut D, y: u16, h: u16) -> Result<(), D::Error> {
    let pal = t.palette();
    crate::aa::rounded_rect(
        t,
        Rect::new(MARGIN, y, PANEL_W - 2 * MARGIN, h),
        CARD_RADIUS,
        Some(pal.surface),
        None,
        pal.bg,
    )
}

/// A card title row: icon + heading text, left-aligned.
pub fn card_title<D: theme::Themed>(
    t: &mut D,
    card_y: u16,
    icon: Glyph,
    label: &str,
) -> Result<(), D::Error> {
    let pal = t.palette();
    let y = card_y + PAD;
    glyph::draw(
        t,
        icon,
        Point::new(MARGIN + PAD, y),
        28,
        pal.accent,
        pal.surface,
    )?;
    text_left_on(
        t,
        label,
        EgPoint::new((MARGIN + PAD + 28 + 8) as i32, y as i32 + 20),
        font::Role::Heading,
        pal.text,
        pal.surface,
    )
}

/// A card content row: icon + label + optional right-aligned value.
pub fn card_row<D: theme::Themed>(
    t: &mut D,
    card_y: u16,
    row_idx: u16,
    icon: Glyph,
    label: &str,
    value: Option<(&str, Rgb565)>,
) -> Result<(), D::Error> {
    let pal = t.palette();
    let y = card_y + PAD + ROW_H + row_idx * (ROW_H + ROW_GAP);
    let x = MARGIN + PAD;
    glyph::draw(t, icon, Point::new(x, y), 22, pal.muted, pal.surface)?;
    text_left_on(
        t,
        label,
        EgPoint::new((x + 22 + 8) as i32, y as i32 + 16),
        font::Role::Body,
        pal.text,
        pal.surface,
    )?;
    if let Some((val, color)) = value {
        let w = font::width(val, font::Role::Body).unwrap_or(0) as i32;
        text_on(
            t,
            val,
            EgPoint::new((PANEL_W - MARGIN - PAD) as i32 - w, y as i32 + 16),
            font::Role::Body,
            color,
            pal.surface,
        )?;
    }
    Ok(())
}

/// Draw a rounded card surface at an arbitrary `rect` (for settings rows and other
/// screens that use non-standard geometry).
pub fn rect_card<D: theme::Themed>(t: &mut D, rect: Rect) -> Result<(), D::Error> {
    let pal = t.palette();
    crate::aa::rounded_rect(
        t,
        rect,
        CARD_RADIUS,
        Some(pal.surface),
        Some((pal.border_card, 1)),
        pal.bg,
    )
}

/// Total height of a card with `rows` rows (including title row if present).
#[allow(dead_code)]
pub fn card_h(has_title: bool, rows: u16) -> u16 {
    let title = if has_title { ROW_H } else { 0 };
    PAD + title + rows * ROW_H + rows.saturating_sub(1) * ROW_GAP + PAD
}

/// A card row with a right chevron (for drill-in navigation).
pub fn card_row_chevron<D: theme::Themed>(
    t: &mut D,
    card_y: u16,
    row_idx: u16,
    icon: Glyph,
    label: &str,
    value: Option<(&str, Rgb565)>,
) -> Result<(), D::Error> {
    let pal = t.palette();
    card_row(t, card_y, row_idx, icon, label, value)?;
    let y = card_y + PAD + ROW_H + row_idx * (ROW_H + ROW_GAP);
    glyph::draw(
        t,
        Glyph::Chevron,
        Point::new(PANEL_W - MARGIN - PAD - 14, y + (ROW_H - 14) / 2),
        14,
        pal.muted,
        pal.surface,
    )?;
    Ok(())
}

/// A single content row at an arbitrary `rect` (for settings and other screens
/// with non-standard geometry).
#[allow(clippy::too_many_arguments)]
pub fn rect_row<D: theme::Themed>(
    t: &mut D,
    rect: Rect,
    icon: Glyph,
    label: &str,
    trailing: Option<(&str, Rgb565)>,
    chevron: bool,
) -> Result<(), D::Error> {
    let pal = t.palette();
    let cy = rect.y as i32 + rect.h as i32 / 2;
    let gx = rect.x + 8;
    glyph::draw(
        t,
        icon,
        Point::new(gx, (cy - 7) as u16),
        14,
        pal.accent,
        pal.surface,
    )?;
    let mut right_x = rect.x as i32 + rect.w as i32 - 8;
    if chevron {
        right_x -= 12;
        glyph::draw(
            t,
            Glyph::Chevron,
            Point::new(right_x as u16, (cy - 6) as u16),
            12,
            pal.muted,
            pal.surface,
        )?;
    }
    let label_x = rect.x as i32 + 28;
    let label_right = if let Some((txt, col)) = trailing {
        let tx = right_x - 4;
        font::right(
            &mut t.clipped(&eg_rect(Rect::new(
                label_x as u16,
                rect.y,
                (tx - label_x).max(0) as u16,
                rect.h,
            ))),
            txt,
            EgPoint::new(tx, cy),
            font::Role::Body,
            col,
            pal.surface,
        )?;
        tx - font::width(txt, font::Role::Body).unwrap_or(0) as i32 - 8
    } else {
        right_x - 8
    };
    let clip = Rect::new(
        label_x as u16,
        rect.y,
        (label_right - label_x).max(0) as u16,
        rect.h,
    );
    text_left_ellipsized_on(
        t,
        label,
        EgPoint::new(label_x, cy),
        font::Role::Body,
        pal.text,
        pal.surface,
        clip,
        false,
    )
}

/// Centered empty-state message: large icon + body text.
pub fn empty_state<D: theme::Themed>(
    t: &mut D,
    card_y: u16,
    card_h: u16,
    icon: Glyph,
    label: &str,
) -> Result<(), D::Error> {
    let pal = t.palette();
    let cy = card_y + card_h / 2;
    glyph::draw(
        t,
        icon,
        Point::new((crate::PANEL_W as i32 / 2) as u16 - 18, cy - 30),
        36,
        pal.muted,
        pal.bg,
    )?;
    text(
        t,
        label,
        EgPoint::new(crate::PANEL_W as i32 / 2, cy as i32 + 8),
        font::Role::Body,
        pal.muted,
    )
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
