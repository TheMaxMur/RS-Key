// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! The Home tab: the ready/status card and the status spinner ring.

use super::*;

pub(super) const HOME_CARD_TOP: u16 = 132;

/// Home content excluding the fixed status and navigation bars. A status-mode
/// change replaces this complete region because the idle card and busy ring overlap.
const HOME_CONTENT_RECT: Rect = Rect::new(0, STATUS_BAR_H, PANEL_W, NAV_TOP - STATUS_BAR_H);

pub(super) fn home<D: theme::Themed>(t: &mut D, v: &HomeView) -> Result<(), D::Error> {
    status_bar(t)?;
    home_body(t, v)?;
    render_nav(t, NavTab::Home)
}

pub(super) fn home_body<D: theme::Themed>(t: &mut D, v: &HomeView) -> Result<(), D::Error> {
    let pal = t.palette();
    if matches!(v.status, StatusKind::Idle) {
        let banner = Rect::new(8, 36, PANEL_W - 16, 80);
        crate::aa::rounded_rect(t, banner, 12, Some(pal.success_bg), None, pal.bg)?;
        text_left_on(
            t,
            "Ready",
            EgPoint::new(24, 75),
            Role::Ready,
            pal.success,
            pal.success_bg,
        )?;
        glyph::draw(
            t,
            Glyph::CheckCircle,
            Point::new(172, 54),
            44,
            pal.success,
            pal.success_bg,
        )?;
        home_card(t, v)?;
    } else {
        // A themed ring + bright 270° arc reads as an in-progress spinner (the design's
        // request spinner), not a flat raw-colour disc. The firmware spins it by repainting
        // [`render_status_arc`] at an advancing angle while busy (the arc's redraw of the
        // full track erases the previous frame, so no per-frame clear / flicker).
        render_status_arc(t, v.status, STATUS_ARC_START)?;
        text(
            t,
            v.status.label(),
            EgPoint::new(MIDX, 158),
            Role::Heading,
            pal.text,
        )?;
    }
    Ok(())
}

fn home_card<D: theme::Themed>(t: &mut D, v: &HomeView) -> Result<(), D::Error> {
    group_card(t, HOME_CARD_TOP, 3)?;
    for index in 0..3 {
        home_row(t, v, index)?;
    }
    Ok(())
}

fn home_row<D: theme::Themed>(t: &mut D, v: &HomeView, index: u16) -> Result<(), D::Error> {
    let pal = t.palette();
    let mut count = [0; 5];
    let (icon, name, value, ink, fill) = match index {
        0 => (Glyph::Usb, "USB", "Connected", pal.success, pal.success_bg),
        1 if v.pin_set => (
            Glyph::Lock,
            "Device PIN",
            "Set",
            pal.success,
            pal.success_bg,
        ),
        1 => (Glyph::Lock, "Device PIN", "Not set", pal.warn, pal.warn_bg),
        _ => (
            Glyph::Key,
            "Passkeys",
            fmt_u16(v.passkeys, &mut count),
            pal.accent,
            pal.tint_blue,
        ),
    };
    let row = crate::row_rect(HOME_CARD_TOP, index);
    let cy = row.y + row.h / 2;
    glyph::draw(
        t,
        icon,
        Point::new(row.x + 10, cy - 8),
        16,
        pal.muted,
        pal.surface,
    )?;
    text_left_on(
        t,
        name,
        EgPoint::new(i32::from(row.x + 34), cy.into()),
        Role::Body,
        pal.text,
        pal.surface,
    )?;
    let width = font::width(value, Role::BodyStrong).unwrap_or(0) as u16 + 16;
    let badge = Rect::new(row.x + row.w - width - 10, cy - 11, width, 22);
    crate::aa::rounded_rect(t, badge, 6, Some(fill), None, pal.surface)?;
    text_on(t, value, center(badge), Role::BodyStrong, ink, fill)
}

fn repaint_home_row<D: theme::Themed>(t: &mut D, v: &HomeView, index: u16) -> Result<(), D::Error> {
    let pal = t.palette();
    let bounds = crate::row_rect(HOME_CARD_TOP, index);
    let mut clip = t.clipped(&eg_rect(bounds));
    let mut clipped = theme::Direct::new(&mut clip, pal);
    group_card(&mut clipped, HOME_CARD_TOP, 3)?;
    home_row(&mut clipped, v, index)
}

/// Repaint only the Home component whose typed visual state changed. The status
/// bar and navigation are stable for every `HomeView`. Unknown screen transitions
/// stay on [`crate::render()`]'s complete-frame path in the caller.
pub fn render_home_change<D: theme::Themed>(
    t: &mut D,
    previous: &HomeView,
    next: &HomeView,
) -> Result<(), D::Error> {
    if previous == next {
        return Ok(());
    }

    let previous_idle = matches!(previous.status, StatusKind::Idle);
    let next_idle = matches!(next.status, StatusKind::Idle);
    if previous_idle && next_idle {
        if previous.pin_set != next.pin_set {
            repaint_home_row(t, next, 1)?;
        }
        if previous.passkeys != next.passkeys {
            repaint_home_row(t, next, 2)?;
        }
        return Ok(());
    }
    if !previous_idle && !next_idle && previous.status == next.status {
        // PIN/passkey facts are not visible while Home shows an activity state.
        return Ok(());
    }

    clear_region(t, HOME_CONTENT_RECT)?;
    home_body(t, next)
}

/// The resting start angle of the status spinner's 270° arc (top, `-90°`), used for the
/// first paint; the firmware advances it to animate.
pub const STATUS_ARC_START: i32 = -90;

/// Centre + diameter of the status spinner ring — the firmware sizes nothing itself; it
/// only steps the angle through [`render_status_arc`].
const STATUS_RING_CY: i32 = 92;
const STATUS_RING_D: u32 = 50;

/// Repaint just the status spinner — the full track ring plus the 270° arc starting at
/// `angle_deg`. Drawing the full track every frame overwrites the previous arc with track
/// colour (no background clear), so stepping `angle_deg` spins the arc flicker-free. The
/// firmware calls this on a timer while the status is non-idle; the "Working…" label and
/// the rest of the Home frame are untouched.
pub fn render_status_arc<D: theme::Themed>(
    t: &mut D,
    kind: StatusKind,
    angle_deg: i32,
) -> Result<(), D::Error> {
    let pal = t.palette();
    let (track, mark) = status_ring(pal, kind);
    crate::aa::ring_arc(
        t,
        EgPoint::new(MIDX, STATUS_RING_CY),
        STATUS_RING_D,
        3,
        angle_deg,
        270,
        track,
        mark,
        pal.bg,
    )
}

/// Track + accent colours for the non-idle status ring (themed, not the LED layer's raw
/// RGB): blue = working, amber = awaiting touch, muted = booting.
fn status_ring(pal: &theme::Palette, kind: StatusKind) -> (Rgb565, Rgb565) {
    match kind {
        StatusKind::Touch => (pal.border_card, pal.warn),
        StatusKind::Boot => (pal.border_card, pal.muted),
        _ => (pal.border_card, pal.accent),
    }
}

#[cfg(test)]
#[path = "home_tests.rs"]
mod tests;
