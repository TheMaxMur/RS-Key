// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Locate controls using only RGB565 display output. The font renderer is
//! shared with the firmware, so the templates follow its glyph metrics.
use embedded_graphics::{
    pixelcolor::{Rgb565, raw::RawU16},
    prelude::*,
};
use cfbk_ui::font::{self, Role};
use cfbk_ui::{Palette, ThemeId};
use sha2::{Digest, Sha256};
use std::convert::Infallible;

#[derive(Default)]
struct Template(Vec<(Point, u16)>);
impl OriginDimensions for Template {
    fn size(&self) -> Size {
        Size::new(240, 320)
    }
}
impl DrawTarget for Template {
    type Color = Rgb565;
    type Error = Infallible;
    fn draw_iter<I: IntoIterator<Item = Pixel<Rgb565>>>(
        &mut self,
        iter: I,
    ) -> Result<(), Self::Error> {
        self.0
            .extend(iter.into_iter().map(|Pixel(p, c)| (p, c.into_storage())));
        Ok(())
    }
}
const CENTER: Point = Point::new(120, 160);
fn template(text: &str, role: Role, fg: u16, bg: u16) -> Template {
    let mut stamp = Template::default();
    let _ = font::centered(
        &mut stamp,
        text,
        CENTER,
        role,
        RawU16::new(fg).into(),
        RawU16::new(bg).into(),
    );
    stamp.0.retain(|(_, c)| *c != bg);
    stamp
}
type Pad = [(u32, u32); 10];
#[derive(Clone, PartialEq, Eq)]
pub struct Screen {
    pub kind: &'static str,
    pub purpose: &'static str,
    pub pad: Option<Pad>,
    context: [u8; 32],
}
pub struct Frame(Vec<u16>);
#[cfg(test)]
#[path = "pixels_tests.rs"]
mod tests;

impl Frame {
    pub fn from(data: &[u8]) -> Self {
        Self(
            data.as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_be_bytes(*pair))
                .collect(),
        )
    }
    fn matches(&self, stamp: &Template, shift: Point) -> bool {
        !stamp.0.is_empty()
            && stamp.0.iter().all(|(p, c)| {
                let pos = *p + shift;
                (0..240).contains(&pos.x)
                    && (0..320).contains(&pos.y)
                    && self.0.get((pos.y * 240 + pos.x) as usize) == Some(c)
            })
    }
    fn find(&self, text: &str, role: Role, fg: u16, bg: u16, top: usize, bottom: usize) -> bool {
        let stamp = template(text, role, fg, bg);
        let Some((point, color)) = stamp.0.iter().max_by_key(|(_, c)| c) else {
            return false;
        };
        (top * 240..bottom * 240).any(|i| {
            self.0[i] == *color
                && self.matches(
                    &stamp,
                    Point::new((i % 240) as i32, (i / 240) as i32) - *point,
                )
        })
    }
    // The top-left pixel is always bare canvas on a finished prompt.
    fn palette(&self) -> Option<&'static Palette> {
        let bg = *self.0.first()?;
        ThemeId::ALL
            .iter()
            .map(|id| id.palette())
            .find(|p| p.bg.into_storage() == bg)
    }
    fn keypad(&self, pal: &Palette) -> Option<Pad> {
        let mut keys = [(0, 0); 10];
        for (n, item) in keys.iter_mut().enumerate() {
            let stamp = template(
                &n.to_string(),
                Role::Strong,
                pal.text.into_storage(),
                pal.key_bg.into_storage(),
            );
            let mut cells = (0..9)
                .chain([10])
                .map(|index| (49 + index % 3 * 71, 108 + index / 3 * 55))
                .filter(|&(x, y)| self.matches(&stamp, Point::new(x, y) - CENTER));
            let (x, y) = cells.next()?;
            if cells.next().is_some() {
                return None;
            }
            *item = (x as u32, y as u32);
        }
        Some(keys)
    }
    pub fn label(&self, text: &str) -> bool {
        self.palette().is_some_and(|p| {
            self.find(
                text,
                Role::Body,
                p.muted.into_storage(),
                p.bg.into_storage(),
                290,
                320,
            )
        })
    }
    pub fn home_with_pin(&self) -> bool {
        self.palette().is_some_and(|p| {
            self.find(
                "Device PIN",
                Role::Body,
                p.text.into_storage(),
                p.surface.into_storage(),
                168,
                202,
            ) && self.find(
                "Set",
                Role::BodyStrong,
                p.success.into_storage(),
                p.success_bg.into_storage(),
                168,
                202,
            )
        })
    }
    pub fn describe(&self) -> Option<Screen> {
        let pal = self.palette()?;
        let heading = |text, start, end| {
            self.find(
                text,
                Role::Heading,
                pal.text.into_storage(),
                pal.bg.into_storage(),
                start,
                end,
            )
        };
        let action = |text, role| {
            self.find(
                text,
                role,
                pal.on_fill.into_storage(),
                pal.accent_fill.into_storage(),
                245,
                305,
            )
        };
        let (kind, purpose, pad, region) = if heading("Locked", 40, 230) {
            ("pin", "unlock", None, 0..0)
        } else if heading("Set a PIN?", 90, 145) {
            ("selection", "onboarding", None, 0..0)
        } else if action("Save", Role::Strong) {
            ("confirmation", "save", None, 35..220)
        } else if action("Hold to approve", Role::Body) {
            ("confirmation", "hold", None, 35..220)
        } else {
            let (_, scope) = [
                ("Device PIN", "device"),
                ("FIDO PIN", "fido"),
                ("PIV PIN", "piv"),
                ("OpenPGP PIN", "openpgp"),
            ]
            .into_iter()
            .find(|(text, _)| heading(text, 0, 42))?;
            ("pin", scope, Some(self.keypad(pal)?), 294..320)
        };
        let mut hash = Sha256::new();
        for pixel in &self.0[region.start * 240..region.end * 240] {
            hash.update(pixel.to_be_bytes())
        }
        Some(Screen {
            kind,
            purpose,
            pad,
            context: hash.finalize().into(),
        })
    }
}
