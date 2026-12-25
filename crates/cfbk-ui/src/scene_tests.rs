// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use core::convert::Infallible;
use core::sync::atomic::{AtomicUsize, Ordering};
use embedded_graphics::{geometry::OriginDimensions, pixelcolor::RgbColor};

const DAMAGE_KEY: DamageKey = [0x0123_4567_89AB_CDEF, 0xFEDC_BA98_7654_3210];

#[test]
fn raster_header_palette_and_checkpoint_exhaustion_roll_back_the_record() {
    for palette in [false, true] {
        let mut scene = Scene::default();
        if palette {
            scene
                .fill_contiguous(
                    &Rectangle::new(Point::zero(), Size::new(1, 1)),
                    [Rgb565::RED],
                )
                .unwrap();
        }
        let limit = if palette {
            STREAM_CAPACITY - 15
        } else {
            STREAM_CAPACITY
        };
        while usize::from(scene.stream_len) + SOLID_BYTES <= limit {
            scene
                .fill_solid(
                    &Rectangle::new(Point::zero(), Size::new(1, 1)),
                    Rgb565::BLUE,
                )
                .unwrap();
        }
        let before = (scene.stream_len, scene.command_count, scene.checkpoint_len);
        let stream = scene.stream[..usize::from(scene.stream_len)].to_vec();
        assert_eq!(
            scene.fill_contiguous(
                &Rectangle::new(Point::zero(), Size::new(1, 1)),
                [Rgb565::RED]
            ),
            Err(SceneError::Capacity)
        );
        assert_eq!(
            (scene.stream_len, scene.command_count, scene.checkpoint_len),
            before
        );
        assert_eq!(&scene.stream[..usize::from(scene.stream_len)], stream);
        assert_eq!(scene.error(), Some(SceneError::Capacity));
    }
    let mut scene = Scene::default();
    let area = Rectangle::new(Point::zero(), Size::new(1, PANEL_H.into()));
    let mut failed = false;
    for _ in 0..=CHECKPOINT_CAPACITY {
        let before = (scene.stream_len, scene.command_count, scene.checkpoint_len);
        let result =
            scene.fill_contiguous(&area, core::iter::repeat_n(Rgb565::WHITE, PANEL_H as usize));
        if result.is_err() {
            assert_eq!(result, Err(SceneError::Capacity));
            assert_eq!(
                (scene.stream_len, scene.command_count, scene.checkpoint_len),
                before
            );
            assert!(usize::from(scene.stream_len) < STREAM_CAPACITY);
            failed = true;
            break;
        }
    }
    assert!(failed);
}

#[test]
fn clipped_pixels_solids_and_rasters_match_a_direct_panel() {
    let pixels = [
        Pixel(Point::new(-1, 0), Rgb565::RED),
        Pixel(Point::new(0, -1), Rgb565::RED),
        Pixel(Point::new(PANEL_W as i32, 0), Rgb565::RED),
        Pixel(Point::new(0, PANEL_H as i32), Rgb565::RED),
        Pixel(Point::new(0, 0), Rgb565::WHITE),
    ];
    let mut scene = Scene::default();
    let mut direct = Canvas::new();
    scene.draw_iter(pixels).unwrap();
    direct.draw_iter(pixels).unwrap();
    for (x, y, w, h) in [
        (-3, 0, 2, 2),
        (0, -3, 2, 2),
        (-1, 4, 4, 2),
        (4, -1, 2, 4),
        (PANEL_W as i32 - 1, 4, 4, 2),
        (4, PANEL_H as i32 - 1, 2, 4),
        (PANEL_W as i32, 0, 2, 2),
        (0, PANEL_H as i32, 2, 2),
    ] {
        let area = Rectangle::new(Point::new(x, y), Size::new(w, h));
        let colors = (0..w * h).map(|i| {
            if i % 2 == 0 {
                Rgb565::WHITE
            } else {
                Rgb565::BLUE
            }
        });
        scene.fill_contiguous(&area, colors.clone()).unwrap();
        direct.fill_contiguous(&area, colors).unwrap();
        let mut replay = Canvas::new();
        scene.replay(&mut replay).unwrap();
        assert_eq!(replay.pixels, direct.pixels, "raster at ({x}, {y})");
        scene.fill_solid(&area, Rgb565::GREEN).unwrap();
        direct.fill_solid(&area, Rgb565::GREEN).unwrap();
    }
    let mut replay = Canvas::new();
    scene.replay(&mut replay).unwrap();
    assert_eq!(replay.pixels, direct.pixels);
}

#[test]
fn empty_solid_and_nonadjacent_pixel_runs_preserve_the_scene() {
    let mut scene = Scene::default();
    for rect in [Rect::new(0, 0, 0, 1), Rect::new(0, 0, 1, 0)] {
        scene.push_solid(rect, Rgb565::WHITE).unwrap();
        assert_eq!(scene.stream_len, 0);
    }
    for (x, y, color) in [
        (0, 0, Rgb565::WHITE),
        (1, 0, Rgb565::RED),
        (3, 0, Rgb565::RED),
        (4, 1, Rgb565::RED),
    ] {
        scene.push_pixel(x, y, color).unwrap();
    }
    scene.flush_pending().unwrap();
    let mut canvas = Canvas::new();
    scene.replay(&mut canvas).unwrap();
    assert_eq!(canvas.pixel(0, 0), Rgb565::WHITE);
    assert_eq!(canvas.pixel(1, 0), Rgb565::RED);
    assert_eq!(canvas.pixel(2, 0), Rgb565::BLACK);
    assert_eq!(canvas.pixel(3, 0), Rgb565::RED);
    assert_eq!(canvas.pixel(4, 1), Rgb565::RED);
}

struct Canvas {
    pixels: std::vec::Vec<Rgb565>,
}

impl Canvas {
    fn new() -> Self {
        Self::filled(Rgb565::BLACK)
    }

    fn filled(color: Rgb565) -> Self {
        Self {
            pixels: std::vec![color; PANEL_W as usize * PANEL_H as usize],
        }
    }

    fn pixel(&self, x: u16, y: u16) -> Rgb565 {
        self.pixels[usize::from(y) * PANEL_W as usize + usize::from(x)]
    }
}

impl OriginDimensions for Canvas {
    fn size(&self) -> Size {
        Size::new(PANEL_W.into(), PANEL_H.into())
    }
}

impl crate::theme::Themed for Canvas {}
impl DrawTarget for Canvas {
    type Color = Rgb565;
    type Error = Infallible;

    fn draw_iter<I: IntoIterator<Item = Pixel<Rgb565>>>(
        &mut self,
        pixels: I,
    ) -> Result<(), Self::Error> {
        for Pixel(point, color) in pixels {
            if point.x >= 0
                && point.y >= 0
                && point.x < i32::from(PANEL_W)
                && point.y < i32::from(PANEL_H)
            {
                self.pixels[point.y as usize * PANEL_W as usize + point.x as usize] = color;
            }
        }
        Ok(())
    }
}

struct DamageSink {
    canvas: Canvas,
    rects: std::vec::Vec<Rect>,
    presentations: usize,
    succeed: bool,
}

impl DamageSink {
    fn filled(color: Rgb565) -> Self {
        Self {
            canvas: Canvas::filled(color),
            rects: std::vec::Vec::new(),
            presentations: 0,
            succeed: true,
        }
    }
}

impl OriginDimensions for DamageSink {
    fn size(&self) -> Size {
        self.canvas.size()
    }
}

impl crate::theme::Themed for DamageSink {}
impl DrawTarget for DamageSink {
    type Color = Rgb565;
    type Error = Infallible;

    fn draw_iter<I: IntoIterator<Item = Pixel<Rgb565>>>(
        &mut self,
        pixels: I,
    ) -> Result<(), Self::Error> {
        self.canvas.draw_iter(pixels)
    }
}

impl FrameTarget for DamageSink {
    fn damage_key(&self) -> DamageKey {
        DAMAGE_KEY
    }

    fn present_scene(&mut self, scene: &Scene) -> bool {
        self.succeed && scene.replay(self).is_ok()
    }

    fn present_damage(&mut self, scene: &Scene, rects: &[Rect]) -> bool {
        self.presentations += 1;
        self.rects.extend_from_slice(rects);
        if !self.succeed {
            return false;
        }
        for rect in rects {
            if scene.replay_rect(self, *rect).is_err() {
                return false;
            }
        }
        true
    }
}

#[derive(Default)]
struct SemanticDamageSink {
    rectangle_counts: std::vec::Vec<usize>,
}

impl OriginDimensions for SemanticDamageSink {
    fn size(&self) -> Size {
        Size::new(PANEL_W.into(), PANEL_H.into())
    }
}

impl crate::theme::Themed for SemanticDamageSink {}
impl DrawTarget for SemanticDamageSink {
    type Color = Rgb565;
    type Error = Infallible;

    fn draw_iter<I: IntoIterator<Item = Pixel<Rgb565>>>(
        &mut self,
        _pixels: I,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl FrameTarget for SemanticDamageSink {
    fn damage_key(&self) -> DamageKey {
        panic!("semantic damage must not request a damage key")
    }

    fn present_scene(&mut self, _scene: &Scene) -> bool {
        panic!("semantic damage must not present a complete scene")
    }

    fn present_damage(&mut self, _scene: &Scene, rects: &[Rect]) -> bool {
        self.rectangle_counts.push(rects.len());
        true
    }
}

#[test]
fn empty_damage_frame_does_not_present() {
    let marker = Rgb565::BLUE;
    let mut sink = DamageSink::filled(marker);
    drop(DamageFrame::new(&mut sink));

    assert_eq!(sink.presentations, 0);
    assert!(sink.canvas.pixels.iter().all(|pixel| *pixel == marker));
}

#[test]
#[should_panic(expected = "a tab body needs visible content")]
fn an_empty_tab_body_cannot_be_used_as_damage() {
    Scene::default().content_bounds();
}

#[test]
fn tab_switches_match_complete_frames_and_keep_unchanged_chrome() {
    use crate::{
        AppsView, HomeView, RpRow, Screen, SettingsPage, SettingsView, StatusKind, TabView,
    };

    let rows = [RpRow {
        id: max_entropy_label(),
        nick: alternate_max_entropy_label(),
        accounts: u8::MAX,
    }; crate::PK_ROWS_MAX];
    let tabs = [
        TabView::Home(&HomeView {
            status: StatusKind::Idle,
            pin_set: true,
            passkeys: 10,
        }),
        TabView::Home(&HomeView {
            status: StatusKind::Processing,
            pin_set: false,
            passkeys: 0,
        }),
        TabView::Passkeys {
            rows: &rows,
            page: 0,
            total: u16::MAX,
        },
        TabView::Passkeys {
            rows: &[],
            page: 0,
            total: 0,
        },
        TabView::Apps(&AppsView {
            openpgp_keys: 3,
            piv_slots: 10,
            oath_codes: 20,
        }),
        TabView::Settings { version: u16::MAX },
    ];
    for &theme in crate::ThemeId::ALL {
        for to in tabs {
            let mut canvas = Canvas::new();
            let mut reference = crate::theme::Direct::new(&mut canvas, theme.palette());
            match to {
                TabView::Home(v) => crate::render(&mut reference, &Screen::Home(*v)),
                TabView::Passkeys { rows, page, total } => {
                    crate::render_passkeys_list(&mut reference, rows, page, total)
                }
                TabView::Apps(v) => crate::render_apps(&mut reference, v),
                TabView::Settings { version } => crate::render(
                    &mut reference,
                    &Screen::Settings(SettingsView {
                        page: SettingsPage::Root,
                        brightness: crate::BRIGHTNESS_LEVELS,
                        timeout_secs: 30,
                        sleep_secs: 60,
                        version,
                        chipid: u64::MAX,
                        device_pin_set: true,
                        fido_pin_set: true,
                        backup_sealed: true,
                        scramble_pin: true,
                    }),
                ),
            }
            .unwrap();
            let mut initial = DamageSink::filled(Rgb565::BLUE);
            let full = to.present(&mut initial, None, theme);
            let active = full.active;
            assert!(initial.canvas.pixels == canvas.pixels, "{active:?}");
            let mut switched = DamageSink::filled(Rgb565::RED);
            let other = if theme == crate::ThemeId::CofobLight {
                crate::ThemeId::CofobDark
            } else {
                crate::ThemeId::CofobLight
            };
            let prior = to.present(&mut switched, None, other);
            to.present(&mut switched, Some(prior), theme);
            assert!(
                switched.canvas.pixels == canvas.pixels,
                "{other:?} to {theme:?}"
            );
            for from in tabs {
                let mut sink = DamageSink::filled(Rgb565::RED);
                let previous = from.present(&mut sink, None, theme);
                let old = previous.active;
                let changed = to.present(&mut sink, Some(previous), theme);
                assert_eq!(changed, full);
                assert_eq!(sink.presentations, 1);
                assert!(sink.canvas.pixels == canvas.pixels, "{old:?} to {active:?}");
                for rect in sink.rects {
                    assert!(rect.y >= crate::STATUS_BAR_H);
                    for (i, tab) in crate::NAV_TABS.into_iter().enumerate() {
                        if old == active || (tab != old && tab != active) {
                            assert!(intersection(rect, crate::nav_tab_rect(i as u16)).is_none());
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn clear_damage_frame_presents_the_whole_panel() {
    let marker = Rgb565::BLUE;
    let mut sink = DamageSink::filled(marker);
    {
        let mut frame = DamageFrame::new(&mut sink);
        frame.clear(Rgb565::RED).unwrap();
    }

    assert_eq!(sink.presentations, 1);
    assert_eq!(sink.rects, [Rect::new(0, 0, PANEL_W, PANEL_H)]);
    assert!(sink.canvas.pixels.iter().all(|pixel| *pixel == Rgb565::RED));
}

#[test]
fn incomplete_raster_damage_does_not_erase_its_unwritten_gap() {
    let marker = Rgb565::BLUE;
    let mut partial = DamageSink::filled(marker);
    {
        let mut frame = DamageFrame::new(&mut partial);
        frame
            .fill_contiguous(
                &Rectangle::new(Point::new(10, 20), Size::new(4, 2)),
                [Rgb565::RED],
            )
            .unwrap();
    }
    assert_eq!(partial.rects, [Rect::new(10, 20, 1, 1)]);
    for y in 0..PANEL_H {
        for x in 0..PANEL_W {
            assert_eq!(
                partial.canvas.pixel(x, y),
                if (x, y) == (10, 20) {
                    Rgb565::RED
                } else {
                    marker
                }
            );
        }
    }
    let mut sink = DamageSink::filled(marker);
    {
        let mut frame = DamageFrame::new(&mut sink);
        frame
            .fill_contiguous(
                &Rectangle::new(Point::new(10, 20), Size::new(4, 2)),
                core::iter::repeat_n(Rgb565::RED, 6),
            )
            .unwrap();
    }

    assert_eq!(sink.presentations, 1);
    assert_eq!(sink.rects.len(), 2);
    assert!(sink.rects.contains(&Rect::new(10, 20, 4, 1)));
    assert!(sink.rects.contains(&Rect::new(10, 21, 2, 1)));
    assert_eq!(sink.canvas.pixel(10, 20), Rgb565::RED);
    assert_eq!(sink.canvas.pixel(11, 21), Rgb565::RED);
    assert_eq!(sink.canvas.pixel(12, 21), marker);
    assert_eq!(sink.canvas.pixel(13, 21), marker);
}

#[test]
fn connected_semantic_damage_matches_a_complete_frame() {
    let old = crate::HomeView {
        status: crate::StatusKind::Idle,
        pin_set: false,
        passkeys: 7,
    };
    let next = crate::HomeView {
        pin_set: true,
        ..old
    };
    let mut before = Canvas::new();
    crate::render(&mut before, &crate::Screen::Home(old)).unwrap();
    let mut expected = Canvas::new();
    crate::render(&mut expected, &crate::Screen::Home(next)).unwrap();
    let mut sink = DamageSink {
        canvas: before,
        rects: std::vec::Vec::new(),
        presentations: 0,
        succeed: true,
    };

    {
        let mut frame = DamageFrame::new(&mut sink);
        crate::render_home_change(&mut frame, &old, &next).unwrap();
    }

    assert_eq!(sink.canvas.pixels, expected.pixels);
    assert_eq!(sink.presentations, 1);
    assert_eq!(sink.rects.len(), 1);
}

#[test]
fn semantic_damage_finalization_does_not_request_a_damage_key() {
    let mut sink = SemanticDamageSink::default();
    {
        let mut frame = DamageFrame::new(&mut sink);
        frame
            .fill_solid(
                &Rectangle::new(Point::new(10, 20), Size::new(8, 3)),
                Rgb565::GREEN,
            )
            .unwrap();
    }

    assert_eq!(sink.rectangle_counts, [1]);
}

#[test]
fn retained_commands_replay_in_order() {
    let mut scene = Scene::default();
    scene.clear(Rgb565::BLACK).unwrap();
    scene
        .fill_solid(
            &Rectangle::new(Point::new(10, 12), Size::new(20, 8)),
            Rgb565::RED,
        )
        .unwrap();
    scene.finalize(DAMAGE_KEY).unwrap();
    let mut band = [0u8; BAND_BYTES];
    scene.raster_band(Rect::new(0, 12, PANEL_W, BAND_H), 12, BAND_H, &mut band);
    let red = Rgb565::RED.into_storage().to_be_bytes();
    let index = 10 * 2;
    assert_eq!(&band[index..index + 2], &red);
}

#[test]
fn tile_tag_changes_only_where_a_command_lands() {
    let mut a = Scene::default();
    let mut b = Scene::default();
    a.clear(Rgb565::BLACK).unwrap();
    b.clear(Rgb565::BLACK).unwrap();
    b.fill_solid(
        &Rectangle::new(Point::new(2, 2), Size::new(3, 3)),
        Rgb565::WHITE,
    )
    .unwrap();
    a.finalize(DAMAGE_KEY).unwrap();
    b.finalize(DAMAGE_KEY).unwrap();
    assert_ne!(a.tile_tag(0, 0), b.tile_tag(0, 0));
    assert_eq!(a.tile_tag(1, 0), b.tile_tag(1, 0));
}

#[test]
fn tile_tags_are_keyed_and_domain_separated() {
    let mut a = Scene::default();
    let mut b = Scene::default();
    a.clear(Rgb565::BLACK).unwrap();
    b.clear(Rgb565::BLACK).unwrap();
    a.finalize(DAMAGE_KEY).unwrap();
    b.finalize([DAMAGE_KEY[0] ^ 1, DAMAGE_KEY[1]]).unwrap();

    assert_ne!(a.tile_tag(0, 0), b.tile_tag(0, 0));
    assert_ne!(a.tile_tag(0, 0), a.tile_tag(1, 0));
}

#[test]
fn damage_tiles_merge_and_unchanged_frames_are_skipped() {
    let mut scene = Scene::default();
    scene.clear(Rgb565::BLACK).unwrap();
    scene.finalize(DAMAGE_KEY).unwrap();
    let mut tags = [0; DAMAGE_TILES];
    let mut damage = [Rect::new(0, 0, 0, 0); DAMAGE_TILES];

    let count = scene.damage_rects(&[0; DAMAGE_TILES], false, &mut tags, &mut damage);
    assert_eq!(count, 1);
    assert_eq!(damage[0], Rect::new(0, 0, PANEL_W, PANEL_H));

    let previous = tags;
    let count = scene.damage_rects(&previous, true, &mut tags, &mut damage);
    assert_eq!(count, 0);

    scene
        .fill_solid(
            &Rectangle::new(Point::new(2, 2), Size::new(3, 3)),
            Rgb565::WHITE,
        )
        .unwrap();
    scene.finalize(DAMAGE_KEY).unwrap();
    let count = scene.damage_rects(&previous, true, &mut tags, &mut damage);
    assert_eq!(count, 1);
    assert_eq!(damage[0], Rect::new(0, 0, DAMAGE_TILE, DAMAGE_TILE));
}

#[test]
fn clipped_bands_replay_runs_across_rows_checkpoints_and_a_short_tail() {
    let mut scene = Scene::default();
    scene.clear(Rgb565::BLUE).unwrap();
    let area = Rectangle::new(Point::new(4, 3), Size::new(37, 19));
    let colors = (0..37 * 18 + 13).map(|i| match i % 139 {
        0..=89 => Rgb565::RED,
        90..=95 => Rgb565::GREEN,
        _ => RawU16::new(i as u16).into(),
    });
    scene.fill_contiguous(&area, colors).unwrap();
    scene.finalize(DAMAGE_KEY).unwrap();
    let mut reference = Canvas::new();
    scene.replay(&mut reference).unwrap();
    for (x, width) in [(0, 47), (4, 37), (5, 1), (12, 16), (39, 6), (0, 10)] {
        for y in [0, 3, 5, 10, 11, 18, 19, 21] {
            let rect = Rect::new(x, y, width, BAND_H);
            let mut out = [0xa5; BAND_BYTES];
            let len = usize::from(width) * usize::from(BAND_H) * 2;
            scene.raster_band(rect, y, BAND_H, &mut out[..len]);
            let mut pixels = out.as_chunks::<2>().0.iter().copied();
            for row in y..y + BAND_H {
                for col in x..x + width {
                    let expected = reference.pixel(col, row).into_storage().to_be_bytes();
                    assert_eq!(
                        pixels.next().unwrap(),
                        expected,
                        "band {rect:?} at {col},{row}"
                    );
                }
            }
            assert!(pixels.all(|pixel| pixel == [0xa5; 2]));
        }
    }
}

#[test]
fn direct_band_raster_matches_retained_replay() {
    let mut scene = Scene::default();
    scene.clear(Rgb565::new(3, 17, 9)).unwrap();
    let colors = (0..440).map(|index| {
        if index < 300 {
            Rgb565::RED
        } else {
            RawU16::new((index as u16).wrapping_mul(7919)).into()
        }
    });
    scene
        .fill_contiguous(&Rectangle::new(Point::new(7, 5), Size::new(40, 11)), colors)
        .unwrap();
    scene
        .fill_solid(
            &Rectangle::new(Point::new(13, 9), Size::new(19, 3)),
            Rgb565::GREEN,
        )
        .unwrap();
    scene
        .fill_contiguous(
            &Rectangle::new(Point::new(80, 200), Size::new(20, 2)),
            (0..40).map(|index| RawU16::new(index * 997).into()),
        )
        .unwrap();
    scene.finalize(DAMAGE_KEY).unwrap();

    let mut replay = Canvas::new();
    scene.replay(&mut replay).unwrap();
    let mut bytes = [0u8; BAND_BYTES];
    let mut y = 0;
    while y < PANEL_H {
        let height = BAND_H.min(PANEL_H - y);
        scene.raster_band(Rect::new(0, y, PANEL_W, height), y, height, &mut bytes);
        for row in 0..height {
            for x in 0..PANEL_W {
                let expected = replay.pixels
                    [usize::from(y + row) * PANEL_W as usize + usize::from(x)]
                .into_storage()
                .to_be_bytes();
                let index = (usize::from(row) * PANEL_W as usize + usize::from(x)) * 2;
                assert_eq!(&bytes[index..index + 2], &expected);
            }
        }
        y += height;
    }
}

#[test]
fn clear_replaces_prior_records_and_authenticates_the_background() {
    let background = Rgb565::new(7, 23, 11);
    let mut cleared = Scene::default();
    cleared
        .fill_solid(
            &Rectangle::new(Point::zero(), Size::new(20, 20)),
            Rgb565::RED,
        )
        .unwrap();
    cleared
        .fill_contiguous(
            &Rectangle::new(Point::new(4, 4), Size::new(4, 24)),
            core::iter::repeat_n(Rgb565::GREEN, 4 * 24),
        )
        .unwrap();
    assert_ne!(cleared.stream_len, 0);
    cleared.clear(background).unwrap();
    assert_eq!(cleared.stream_len, 0);
    assert_eq!(cleared.checkpoint_len, 0);
    assert_eq!(cleared.command_count(), 0);
    cleared.finalize(DAMAGE_KEY).unwrap();

    let mut replay = Canvas::new();
    cleared.replay(&mut replay).unwrap();
    assert!(replay.pixels.iter().all(|pixel| *pixel == background));
    let mut band = [0u8; BAND_BYTES];
    cleared.raster_band(Rect::new(0, 80, PANEL_W, BAND_H), 80, BAND_H, &mut band);
    let expected = background.into_storage().to_be_bytes();
    assert!(
        band.as_chunks::<2>()
            .0
            .iter()
            .all(|pixel| pixel == &expected)
    );

    let mut black = Scene::default();
    black.clear(Rgb565::BLACK).unwrap();
    black.finalize(DAMAGE_KEY).unwrap();
    for row in 0..DAMAGE_ROWS {
        for column in 0..DAMAGE_COLS {
            assert_ne!(cleared.tile_tag(column, row), black.tile_tag(column, row));
        }
    }
}

#[test]
fn background_tag_has_a_distinct_opcode() {
    let mut background = Scene::default();
    background.clear(Rgb565::RED).unwrap();
    background.finalize(DAMAGE_KEY).unwrap();

    let mut command = Scene::default();
    command.clear(Rgb565::BLACK).unwrap();
    command
        .fill_solid(&command.bounding_box(), Rgb565::RED)
        .unwrap();
    command.finalize(DAMAGE_KEY).unwrap();

    assert_ne!(background.tile_tag(0, 0), command.tile_tag(0, 0));
}

#[test]
fn late_raster_band_starts_at_its_checkpoint() {
    let mut scene = Scene::default();
    scene.clear(Rgb565::BLACK).unwrap();
    scene
        .fill_contiguous(
            &Rectangle::new(Point::zero(), Size::new(4, 24)),
            core::iter::repeat_n(Rgb565::RED, 4 * 24),
        )
        .unwrap();
    scene.finalize(DAMAGE_KEY).unwrap();

    assert_eq!(scene.checkpoint_len, 2);
    let bytes = &scene.stream[..usize::from(scene.stream_len)];
    let palette_len = usize::from(bytes[8]);
    let token_start = RASTER_HEADER + palette_len * 2;
    let checkpoint_start = u16::from_le_bytes([bytes[11], bytes[12]]);
    let (token, position) = scene.raster_seek(checkpoint_start, token_start, 4, 16 * 4);
    assert_eq!(position, 16 * 4);
    assert_eq!(
        token,
        token_start + usize::from(scene.checkpoints[usize::from(checkpoint_start) + 1])
    );
    assert!(token > token_start);

    // A malformed skipped prefix must not affect a later checkpoint.
    scene.stream[token_start] = 0xFF;
    let mut band = [0u8; BAND_BYTES];
    scene.raster_band(Rect::new(0, 16, 4, BAND_H), 16, BAND_H, &mut band);
    let red = Rgb565::RED.into_storage().to_be_bytes();
    assert!(
        band[..4 * BAND_H as usize * 2]
            .as_chunks::<2>()
            .0
            .iter()
            .all(|pixel| pixel == &red)
    );
}

#[test]
fn vertical_band_index_skips_earlier_records() {
    let mut scene = Scene::default();
    scene.clear(Rgb565::BLACK).unwrap();
    scene
        .fill_solid(
            &Rectangle::new(Point::new(0, 0), Size::new(4, 4)),
            Rgb565::RED,
        )
        .unwrap();
    scene
        .fill_solid(
            &Rectangle::new(Point::new(0, 300), Size::new(4, 4)),
            Rgb565::GREEN,
        )
        .unwrap();
    scene.finalize(DAMAGE_KEY).unwrap();

    let late = 300usize / BAND_H as usize;
    assert_eq!(scene.band_first[late], SOLID_BYTES as u16);
    assert_eq!(scene.band_end[late], (SOLID_BYTES * 2) as u16);
    scene.stream[0] = u8::MAX;
    let mut band = [0u8; BAND_BYTES];
    scene.raster_band(Rect::new(0, 296, 4, BAND_H), 296, BAND_H, &mut band);
    let green = Rgb565::GREEN.into_storage().to_be_bytes();
    let index = 4 * 4 * 2;
    assert_eq!(&band[index..index + 2], &green);
}

#[test]
fn raster_failure_rolls_back_checkpoint_state_and_clear_cannot_hide_it() {
    let mut scene = Scene::default();
    let stream_len = STREAM_CAPACITY - RASTER_HEADER - 3;
    scene.stream_len = stream_len as u16;
    scene.command_count = 9;
    let result = scene.push_raster(
        &Rectangle::new(Point::zero(), Size::new(1, 17)),
        core::iter::repeat_n(Rgb565::RED, 17),
    );
    assert_eq!(result, Err(SceneError::Capacity));
    assert_eq!(scene.stream_len, stream_len as u16);
    assert_eq!(scene.command_count, 9);
    assert_eq!(scene.checkpoint_len, 0);

    let background = scene.background;
    assert_eq!(scene.clear(Rgb565::BLUE), Err(SceneError::Capacity));
    assert_eq!(scene.background, background);
    assert_eq!(scene.stream_len, stream_len as u16);
    assert_eq!(scene.checkpoint_len, 0);
}

#[test]
fn scene_memory_stays_within_the_documented_stack_budget() {
    // What used to be here was a re-typed copy of scene.rs's ceiling, and it kept
    // asserting 16 KiB after that one moved. Spend the named budget, and spend the
    // whole frame's — a `Scene` is the largest part of what one costs the stack, not
    // all of it, and `display_stack_floor` is sized against the total.
    let scene = core::mem::size_of::<Scene>();
    let frame = scene + 2 * BAND_BYTES + core::mem::size_of::<[DamageTag; DAMAGE_TILES]>();
    eprintln!(
        "Scene host size: {scene} bytes; one retained frame: {frame} of \
         {RETAINED_FRAME_STACK_BYTES}"
    );
    assert!(frame <= RETAINED_FRAME_STACK_BYTES);
}

#[test]
fn narrow_damage_uses_the_whole_fixed_dma_buffer() {
    assert_eq!(dma_band_height(0), 0);
    assert_eq!(dma_band_height(PANEL_W), BAND_H);
    assert_eq!(dma_band_height(32), 60);
    assert_eq!(dma_band_height(1), PANEL_H);
}

#[test]
fn semantic_damage_indexes_records_without_hashing_tiles() {
    let mut scene = Scene::default();
    scene
        .fill_solid(
            &Rectangle::new(Point::new(4, 12), Size::new(8, 3)),
            Rgb565::GREEN,
        )
        .unwrap();
    scene.finalize_records().unwrap();
    assert!(scene.records_valid);
    assert!(!scene.tags_valid);

    let mut band = [0u8; BAND_BYTES];
    scene.raster_band(Rect::new(0, 12, PANEL_W, BAND_H), 12, BAND_H, &mut band);
    let green = Rgb565::GREEN.into_storage().to_be_bytes();
    assert_eq!(&band[4 * 2..4 * 2 + 2], &green);
}

#[test]
fn a_complex_screen_fits_the_retained_capacity() {
    let mut scene = Scene::default();
    crate::render(
        &mut scene,
        &crate::Screen::Confirm(crate::ConfirmPrompt::new(
            "Approve sign-in",
            b"example.com",
            b"a.long.account.name@example.com",
        )),
    )
    .unwrap();
    assert_eq!(scene.error(), None, "{} commands", scene.command_count());
}

static CENSUS_MAX_STREAM: AtomicUsize = AtomicUsize::new(0);
static CENSUS_MAX_CHECKPOINTS: AtomicUsize = AtomicUsize::new(0);
/// The glyph the census is currently filling every dynamic label with, and the
/// renderer + glyph behind `CENSUS_MAX_STREAM` — a bare "too big" says nothing
/// about which screen and which relying-party name to go and look at.
static CENSUS_GLYPH: AtomicUsize = AtomicUsize::new(0);
static CENSUS_WORST: std::sync::Mutex<std::string::String> =
    std::sync::Mutex::new(std::string::String::new());

fn retained_frame_fits(name: &str, draw: impl FnOnce(&mut Scene) -> Result<(), SceneError>) {
    let glyph = CENSUS_GLYPH.load(Ordering::Relaxed) as u8 as char;
    let mut scene = Scene::default();
    draw(&mut scene).unwrap_or_else(|error| panic!("{name} at {glyph:?}: {error:?}"));
    scene
        .finalize(DAMAGE_KEY)
        .unwrap_or_else(|error| panic!("{name} at {glyph:?}: {error:?}"));
    let stream = usize::from(scene.stream_len);
    if stream > CENSUS_MAX_STREAM.fetch_max(stream, Ordering::Relaxed) {
        *CENSUS_WORST.lock().unwrap() = std::format!("{name} at {glyph:?}");
    }
    CENSUS_MAX_CHECKPOINTS.fetch_max(usize::from(scene.checkpoint_len), Ordering::Relaxed);
}

/// A label of `LABEL_MAX` copies of one glyph. `Label::clamp` passes `0x20..=0x7E`
/// through untouched, so every one of these is a relying-party id or user name a
/// registration can actually put on the screen.
fn glyph_label(glyph: u8) -> crate::Label {
    crate::Label::clamp(&[glyph; crate::LABEL_MAX])
}

fn max_entropy_label() -> crate::Label {
    let mut bytes = [0u8; crate::LABEL_MAX];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = b'!' + ((index * 37) % 94) as u8;
    }
    crate::Label::clamp(&bytes)
}

fn alternate_max_entropy_label() -> crate::Label {
    let mut bytes = [0u8; crate::LABEL_MAX];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = b'~' - ((index * 41) % 94) as u8;
    }
    crate::Label::clamp(&bytes)
}

fn retained_damage_fits(
    name: &str,
    draw: impl FnOnce(&mut DamageFrame<'_, SemanticDamageSink>) -> Result<(), SceneError>,
) -> usize {
    let mut sink = SemanticDamageSink::default();
    {
        let mut frame = DamageFrame::new(&mut sink);
        draw(&mut frame).unwrap_or_else(|error| panic!("{name}: {error:?}"));
    }
    assert_eq!(sink.rectangle_counts.len(), 1, "{name}");
    let count = sink.rectangle_counts[0];
    assert!(count <= DAMAGE_RECT_CAPACITY, "{name}: {count} rectangles");
    eprintln!("{name}: {count} damage rectangles");
    count
}

#[test]
fn every_semantic_renderer_fits_the_damage_rectangle_capacity() {
    use crate::{
        AccountRow, AuditKind, AuditRow, HomeView, OathRow, PivExtraRow, RpRow, StatusKind,
    };

    let previous_label = max_entropy_label();
    let next_label = alternate_max_entropy_label();
    let previous_rps = [RpRow {
        id: previous_label,
        nick: previous_label,
        accounts: 1,
    }; crate::PK_ROWS_MAX];
    let next_rps = [RpRow {
        id: next_label,
        nick: next_label,
        accounts: u8::MAX,
    }; crate::PK_ROWS_MAX];
    retained_damage_fits("render_passkeys_page", |frame| {
        crate::render_passkeys_page(
            frame,
            &previous_rps,
            0,
            u16::MAX - 1,
            &next_rps,
            1,
            u16::MAX,
        )
    });

    let previous_accounts = [AccountRow {
        name: previous_label,
        protected: false,
    }; crate::PK_ROWS_MAX];
    let next_accounts = [AccountRow {
        name: next_label,
        protected: true,
    }; crate::PK_ROWS_MAX];
    retained_damage_fits("render_service_page", |frame| {
        crate::render_service_page(
            frame,
            &previous_accounts,
            0,
            u16::MAX - 1,
            &next_accounts,
            1,
            u16::MAX,
        )
    });

    let piv_rows: [PivExtraRow; crate::PK_ROWS_MAX] = core::array::from_fn(|index| PivExtraRow {
        slot: 0x82 + index as u8,
        present: true,
        cert: true,
        algo: next_label,
        generate: false,
    });
    retained_damage_fits("render_piv_extra_page", |frame| {
        crate::render_piv_extra_page(frame, &piv_rows, u16::MAX - 1, u16::MAX)
    });

    let oath_rows = [OathRow {
        name: next_label,
        hotp: true,
        touch: true,
    }; crate::PK_ROWS_MAX];
    retained_damage_fits("render_oath_page", |frame| {
        crate::render_oath_page(frame, &oath_rows, u16::MAX - 1, u16::MAX)
    });

    let audit_rows = [AuditRow {
        kind: AuditKind::Denied,
        secs_ago: Some(u32::MAX),
    }; crate::PK_ROWS_MAX];
    retained_damage_fits("render_audit_page", |frame| {
        crate::render_audit_page(frame, &audit_rows, u16::MAX - 1, u16::MAX, true)
    });

    let previous_home = HomeView {
        status: StatusKind::Idle,
        pin_set: false,
        passkeys: 0,
    };
    let next_home = HomeView {
        status: StatusKind::Idle,
        pin_set: true,
        passkeys: u16::MAX,
    };
    retained_damage_fits("render_home_change", |frame| {
        crate::render_home_change(frame, &previous_home, &next_home)
    });
}

fn census_full_frames(label: crate::Label) {
    use crate::{
        AccountRow, AppsView, AuditKind, AuditRow, BackupView, CardholderView, ConfirmPrompt,
        HomeView, OathDetailView, OathRow, OpenpgpView, PgpKeyView, PgpSlotRow, PinCaption, PinPad,
        PivExtraRow, PivSlotRow, PivSlotView, PivView, RpRow, Screen, SettingsPage, SettingsView,
        StatusKind, SuccessKind,
    };

    let confirm = ConfirmPrompt {
        title: "Approve security operation",
        primary: label,
        secondary: label,
    };
    let settings = SettingsView {
        page: SettingsPage::Security,
        brightness: crate::BRIGHTNESS_LEVELS,
        timeout_secs: u16::MAX,
        sleep_secs: u16::MAX,
        version: u16::MAX,
        chipid: u64::MAX,
        device_pin_set: true,
        fido_pin_set: true,
        backup_sealed: true,
        scramble_pin: true,
    };
    let screens = [
        ("render splash", Screen::Splash),
        ("render locked", Screen::Locked),
        ("render onboard", Screen::Onboard),
        (
            "render home",
            Screen::Home(HomeView {
                status: StatusKind::Touch,
                pin_set: true,
                passkeys: u16::MAX,
            }),
        ),
        ("render confirm", Screen::Confirm(confirm)),
        (
            "render PIN",
            Screen::Pin(
                PinPad::with_caption(
                    63,
                    "Confirm new device PIN",
                    Some(PinCaption::WrongPin {
                        retries_left: u8::MAX,
                    }),
                )
                .expecting(63),
            ),
        ),
        ("render settings", Screen::Settings(settings)),
    ];
    for (name, screen) in screens {
        retained_frame_fits(name, |scene| crate::render(scene, &screen));
    }
    for page in [
        SettingsPage::Root,
        SettingsPage::Display,
        SettingsPage::Theme(0),
        SettingsPage::Theme(1),
        SettingsPage::Brightness,
        SettingsPage::Timeout,
        SettingsPage::Sleep,
        SettingsPage::Security,
    ] {
        let view = SettingsView { page, ..settings };
        retained_frame_fits("render settings", |scene| {
            crate::render(scene, &Screen::Settings(view))
        });
    }

    let rp_rows = [RpRow {
        id: label,
        nick: label,
        accounts: u8::MAX,
    }; crate::PK_ROWS_MAX];
    let account_rows = [AccountRow {
        name: label,
        protected: true,
    }; crate::PK_ROWS_MAX];
    retained_frame_fits("render_passkeys_list", |scene| {
        crate::render_passkeys_list(scene, &rp_rows, u16::MAX - 1, u16::MAX)
    });
    retained_frame_fits("render_service", |scene| {
        crate::render_service(scene, &label, true, &account_rows, u16::MAX - 1, u16::MAX)
    });
    retained_frame_fits("render_rename", |scene| {
        crate::render_rename(scene, label.as_str(), Some(b'Z'), Some(9))
    });
    retained_frame_fits("render_confirm_delete", |scene| {
        crate::render_confirm_delete(scene, &label, &label)
    });
    retained_frame_fits("render_add_passkey", |scene| {
        crate::render_add_passkey(scene, &label, &label)
    });

    retained_frame_fits("render_apps", |scene| {
        crate::render_apps(
            scene,
            &AppsView {
                openpgp_keys: u8::MAX,
                piv_slots: u8::MAX,
                oath_codes: u16::MAX,
            },
        )
    });
    let pgp_slot = PgpSlotRow {
        present: true,
        algo: label,
        touch: true,
    };
    retained_frame_fits("render_openpgp", |scene| {
        crate::render_openpgp(
            scene,
            &OpenpgpView {
                slots: [pgp_slot; 3],
                cardholder_name: label,
                sig_count: u32::MAX,
                pw1: u8::MAX,
                pw3: u8::MAX,
            },
        )
    });
    retained_frame_fits("render_openpgp_key", |scene| {
        crate::render_openpgp_key(
            scene,
            &PgpKeyView {
                slot: 2,
                present: true,
                algo: label,
                touch: true,
                created: true,
                fingerprint: [0xA5; 20],
                has_fp: true,
            },
        )
    });
    retained_frame_fits("render_openpgp_cardholder", |scene| {
        crate::render_openpgp_cardholder(
            scene,
            &CardholderView {
                name: label,
                login: label,
                url: label,
                lang: label,
                any: true,
            },
        )
    });

    let piv_slot = PivSlotRow {
        slot: 0x9A,
        present: true,
        cert: true,
        algo: label,
    };
    retained_frame_fits("render_piv", |scene| {
        crate::render_piv(
            scene,
            &PivView {
                slots: [piv_slot; 4],
                extra: u8::MAX,
                pin: u8::MAX,
                puk: u8::MAX,
            },
        )
    });
    retained_frame_fits("render_piv_slot", |scene| {
        crate::render_piv_slot(
            scene,
            &PivSlotView {
                slot: 0x9A,
                present: true,
                cert: true,
                algo: label,
                pin_policy: label,
                touch_policy: label,
                origin: label,
            },
        )
    });
    let extra_rows: [PivExtraRow; crate::PK_ROWS_MAX] = core::array::from_fn(|index| PivExtraRow {
        slot: 0x82 + index as u8,
        present: true,
        cert: true,
        algo: label,
        generate: false,
    });
    retained_frame_fits("render_piv_extra", |scene| {
        crate::render_piv_extra(scene, &extra_rows, u16::MAX - 1, u16::MAX)
    });

    let oath_rows = [OathRow {
        name: label,
        hotp: true,
        touch: true,
    }; crate::PK_ROWS_MAX];
    retained_frame_fits("render_oath", |scene| {
        crate::render_oath(scene, &oath_rows, u16::MAX - 1, u16::MAX)
    });
    retained_frame_fits("render_oath_cred", |scene| {
        crate::render_oath_cred(
            scene,
            &OathDetailView {
                name: label,
                hotp: false,
                algo: label,
                digits: u8::MAX,
                period: u16::MAX,
                touch: true,
            },
        )
    });

    let audit_rows = [AuditRow {
        kind: AuditKind::Denied,
        secs_ago: Some(u32::MAX),
    }; crate::PK_ROWS_MAX];
    retained_frame_fits("render_audit_log", |scene| {
        crate::render_audit_log(scene, &audit_rows, u16::MAX - 1, u16::MAX, true)
    });
    retained_frame_fits("render_backup", |scene| {
        crate::render_backup(
            scene,
            &BackupView {
                sealed: false,
                has_seed: true,
                exportable: true,
                can_reveal: true,
            },
        )
    });
    retained_frame_fits("render_backup_format", crate::render_backup_format);
    retained_frame_fits("render_share_picker", |scene| {
        crate::render_share_picker(scene, crate::SHARE_MAX, crate::SHARE_MAX)
    });
    retained_frame_fits("render_reveal_warning", |scene| {
        crate::render_reveal_warning(scene, crate::RevealKind::Shares)
    });
    retained_frame_fits("render_seal_confirm", crate::render_seal_confirm);
    // Both firmware wordlists assert an eight-byte ASCII maximum.
    let words = ["wildlife"; crate::SEED_WORDS_PER_PAGE];
    retained_frame_fits("render_seed_phrase", |scene| {
        crate::render_seed_phrase(scene, &words, u16::MAX - 1, u16::MAX)
    });
    retained_frame_fits("render_slip39_share", |scene| {
        crate::render_slip39_share(scene, &words, u16::MAX, u16::MAX, u16::MAX - 1, u16::MAX)
    });

    retained_frame_fits(
        "render_confirm_factory_reset",
        crate::render_confirm_factory_reset,
    );
    retained_frame_fits("render_erasing", crate::render_erasing);
    retained_frame_fits("render_pin_blocked", crate::render_pin_blocked);
    retained_frame_fits("render_wipe_failed", crate::render_wipe_failed);
    for kind in [
        SuccessKind::Approved,
        SuccessKind::Deleted,
        SuccessKind::Wiped,
        SuccessKind::Generated,
    ] {
        retained_frame_fits("render_success", |scene| {
            crate::render_success(scene, kind, true)
        });
    }
    retained_frame_fits("render_firmware", |scene| {
        crate::render_firmware(scene, u16::MAX, u64::MAX, false)
    });
    retained_frame_fits("render_rebooting", crate::render_rebooting);
    retained_frame_fits("render_piv_keygen_pick", |scene| {
        crate::render_piv_keygen_pick(scene, u8::MAX)
    });
    retained_frame_fits("render_piv_keygen_rsa_pick", |scene| {
        crate::render_piv_keygen_rsa_pick(scene, u8::MAX)
    });
    retained_frame_fits("render_piv_pin_menu", crate::render_piv_pin_menu);
    retained_frame_fits(
        "render_piv_protect_confirm",
        crate::render_piv_protect_confirm,
    );
    retained_frame_fits("render_piv_keygen_confirm", |scene| {
        crate::render_piv_keygen_confirm(scene, u8::MAX, label.as_str())
    });
    retained_frame_fits(
        "render_piv_keygen_working",
        crate::render_piv_keygen_working,
    );

    // Partial animation and page-body renderers do not own a complete Scene. Their
    // parent frame is covered above; direct panel tests cover their clipped writes.
}

/// Bytes of `STREAM_CAPACITY` the census must leave free. A renderer inside this
/// band still fits, but has stopped having room for the next glyph a font update
/// draws differently — and the far side of the line is a panic on the trusted
/// display, not a clipped pixel. The 12 KiB this replaced cleared its own census
/// by 42 bytes while two glyphs it never tried were already over.
const STREAM_RESERVE: usize = 1024;

#[test]
fn every_full_frame_renderer_fits_with_maximum_dynamic_text() {
    CENSUS_MAX_STREAM.store(0, Ordering::Relaxed);
    CENSUS_MAX_CHECKPOINTS.store(0, Ordering::Relaxed);

    // Sweep the glyph rather than pick one. A relying party chooses the bytes in
    // its own id and user name, `Label::clamp` passes all 95 printable ones, and
    // which of them costs the retained encoder the most is a property of the font
    // — not something a test can freeze and still be measuring years later. The
    // hand-picked `(index * 37) % 94` label this replaced measured 10683 bytes
    // where `'j'` measures 14630, so it certified a ceiling two glyphs cleared.
    for glyph in 0x20..=0x7Eu8 {
        CENSUS_GLYPH.store(usize::from(glyph), Ordering::Relaxed);
        census_full_frames(glyph_label(glyph));
    }

    let max_stream = CENSUS_MAX_STREAM.load(Ordering::Relaxed);
    let max_checkpoints = CENSUS_MAX_CHECKPOINTS.load(Ordering::Relaxed);
    let worst = CENSUS_WORST.lock().unwrap().clone();
    eprintln!(
        "renderer census maximum: {max_stream} stream bytes ({worst}), {max_checkpoints} checkpoints"
    );
    assert!(
        max_stream + STREAM_RESERVE <= STREAM_CAPACITY,
        "{worst} takes {max_stream} of {STREAM_CAPACITY} stream bytes, leaving under the \
         {STREAM_RESERVE}-byte reserve"
    );
    assert!(max_checkpoints <= CHECKPOINT_CAPACITY);
}

const FULL_FRAME_RENDERERS: &[&str] = &[
    "render",
    "render_add_passkey",
    "render_apps",
    "render_audit_log",
    "render_backup",
    "render_backup_format",
    "render_confirm_delete",
    "render_confirm_factory_reset",
    "render_erasing",
    "render_firmware",
    "render_oath",
    "render_oath_cred",
    "render_openpgp",
    "render_openpgp_cardholder",
    "render_openpgp_key",
    "render_passkeys_list",
    "render_pin_blocked",
    "render_piv",
    "render_piv_extra",
    "render_piv_keygen_confirm",
    "render_piv_keygen_pick",
    "render_piv_keygen_rsa_pick",
    "render_piv_keygen_working",
    "render_piv_pin_menu",
    "render_piv_protect_confirm",
    "render_piv_slot",
    "render_rebooting",
    "render_rename",
    "render_reveal_warning",
    "render_seal_confirm",
    "render_seed_phrase",
    "render_service",
    "render_share_picker",
    "render_slip39_share",
    "render_success",
    "render_wipe_failed",
];

const PARTIAL_RENDERERS: &[&str] = &[
    "render_audit_page",
    "render_header",
    "render_hold_button",
    "render_hold_fill",
    "render_home_change",
    "render_locked_breathe",
    "render_nav",
    "render_oath_page",
    "render_passkeys_page",
    "render_pin_dots",
    "render_pin_title",
    "render_piv_extra_page",
    "render_rename_field",
    "render_rename_keys",
    "render_service_page",
    "render_status_arc",
    "render_success_circle",
];

#[test]
fn full_frame_capacity_census_names_every_exported_renderer() {
    fn scan(path: &std::path::Path, found: &mut std::vec::Vec<std::string::String>) {
        if path.is_dir() {
            for entry in std::fs::read_dir(path).unwrap().flatten() {
                scan(&entry.path(), found);
            }
            return;
        }
        if path.extension().and_then(|value| value.to_str()) != Some("rs") {
            return;
        }
        let source = std::fs::read_to_string(path).unwrap();
        for line in source.lines() {
            let Some(rest) = line.trim_start().strip_prefix("pub fn render") else {
                continue;
            };
            let suffix = rest
                .split(['<', '('])
                .next()
                .expect("render function suffix");
            found.push(format!("render{suffix}"));
        }
    }

    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/render.rs");
    let modules = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/render");
    let mut found = std::vec::Vec::new();
    scan(&source, &mut found);
    scan(&modules, &mut found);
    found.sort_unstable();
    found.dedup();

    let mut expected = FULL_FRAME_RENDERERS
        .iter()
        .chain(PARTIAL_RENDERERS)
        .copied()
        .collect::<std::vec::Vec<_>>();
    expected.sort_unstable();
    assert_eq!(found, expected);
}

struct Sink {
    presented: bool,
}

impl OriginDimensions for Sink {
    fn size(&self) -> Size {
        Size::new(PANEL_W.into(), PANEL_H.into())
    }
}

impl crate::theme::Themed for Sink {}
impl DrawTarget for Sink {
    type Color = Rgb565;
    type Error = Infallible;

    fn draw_iter<I: IntoIterator<Item = Pixel<Rgb565>>>(
        &mut self,
        _pixels: I,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl FrameTarget for Sink {
    fn damage_key(&self) -> DamageKey {
        DAMAGE_KEY
    }

    fn present_scene(&mut self, _scene: &Scene) -> bool {
        self.presented = true;
        true
    }
}

#[test]
fn capacity_error_panics_before_a_partial_scene_is_presented() {
    let mut sink = Sink { presented: false };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut frame = Frame::new(&mut sink);
        for index in 0..=STREAM_CAPACITY / SOLID_BYTES {
            let color = RawU16::new(index as u16).into();
            let result =
                frame.fill_solid(&Rectangle::new(Point::new(0, 0), Size::new(1, 1)), color);
            if index == STREAM_CAPACITY / SOLID_BYTES {
                assert_eq!(result, Err(SceneError::Capacity));
            } else {
                result.unwrap();
            }
        }
    }));

    assert!(result.is_err());
    assert!(!sink.presented);
}

#[test]
fn transport_failure_panics_before_a_frame_drop_returns() {
    let mut full = DamageSink::filled(Rgb565::BLACK);
    full.succeed = false;
    let full_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut frame = Frame::new(&mut full);
        frame
            .fill_solid(
                &Rectangle::new(Point::zero(), Size::new(1, 1)),
                Rgb565::WHITE,
            )
            .unwrap();
    }));
    assert!(full_result.is_err());

    let mut damage = DamageSink::filled(Rgb565::BLACK);
    damage.succeed = false;
    let damage_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut frame = DamageFrame::new(&mut damage);
        frame
            .fill_solid(
                &Rectangle::new(Point::zero(), Size::new(1, 1)),
                Rgb565::WHITE,
            )
            .unwrap();
    }));
    assert!(damage_result.is_err());
    assert_eq!(damage.presentations, 1);
}

#[test]
fn resetting_a_finalized_scene_removes_its_commands_and_background() {
    let mut scene = Scene::default();
    scene.clear(Rgb565::BLUE).unwrap();
    scene
        .fill_solid(
            &Rectangle::new(Point::new(8, 8), Size::new(6, 6)),
            Rgb565::RED,
        )
        .unwrap();
    scene.finalize(DAMAGE_KEY).unwrap();
    assert!(scene.command_count() > 0);
    scene.reset();
    assert_eq!(scene.command_count(), 0);
    assert_eq!(scene.error(), None);
    scene.finalize(DAMAGE_KEY).unwrap();
    let mut canvas = Canvas::filled(Rgb565::GREEN);
    scene.replay(&mut canvas).unwrap();
    assert!(canvas.pixels.iter().all(|color| *color == Rgb565::BLACK));
}

struct DefaultDamageSink {
    canvas: Canvas,
    refuse: bool,
    draws: usize,
}

impl OriginDimensions for DefaultDamageSink {
    fn size(&self) -> Size {
        self.canvas.size()
    }
}

impl crate::theme::Themed for DefaultDamageSink {}
impl DrawTarget for DefaultDamageSink {
    type Color = Rgb565;
    type Error = ();
    fn draw_iter<I: IntoIterator<Item = Pixel<Rgb565>>>(&mut self, pixels: I) -> Result<(), ()> {
        self.draws += 1;
        if self.refuse {
            return Err(());
        }
        self.canvas.draw_iter(pixels).unwrap();
        Ok(())
    }
}

impl FrameTarget for DefaultDamageSink {
    fn damage_key(&self) -> DamageKey {
        DAMAGE_KEY
    }
    fn present_scene(&mut self, scene: &Scene) -> bool {
        scene.replay(self).is_ok()
    }
}

#[test]
fn default_damage_presentation_clips_each_rectangle_and_stops_on_failure() {
    let mut scene = Scene::default();
    scene.clear(Rgb565::BLUE).unwrap();
    scene
        .fill_solid(
            &Rectangle::new(Point::new(8, 8), Size::new(6, 6)),
            Rgb565::RED,
        )
        .unwrap();
    scene.finalize(DAMAGE_KEY).unwrap();
    let rects = [Rect::new(8, 8, 3, 3), Rect::new(30, 30, 4, 4)];
    let mut sink = DefaultDamageSink {
        canvas: Canvas::filled(Rgb565::GREEN),
        refuse: false,
        draws: 0,
    };
    assert!(sink.present_damage(&scene, &rects));
    for y in 0..PANEL_H {
        for x in 0..PANEL_W {
            let expected = if rects[0].contains(crate::Point::new(x, y)) {
                Rgb565::RED
            } else if rects[1].contains(crate::Point::new(x, y)) {
                Rgb565::BLUE
            } else {
                Rgb565::GREEN
            };
            assert_eq!(sink.canvas.pixel(x, y), expected);
        }
    }
    sink.refuse = true;
    let before = sink.draws;
    assert!(!sink.present_damage(&scene, &rects));
    assert_eq!(sink.draws, before + 1);
}

#[test]
fn a_clipped_raster_consumes_offscreen_colors_without_moving_visible_pixels() {
    let area = Rectangle::new(Point::new(-1, -1), Size::new(3, 3));
    let colors: Vec<_> = (0..9).map(|n| Rgb565::new(n, n, n)).collect();
    for supplied in [0, 4, 5, 9] {
        let mut scene = Scene::default();
        scene
            .fill_contiguous(&area, colors[..supplied].iter().copied())
            .unwrap();
        scene.finalize(DAMAGE_KEY).unwrap();
        let tag = scene.tile_tag(0, 0);
        scene.finalize(DAMAGE_KEY).unwrap();
        assert_eq!(scene.tile_tag(0, 0), tag);
        let mut canvas = Canvas::new();
        scene.replay(&mut canvas).unwrap();
        for y in 0..usize::from(PANEL_H) {
            for x in 0..usize::from(PANEL_W) {
                let ordinal = (y + 1) * 3 + x + 1;
                let expected = if x < 2 && y < 2 && ordinal < supplied {
                    colors[ordinal]
                } else {
                    Rgb565::BLACK
                };
                assert_eq!(
                    canvas.pixels[y * usize::from(PANEL_W) + x],
                    expected,
                    "supplied={supplied}, x={x}, y={y}"
                );
            }
        }
        assert_eq!(scene.command_count() == 0, supplied <= 4);
    }
}

#[test]
fn empty_and_offscreen_replays_do_not_touch_the_target_or_dma_buffer() {
    let mut scene = Scene::default();
    scene.clear(Rgb565::RED).unwrap();
    scene.finalize(DAMAGE_KEY).unwrap();
    let mut sink = DefaultDamageSink {
        canvas: Canvas::new(),
        draws: 0,
        refuse: true,
    };
    for rect in [
        Rect::new(PANEL_W, 0, 1, 1),
        Rect::new(0, PANEL_H, 1, 1),
        Rect::new(0, 0, 0, 1),
    ] {
        assert_eq!(scene.replay_rect(&mut sink, rect), Ok(()));
    }
    assert_eq!(sink.draws, 0);
    let mut bytes = [0x55; BAND_BYTES];
    scene.raster_band(Rect::new(0, 0, 0, 1), 0, 1, &mut bytes);
    scene.raster_band(Rect::new(0, 0, 1, 0), 0, 0, &mut bytes);
    assert_eq!(bytes, [0x55; BAND_BYTES]);
}

#[test]
fn static_and_dynamic_fill_colors_write_the_same_big_endian_pixel_pattern() {
    for color in [crate::theme::BG, crate::theme::SURFACE, Rgb565::RED] {
        let mut out = [0x55; BAND_BYTES + 6];
        fill_color(&mut out, color);
        let expected = color.into_storage().to_be_bytes();
        for bytes in out.as_chunks::<2>().0.iter() {
            assert_eq!(*bytes, expected);
        }
    }
}

#[test]
fn damage_rectangle_overflow_reports_capacity_without_overwriting_the_list() {
    let sentinel = Rect::new(1, 2, 3, 4);
    let mut out = [sentinel; DAMAGE_RECT_CAPACITY];
    let mut len = DAMAGE_RECT_CAPACITY;
    assert_eq!(
        add_damage_rect(&mut out, &mut len, Rect::new(10, 10, 1, 1)),
        Err(SceneError::Capacity)
    );
    assert_eq!(out, [sentinel; DAMAGE_RECT_CAPACITY]);
    assert_eq!(len, DAMAGE_RECT_CAPACITY);
}

#[test]
fn dirty_tiles_merge_only_equal_adjacent_horizontal_spans() {
    let mut scene = Scene::default();
    scene.clear(Rgb565::BLACK).unwrap();
    scene.finalize(DAMAGE_KEY).unwrap();
    let mut previous = [0; DAMAGE_TILES];
    let mut rects = [Rect::new(0, 0, 0, 0); DAMAGE_TILES];
    for row in 0..DAMAGE_ROWS {
        for col in 0..DAMAGE_COLS {
            previous[row * DAMAGE_COLS + col] = scene.tile_tag(col, row);
        }
    }
    for (row, col) in [(0, 0), (1, 1), (2, 1), (3, 1), (3, 2), (5, 1)] {
        previous[row * DAMAGE_COLS + col] ^= 1;
    }
    let mut tags = [0; DAMAGE_TILES];
    let n = scene.damage_rects(&previous, true, &mut tags, &mut rects);
    assert_eq!(
        &rects[..n],
        &[
            Rect::new(0, 0, DAMAGE_TILE, DAMAGE_TILE),
            Rect::new(DAMAGE_TILE, DAMAGE_TILE, DAMAGE_TILE, DAMAGE_TILE * 2),
            Rect::new(DAMAGE_TILE, DAMAGE_TILE * 3, DAMAGE_TILE * 2, DAMAGE_TILE),
            Rect::new(DAMAGE_TILE, DAMAGE_TILE * 5, DAMAGE_TILE, DAMAGE_TILE),
        ]
    );
}

#[test]
fn a_band_skips_rasters_disjoint_in_each_axis_and_keeps_partial_rows() {
    let mut scene = Scene::default();
    scene.clear(Rgb565::BLACK).unwrap();
    scene
        .fill_contiguous(
            &Rectangle::new(Point::new(20, 4), Size::new(4, 2)),
            [Rgb565::RED],
        )
        .unwrap();
    scene
        .fill_contiguous(
            &Rectangle::new(Point::new(80, 4), Size::new(4, 1)),
            [Rgb565::BLUE; 4],
        )
        .unwrap();
    scene
        .fill_solid(
            &Rectangle::new(Point::new(40, 4), Size::new(1, 1)),
            Rgb565::GREEN,
        )
        .unwrap();
    scene.finalize(DAMAGE_KEY).unwrap();
    let mut full = Canvas::new();
    scene.replay(&mut full).unwrap();
    assert_eq!(full.pixel(20, 4), Rgb565::RED);
    assert_eq!(full.pixel(21, 4), Rgb565::BLACK);
    for rect in [
        Rect::new(0, 0, 4, 1),
        Rect::new(0, 4, 4, 1),
        Rect::new(160, 4, 4, 1),
        Rect::new(20, 4, 4, 1),
    ] {
        let mut band = [0xa5; 8];
        scene.raster_band(rect, rect.y, rect.h, &mut band);
        for i in 0..4 {
            let expected = full.pixel(rect.x + i, rect.y).into_storage().to_be_bytes();
            assert_eq!(&band[usize::from(i) * 2..usize::from(i) * 2 + 2], &expected);
        }
    }
}

#[test]
fn a_direct_raster_encoder_splits_a_run_before_its_u16_length_overflows() {
    let mut scene = Scene::default();
    let mut encoder = RasterEncoder::new(0, u32::MAX);
    let pixels = u32::from(u16::MAX) + 1;
    for _ in 0..pixels {
        encoder
            .push(&mut scene, Rgb565::RED.into_storage())
            .unwrap();
    }
    assert_eq!(encoder.run_length, 1);
    encoder.flush_run(&mut scene).unwrap();
    assert_eq!(encoder.palette_len, 1);
    assert_eq!(encoder.palette[0], Rgb565::RED.into_storage());
    assert_eq!(scene.checkpoint_len, 0);
    let mut position = 0;
    let mut decoded_pixels = 0u32;
    while position < encoder.write {
        let token = scene.stream[position];
        position += 1;
        assert_eq!(token >> 3, 0);
        decoded_pixels += if token & 7 == 7 {
            let length = u32::from(scene.stream[position]) + 8;
            position += 1;
            length
        } else {
            u32::from(token & 7) + 1
        };
    }
    assert_eq!(decoded_pixels, pixels);
    assert_eq!(encoder.pixels, pixels);
    assert_eq!(scene.stream[encoder.write - 1], 0);
    assert_eq!(scene.error(), None);
}

#[test]
fn a_direct_pixel_encoder_splits_at_the_panel_width() {
    let mut scene = Scene::default();
    for x in 0..=PANEL_W {
        scene.push_pixel(x, 0, Rgb565::RED).unwrap();
    }
    let commands: Vec<_> = scene.commands().collect();
    assert_eq!(commands.len(), 2);
    assert_eq!(commands[0].rect, Rect::new(0, 0, PANEL_W, 1));
    assert_eq!(commands[1].rect, Rect::new(PANEL_W, 0, 1, 1));
    assert_eq!(commands[0].color, Rgb565::RED);
    assert_eq!(commands[1].color, Rgb565::RED);
    assert_eq!(scene.error(), None);
}

#[path = "scene_run_tests.rs"]
mod runs;

#[path = "scene_encoder_tests.rs"]
mod encoder;

#[path = "scene_clip_tests.rs"]
mod clips;

#[path = "scene_damage_tests.rs"]
mod damage;

#[path = "scene_band_tests.rs"]
mod bands;

#[path = "scene_codec_tests.rs"]
mod codec;

#[path = "scene_frame_tests.rs"]
mod frames;

#[test]
#[should_panic(expected = "scene must be finalized before presentation")]
fn an_unfinalized_scene_has_no_presentable_records() {
    Scene::default()
        .record_damage_rects(&mut [Rect::new(0, 0, 0, 0); DAMAGE_RECT_CAPACITY], None)
        .unwrap();
}

#[test]
#[should_panic(expected = "scene must be finalized before presentation")]
fn an_unfinalized_scene_has_no_tile_tag() {
    Scene::default().tile_tag(0, 0);
}

#[test]
#[should_panic(expected = "scene must be finalized before presentation")]
fn an_unfinalized_scene_cannot_rasterize_a_band() {
    Scene::default().raster_band(Rect::new(0, 0, 1, 1), 0, 1, &mut [0; 2]);
}

#[test]
#[should_panic(expected = "index < usize::from(self.checkpoint_len)")]
fn seeking_an_unencoded_checkpoint_is_refused_before_indexing() {
    Scene::default().raster_seek(0, 0, 1, u32::from(BAND_H));
}
