// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::egui::{self, *};

const fn rgb(n: u32) -> Color32 {
    let [_, r, g, b] = n.to_be_bytes();
    Color32::from_rgb(r, g, b)
}
pub(super) const BG: Color32 = rgb(0x1b1c1c);
pub(super) const SIDE: Color32 = rgb(0x202121);
pub(super) const HEAD: Color32 = rgb(0x242525);
pub(super) const BAR: Color32 = rgb(0x262727);
pub(super) const FIELD: Color32 = rgb(0x171818);
pub(super) const RAISED: Color32 = rgb(0x282929);
pub(super) const LINE: Color32 = rgb(0x343535);
pub(super) const BORDER: Color32 = rgb(0x444745);
pub(super) const INK: Color32 = rgb(0xe7e8e5);
pub(super) const SUB: Color32 = rgb(0xa9adaa);
pub(super) const MUTED: Color32 = rgb(0x909590);
pub(super) const BLUE: Color32 = rgb(0x8db9dc);
pub(super) const GOOD: Color32 = rgb(0x8bc29e);
pub(super) const AMBER: Color32 = rgb(0xdfb46b);
pub(super) const BAD: Color32 = rgb(0xe29b99);
pub(super) const PRIMARY: Color32 = rgb(0xdce1dc);
pub(super) const PICK: Color32 = rgb(0x343737);
pub(super) const ALERT: Color32 = rgb(0x332d23);
pub(super) const RED_LINE: Color32 = rgb(0x382a29);
pub(super) const GREEN_LINE: Color32 = rgb(0x23332a);

pub(super) fn configure(ctx: &Context) {
    let mut fonts = FontDefinitions::default();
    let paths = if cfg!(target_os = "macos") {
        [
            "/System/Library/Fonts/SFNS.ttf",
            "/System/Library/Fonts/Menlo.ttc",
        ]
    } else if cfg!(windows) {
        [
            "C:/Windows/Fonts/segoeui.ttf",
            "C:/Windows/Fonts/consola.ttf",
        ]
    } else {
        [
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        ]
    };
    for (name, family, path) in [
        ("system", FontFamily::Proportional, paths[0]),
        ("code", FontFamily::Monospace, paths[1]),
    ] {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert(name.into(), FontData::from_owned(bytes).into());
            fonts
                .families
                .entry(family)
                .or_default()
                .insert(0, name.into());
        }
    }
    ctx.set_fonts(fonts);
    ctx.set_theme(Theme::Dark);
    ctx.style_mut(|s| {
        s.animation_time = 0.;
        s.text_styles.insert(TextStyle::Body, body());
        s.text_styles.insert(TextStyle::Button, body());
        s.text_styles.insert(TextStyle::Heading, title());
        s.text_styles.insert(TextStyle::Monospace, mono());
        s.text_styles.insert(TextStyle::Small, small());
        s.spacing.item_spacing = vec2(8., 8.);
        s.spacing.interact_size.y = 26.;
        s.spacing.button_padding = vec2(10., 5.);
        s.spacing.icon_width = 14.;
        s.spacing.icon_width_inner = 8.;
        s.spacing.icon_spacing = 6.;
        s.spacing.scroll = egui::style::ScrollStyle::thin();
        let v = &mut s.visuals;
        v.panel_fill = BG;
        v.window_fill = SIDE;
        v.extreme_bg_color = FIELD;
        v.faint_bg_color = HEAD;
        v.selection.bg_fill = rgb(0x35526a);
        v.selection.stroke = Stroke::new(1_f32, BLUE);
        v.hyperlink_color = BLUE;
        v.error_fg_color = BAD;
        v.warn_fg_color = AMBER;
        v.widgets.noninteractive.bg_stroke = Stroke::new(1_f32, LINE);
        v.widgets.noninteractive.fg_stroke = Stroke::new(1_f32, INK);
        for (a, fill, edge) in [
            (&mut v.widgets.inactive, RAISED, BORDER),
            (&mut v.widgets.hovered, PICK, MUTED),
            (&mut v.widgets.active, BORDER, BLUE),
            (&mut v.widgets.open, PICK, BORDER),
        ] {
            a.bg_fill = fill;
            a.weak_bg_fill = fill;
            a.bg_stroke = Stroke::new(1_f32, edge);
            a.fg_stroke = Stroke::new(1_f32, INK);
            a.corner_radius = CornerRadius::same(4);
            a.expansion = 0.;
        }
    });
}
pub(super) fn body() -> FontId {
    FontId::proportional(14.)
}
pub(super) fn title() -> FontId {
    FontId::proportional(24.)
}
pub(super) fn small() -> FontId {
    FontId::proportional(13.)
}
pub(super) fn mono() -> FontId {
    FontId::monospace(13.)
}
pub(super) fn fill(ui: &Ui, r: Rect, c: Color32) {
    ui.painter().rect_filled(r, 0, c);
}
pub(super) fn line(ui: &Ui, r: Rect) {
    fill(
        ui,
        Rect::from_min_size(r.left_bottom() - vec2(0., 1.), vec2(r.width(), 1.)),
        LINE,
    );
}
pub(super) fn vertical(ui: &Ui, r: Rect) {
    fill(
        ui,
        Rect::from_min_size(r.right_top() - vec2(1., 0.), vec2(1., r.height())),
        LINE,
    );
}
pub(super) fn band(ui: &mut Ui, h: f32) -> Rect {
    ui.allocate_exact_size(vec2(ui.available_width(), h), Sense::hover())
        .0
}
pub(super) fn inset(r: Rect, x: f32) -> Rect {
    r.shrink2(vec2(x, 0.))
}
pub(super) fn cell(r: Rect, x: f32, w: f32) -> Rect {
    Rect::from_min_size(r.min + vec2(x, 0.), vec2(w.max(1.), r.height()))
}
pub(super) fn child(ui: &mut Ui, id: impl std::hash::Hash, r: Rect) -> Ui {
    let mut area = ui.new_child(
        UiBuilder::new()
            .id_salt(id)
            .max_rect(r)
            .layout(Layout::top_down(Align::Min)),
    );
    area.set_clip_rect(r.intersect(ui.clip_rect()));
    area.spacing_mut().item_spacing.y = 0.;
    area
}
pub(super) fn label(ui: &Ui, r: Rect, s: impl AsRef<str>, font: FontId, color: Color32) -> f32 {
    let mut job = egui::text::LayoutJob::simple_singleline(s.as_ref().to_owned(), font, color);
    job.wrap.max_width = r.width().max(1.);
    job.wrap.max_rows = 1;
    job.wrap.break_anywhere = true;
    let galley = ui.painter().layout_job(job);
    let sz = galley.size();
    ui.painter()
        .galley(r.left_center() - vec2(0., sz.y / 2.), galley, color);
    sz.x
}
pub(super) fn right(ui: &Ui, r: Rect, text: &str, color: Color32) {
    ui.painter()
        .text(r.right_center(), Align2::RIGHT_CENTER, text, small(), color);
}
pub(super) fn header(ui: &Ui, r: Rect, name: &str) {
    fill(ui, r, HEAD);
    line(ui, r);
    label(ui, inset(r, 16.), name, body(), INK);
}
pub(super) fn click(ui: &mut Ui, r: Rect, id: impl std::hash::Hash, name: &str) -> Response {
    let res = ui
        .interact(r, ui.id().with(id), Sense::click())
        .on_hover_cursor(CursorIcon::PointingHand);
    res.widget_info(|| WidgetInfo::labeled(WidgetType::Button, res.enabled(), name));
    res
}
pub(super) fn outline(ui: &Ui, r: Rect, c: Color32) {
    ui.painter()
        .rect_stroke(r, 4, Stroke::new(1_f32, c), StrokeKind::Inside);
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Icon {
    None,
    Add,
    Folder,
    Key,
    Display,
    Refresh,
    More,
    Run,
    Link,
    Unlink,
    Record,
    Copy,
    Check,
    Alert,
    Next,
}
pub(super) fn icon(ui: &Ui, at: Pos2, i: Icon, c: Color32) {
    let p = ui.painter();
    let edge = Stroke::new(1.1_f32, c);
    let a = |x, y| at + vec2(x, y);
    let path = |pts: &[(f32, f32)]| {
        p.add(Shape::line(
            pts.iter().map(|&(x, y)| a(x, y)).collect(),
            edge,
        ));
    };
    match i {
        Icon::None => (),
        Icon::Add => {
            path(&[(-5., 0.), (5., 0.)]);
            path(&[(0., -5.), (0., 5.)]);
        }
        Icon::Folder => path(&[
            (-6., -4.),
            (-2., -4.),
            (0., -2.5),
            (6., -2.5),
            (6., 5.),
            (-6., 5.),
            (-6., -4.),
        ]),
        Icon::Key => {
            p.circle_stroke(a(-3., -3.), 2.5, edge);
            path(&[(-1., -1.), (5., 5.), (6., 4.)]);
            path(&[(2., 2.), (4., 0.)]);
        }
        Icon::Display => {
            p.rect_stroke(
                Rect::from_center_size(at, vec2(10., 13.)),
                2,
                edge,
                StrokeKind::Inside,
            );
            path(&[(-2., 4.), (2., 4.)]);
        }
        Icon::Refresh => {
            p.add(Shape::line(
                (0..=23)
                    .map(|k| at + Vec2::angled(0.25 + k as f32 * 0.215) * 5.5)
                    .collect(),
                edge,
            ));
            path(&[(4., -6.), (4., -2.), (0., -2.)]);
        }
        Icon::Run => path(&[(-4., -6.), (5., 0.), (-4., 6.), (-4., -6.)]),
        Icon::More => {
            for x in [-5., 0., 5.] {
                p.circle_filled(a(x, 0.), 1., c);
            }
        }
        Icon::Record => {
            p.circle_stroke(at, 5., edge);
        }
        Icon::Alert => {
            path(&[(0., -6.), (6., 5.), (-6., 5.), (0., -6.)]);
            path(&[(0., -2.), (0., 1.)]);
            p.circle_filled(a(0., 3.), 0.7, c);
        }
        Icon::Copy => {
            for n in [-1.5, 1.5] {
                p.rect_stroke(
                    Rect::from_center_size(a(n, n), vec2(8., 9.)),
                    1,
                    edge,
                    StrokeKind::Inside,
                );
            }
        }
        Icon::Link | Icon::Unlink => {
            path(&[(-6., 3.), (-3., 6.), (-1., 4.)]);
            path(&[(1., -4.), (3., -6.), (6., -3.)]);
            if i == Icon::Unlink {
                path(&[(-5., -5.), (5., 5.)]);
            } else {
                path(&[(-3., 3.), (3., -3.)]);
            }
        }
        Icon::Check => path(&[(-5., 0.), (-2., 3.), (5., -4.)]),
        Icon::Next => path(&[(-2., -4.), (2., 0.), (-2., 4.)]),
    }
}
pub(super) fn button(ui: &mut Ui, r: Rect, name: &str, symbol: Icon) -> Response {
    control(ui, r, name, symbol, RAISED)
}
pub(super) fn control(ui: &mut Ui, r: Rect, name: &str, symbol: Icon, bg: Color32) -> Response {
    let res = click(ui, r, name, name);
    let light = matches!(bg, PRIMARY | AMBER | BAD);
    let fg = if light {
        rgb(0x202322)
    } else if bg == Color32::TRANSPARENT {
        SUB
    } else {
        INK
    };
    let hot = res.hovered() || res.has_focus();
    let p = ui.painter();
    let base = if hot && !light {
        PICK
    } else if hot {
        bg.gamma_multiply(0.9)
    } else {
        bg
    };
    p.rect_filled(r, 4, base);
    if res.has_focus() {
        outline(ui, r, BLUE);
    } else if !light && bg != Color32::TRANSPARENT {
        outline(ui, r, if hot { MUTED } else { BORDER });
    }
    let f = if r.height() < 31. { small() } else { body() };
    let width = p.layout_no_wrap(name.into(), f.clone(), fg).size().x;
    let dx = if symbol == Icon::None { 0. } else { 21. };
    let mut x = (r.width() - width - dx) * 0.5;
    if matches!(symbol, Icon::Folder | Icon::Add) && r.width() > 138. {
        x = 12.;
    }
    if dx > 0. {
        icon(ui, r.left_center() + vec2(x + 7., 0.), symbol, fg);
    }
    label(ui, cell(r, x + dx, r.width() - x - dx), name, f, fg);
    res
}
pub(super) fn link(ui: &mut Ui, r: Rect, name: &str) -> bool {
    let res = click(ui, r, name, name);
    let color = if res.hovered() { INK } else { BLUE };
    right(ui, cell(r, 0., r.width() - 18.), name, color);
    icon(ui, r.right_center() - vec2(5., 0.), Icon::Next, color);
    if res.has_focus() {
        outline(ui, r, BLUE);
    }
    res.clicked()
}
pub(super) fn input(ui: &mut Ui, r: Rect, text: &mut String, hint: &str) -> Response {
    ui.place(
        r,
        TextEdit::singleline(text)
            .hint_text(hint)
            .min_size(r.size())
            .desired_width(r.width() - 16.)
            .margin(egui::Margin::symmetric(8, 7)),
    )
}
pub(super) fn selected(ui: &Ui, r: Rect, res: &Response, active: bool) {
    if active {
        fill(ui, r, PICK);
        fill(ui, cell(r, 0., 2.), BLUE);
    } else if res.hovered() {
        fill(ui, r, RAISED);
    }
    if res.has_focus() {
        outline(ui, r, BLUE);
    }
}
