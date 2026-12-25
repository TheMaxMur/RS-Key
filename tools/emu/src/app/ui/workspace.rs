// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use metadata::{board, transport, value};

#[derive(Clone, Copy)]
pub(super) enum Destructive {
    Stop,
    Restore,
}
impl Destructive {
    fn action(self) -> (&'static str, &'static str) {
        match self {
            Self::Stop => ("Stop", "stop"),
            Self::Restore => ("Restore initial state", "restore"),
        }
    }
    fn confirm(self, d: &mut Device, ctx: &egui::Context) {
        let (name, op) = self.action();
        let modal=egui::Modal::new(egui::Id::new((&d.path,op))).show(ctx,|ui|{
            ui.set_width(390.);
            ui.heading(format!("{name} · {}",d.name()));
            ui.label(match self{
                Self::Restore=>"Disconnect USB, discard changes to this temporary key and restart from its initial state?",
                Self::Stop if session::enabled(&d.status,"restore")=>"Disconnect USB and stop this key? Its temporary state will be deleted.",
                Self::Stop=>"Disconnect USB and stop this key? Its store will remain on disk."
            });
            ui.horizontal(|ui|{
                if ui.button("Cancel").clicked(){d.confirm=None;}
                if ui.add_enabled(d.can(op),egui::Button::new(name)).clicked(){
                    d.confirm=None;
                    d.send(ctx,match self{Self::Stop=>"Stopping…",Self::Restore=>"Restoring…"},json!({"action":op}));
                }
            });
        });
        if modal.should_close() {
            d.confirm = None;
        }
    }
}

fn toolbar(ui: &mut Ui, d: &mut Device, r: Rect) {
    let r = inset(r, if r.width() > 900. { 24. } else { 16. });
    let mut x = r.width();
    if d.active() {
        let menu = cell(row(r, 24., 32.), x - 96., 96.);
        let res = button(ui, menu, "Actions", Icon::More);
        egui::Popup::menu(&res).show(|ui| {
            if let Some(controller) = d.status["controller"].as_str() {
                ui.label(format!("Input held by {controller}"));
                if ui.button("Take control").clicked() {
                    d.send(ui.ctx(), "Taking control", json!({"action":"take-control"}));
                    ui.close();
                }
            }
            if d.status["paused"] == true && ui.button("Resume").clicked() {
                d.send(ui.ctx(), "Resuming", json!({"action":"resume"}));
                ui.close();
            }
            for item in [Destructive::Restore, Destructive::Stop] {
                let (name, op) = item.action();
                if session::enabled(&d.status, op)
                    && ui.add_enabled(d.can(op), egui::Button::new(name)).clicked()
                {
                    d.confirm = Some(item);
                    ui.close();
                }
            }
        });
        x -= 104.;
        let usb = if d.status["ready"] == true {
            ("Disconnect", "disconnect", Icon::Unlink, 120.)
        } else {
            ("Connect", "connect", Icon::Link, 102.)
        };
        for (name, op, symbol, w) in [
            ("Wake", "wake", Icon::Display, 84.),
            ("Restart", "power-cycle", Icon::Refresh, 96.),
            usb,
        ] {
            if !session::enabled(&d.status, op) {
                continue;
            }
            let a = cell(row(r, 24., 32.), x - w, w);
            let mut action = child(ui, op, a);
            if !d.can(op) {
                action.disable();
            }
            if button(&mut action, a, name, symbol).clicked() {
                d.send(
                    ui.ctx(),
                    match op {
                        "wake" => "Waking…",
                        "connect" => "Connecting…",
                        "disconnect" => "Disconnecting…",
                        _ => "Restarting…",
                    },
                    json!({"action":op}),
                );
            }
            x -= w + 8.;
        }
    }
    let heading = cell(row(r, 12., 33.), 0., x - 6.);
    let (state, c) = d.state().caption();
    let w = label(
        ui,
        cell(heading, 0., heading.width() - 134.),
        d.name(),
        title(),
        INK,
    );
    badge(ui, rest(heading, w + 12.), c, state);
    let s = &d.status;
    if !s.is_null() {
        let auto = if s["build"]["presence"] == "auto" {
            "   ·   Auto-confirm (test only)"
        } else {
            ""
        };
        let usb = if s["usb"] == true {
            "attached"
        } else {
            "detached"
        };
        let desc = if !d.active() {
            format!(
                "{}   ·   {}   ·   {}   ·   Last attachment {}",
                backend(s),
                board(s),
                transport(s),
                value(&s["attachment"])
            )
        } else if x < 530. {
            let mode = if auto.is_empty() {
                board(s)
            } else {
                "Auto (test)"
            };
            format!(
                "{} · {mode} · {} {usb} · #{}",
                backend(s),
                transport(s),
                value(&s["attachment"])
            )
        } else {
            format!(
                "{} backend   ·   {}   ·   {} {usb}   ·   Attachment {}{auto}",
                backend(s),
                board(s),
                transport(s),
                value(&s["attachment"])
            )
        };
        let meta = cell(row(r, 43., 24.), 0., x);
        label(
            ui,
            meta,
            &desc,
            small(),
            if auto.is_empty() { SUB } else { AMBER },
        );
        ui.interact(meta, ui.id().with("meta"), egui::Sense::hover())
            .on_hover_text(format!("{}\n{desc}", d.name()));
    }
}
fn pending(ui: &mut Ui, d: &mut Device, r: Rect) {
    fill(ui, r, ALERT);
    fill(ui, cell(r, 0., 2.), AMBER);
    icon(ui, r.left_center() + vec2(30., 0.), Icon::Alert, AMBER);
    let request = d.status["request"].as_str().unwrap_or_default();
    let matching = d.prompt["request"] == request;
    let kind = if matching {
        match d.prompt["kind"].as_str() {
            Some("selection") => "Selection requested",
            Some("pin") => "PIN requested",
            Some("presence") => "User presence requested",
            _ => "Input requested",
        }
    } else {
        "Input requested"
    };
    let context = if d.status["panel"] == true {
        "Use the touchscreen"
    } else {
        "User presence"
    };
    let id = request.rsplit('/').next().unwrap_or_default();
    let sub = format!("{}   ·   {context}   ·   Request {id}", d.name());
    let a = rest(r, 50.);
    label(
        ui,
        row(a, 10., 24.),
        kind,
        egui::FontId::proportional(16.),
        AMBER,
    );
    label(
        ui,
        cell(row(a, 34., 24.), 0., a.width() - 248.),
        sub,
        small(),
        INK,
    );
    if !matching {
        return;
    }
    let mut actions = child(ui, ("presence", request), tail(inset(r, 16.), 202.));
    for (name, op, x, w, color) in [
        ("Deny", "deny", 0., 80., RAISED),
        ("Confirm", "touch", 88., 114., AMBER),
    ] {
        if !session::enabled(&d.prompt, op) || !d.can(op) {
            continue;
        }
        let b = cell(row(actions.max_rect(), 18., 32.), x, w);
        if control(
            &mut actions,
            b,
            name,
            if op == "touch" {
                Icon::Check
            } else {
                Icon::None
            },
            color,
        )
        .clicked()
        {
            d.send(ui.ctx(), "Responding…", json!({"action":op}));
        }
    }
}
fn tabs(ui: &mut Ui, d: &mut Device, r: Rect) {
    line(ui, r);
    let mut x = 24.;
    for (tab, name) in [
        (Tab::Workspace, "Workspace"),
        (Tab::Events, "Events"),
        (Tab::Build, "Device & build"),
        (Tab::Tests, "Tests & recordings"),
    ] {
        let text = if tab == Tab::Events {
            format!("{name}  {}", d.inspector.len())
        } else {
            name.into()
        };
        let w = ui
            .painter()
            .layout_no_wrap(text.clone(), body(), INK)
            .size()
            .x;
        let a = cell(r, x, w);
        let res = click(ui, a, name, name);
        if res.clicked() && tab != d.tab {
            d.inspector.reveal();
            d.tab = tab;
            d.contact = None;
        }
        if d.tab == tab {
            fill(ui, footer(a, 2.), BLUE);
        }
        if res.has_focus() {
            outline(ui, a, BLUE);
        }
        label(
            ui,
            a,
            &text,
            body(),
            if d.tab == tab || res.hovered() {
                INK
            } else {
                SUB
            },
        );
        x += w + 24.;
    }
}
fn point(r: Rect, p: egui::Pos2) -> [u32; 2] {
    let rel = (p - r.min) / r.size();
    let coord = |f: f32, size: usize| ((f * size as f32) as u32).min(size as u32 - 1);
    [coord(rel.x, panel::WIDTH), coord(rel.y, panel::HEIGHT)]
}
fn display(ui: &mut Ui, d: &mut Device, r: Rect) {
    let head = row(r, 0., 40.);
    header(ui, head, "Device display");
    right(ui, inset(head, 16.), "240 × 320", MUTED);
    let b = row(r, 40., r.height() - 76.);
    fill(ui, b, FIELD);
    let foot = footer(r, 36.);
    fill(ui, foot, SIDE);
    let releasing = d.active() && d.status["touch_pending"] == true;
    label(ui, inset(foot, 16.), "Firmware framebuffer", small(), MUTED);
    right(
        ui,
        inset(foot, 16.),
        if d.contact.is_some() {
            "Holding"
        } else if releasing {
            "Releasing…"
        } else {
            "RGB565"
        },
        MUTED,
    );
    let Some(tex) = d.screen.as_ref() else {
        let message = if d.active() {
            "Waiting for display…"
        } else {
            "Display unavailable"
        };
        label(ui, inset(b, 16.), message, body(), SUB);
        return;
    };
    let size = tex.size_vec2();
    let ratio = ((b.width() - 16.) / size.x)
        .min((b.height() - 16.) / size.y)
        .clamp(0.1, 1.);
    let image = Rect::from_center_size(b.center().round(), size * ratio);
    outline(ui, image.expand(1.), BORDER);
    ui.painter().image(
        tex.id(),
        image,
        Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1., 1.)),
        egui::Color32::WHITE,
    );
    if !d.can("press") || d.fault.is_some() {
        d.contact = None;
        if releasing && ui.rect_contains_pointer(image) {
            ui.ctx().set_cursor_icon(egui::CursorIcon::Wait);
        }
        return;
    }
    let input = ui
        .interact(
            image,
            ui.id().with((
                "screen",
                d.status["request"].as_str(),
                d.status["attachment"].as_u64(),
            )),
            egui::Sense::click_and_drag(),
        )
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    if input.is_pointer_button_down_on() {
        if d.contact.is_none()
            && let Some(p) = input.interact_pointer_pos()
        {
            d.contact = Some((Instant::now(), point(image, p)));
        }
        return;
    }
    let contact = d.contact.take().or_else(|| {
        if !input.clicked() {
            return None;
        }
        Some((Instant::now(), point(image, input.interact_pointer_pos()?)))
    });
    if let Some((at, [x, y])) = contact
        && input.hovered()
        && ui.input(|i| i.pointer.primary_released())
    {
        let duration = at.elapsed().as_millis().clamp(130, 10000);
        d.send(
            ui.ctx(),
            "Touching screen…",
            json!({"action":"press","duration":duration,"x":x,"y":y}),
        );
    }
}
fn gestures(ui: &mut Ui, d: &mut Device, r: Rect) {
    header(ui, row(r, 0., 40.), "Physical button");
    let a = inset(r, 16.);
    if !d.active() {
        label(ui, row(a, 50., 30.), "Button unavailable", body(), SUB);
    } else if session::enabled(&d.status, "button") {
        label(ui, row(a, 50., 30.), "Button gestures", body(), SUB);
        for (i, (name, gesture)) in [("Click", "click"), ("Hold", "hold")]
            .into_iter()
            .enumerate()
        {
            let b = cell(row(a, 86., 32.), i as f32 * 104., 96.);
            let mut action = child(ui, gesture, b);
            if !d.can("button") || d.status["waiting"] == true {
                action.disable();
            }
            if button(&mut action, b, name, Icon::None).clicked() {
                d.send(
                    ui.ctx(),
                    "Sending gesture…",
                    json!({"action":"button","gesture":gesture}),
                );
            }
        }
    } else {
        let auto = d.status["build"]["presence"] == "auto";
        label(
            ui,
            row(a, 50., 30.),
            if auto {
                "Auto-confirm enabled (test only)"
            } else {
                "Manual presence"
            },
            body(),
            if auto { AMBER } else { INK },
        );
        let mut note = child(ui, "note", row(a, 82., 56.));
        note.colored_label(
            SUB,
            if auto {
                "The key answers presence requests automatically."
            } else {
                "Respond to requests above the workspace."
            },
        );
    }
}
fn workspace(ui: &mut Ui, d: &mut Device, r: Rect) {
    let width = (r.width() * 0.36).max(306.);
    let left = cell(r, 0., width);
    let right = rest(r, width);
    let lcd = d.status["panel"] == true;
    let h = if lcd {
        (left.height() - 202.).max(398.).min(left.height() - 92.)
    } else {
        144.
    };
    if lcd {
        display(ui, d, row(left, 0., h));
    } else {
        gestures(ui, d, row(left, 0., h));
    }
    metadata::summary(ui, d, below(left, h));
    vertical(ui, left);
    let tests = if r.height() < 520. { 102. } else { 120. };
    if d.inspector
        .compact(ui, row(right, 0., right.height() - tests))
    {
        d.inspector.reveal();
        d.tab = Tab::Events;
    }
    tests_tab::compact(ui, d, footer(right, tests));
}
pub(super) fn show(ui: &mut Ui, d: &mut Device, r: Rect) {
    toolbar(ui, d, row(r, 0., 80.));
    let mut area = below(r, 80.);
    if d.state() == State::Waiting {
        pending(ui, d, row(area, 0., 68.));
        area = below(area, 68.);
    }
    if !d.message.is_empty() || d.fault.is_some() {
        let message = if d.message.is_empty() {
            d.fault.as_deref().unwrap_or_default()
        } else {
            &d.message
        };
        warning(
            ui,
            cell(row(area, 0., 32.), 0., area.width() - 85.),
            message,
        );
        if button(
            ui,
            tail(inset(row(area, 2., 28.), 8.), 72.),
            "Dismiss",
            Icon::None,
        )
        .clicked()
        {
            d.message.clear();
            d.fault = None;
        }
        area = below(area, 32.);
    }
    let series = &d.status["series"];
    let mut tasks = Vec::new();
    if d.active() && d.status["record"].is_string() {
        tasks.push(String::from("Recording"));
    }
    if d.active() && series.is_object() {
        tasks.push(format!(
            "Reconnect {} / {}",
            series["completed"], series["count"]
        ));
    } else if let Some(activity) = d.activity {
        tasks.push(activity.into());
    }
    if !tasks.is_empty() {
        right(
            ui,
            inset(row(area, 0., 40.), 16.),
            &tasks.join("   ·   "),
            BLUE,
        );
    }
    tabs(ui, d, row(area, 0., 40.));
    let a = below(area, 40.);
    let mut page = child(ui, ("tab", d.tab as u8), a);
    match d.tab {
        Tab::Workspace => workspace(&mut page, d, a),
        Tab::Events => d.inspector.show(&mut page),
        Tab::Build => {
            if d.active() {
                metadata::show(&mut page, &d.status, a);
            } else {
                warning(
                    &mut page,
                    row(a, 0., 28.),
                    "Last known device and build information",
                );
                metadata::show(&mut page, &d.status, below(a, 28.));
            }
        }
        Tab::Tests => tests_tab::show(&mut page, d, a),
    }
    if let Some(item) = d.confirm {
        item.confirm(d, ui.ctx());
    }
}
#[cfg(test)]
#[path = "workspace_tests.rs"]
mod tests;
