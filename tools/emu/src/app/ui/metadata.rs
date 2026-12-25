// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

pub(super) fn value(v: &Value) -> String {
    match v {
        Value::Null => "Not reported".into(),
        Value::String(s) => s.clone(),
        Value::Array(a) if a.is_empty() => "None".into(),
        Value::Array(a) => a.iter().map(value).collect::<Vec<_>>().join("  ·  "),
        v => v.to_string(),
    }
}
pub(super) fn transport(s: &Value) -> String {
    match s["transport"].as_str() {
        Some("usbip") if s["host"] == false => "USB/IP export".into(),
        Some("usbip") => "USB/IP".into(),
        _ => value(&s["transport"]),
    }
}
pub(super) fn board(s: &Value) -> &'static str {
    if s["panel"] == true {
        "Touchscreen"
    } else if s["panel"] == false {
        "Button-only"
    } else {
        "Not reported"
    }
}
pub(super) fn raw(ui: &mut Ui, name: &str, v: &Value) {
    ui.collapsing(name, |ui| {
        if ui.button("Copy JSON").clicked() {
            ui.ctx().copy_text(format!("{v:#}"));
        }
        ui.add(
            egui::Label::new(egui::RichText::new(format!("{v:#}")).monospace())
                .selectable(true)
                .wrap(),
        );
    });
}
fn pair(ui: &mut Ui, name: &str, data: &str, small_row: bool) {
    let r = inset(band(ui, if small_row { 27. } else { 36. }), 16.);
    let w = if small_row {
        (r.width() * 0.43).min(170.)
    } else {
        (r.width() * 0.4).min(184.)
    };
    label(ui, cell(r, 0., w - 6.), name, body(), SUB);
    let area = rest(r, w);
    let res = click(ui, area, ("copy", name), name);
    let a = if small_row {
        area
    } else {
        cell(area, 0., area.width() - 24.)
    };
    if !small_row {
        icon(
            ui,
            area.right_center() - vec2(8., 0.),
            Icon::Copy,
            if res.hovered() { INK } else { MUTED },
        );
    }
    label(ui, a, data, mono(), if res.hovered() { BLUE } else { INK });
    if res.has_focus() {
        outline(ui, area, BLUE);
    }
    if res
        .on_hover_text(format!("{data}\nClick to copy"))
        .clicked()
    {
        ui.ctx().copy_text(data.into());
    }
}
fn interfaces(s: &Value) -> String {
    value(&s["build"]["interfaces"])
        .replace("  ·  ", " · ")
        .to_uppercase()
}
pub(super) fn summary(ui: &mut Ui, d: &mut Device, r: Rect) {
    let head = row(r, 0., 40.);
    header(ui, head, "Device summary");
    if link(ui, tail(inset(head, 16.), 80.), "Inspect") {
        d.tab = Tab::Build;
    }
    let s = &d.status;
    let mut body = child(ui, "summary", below(r, 40.));
    egui::ScrollArea::vertical().show(&mut body, |ui| {
        ui.add_space(10.);
        for (name, data) in [
            ("Backend", backend(s).to_owned()),
            ("USB transport", transport(s)),
            ("Interfaces", interfaces(s)),
            ("Attachment", value(&s["attachment"])),
            ("Build", value(&s["build"]["source"])),
        ] {
            pair(ui, name, &data, true);
        }
    });
}
pub(super) fn show(ui: &mut Ui, s: &Value, r: Rect) {
    let b = &s["build"];
    let mid = r.width() * 0.5;
    let left = cell(r, 0., mid);
    let right = rest(r, mid);
    header(ui, row(left, 0., 40.), "Device");
    header(ui, row(right, 0., 40.), "Build");
    let mut device = child(ui, "device", below(left, 40.));
    egui::ScrollArea::vertical().show(&mut device, |ui| {
        ui.add_space(8.);
        pair(ui, "Session", &value(&s["session"]), false);
        pair(ui, "Backend", backend(s), false);
        pair(ui, "Board", &value(&b["board"]), false);
        pair(ui, "Presence", &value(&b["presence"]), false);
        pair(ui, "Transport", &transport(s), false);
        pair(ui, "USB interfaces", &interfaces(s), false);
        pair(ui, "Attachment", &value(&s["attachment"]), false);
        if let (Some(vid), Some(pid)) = (b["vid"].as_u64(), b["pid"].as_u64()) {
            pair(ui, "VID / PID", &format!("{vid:04x} / {pid:04x}"), false);
        }
        let (hid, otp) = if cfg!(target_os = "macos") {
            ("FIDO HID registry ID", "OTP HID registry ID")
        } else {
            ("FIDO HID", "OTP HID")
        };
        for (name, k) in [
            (hid, "hid"),
            (otp, "otp_hid"),
            ("PC/SC reader", "reader"),
            ("Export port", "export_port"),
            ("Recording", "record"),
            ("Control", "control"),
        ] {
            pair(ui, name, &value(&s[k]), false);
        }
    });
    let mut build = child(ui, "build", below(right, 40.));
    egui::ScrollArea::vertical().show(&mut build, |ui| {
        ui.add_space(8.);
        for (name, k) in [
            ("Emulator version", "version"),
            ("Emulator revision", "emulator_revision"),
            ("cfb-Key revision", "revision"),
            ("Source", "source"),
            ("Target", "target"),
            ("Control API", "control_api"),
            ("Build ID", "build_id"),
            ("Requested revision", "requested_revision"),
            ("Requested features", "features"),
            ("Active features", "enabled"),
            ("SHA-256", "sha256"),
        ] {
            pair(ui, name, &value(&b[k]), false);
        }
        ui.add_space(12.);
        egui::Frame::NONE
            .inner_margin(16)
            .show(ui, |ui| raw(ui, "Raw build metadata", b));
    });
    vertical(ui, left);
}
