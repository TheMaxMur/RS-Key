// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

// Keep optional fields absent until the user actually changes a default.
fn remove(data: &mut Value, section: &str, key: &str) {
    if let Some(table) = data[section].as_object_mut() {
        table.remove(key);
        if table.is_empty()
            && let Some(doc) = data.as_object_mut()
        {
            doc.remove(section);
        }
    }
}

fn identity(ui: &mut egui::Ui, data: &mut Value) {
    let mut preset = if data["usb"]["vid"].is_number() {
        "Custom"
    } else {
        data["usb"]["vidpid"].as_str().unwrap_or("CfbKey")
    }
    .to_owned();
    let previous = preset.clone();
    ui.horizontal(|ui| {
        for id in ["CfbKey", "Yubikey5", "Custom"] {
            ui.selectable_value(&mut preset, id.into(), id);
        }
    });
    if preset != previous {
        for key in ["vidpid", "vid", "pid"] {
            remove(data, "usb", key);
        }
        if preset == "Custom" {
            let (vid, pid) = profile::Usb::default().ids();
            data["usb"]["vid"] = json!(vid);
            data["usb"]["pid"] = json!(pid);
        } else {
            data["usb"]["vidpid"] = json!(preset);
        }
    }
    if preset == "Custom" {
        ui.horizontal(|ui| {
            ui.spacing_mut().interact_size = vec2(80., 32.);
            for key in ["vid", "pid"] {
                let mut n = data["usb"][key].as_u64().unwrap_or_default();
                ui.label(key.to_uppercase());
                if ui
                    .add(
                        egui::DragValue::new(&mut n)
                            .hexadecimal(4, false, true)
                            .range(1..=65535),
                    )
                    .changed()
                {
                    data["usb"][key] = json!(n);
                }
            }
        });
    }

    for (section, key, label) in [
        ("identity", "chip_id", "Chip ID (16 hex digits)"),
        ("usb", "manufacturer", "Manufacturer"),
        ("usb", "product", "Product"),
        ("usb", "serial", "Serial (native only)"),
    ] {
        let mut field = data[section][key].as_str().unwrap_or_default().to_owned();
        ui.horizontal(|ui| {
            editor::column(ui, 154., egui::Label::new(label));
            if ui
                .add(editor::input(&mut field, ui.available_width()))
                .changed()
            {
                if field.is_empty() {
                    remove(data, section, key);
                } else {
                    data[section][key] = json!(field);
                }
            }
        });
    }
}

pub(super) fn show(ui: &mut egui::Ui, data: &mut Value) {
    let mut board = data["build"]["board"]
        .as_str()
        .unwrap_or("default")
        .to_owned();
    let previous = board.clone();
    ui.horizontal_wrapped(|ui| {
        ui.label("Board");
        for (name, value) in [
            ("Button", "default"),
            ("Touchscreen", profile::DISPLAY),
            ("Touchscreen v2 (picoem)", profile::DISPLAY_V2),
        ] {
            ui.selectable_value(&mut board, value.into(), name);
        }
    });
    if board != previous {
        data["build"]["board"] = json!(board);
    }
    egui::CollapsingHeader::new("USB identity and interfaces")
        .default_open(true)
        .show(ui, |ui| {
            identity(ui, data);
            let mut selected = vec![];
            let mut changed = false;
            ui.horizontal(|ui| {
                for (key, label) in [("fido", "FIDO"), ("ccid", "CCID"), ("otp", "OTP keyboard")] {
                    let mut on = data["usb"]["interfaces"]
                        .as_array()
                        .is_none_or(|a| a.iter().any(|v| v == key));
                    changed |= ui.checkbox(&mut on, label).changed();
                    if on {
                        selected.push(key);
                    }
                }
            });
            if changed {
                data["usb"]["interfaces"] = json!(selected);
            }
            ui.label("Keep FIDO or CCID enabled. Card profiles require CCID.");
        });
    let mut timeout = data["presence"]["timeout"].as_u64().unwrap_or(30);
    let mut custom = data["presence"]["timeout"].is_number();
    ui.horizontal(|ui| {
        if ui
            .checkbox(&mut custom, "Device presence timeout")
            .changed()
            && !custom
        {
            remove(data, "presence", "timeout");
        }
        if custom {
            ui.add(
                egui::DragValue::new(&mut timeout)
                    .range(10..=255)
                    .suffix(" s"),
            );
            data["presence"]["timeout"] = json!(timeout);
        }
    });
}
