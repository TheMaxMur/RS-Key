// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use std::collections::BTreeSet;

#[derive(Debug, PartialEq)]
struct Change {
    path: String,
    old: String,
    new: String,
}

fn repr(v: Option<&Value>) -> String {
    v.map_or_else(|| "missing".into(), Value::to_string)
}
fn compare(key: &str, a: Option<&Value>, b: Option<&Value>, out: &mut Vec<Change>) {
    if a == b {
        return;
    }
    match (a, b) {
        (Some(Value::Object(x)), Some(Value::Object(y))) => {
            for field in x.keys().chain(y.keys()).collect::<BTreeSet<_>>() {
                let name = if key.is_empty() {
                    field.clone()
                } else {
                    format!("{key}.{field}")
                };
                compare(&name, x.get(field), y.get(field), out);
            }
        }
        (Some(Value::Array(x)), Some(Value::Array(y))) => {
            for i in 0..x.len().max(y.len()) {
                compare(&format!("{key}[{i}]"), x.get(i), y.get(i), out);
            }
        }
        _ => out.push(Change {
            path: key.into(),
            old: repr(a),
            new: repr(b),
        }),
    }
}
pub(super) fn changes(ui: &mut Ui, v: &Value) {
    if v["before"].is_null() {
        ui.colored_label(MUTED, "No previous state recorded.");
        return;
    }
    let mut changes = vec![];
    compare("", v.get("before"), v.get("after"), &mut changes);
    if changes.is_empty() {
        ui.colored_label(MUTED, "No state changes.");
    }
    for change in changes {
        ui.horizontal_wrapped(|ui| {
            ui.label(egui::RichText::new(change.path).monospace());
            ui.colored_label(
                BAD,
                egui::RichText::new(format!("− {}", short(&change.old))).monospace(),
            )
            .on_hover_text(&change.old);
            ui.colored_label(MUTED, "→");
            ui.colored_label(
                GOOD,
                egui::RichText::new(format!("+ {}", short(&change.new))).monospace(),
            )
            .on_hover_text(&change.new);
        });
    }
}
fn short(s: &str) -> String {
    if s.chars().count() <= 22 {
        return s.into();
    }
    let end = s.char_indices().rev().nth(7).map_or(0, |(i, _)| i);
    format!("{}…{}", s.chars().take(10).collect::<String>(), &s[end..])
}

// Pair each pretty-printed line with its structural counterpart. Insertions
// must not color the unchanged siblings below them.
fn mark(v: &Value, other: Option<&Value>, lines: &mut Vec<bool>) {
    match v {
        Value::Object(obj) if !obj.is_empty() => {
            lines.push(!other.is_some_and(Value::is_object));
            for (key, value) in obj {
                mark(value, other.and_then(|o| o.get(key)), lines);
            }
            lines.push(false);
        }
        Value::Array(arr) if !arr.is_empty() => {
            lines.push(!other.is_some_and(Value::is_array));
            for (index, value) in arr.iter().enumerate() {
                mark(value, other.and_then(|o| o.get(index)), lines);
            }
            lines.push(false);
        }
        _ => lines.push(Some(v) != other),
    }
}
fn side(ui: &mut Ui, name: &str, v: &Value, other: &Value, before: bool) {
    ui.colored_label(SUB, name);
    ui.add_space(8.);
    let mut lines = vec![];
    mark(v, Some(other), &mut lines);
    let (marker, bg, fg) = if before {
        ("−", RED_LINE, BAD)
    } else {
        ("+", GREEN_LINE, GOOD)
    };
    for (s, changed) in format!("{v:#}").lines().zip(lines) {
        let r = band(ui, 21.);
        if changed {
            fill(ui, r, bg);
            fill(ui, cell(r, 0., 2.), fg);
        }
        let full = format!("{} {s}", if changed { marker } else { " " });
        label(
            ui,
            rest(r, 5.),
            &full,
            mono(),
            if changed { fg } else { INK },
        );
        ui.interact(r, ui.next_auto_id(), egui::Sense::hover())
            .on_hover_text(s);
    }
}
pub(super) fn split(ui: &mut Ui, event: &Value) {
    let a = &event["before"];
    let b = &event["after"];
    if ui.available_width() >= 526. {
        ui.columns(2, |cols| {
            side(&mut cols[0], "Before", a, b, true);
            side(&mut cols[1], "After", b, a, false);
            vertical(&cols[0], cols[0].min_rect());
        });
    } else {
        side(ui, "Before", a, b, true);
        ui.add_space(12.);
        side(ui, "After", b, a, false);
    }
    ui.add_space(12.);
    metadata::raw(ui, "Raw event", event);
}

#[cfg(test)]
#[path = "diff_tests.rs"]
mod tests;
