// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;
use std::collections::VecDeque;

const HISTORY: usize = 512;
#[derive(Default)]
pub(super) struct Inspector {
    session: String,
    cursor: u64,
    lost: u64,
    rows: VecDeque<Value>,
    filter: String,
    selected: Option<usize>,
    saved: Option<Value>,
}

impl Inspector {
    pub fn from_report(path: &Path) -> Result<Self> {
        let mut data = report::load(path)?;
        let rows = serde_json::from_value(data["events"].take())?;
        Ok(Self {
            session: data["session"].as_str().unwrap_or_default().into(),
            rows,
            selected: Some(0),
            saved: Some(data),
            ..Default::default()
        })
    }
    pub fn saved(&self) -> bool {
        self.saved.is_some()
    }
    pub fn refresh(&mut self, address: &Path, status: &Value) -> Result<()> {
        let session = status["session"].as_str().context("missing session")?;
        let limit = status["seq"].as_u64().context("missing event cursor")?;
        if self.session != session {
            *self = Self {
                session: session.into(),
                ..Default::default()
            };
        }
        // The owner retains 128 events and returns at most 32 per call.
        for _ in 0..4 {
            if self.cursor >= limit {
                break;
            }
            let after = self.cursor.max(limit.saturating_sub(128));
            let page = ipc::request(
                address,
                json!({"action":"events","session":session,"after":after}),
            )?;
            self.append(page.as_array().context("invalid timeline")?)?;
        }
        Ok(())
    }
    fn append(&mut self, rows: &[Value]) -> Result<()> {
        for row in rows {
            ensure!(
                row["session"] == self.session,
                "session changed during refresh"
            );
            let seq = row["seq"].as_u64().context("missing event sequence")?;
            if seq <= self.cursor {
                continue;
            }
            let gap = seq - self.cursor - 1;
            let mut item = report::sample(
                row,
                self.rows.back().filter(|_| gap == 0),
                u128::from(row["ms"].as_u64().unwrap_or(0)),
            );
            if gap > 0 || self.cursor == 0 {
                item["before"] = Value::Null;
                if gap > 0 {
                    item["gap"] = json!(gap);
                }
            }
            if row.get("ms").is_none() {
                item["ms"] = Value::Null;
            }
            self.cursor = seq;
            self.rows.push_back(item);
            if self.rows.len() > HISTORY {
                self.rows.pop_front();
                self.lost += 1;
                self.selected = self.selected.and_then(|i| i.checked_sub(1));
            }
        }
        Ok(())
    }
    pub fn show(&mut self, ui: &mut egui::Ui) {
        if let Some(data) = &self.saved {
            ui.heading("Recorded session");
            ui.label(format!(
                "{} · {} · {} ms",
                data["backend"], data["transport"], data["duration_ms"]
            ));
            if data["complete"] != true || data["truncated"] == true {
                ui.colored_label(
                    egui::Color32::GOLD,
                    "Partial history. Times cover retained events only.",
                );
            }
            ui.collapsing("Device and timings", |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("metrics")
                    .max_height(155.)
                    .show(ui, |ui| {
                        ui.monospace(format!("{:#}\n{:#}", data["build"], data["stats"]));
                    });
            });
        }
        ui.monospace(&self.session);
        if self.lost > 0 {
            ui.label(format!("{} older events evicted", self.lost));
        }
        let gap: u64 = self.rows.iter().filter_map(|r| r["gap"].as_u64()).sum();
        if gap > 0 {
            ui.colored_label(egui::Color32::GOLD, format!("{gap} events missing"));
        }
        if ui
            .add(
                egui::TextEdit::singleline(&mut self.filter)
                    .hint_text("Event, request or iteration"),
            )
            .changed()
        {
            self.selected = None;
        }
        let needle = self.filter.to_ascii_lowercase();
        let indices: Vec<_> = self
            .rows
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                needle.is_empty() || r.to_string().to_ascii_lowercase().contains(&needle)
            })
            .map(|(i, _)| i)
            .collect();
        if indices.is_empty() {
            ui.label("No matching events");
            return;
        }
        let end = indices.len() - 1;
        let mut pos = self
            .selected
            .and_then(|n| indices.iter().position(|i| *i == n))
            .unwrap_or(end);
        ui.horizontal_wrapped(|ui| {
            if ui.button("Previous").clicked() {
                pos = pos.saturating_sub(1);
                self.selected = Some(indices[pos]);
            }
            if ui.button("Next").clicked() {
                pos = (pos + 1).min(end);
                self.selected = Some(indices[pos]);
            }
            if ui.button("Latest").clicked() {
                pos = end;
                self.selected = None;
            }
            ui.label(format!("{} / {}", pos + 1, end + 1));
        });
        if ui
            .add(egui::Slider::new(&mut pos, 0..=end).show_value(false))
            .changed()
        {
            self.selected = Some(indices[pos]);
        }
        let row = &self.rows[indices[pos]];
        ui.strong(format!(
            "{}  ·  {} ms",
            row["event"].as_str().unwrap_or_default(),
            row["ms"]
        ));
        egui::ScrollArea::vertical()
            .id_salt("event")
            .show(ui, |ui| {
                for field in [
                    "seq",
                    "iteration",
                    "step",
                    "kind",
                    "purpose",
                    "action",
                    "elapsed_ms",
                    "request",
                    "gap",
                ] {
                    if let Some(v) = row.get(field).filter(|v| !v.is_null()) {
                        ui.label(format!("{field}   {v}"));
                    }
                }
                for (name, field) in [("Before", "before"), ("After", "after")] {
                    ui.strong(name);
                    if row[field].is_null() {
                        ui.label("Unknown");
                    } else {
                        ui.monospace(format!("{:#}", row[field]));
                    }
                }
            });
    }
}
#[cfg(test)]
#[path = "inspector_tests.rs"]
mod tests;
