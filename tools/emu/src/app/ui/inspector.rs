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
    source: PathBuf,
    category: Option<&'static str>,
    follow: bool,
    indices: Vec<usize>,
    dirty: bool,
    reveal: bool,
}

impl Inspector {
    pub fn from_report(path: &Path) -> Result<Self> {
        let mut data = report::load(path)?;
        let rows = serde_json::from_value(data["events"].take())?;
        Ok(Self {
            session: data["session"].as_str().unwrap_or_default().into(),
            rows,
            selected: Some(0),
            dirty: true,
            source: path.into(),
            saved: Some(data),
            ..Default::default()
        })
    }
    pub fn saved(&self) -> bool {
        self.saved.is_some()
    }
    pub fn live(status: &Value) -> Self {
        Self {
            session: status["session"].as_str().unwrap_or_default().into(),
            follow: true,
            dirty: true,
            ..Default::default()
        }
    }
    pub fn reveal(&mut self) {
        self.reveal = true;
    }
    pub fn cursor(&self) -> u64 {
        self.cursor
    }
    pub fn len(&self) -> usize {
        self.rows.len()
    }
    pub fn last_cycle(&self) -> Option<&Value> {
        self.rows
            .iter()
            .rev()
            .find(|r| r["event"].as_str().is_some_and(|s| s.starts_with("cycle-")))
    }
    pub fn append(&mut self, rows: &[Value]) -> Result<()> {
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
            if row["event"] == "usb-request" {
                for &k in requests::LIVE_FIELDS.iter().chain(["masked"].iter()) {
                    if let Some(value) = row.get(k) {
                        item[k] = value.clone();
                    }
                }
            }
            if gap > 0 || self.cursor == 0 {
                item["before"] = Value::Null;
                if gap > 0 {
                    item["gap"] = json!(gap);
                }
            }
            if row.get("ms").is_none() {
                item["ms"] = Value::Null;
            }
            self.dirty = true;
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

    fn filter(&mut self) {
        if !self.dirty {
            return;
        }
        self.dirty = false;
        let needle = self.filter.trim().to_ascii_lowercase();
        self.indices = self
            .rows
            .iter()
            .enumerate()
            .filter_map(|(i, row)| {
                let kind = category(row);
                let found = needle.is_empty()
                    || [
                        "event",
                        "request",
                        "iteration",
                        "kind",
                        "purpose",
                        "rp_id",
                        "algorithms",
                        "extensions",
                        "operation",
                        "applet",
                        "aid",
                        "object",
                        "slot",
                        "header",
                        "protocol",
                    ]
                    .iter()
                    .filter_map(|key| row.get(key))
                    .any(|v| v.to_string().to_ascii_lowercase().contains(&needle));
                (found && self.category.is_none_or(|k| k == kind)).then_some(i)
            })
            .collect();
        if self.follow {
            self.selected = self.indices.last().copied();
            self.reveal = true;
        } else if self
            .selected
            .is_none_or(|i| self.indices.binary_search(&i).is_err())
        {
            self.selected = self.indices.first().copied();
            self.reveal = true;
        }
    }
    fn select(&mut self, index: usize) {
        self.selected = Some(index);
        self.follow = false;
    }
    fn latest(&mut self) {
        self.follow = !self.saved();
        self.selected = self.indices.last().copied();
        self.reveal = true;
    }
    fn controls(&mut self, ui: &mut Ui, r: Rect) {
        line(ui, r);
        let r = inset(row(r, 12., 32.), 16.);
        let w = (r.width() - 490.).clamp(150., 320.);
        if input(
            ui,
            cell(r, 0., w),
            &mut self.filter,
            "Search events or requests",
        )
        .changed()
        {
            self.dirty = true;
        }
        ui.place(cell(r, w + 8., 132.), |ui: &mut Ui| {
            egui::ComboBox::from_id_salt("type")
                .width(130.)
                .selected_text(self.category.unwrap_or("All events"))
                .show_ui(ui, |ui| {
                    self.dirty |= ui
                        .selectable_value(&mut self.category, None, "All events")
                        .changed();
                    for kind in self
                        .rows
                        .iter()
                        .map(category)
                        .collect::<std::collections::BTreeSet<_>>()
                    {
                        self.dirty |= ui
                            .selectable_value(&mut self.category, Some(kind), kind)
                            .changed();
                    }
                })
                .response
        });
        if (!self.filter.is_empty() || self.category.is_some())
            && button(ui, cell(r, w + 148., 55.), "Clear", Icon::None).clicked()
        {
            self.filter.clear();
            self.category = None;
            self.dirty = true;
        }
        self.filter();
        label(
            ui,
            cell(r, w + 211., 92.),
            format!("{} / {}", self.indices.len(), self.rows.len()),
            small(),
            SUB,
        );
        if !self.saved()
            && ui
                .place(
                    cell(r, r.width() - 166., 100.),
                    egui::Checkbox::new(&mut self.follow, "Follow live"),
                )
                .changed()
            && self.follow
        {
            self.latest();
        }
        if button(ui, tail(r, 58.), "Latest", Icon::None).clicked() {
            self.latest();
        }
    }
    fn navigate(&mut self, ui: &mut Ui, r: Rect) {
        let Some(pos) = self
            .selected
            .and_then(|i| self.indices.binary_search(&i).ok())
        else {
            return;
        };
        let end = self.indices.len() - 1;
        let mut next = pos;
        let r = inset(row(r, 8., 28.), 12.);
        if end > 0 {
            ui.place(
                cell(r, 0., (r.width() - 237.).max(20.)),
                egui::Slider::new(&mut next, 0..=end).show_value(false),
            );
        }
        for (x, label, forward) in [(228., "‹ !", false), (186., "! ›", true)] {
            if button(ui, cell(r, r.width() - x, 36.), label, Icon::None)
                .on_hover_text(if forward {
                    "Next error"
                } else {
                    "Previous error"
                })
                .clicked()
            {
                let errors = self
                    .indices
                    .iter()
                    .enumerate()
                    .filter(|(_, idx)| {
                        let e = self.rows[**idx]["event"].as_str().unwrap_or_default();
                        e.ends_with("failed")
                            || matches!(e, "timeout" | "denied" | "cancelled" | "usb-lost")
                    })
                    .map(|(i, _)| i);
                next = if forward {
                    errors.into_iter().find(|i| *i > pos)
                } else {
                    errors.rev().find(|i| *i < pos)
                }
                .unwrap_or(pos);
            }
        }
        for (x, w, name, to) in [
            (138., 76., "Previous", pos.saturating_sub(1)),
            (54., 54., "Next", (pos + 1).min(end)),
        ] {
            let b = cell(r, r.width() - x, w);
            let mut action = child(ui, name, b);
            if to == pos {
                action.disable();
            }
            if button(&mut action, b, name, Icon::None).clicked() {
                next = to;
            }
        }
        if next != pos {
            self.select(self.indices[next]);
            self.reveal = true;
        }
    }
    fn table(&mut self, ui: &mut Ui, r: Rect, compact: bool) {
        let cols = row(r, 0., 32.);
        fill(ui, cols, SIDE);
        line(ui, cols);
        event_row(ui, inset(cols, 16.), None);
        if self.indices.is_empty() {
            label(
                ui,
                inset(row(r, 40., 36.), 16.),
                if self.rows.is_empty() {
                    "No events yet"
                } else {
                    "No matching events"
                },
                body(),
                SUB,
            );
            return;
        }
        let mut items = child(ui, "rows", below(r, 32.));
        let height = if compact { 32. } else { 36. };
        let mut scroll = egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .id_salt(("timeline", compact));
        if self.reveal
            && let Some(i) = self
                .selected
                .and_then(|i| self.indices.binary_search(&i).ok())
        {
            scroll = scroll.vertical_scroll_offset(
                ((i + 1) as f32 * height - items.available_height()).max(0.),
            );
            self.reveal = false;
        }
        scroll.show_rows(&mut items, height, self.indices.len(), |ui, range| {
            for n in range {
                let i = self.indices[n];
                let r = band(ui, height);
                let item = &self.rows[i];
                let name = item["event"].as_str().unwrap_or("Unknown");
                let res = click(ui, r, ("event", item["seq"].as_u64(), i), name);
                selected(ui, r, &res, self.selected == Some(i));
                line(ui, r);
                event_row(ui, inset(r, 16.), Some(item));
                let tip = format!("{name}    {} ms\n{}", item["ms"], context(item));
                if res.on_hover_text(tip).clicked() {
                    self.select(i);
                }
            }
        });
    }
    fn stream(&mut self, ui: &mut Ui, r: Rect, compact: bool) -> bool {
        self.filter();
        let h = row(r, 0., 40.);
        let name = if compact {
            "Session events"
        } else {
            "Event stream"
        };
        header(ui, h, &format!("{name}    {}", self.rows.len()));
        let open = compact && link(ui, tail(inset(h, 16.), 124.), "Inspect events");
        let mut body = below(r, 40.);
        let gap: u64 = self.rows.iter().filter_map(|r| r["gap"].as_u64()).sum();
        if self.lost > 0 || gap > 0 || compact && self.filtering() {
            let status = if self.lost > 0 || gap > 0 {
                format!("{} older events evicted  ·  {gap} missing", self.lost)
            } else {
                format!("Filtered    {} / {}", self.indices.len(), self.rows.len())
            };
            warning(ui, row(body, 0., 26.), &status);
            body = below(body, 26.);
        }
        self.table(ui, body, compact);
        open
    }
    fn filtering(&self) -> bool {
        !self.filter.is_empty() || self.category.is_some()
    }
    pub fn compact(&mut self, ui: &mut Ui, r: Rect) -> bool {
        let h = if r.height() > 452. { 180. } else { 136. };
        let mut open = self.stream(ui, row(r, 0., r.height() - h), true);
        let lower = footer(r, h);
        let head = row(lower, 0., 40.);
        let Some(item) = self.selected.and_then(|i| self.rows.get(i)) else {
            return open;
        };
        header(
            ui,
            head,
            &format!("Selected event    #{}", number(&item["seq"])),
        );
        open |= link(ui, tail(inset(head, 16.), 134.), "Open inspector");
        details(ui, below(lower, 40.), item, false);
        open
    }
    pub fn show(&mut self, ui: &mut Ui) {
        let mut r = ui.max_rect();
        if let Some(data) = &self.saved {
            let h = row(r, 0., 76.);
            let a = inset(h, 16.);
            label(
                ui,
                row(a, 6., 34.),
                "Recorded session    ·    Read only",
                title(),
                INK,
            );
            let sub = format!(
                "{}   ·   {}   ·   {} ms   ·   {}   ·   {}",
                backend(data),
                number(&data["transport"]),
                number(&data["duration_ms"]),
                self.session,
                self.source.display()
            );
            label(ui, row(a, 39., 28.), &sub, small(), SUB);
            ui.interact(h, ui.id().with("path"), egui::Sense::hover())
                .on_hover_text(sub);
            line(ui, h);
            r = below(r, 76.);
            if data["complete"] != true || data["truncated"] == true {
                warning(
                    ui,
                    row(r, 0., 28.),
                    "Partial history. Times cover retained events only.",
                );
                r = below(r, 28.);
            }
            let mut metrics = child(ui, "timing", inset(row(r, 0., 145.), 16.));
            let out = metrics.collapsing("Device and timings", |ui| {
                egui::ScrollArea::vertical()
                    .max_height(102.)
                    .id_salt("metrics")
                    .show(ui, |ui| {
                        ui.monospace(format!("{:#}\n{:#}", data["build"], data["stats"]));
                    });
            });
            r = below(r, if out.fully_open() { 145. } else { 30. });
        }
        self.controls(ui, row(r, 0., 56.));
        let body = below(r, 56.);
        let width = (body.width() * 0.43).max(325.);
        let left = cell(body, 0., width);
        let right = rest(body, width);
        self.stream(ui, row(left, 0., left.height() - 44.), false);
        self.navigate(ui, footer(left, 44.));
        vertical(ui, left);
        let h = row(right, 0., 58.);
        fill(ui, h, HEAD);
        line(ui, h);
        let a = inset(h, 16.);
        label(ui, row(a, 5., 24.), "Event inspector", style::body(), INK);
        if let Some(v) = self.selected.and_then(|i| self.rows.get(i)) {
            label(
                ui,
                row(a, 27., 24.),
                match v["seq"].as_u64() {
                    Some(n) => format!("Sequence #{n}  ·  {} ms", number(&v["ms"])),
                    None => format!("{} ms", number(&v["ms"])),
                },
                mono(),
                SUB,
            );
            if button(ui, tail(row(a, 15., 28.), 110.), "Copy JSON", Icon::Copy).clicked() {
                ui.ctx().copy_text(format!("{v:#}"));
            }
            details(ui, below(right, 58.), v, true);
        }
    }
}
fn number(v: &Value) -> String {
    metadata::value(v)
}
fn context(v: &Value) -> String {
    [
        "applet",
        "operation",
        "rp_id",
        "kind",
        "purpose",
        "request",
        "iteration",
    ]
    .iter()
    .filter_map(|k| {
        v.get(k)
            .filter(|v| !v.is_null())
            .map(|v| format!("{k} {}", number(v)))
    })
    .collect::<Vec<_>>()
    .join("   ")
}
fn request_field(ui: &mut Ui, name: &str, value: &str) {
    ui.horizontal_top(|ui| {
        let (area, _) = ui.allocate_exact_size(vec2(144., 20.), egui::Sense::hover());
        label(ui, area, name, small(), SUB);
        ui.add(egui::Label::new(egui::RichText::new(value.trim()).font(mono()).color(INK)).wrap());
    });
}
fn details(ui: &mut Ui, r: Rect, v: &Value, full: bool) {
    let mut inner = child(ui, ("detail", full, v["seq"].as_u64()), inset(r, 16.));
    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(&mut inner, |ui| {
            ui.add_space(10.);
            let title = request_title(v).unwrap_or_else(|| number(&v["event"]));
            let font = egui::FontId::monospace(if full { 16. } else { 14. });
            ui.add(egui::Label::new(egui::RichText::new(title).font(font).color(INK)).wrap());
            let category = category(v);
            let meta = band(ui, 26.);
            let sub = if v["event"] == "usb-request" {
                let mut parts = vec![category.to_owned()];
                if !full {
                    parts.insert(0, format!("{} ms", number(&v["ms"])));
                }
                if let Some(ep) = v["endpoint"].as_u64() {
                    parts.push(format!("USB OUT {ep}"));
                }
                if let Some(bytes) = v["length"].as_u64() {
                    parts.push(format!("{bytes} bytes"));
                }
                parts.join("   ·   ")
            } else if full {
                format!("{category}   ·   {}", context(v))
                    .trim_end_matches([' ', '·'])
                    .to_owned()
            } else {
                format!("{} ms   ·   {category}", number(&v["ms"]))
            };
            label(ui, meta, &sub, small(), tint(category));
            ui.interact(meta, ui.next_auto_id(), egui::Sense::hover())
                .on_hover_text(sub);
            ui.add_space(6.);
            ui.separator();
            ui.add_space(8.);
            if v["event"] == "usb-request" {
                let operation = v["operation"].as_str().unwrap_or("USB request");
                if let Some(reason) = match operation {
                    "MakeCredential" => Some("Register a new credential for this relying party."),
                    "GetAssertion" => Some("Sign a challenge with an existing credential."),
                    "GetInfo" => Some("Read the key’s capabilities and supported options."),
                    "ClientPIN" => {
                        Some("Negotiate or use PIN verification. The payload is private.")
                    }
                    "GetNextAssertion" => Some("Continue listing matching credentials."),
                    "SELECT" => Some("Select a smart card application or file."),
                    "VERIFY" => Some("Verify a reference value such as a card PIN."),
                    "GET DATA" => Some("Read the requested data object from the card."),
                    "GENERAL AUTHENTICATE" => {
                        Some("Perform a cryptographic operation with the selected PIV key.")
                    }
                    "CALCULATE" => Some("Request a code for one OATH credential."),
                    "CALCULATE ALL" => Some("Request codes for all available OATH credentials."),
                    "Reset" => Some("Request a factory reset of the authenticator."),
                    _ => None,
                } {
                    ui.label(reason);
                    ui.add_space(8.);
                }
                if let Some(algs) = v["algorithms"].as_array() {
                    let names = algs
                        .iter()
                        .map(|n| match n.as_i64() {
                            Some(-7) => "ES256 (−7)".into(),
                            Some(-8) => "EdDSA (−8)".into(),
                            Some(-257) => "RS256 (−257)".into(),
                            Some(-35) => "ES384 (−35)".into(),
                            Some(-36) => "ES512 (−36)".into(),
                            _ => format!("COSE {n}"),
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    request_field(ui, "Requested algorithms", &names);
                }
                for (field, name) in [
                    ("rp_id", "Relying party"),
                    ("header", "CLA INS P1 P2"),
                    ("malformed", "Invalid APDU length"),
                    ("aid", "Requested AID"),
                    ("nc", "Command data bytes"),
                    ("ne", "Response limit (bytes)"),
                    (
                        "slot",
                        if v["applet"] == "OTP" {
                            "OTP command"
                        } else {
                            "Key reference"
                        },
                    ),
                    ("algorithm", "Algorithm ID"),
                    ("object", "Data object"),
                    ("format", "Code format"),
                    ("channel", "Channel"),
                    ("rk", "Discoverable credential"),
                    ("up", "User presence"),
                    ("uv", "User verification"),
                    ("extensions", "Extensions"),
                    (
                        "credential_count",
                        if operation == "MakeCredential" {
                            "Excluded credentials"
                        } else {
                            "Allowed credentials"
                        },
                    ),
                ] {
                    if field == "ne" && v[field] == 0 {
                        request_field(ui, name, "Unspecified");
                    } else if !v[field].is_null() {
                        request_field(ui, name, &number(&v[field]));
                    }
                }
                ui.add_space(6.);
                if let Some(raw) = v["raw"].as_str() {
                    ui.collapsing("Raw · hex", |ui| {
                        ui.label(if v["protocol"] == "CCID" {
                            "CCID message"
                        } else if v["protocol"] == "OTP HID" {
                            "OTP HID command byte"
                        } else {
                            "CTAPHID command and assembled payload"
                        });
                        if v["masked"] == true {
                            ui.label("Sensitive or unsupported payload omitted.");
                        }
                        for line in raw.as_bytes().chunks(36) {
                            ui.monospace(String::from_utf8_lossy(line));
                        }
                        if ui.button("Copy hex").clicked() {
                            ui.ctx().copy_text(raw.into());
                        }
                    });
                } else {
                    ui.label("Raw bytes available in live sessions only.");
                }
                ui.separator();
            }
            diff::changes(ui, v);
            if full {
                ui.add_space(14.);
                ui.separator();
                ui.add_space(12.);
                diff::split(ui, v);
            }
        });
}
fn request_title(v: &Value) -> Option<String> {
    let op = v["operation"].as_str()?;
    Some(match v["applet"].as_str() {
        Some(name) => format!("{name} · {op}"),
        None => op.to_owned(),
    })
}
fn category(v: &Value) -> &'static str {
    match v["event"].as_str().unwrap_or_default() {
        "usb-request" if v["protocol"] == "OTP HID" => "OTP HID",
        "usb-request" if v["protocol"] == "CCID" => "CCID",
        "usb-request" => "CTAPHID",
        s if s.starts_with("cycle-") => "Test",
        s if s.starts_with("prompt") => "Presence",
        "connected" | "disconnected" | "usb-attached" | "usb-detached" | "exported"
        | "attached" | "detached" => "USB",
        "waiting" | "confirmed" | "cancelled" | "denied" | "timeout" | "button" | "input" => {
            "Presence"
        }
        "recording" | "recorded" | "recording-stopped" => "Recording",
        _ => "Session",
    }
}
fn tint(kind: &str) -> egui::Color32 {
    if kind == "Presence" { AMBER } else { MUTED }
}
fn event_row(ui: &Ui, r: Rect, v: Option<&Value>) {
    let wide = r.width() >= 380.;
    let time_x = if wide { 60. } else { 40. };
    let event_x = time_x + if wide { 88. } else { 72. };
    let seq = cell(r, 0., time_x - 3.);
    let time = cell(r, time_x, event_x - time_x - 8.);
    let event = cell(
        r,
        event_x,
        r.width() - event_x - if wide { 83. } else { 0. },
    );
    if let Some(v) = v {
        label(
            ui,
            seq,
            v["seq"]
                .as_u64()
                .map_or_else(|| "—".into(), |n| n.to_string()),
            mono(),
            MUTED,
        );
        right(ui, time, &number(&v["ms"]), SUB);
        label(
            ui,
            event,
            request_title(v).unwrap_or_else(|| number(&v["event"])),
            mono(),
            INK,
        );
        if wide {
            let name = category(v);
            right(ui, r, name, tint(name));
        }
    } else {
        label(ui, seq, "No.", small(), SUB);
        right(ui, time, "Time (ms)", SUB);
        label(ui, event, "Event", small(), SUB);
        if wide {
            right(ui, r, "Type", SUB);
        }
    }
}

pub(super) fn events(
    address: &Path,
    session: &str,
    mut cursor: u64,
    limit: u64,
) -> Result<Vec<Value>> {
    let mut rows = Vec::new();
    // The owner retains 128 events and returns at most 32 per call.
    for _ in 0..4 {
        if cursor >= limit {
            break;
        }
        let after = cursor.max(limit.saturating_sub(128));
        let page = ipc::request(
            address,
            json!({"action":"events","session":session,"after":after,"local_details":true}),
        )?;
        let items = page.as_array().context("invalid timeline")?;
        let Some(last) = items.last() else { break };
        cursor = last["seq"].as_u64().context("missing event sequence")?;
        rows.extend_from_slice(items);
    }
    Ok(rows)
}

#[cfg(test)]
#[path = "inspector_tests.rs"]
mod tests;
