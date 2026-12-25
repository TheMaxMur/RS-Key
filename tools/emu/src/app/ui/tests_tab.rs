// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

pub(super) struct Settings {
    pub path: String,
    cycles: u32,
    interval: u32,
    timeout: u32,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            path: String::new(),
            cycles: 1,
            interval: 0,
            timeout: 3600,
        }
    }
}
fn recording(d: &Device) -> bool {
    d.status["record"].is_string()
}
fn progress(d: &Device) -> String {
    let series = &d.status["series"];
    if series.is_object() {
        format!("{} / {}", series["completed"], series["count"])
    } else {
        "Not running".into()
    }
}
pub(super) fn compact(ui: &mut Ui, d: &mut Device, r: Rect) {
    if !d.active() {
        header(ui, row(r, 0., 40.), "Tests & recordings");
        label(
            ui,
            inset(row(r, 50., 32.), 16.),
            "Requires a running key.",
            body(),
            SUB,
        );
        return;
    }
    header(ui, row(r, 0., 40.), "Tests & recordings");
    let r = inset(below(r, 40.), 16.);
    let stacked = r.width() < 624.;
    let summary = if stacked {
        row(r, 3., 26.)
    } else {
        row(r, 10., 54.)
    };
    let x = if stacked { r.width() / 2. } else { 0. };
    for (i, (name, status)) in [
        (
            "Recording",
            if recording(d) {
                "Active".to_string()
            } else {
                "Not active".to_string()
            },
        ),
        ("Reconnect test", progress(d)),
    ]
    .into_iter()
    .enumerate()
    {
        let a = cell(
            row(summary, if stacked { 0. } else { i as f32 * 27. }, 27.),
            x * i as f32,
            270.,
        );
        label(ui, a, name, small(), SUB);
        label(
            ui,
            rest(a, if stacked { 107. } else { 144. }),
            status,
            body(),
            INK,
        );
    }
    let buttons = tail(row(r, if stacked { 33. } else { 22. }, 32.), 330.);
    if button(
        ui,
        cell(buttons, 0., 176.),
        if recording(d) {
            "View recording"
        } else {
            "Configure recording"
        },
        Icon::Record,
    )
    .clicked()
        || button(ui, tail(buttons, 146.), "Reconnect test", Icon::Refresh).clicked()
    {
        d.tab = Tab::Tests;
    }
}
fn recording_pane(ui: &mut Ui, d: &mut Device, r: Rect) {
    let h = row(r, 0., 40.);
    header(ui, h, "Session recording");
    let active = recording(d);
    right(
        ui,
        inset(h, 16.),
        if active { "Recording" } else { "Idle" },
        if active { GOOD } else { MUTED },
    );
    let area = inset(r, 16.);
    label(ui, row(area, 52., 26.), "Report directory", body(), SUB);
    let controls = row(area, 80., 32.);
    let mut slot = child(ui, "record", below(area, 78.));
    if active {
        let dir = metadata::value(&d.status["record"]);
        label(ui, controls, &dir, mono(), INK);
        if click(&mut slot, controls, "path", "Copy directory")
            .on_hover_text(&dir)
            .clicked()
        {
            ui.ctx().copy_text(dir);
        }
        if !d.can("stop-recording") {
            slot.disable();
        }
        if button(
            &mut slot,
            cell(row(area, 124., 32.), 0., 156.),
            "Finish recording",
            Icon::Record,
        )
        .clicked()
        {
            d.send(
                ui.ctx(),
                "Finishing recording…",
                json!({"action":"stop-recording"}),
            );
        }
    } else {
        if d.browse.is_some() || !d.can("record") {
            slot.disable();
        }
        input(
            &mut slot,
            cell(controls, 0., controls.width() - 114.),
            &mut d.tests.path,
            "Choose output directory",
        );
        if button(&mut slot, tail(controls, 106.), "Browse…", Icon::Folder).clicked() {
            d.browse = Some(dialogs::browse(ui.ctx(), dialogs::Kind::Folder));
        }
        if d.tests.path.is_empty() {
            slot.disable();
        }
        if control(
            &mut slot,
            cell(row(area, 124., 32.), 0., 150.),
            "Start recording",
            Icon::Record,
            PRIMARY,
        )
        .clicked()
        {
            match std::path::absolute(&d.tests.path) {
                Ok(dir) => d.send(
                    ui.ctx(),
                    "Starting recording…",
                    json!({"action":"record","directory":dir}),
                ),
                Err(e) => d.message = e.to_string(),
            }
        }
    }
}
fn number(ui: &mut Ui, r: Rect, name: &str, v: &mut u32, range: std::ops::RangeInclusive<u32>) {
    label(ui, row(r, 0., 26.), name, body(), SUB);
    let r = row(r, 28., 32.);
    fill(ui, r, FIELD);
    outline(ui, r, BORDER);
    ui.place(r, egui::DragValue::new(v).range(range));
}
fn reconnect_pane(ui: &mut Ui, d: &mut Device, r: Rect) {
    let h = row(r, 0., 40.);
    header(ui, h, "Reconnect test");
    let area = inset(r, 16.);
    let running = d.status["series"].is_object();
    right(
        ui,
        inset(h, 16.),
        if running { "Running" } else { "Idle" },
        MUTED,
    );
    if !session::enabled(&d.status, "cycle") {
        label(
            ui,
            row(area, 55., 30.),
            "Requires a local USB client.",
            body(),
            SUB,
        );
        return;
    }
    let mut fields = child(ui, "cycles", below(area, 48.));
    let ready = d.can("cycle") && d.status["ready"] == true;
    if !ready {
        fields.disable();
    }
    let a = row(area, 52., 60.);
    let half = (area.width() - 16.) / 2.;
    number(
        &mut fields,
        cell(a, 0., half),
        "Cycles",
        &mut d.tests.cycles,
        1..=1000,
    );
    number(
        &mut fields,
        tail(a, half),
        "Interval (ms)",
        &mut d.tests.interval,
        0..=60000,
    );
    number(
        &mut fields,
        row(area, 120., 60.),
        "Time limit (seconds)",
        &mut d.tests.timeout,
        1..=86400,
    );
    let action = row(area, 192., 32.);
    if running {
        label(ui, action, progress(d), body(), INK);
        if d.cancel.is_none()
            && session::enabled(&d.status, "cancel-cycle")
            && button(ui, tail(action, 154.), "Cancel reconnects", Icon::None).clicked()
        {
            let endpoint = d.path.clone();
            let q = json!({"action":"cancel-cycle","session":d.status["session"]});
            d.cancel = Some(Job::spawn(ui.ctx(), move || ipc::request(&endpoint, q)));
        }
    } else if control(
        &mut fields,
        cell(action, 0., 178.),
        "Run reconnect test",
        Icon::Run,
        PRIMARY,
    )
    .clicked()
    {
        d.send(ui.ctx(),"Running reconnect test…",json!({"action":"cycle","count":d.tests.cycles,"interval":d.tests.interval,"timeout":d.tests.timeout}));
    }
    if !running && !ready {
        label(
            ui,
            row(area, 232., 28.),
            "Connect the key and wait until it is ready.",
            small(),
            SUB,
        );
    } else if let Some(event) = d.inspector.last_cycle() {
        let mut info = metadata::value(&event["event"]);
        for k in ["completed", "iteration", "elapsed_ms"] {
            if let Some(v) = event.get(k) {
                info.push_str(&format!("    {k} {v}"));
            }
        }
        let status = row(area, 232., 28.);
        label(ui, status, &info, small(), SUB);
        ui.interact(status, ui.id().with("last"), egui::Sense::hover())
            .on_hover_text(info);
    }
}
pub(super) fn show(ui: &mut Ui, d: &mut Device, r: Rect) {
    if !d.active() {
        header(ui, row(r, 0., 40.), "Tests & recordings");
        label(
            ui,
            inset(row(r, 50., 32.), 16.),
            "Requires a running key.",
            body(),
            SUB,
        );
        return;
    }
    let half = r.width() / 2.;
    let a = cell(r, 0., half);
    recording_pane(ui, d, a);
    reconnect_pane(ui, d, rest(r, half));
    vertical(ui, a);
    line(
        ui,
        row(
            r,
            0.,
            if d.inspector.last_cycle().is_some() || d.status["ready"] != true {
                270.
            } else {
                240.
            },
        ),
    );
}
