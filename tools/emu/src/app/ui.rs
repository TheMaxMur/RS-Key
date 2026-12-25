// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

mod catalog;
mod connection;
mod dialogs;
mod diff;
mod editor;
mod features;
mod form;
mod hardware;
mod inspector;
mod metadata;
mod session;
mod sidebar;
mod style;
mod tests_tab;
mod workspace;

use super::*;
use eframe::egui;
use egui::{Rect, Ui, vec2};
use session::{Device, Job, Tab};
use state::State;
use std::collections::BTreeMap;
use style::*;

pub fn open(key: Option<NewKey>, path: Option<PathBuf>) -> Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1440., 900.])
            .with_min_inner_size([940., 660.]),
        ..Default::default()
    };
    eframe::run_native(
        "cfb-Key Emulator",
        options,
        Box::new(move |cc| {
            configure(&cc.egui_ctx);
            let resume = key.is_none() && path.is_none();
            let mut desk = Desktop::new(key.unwrap_or_else(defaults), path);
            if resume && let Ok(root) = library::root() {
                desk.resume = sidebar::previous(&root);
            }
            Ok(Box::new(desk))
        }),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))
}
pub(super) fn defaults() -> NewKey {
    match Cli::parse_from(["cfbk-emu", "start"]).cmd {
        Some(Cmd::Start(k)) => k,
        _ => unreachable!(),
    }
}
fn text(p: &Option<PathBuf>) -> String {
    p.as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default()
}
fn path(s: &str) -> Option<PathBuf> {
    (!s.is_empty()).then(|| s.into())
}
fn field(s: &str) -> Option<String> {
    (!s.trim().is_empty()).then(|| s.trim().to_owned())
}
fn backend(s: &Value) -> &str {
    match s["backend"].as_str() {
        Some("native") => "Native",
        Some("picoem") => "Picoem",
        Some(other) => other,
        None => "Not reported",
    }
}
fn row(r: Rect, y: f32, h: f32) -> Rect {
    Rect::from_min_size(r.min + vec2(0., y), vec2(r.width(), h.max(1.)))
}
fn tail(r: Rect, w: f32) -> Rect {
    cell(r, r.width() - w, w)
}
fn rest(r: Rect, x: f32) -> Rect {
    cell(r, x, r.width() - x)
}
fn below(r: Rect, y: f32) -> Rect {
    row(r, y, r.height() - y)
}
fn footer(r: Rect, h: f32) -> Rect {
    row(r, r.height() - h, h)
}
fn badge(ui: &Ui, r: Rect, c: egui::Color32, name: &str) {
    ui.painter()
        .circle_filled(r.left_center() + vec2(3., 0.), 3., c);
    label(ui, rest(r, 12.), name, small(), c);
}
fn warning(ui: &mut Ui, r: Rect, message: &str) {
    fill(ui, r, ALERT);
    label(ui, inset(r, 16.), message, small(), AMBER);
    ui.interact(r, ui.next_auto_id(), egui::Sense::hover())
        .on_hover_text(message);
}

#[derive(Default)]
enum Page {
    #[default]
    New,
    Library,
    Key(PathBuf),
    Report,
}
#[derive(Default)]
struct Desktop {
    page: Page,
    library: catalog::Browser,
    devices: BTreeMap<PathBuf, Device>,
    last: Option<PathBuf>,
    draft: form::Draft,
    opening: Option<dialogs::Recording>,
    report: Option<inspector::Inspector>,
    doctor: Value,
    connection: connection::Connection,
    checking: Option<Job<Value>>,
    scan: Option<Job<sidebar::Discovery>>,
    saved: Value,
    resume: Option<String>,
    scan_error: String,
    next: Option<Instant>,
}
impl Desktop {
    fn new(mut key: NewKey, initial: Option<PathBuf>) -> Self {
        let selected = key.device.take();
        let mut desk = Self {
            draft: form::Draft::from(key),
            ..Default::default()
        };
        if let Some(id) = selected {
            desk.page = Page::Library;
            desk.library.focus(id);
        }
        if let Some(p) = initial {
            desk.select(p)
        }
        desk
    }
    fn select(&mut self, path: PathBuf) {
        self.devices
            .entry(path.clone())
            .or_insert_with(|| Device::new(path.clone()));
        self.last = Some(path.clone());
        self.page = Page::Key(path);
    }
    fn current(&self, path: &Path) -> bool {
        matches!(&self.page,Page::Key(p) if p==path)
    }
    fn refresh(&mut self, ctx: &egui::Context) {
        if let Some(result) = Job::take(&mut self.scan) {
            match result {
                Err(e) => self.scan_error = e.to_string(),
                Ok(sidebar::Discovery { paths, saved }) => {
                    self.scan_error.clear();
                    match saved {
                        Ok(rows) => self.update_saved(rows),
                        Err(error) => self.scan_error = error.to_string(),
                    }
                    for d in self.devices.values_mut() {
                        d.present = false;
                    }
                    for p in paths {
                        self.devices
                            .entry(p.clone())
                            .or_insert_with(|| Device::new(p))
                            .present = true;
                    }
                }
            }
        }
        if self.scan.is_none() && self.next.is_none_or(|t| t <= Instant::now()) {
            self.scan = Some(Job::spawn(ctx, sidebar::discover));
            let interval = Duration::from_secs(1);
            self.next = Some(Instant::now() + interval);
        }
        if let Some(t) = self.next {
            ctx.request_repaint_after(t.saturating_duration_since(Instant::now()));
        }
        if let Some(check) = Job::take(&mut self.checking) {
            self.doctor = check.unwrap_or_else(|e| json!({"diagnosis":e.to_string()}));
        }
        if self.checking.is_none() && self.doctor.is_null() {
            self.checking = Some(Job::spawn(ctx, || Ok(host::doctor())));
        }
        for (path, d) in &mut self.devices {
            let active = matches!(&self.page,Page::Key(p) if p==path);
            if !active {
                d.contact = None;
                d.confirm = None;
            }
            d.update(ctx, active);
        }
        if let Some(p) = self.draft.poll() {
            if matches!(self.page, Page::New) {
                self.select(p);
            } else {
                self.devices
                    .entry(p.clone())
                    .or_insert_with(|| Device::new(p));
            }
        }
        if let Some(id) = self.draft.created.take()
            && matches!(self.page, Page::New)
        {
            self.library.focus(id);
            self.page = Page::Library;
        }
        self.connection.show(ctx, &mut self.doctor);
        if let Some(dialog) = self.opening.as_mut() {
            if let Some(report) = dialog.show(ctx) {
                self.report = Some(report);
                self.page = Page::Report;
                self.opening = None;
            } else if dialog.closed {
                self.opening = None;
            }
        }
    }
    fn sidebar(&mut self, ui: &mut Ui, r: Rect) {
        fill(ui, r, SIDE);
        let actions = inset(r, 12.);
        if button(ui, row(actions, 16., 32.), "New key", Icon::Add).clicked() {
            self.page = Page::New;
        }
        let open = row(actions, 52., 32.);
        let res = click(ui, open, "open", "Open recording");
        if res.clicked() {
            self.opening = Some(Default::default());
        }
        if res.hovered() {
            fill(ui, open, RAISED)
        }
        if res.has_focus() {
            outline(ui, open, BLUE)
        }
        icon(ui, open.left_center() + vec2(20., 0.), Icon::Folder, SUB);
        label(ui, rest(open, 36.), "Open recording", body(), SUB);
        if button(ui, row(actions, 90., 32.), "Library", Icon::Folder).clicked() {
            if let Page::Key(_) = self.page
                && let Some(id) = self.selected_id().map(str::to_owned)
            {
                self.library.focus(id);
            }
            self.page = Page::Library;
        }
        let mut list = child(ui, "keys", row(r, 126., r.height() - 232.));
        egui::ScrollArea::vertical().show(&mut list, |ui| {
            self.key_list(ui);
            if self.report.is_some() {
                let r = band(ui, 40.);
                let res = click(ui, r, "report", "Recorded session");
                selected(ui, r, &res, matches!(self.page, Page::Report));
                label(ui, inset(r, 16.), "Recorded session", body(), INK);
                if res.clicked() {
                    self.page = Page::Report;
                }
            }
            if !self.scan_error.is_empty() {
                ui.colored_label(BAD, &self.scan_error);
            }
        });
        let usb = inset(footer(r, 106.), 16.);
        line(ui, row(r, 0., r.height() - 106.));
        label(ui, row(usb, 9., 24.), "USB client", small(), SUB);
        let message = if self.checking.is_some() {
            "Checking…"
        } else if self.doctor["host"] == true {
            "Available"
        } else {
            "Unavailable"
        };
        let a = row(usb, 34., 24.);
        label(
            ui,
            a,
            message,
            small(),
            if message == "Unavailable" { BAD } else { SUB },
        );
        if let Some(why) = self.doctor["diagnosis"].as_str() {
            ui.interact(a, ui.id().with("diagnosis"), egui::Sense::hover())
                .on_hover_text(why);
        }
        if button(ui, row(usb, 65., 28.), "Check USB client", Icon::Refresh).clicked()
            && self.checking.is_none()
        {
            self.checking = Some(Job::spawn(ui.ctx(), || Ok(host::doctor())));
            self.connection.open = true;
        }
        vertical(ui, r);
    }
    fn show(&mut self, ui: &mut Ui) {
        let r = ui.max_rect();
        let bottom = footer(r, 28.);
        let main = row(r, 0., r.height() - 28.);
        let width = if r.width() >= 1160. { 240. } else { 208. };
        self.sidebar(ui, cell(main, 0., width));
        let content = rest(main, width);
        match &self.page {
            Page::Library => {
                let mut area = child(ui, "library", inset(content.shrink(16.), 8.));
                if let Some(p) = egui::ScrollArea::vertical()
                    .show(&mut area, |ui| self.library.show(ui))
                    .inner
                {
                    self.select(p)
                } else if let Some(draft) = self.library.draft.take()
                    && !self.draft.busy()
                {
                    self.draft = draft;
                    self.page = Page::New;
                }
            }
            Page::New => {
                if self.draft.show(ui, content, &self.doctor) {
                    if let Some(p) = self.last.clone() {
                        self.select(p);
                    } else {
                        self.draft = Default::default();
                    }
                } else if let Some(kind) = self.draft.browse.take() {
                    self.library.browse(kind);
                    self.page = Page::Library;
                }
            }
            Page::Key(p) => {
                if let Some(key) = self.devices.get_mut(p) {
                    let mut area = child(ui, (p, key.status["session"].as_str()), content);
                    workspace::show(&mut area, key, content);
                }
            }
            Page::Report => {
                if let Some(view) = &mut self.report {
                    view.show(&mut child(ui, "recording", content));
                }
            }
        }
        fill(ui, bottom, BAR);
        line(ui, main);
        let bar = inset(bottom, 16.);
        let connected = self
            .devices
            .values()
            .filter(|d| d.active() && d.status["usb"] == true)
            .count();
        let waiting = self
            .devices
            .values()
            .filter(|d| d.state() == State::Waiting)
            .count();
        let mut status = format!("{connected} connected");
        if waiting > 0 {
            status.push_str(&format!("    {waiting} awaiting input"));
        }
        label(ui, bar, status, small(), SUB);
        right(
            ui,
            bar,
            concat!(
                "Closing the window leaves keys running    |    v",
                env!("CFBK_RELEASE_VERSION")
            ),
            SUB,
        );
    }
}
impl eframe::App for Desktop {
    fn on_exit(&mut self, _: Option<&eframe::glow::Context>) {
        self.connection.shutdown();
        if let Some(id) = self.selected_id()
            && let Err(e) = library::root().and_then(|root| sidebar::remember(&root, id))
        {
            eprintln!("cfbk-emu: could not remember selected device: {e}");
        }
    }

    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.refresh(ctx);
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(BG))
            .show(ctx, |ui| self.show(ui));
    }
}
