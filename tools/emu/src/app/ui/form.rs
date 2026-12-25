// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use dialogs::Kind;

#[derive(Clone, Copy, PartialEq, Eq)]
enum File {
    Profile,
    Secrets,
    Restore,
    Store,
    Record,
    Source,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum ProfileAction {
    Preview,
    Create,
    Copy,
}
enum Completion {
    Started(PathBuf),
    Created(String),
    Checked(Value),
    Built(Value),
    Preview(editor::Preview),
    Edit(editor::Editor),
    Chosen(File, Option<String>),
}
pub(super) struct Draft {
    pub(super) created: Option<String>,
    pub(super) browse: Option<library::Kind>,
    available: Option<profile::cache::Features>,
    key: NewKey,
    name: String,
    profile: String,
    secrets: String,
    restore: String,
    store: String,
    record: String,
    source: String,
    revision: String,
    features: String,
    build_id: String,
    persistent: bool,
    advanced: bool,
    details: Value,
    preview: Option<editor::Preview>,
    editor: Option<editor::Editor>,
    error: String,
    activity: &'static str,
    task: Option<Job<Completion>>,
}
impl Default for Draft {
    fn default() -> Self {
        Self::from(defaults())
    }
}
impl From<NewKey> for Draft {
    fn from(k: NewKey) -> Self {
        Self {
            created: None,
            browse: None,
            available: None,
            name: k.target.name.clone().unwrap_or_else(|| "default".into()),
            profile: text(&k.profile),
            restore: text(&k.restore),
            store: text(&k.store),
            record: text(&k.record),
            secrets: text(&k.secrets),
            persistent: false,
            advanced: k.revision.is_some()
                || k.features.is_some()
                || k.build_id.is_some()
                || k.offline,
            revision: k.revision.clone().unwrap_or_default(),
            features: k.features.clone().unwrap_or_default(),
            build_id: k.build_id.clone().unwrap_or_default(),
            key: k,
            source: String::new(),
            details: Value::Null,
            preview: None,
            editor: None,
            error: String::new(),
            activity: "",
            task: None,
        }
    }
}

fn section(ui: &mut Ui, name: &str, optional: bool) {
    let r = ui.available_rect_before_wrap();
    label(
        ui,
        row(r, 0., 30.),
        name,
        egui::FontId::proportional(16.),
        INK,
    );
    if optional {
        label(ui, row(r, 28., 20.), "Optional", small(), MUTED);
    }
}
fn separator(ui: &mut Ui) {
    ui.add_space(12.);
    let r = band(ui, 1.);
    line(ui, r.expand2(vec2(24., 0.)));
    ui.add_space(20.);
}
fn field_row(ui: &mut Ui, name: &str, h: f32) -> Rect {
    let r = band(ui, h);
    let r = rest(r, if r.width() > 860. { 216. } else { 166. });
    let width = if r.width() > 640. { 116. } else { 88. };
    label(ui, cell(r, 0., width - 6.), name, body(), SUB);
    rest(r, width)
}
fn left(ui: &mut Ui, r: Rect, name: &str, widget: impl egui::Widget) -> egui::Response {
    let mut group = child(ui, name, r);
    group
        .with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
            ui.add(widget)
        })
        .inner
}
fn toggle(ui: &mut Ui, r: Rect, value: &mut bool, name: &str) {
    left(ui, r, name, egui::Checkbox::new(value, name));
}
impl Draft {
    pub(super) fn from_profile(id: &str, name: &str) -> Self {
        Self {
            profile: format!("@{id}"),
            persistent: true,
            name: name.into(),
            ..Self::default()
        }
    }
    pub(super) fn busy(&self) -> bool {
        self.task.is_some() || self.editor.is_some()
    }
    fn reset_build(&mut self) {
        self.error.clear();
        self.build_id.clear();
        self.details = Value::Null;
    }
    fn value(&mut self, which: File) -> &mut String {
        match which {
            File::Profile => &mut self.profile,
            File::Secrets => &mut self.secrets,
            File::Restore => &mut self.restore,
            File::Store => &mut self.store,
            File::Record => &mut self.record,
            File::Source => &mut self.source,
        }
    }
    fn changed(&mut self, which: File) {
        self.error.clear();
        if which == File::Source {
            self.available = None;
        }
        if which == File::Profile {
            self.preview = None;
        }
        if matches!(
            which,
            File::Profile | File::Restore | File::Source | File::Store
        ) {
            self.reset_build();
        }
    }
    fn submit(&mut self, name: &'static str, job: Job<Completion>) {
        self.error.clear();
        self.activity = name;
        self.task = Some(job);
    }
    pub fn poll(&mut self) -> Option<PathBuf> {
        let result = Job::take(&mut self.task)?;
        self.activity = "";
        match result {
            Err(e) => self.error = format!("{e:#}"),
            Ok(Completion::Started(p)) => return Some(p),
            Ok(Completion::Created(id)) => self.created = Some(id),
            Ok(Completion::Checked(data)) => {
                self.available = serde_json::from_value(
                    data["backends"][self.key.backend.name()]["available_features"].clone(),
                )
                .ok();
                self.details = data;
            }
            Ok(Completion::Built(data)) => {
                self.build_id = data["build_id"].as_str().unwrap_or_default().into();
                self.details = data;
            }
            Ok(Completion::Preview(p)) => self.preview = Some(p),
            Ok(Completion::Edit(editor)) => self.editor = Some(editor),
            Ok(Completion::Chosen(which, Some(p))) => {
                *self.value(which) = p;
                self.changed(which);
            }
            Ok(Completion::Chosen(_, None)) => (),
        }
        None
    }
    fn display(&self) -> bool {
        self.preview.as_ref().map_or_else(
            || {
                self.profile.is_empty()
                    && self.restore.is_empty()
                    && self.key.board.as_deref() == Some("display")
            },
            |p| p.display,
        )
    }
    fn plan(&self) -> Result<NewKey> {
        let mut k = self.key.clone();
        if k.target.control.is_none() {
            k.target.name = Some(self.name.clone());
        }
        k.target
            .path(true)
            .context("Use 1–32 letters or digits, with optional internal hyphens or underscores")?;
        k.profile = path(&self.profile);
        k.restore = path(&self.restore);
        k.store = path(&self.store);
        k.record = path(&self.record);
        k.secrets = path(&self.secrets);
        k.features = self
            .profile
            .is_empty()
            .then(|| field(&self.features))
            .flatten();
        k.revision = field(&self.revision);
        k.build_id = field(&self.build_id);
        ensure!(
            k.profile.is_none() || k.restore.is_none(),
            "Use either a profile or a snapshot"
        );
        ensure!(
            k.secrets.is_none() || k.profile.is_some(),
            "Choose a profile to use a secrets file"
        );
        if k.profile.is_some() || k.restore.is_some() {
            k.board = None;
        }
        if self.display() {
            k.auto = false;
        }
        if k.auto || self.display() {
            k.free_button = false;
        }
        if k.export_only || k.usbredir.is_some() || self.preview.as_ref().is_some_and(|p| !p.card) {
            k.wait_pcsc = false;
        }
        ensure!(k.backend != Backend::Both, "Choose Native or Picoem");
        ensure!(
            k.image.is_none() || k.backend == Backend::Picoem,
            "A firmware image requires Picoem"
        );
        Ok(k)
    }
    fn device(&mut self, ui: &mut Ui) {
        section(ui, "Device", false);
        let r = field_row(ui, "Name", 32.);
        if let Some(p) = &self.key.target.control {
            label(ui, r, p.display().to_string(), mono(), INK);
        } else {
            if input(ui, r, &mut self.name, "default").changed() {
                self.error.clear();
            }
        }
        ui.add_space(8.);
        if self.key.target.control.is_none() && self.store.is_empty() {
            let r = field_row(ui, "Storage", 30.);
            toggle(
                ui,
                r,
                &mut self.persistent,
                "Keep in library after stopping",
            );
            ui.add_space(8.);
        }
        let r = field_row(ui, "Backend", 32.);
        let old = self.key.backend;
        for (x, b, name) in [
            (0., Backend::Native, "Native"),
            (86., Backend::Picoem, "Picoem"),
        ] {
            let res = left(
                ui,
                cell(r, x, 82.),
                name,
                egui::RadioButton::new(self.key.backend == b, name),
            );
            if res.clicked() {
                self.key.backend = b;
            }
        }
        if old != self.key.backend {
            self.reset_build();
        }
        let r = field_row(ui, "", 30.);
        let mut lcd = self.display();
        let hint = if self.profile.is_empty() && self.restore.is_empty() {
            if left(
                ui,
                r,
                "display",
                egui::Checkbox::new(&mut lcd, "Touchscreen board"),
            )
            .changed()
            {
                self.key.board = lcd.then(|| "display".into());
                self.reset_build();
            }
            "Show the firmware display and available touch controls."
        } else {
            label(
                ui,
                r,
                if lcd {
                    "Touchscreen board"
                } else if self.preview.is_some() {
                    "Button-only board"
                } else {
                    "Board from profile or snapshot"
                },
                body(),
                INK,
            );
            "The selected configuration determines the board."
        };
        let r = field_row(ui, "", 24.);
        label(ui, rest(r, 21.), hint, small(), MUTED);
        ui.add_space(4.);
    }
    fn file(&mut self, ui: &mut Ui, which: File, name: &str, hint: &str) {
        let r = field_row(ui, name, 32.);
        let mut line = child(ui, name, r);
        let a = cell(r, 0., r.width() - 114.);
        let res = input(&mut line, a, self.value(which), hint);
        if res.changed() {
            self.changed(which);
        }
        if !self.value(which).is_empty() {
            res.on_hover_text(self.value(which).as_str());
        }
        if button(&mut line, tail(r, 106.), "Browse…", Icon::Folder).clicked() {
            let kind = if matches!(which, File::Profile | File::Secrets) {
                Kind::File
            } else {
                Kind::Folder
            };
            self.submit(
                "Choosing path…",
                Job::spawn(ui.ctx(), move || {
                    Ok(Completion::Chosen(which, dialogs::pick(kind)?))
                }),
            );
        }
        ui.add_space(8.);
    }
    fn profiles(&mut self, ui: &mut Ui) {
        section(ui, "Profile & state", true);
        let r = field_row(ui, "Library", 30.);
        for (x, w, name, kind) in [
            (0., 90., "Profiles", library::Kind::Profile),
            (98., 102., "Snapshots", library::Kind::Snapshot),
            (208., 108., "Import…", library::Kind::Device),
        ] {
            if button(ui, cell(r, x, w), name, Icon::None).clicked() {
                self.browse = Some(kind);
            }
        }
        ui.add_space(8.);
        self.file(
            ui,
            File::Profile,
            "Profile",
            "Choose a profile file or @name",
        );
        let r = field_row(ui, "", 28.);
        for (op, x, w, name) in [
            (ProfileAction::Preview, 0., 108., "Preview profile"),
            (ProfileAction::Create, 116., 104., "Create profile"),
            (ProfileAction::Copy, 228., 88., "Edit a copy"),
        ] {
            let source = if op == ProfileAction::Create {
                None
            } else {
                path(&self.profile)
            };
            let mut action = child(ui, name, cell(r, x, w));
            if op != ProfileAction::Create && source.is_none() {
                action.disable();
            }
            if button(&mut action, cell(r, x, w), name, Icon::None).clicked() {
                self.submit(
                    "Opening profile…",
                    Job::spawn(ui.ctx(), move || {
                        let form = editor::Editor::load(source.as_deref())?;
                        Ok(if op == ProfileAction::Preview {
                            Completion::Preview(form.preview())
                        } else {
                            Completion::Edit(form)
                        })
                    }),
                );
            }
        }
        if let Some(p) = &self.preview {
            let r = field_row(ui, "", 32.);
            label(ui, r, &p.summary, small(), SUB);
            ui.interact(r, ui.id().with("preview"), egui::Sense::hover())
                .on_hover_text(&p.summary);
        }
        ui.add_space(8.);
        if !self.profile.is_empty() {
            let r = field_row(ui, "", 26.);
            label(
                ui,
                r,
                "Use a new name to apply an updated profile. Saved keys keep their state.",
                small(),
                SUB,
            );
        }
        self.file(ui, File::Secrets, "Secrets", "Optional secrets file");
        self.file(ui, File::Restore, "Restore", "Optional snapshot directory");
        self.file(ui, File::Store, "Store", "Leave empty for a temporary key");
        self.file(ui, File::Record, "Record", "Optional recording directory");
    }
    fn interaction(&mut self, ui: &mut Ui) {
        section(ui, "Interaction & USB", false);
        let x = if ui.available_width() > 860. {
            216.
        } else {
            166.
        };
        if self.display() {
            let r = rest(band(ui, 28.), x);
            label(ui, r, "Confirm on the firmware touchscreen.", body(), SUB);
        } else {
            toggle_row(ui, x, &mut self.key.auto, "Confirm presence automatically");
            let r = rest(band(ui, 22.), x + 21.);
            label(
                ui,
                r,
                "Test-only behavior. Manual confirmation is the default.",
                small(),
                if self.key.auto { AMBER } else { MUTED },
            );
            ui.add_space(6.);
            if self.key.auto {
                let r = rest(band(ui, 28.), x + 21.);
                ui.place(
                    cell(r, 0., 130.),
                    egui::DragValue::new(&mut self.key.auto_touch_ms).suffix(" ms"),
                );
                label(ui, rest(r, 142.), "Confirmation delay", small(), SUB);
            } else {
                toggle_row(
                    ui,
                    x,
                    &mut self.key.free_button,
                    "Enable physical button gestures",
                );
            }
        }
        if self.key.usbredir.is_some() || self.key.sudo_usbip {
            let r = rest(band(ui, 28.), x);
            label(
                ui,
                r,
                if self.key.usbredir.is_some() {
                    "USB redirection to QEMU"
                } else {
                    "USB/IP with sudo"
                },
                body(),
                SUB,
            );
        } else {
            toggle_row(ui, x, &mut self.key.export_only, "Export only (USB/IP)");
        }
        if self.key.usbredir.is_none()
            && !self.key.export_only
            && self.preview.as_ref().is_none_or(|p| p.card)
        {
            toggle_row(ui, x, &mut self.key.wait_pcsc, "Wait for PC/SC");
        } else {
            let r = rest(band(ui, 28.), x);
            label(
                ui,
                r,
                "Waiting for PC/SC requires a local CCID interface.",
                small(),
                SUB,
            );
        }
    }
    fn advanced(&mut self, ui: &mut Ui) {
        let r = band(ui, 32.);
        let res = click(ui, r, "advanced", "Device version & build");
        if res.clicked() {
            self.advanced = !self.advanced;
        }
        if res.has_focus() {
            outline(ui, r, BLUE);
        }
        label(
            ui,
            r,
            if self.advanced {
                "⌄  Device version & build"
            } else {
                "›  Device version & build"
            },
            body(),
            INK,
        );
        ui.add_space(8.);
        if !self.advanced {
            return;
        }
        let r = field_row(ui, "Revision", 32.);
        if input(
            ui,
            r,
            &mut self.revision,
            "Bundled, or enter a tag, branch or SHA",
        )
        .changed()
        {
            self.available = None;
            self.reset_build();
        }
        ui.add_space(8.);
        self.file(
            ui,
            File::Source,
            "Local source",
            "Optional trusted checkout",
        );
        if self.profile.is_empty() {
            let map =
                if self.source.is_empty() && self.revision.is_empty() && self.build_id.is_empty() {
                    profile::cache::bundled().ok()
                } else {
                    self.available.as_ref()
                };
            if features::picker(ui, &mut self.features, false, map) {
                self.reset_build();
            }
        } else {
            ui.label("Use Edit a copy to choose features in this profile.");
        }

        ui.add_space(8.);
        let r = field_row(ui, "Build ID", 32.);
        if input(ui, r, &mut self.build_id, "Optional exact cached build").changed() {
            self.available = None;
            self.details = Value::Null;
        }
        ui.add_space(8.);
        let r = field_row(ui, "", 32.);
        toggle(ui, r, &mut self.key.offline, "Offline build");
        ui.label("Only build trusted sources. Cargo scripts and native workers run with your permissions.");
        ui.add_space(10.);
        let r = field_row(ui, "", 32.);
        let check = button(ui, cell(r, 0., 156.), "Check prerequisites", Icon::Check).clicked();
        let build = button(ui, cell(r, 164., 156.), "Build from source", Icon::None).clicked();
        if check || build {
            match self.plan() {
                Err(e) => self.error = e.to_string(),
                Ok(mut k) => {
                    let src = path(&self.source);
                    self.details = Value::Null;
                    if check {
                        self.submit(
                            "Checking prerequisites…",
                            Job::spawn(ui.ctx(), move || {
                                Ok(Completion::Checked(
                                    profile::doctor::check(&k, src.as_deref(), true).0,
                                ))
                            }),
                        );
                    } else {
                        k.build_id = None;
                        self.submit(
                            "Building from source…",
                            Job::spawn(ui.ctx(), move || {
                                Ok(Completion::Built(
                                    profile::build(&k, src.as_deref(), &Default::default())?.0,
                                ))
                            }),
                        );
                    }
                }
            }
        }
        if !self.details.is_null() {
            ui.add_space(10.);
            if let Some(rows) = self.details["backends"].as_object() {
                for (name, row) in rows {
                    ui.label(format!(
                        "{name} · {}",
                        row["target"].as_str().unwrap_or_default()
                    ));
                    if let Some(action) = row["action"].as_str() {
                        ui.label(action);
                    }
                    ui.label(if row["run_ready"] == true {
                        "Ready to start"
                    } else if row["build_ready"] == true {
                        "Build tools available"
                    } else {
                        "Check prerequisites below"
                    });
                    if let Some(tools) = row["tools"].as_object() {
                        ui.collapsing("Build dependencies", |ui| {
                            for (name, tool) in tools {
                                ui.monospace(format!(
                                    "{name}  {}",
                                    metadata::value(&tool["version"])
                                ));
                            }
                            ui.label(format!(
                                "Cargo dependencies · {}",
                                metadata::value(&row["dependencies"])
                            ));
                        });
                    }
                    for issue in row["issues"].as_array().into_iter().flatten() {
                        ui.colored_label(AMBER, issue["detail"].as_str().unwrap_or_default());
                    }
                }
            } else {
                if let Some(old) = self.details["previous_revision"].as_str() {
                    ui.colored_label(AMBER, format!("Revision moved from {old}"));
                }
                ui.label(format!(
                    "Built {} at {}",
                    metadata::value(&self.details["backend"]),
                    metadata::value(&self.details["revision"])
                ));
            }
            metadata::raw(ui, "Details", &self.details);
        }
    }
    pub fn show(&mut self, ui: &mut Ui, r: Rect, doctor: &Value) -> bool {
        if let Some(editor) = &mut self.editor {
            let before = self.profile.clone();
            if !editor.show(ui.ctx(), &mut self.profile) {
                self.editor = None;
            }
            if self.profile != before {
                self.changed(File::Profile);
            }
        }
        let busy = self.busy();
        let mut page = child(ui, "draft", r);
        if busy {
            page.disable();
        }
        let top = row(r, 0., 76.);
        label(&page, inset(top, 24.), "New key", title(), INK);
        line(&page, top);
        let area = row(r, 76., r.height() - 132.);
        let mut body_ui = child(&mut page, "form", cell(area, 0., area.width().min(1040.)));
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(&mut body_ui, |ui| {
                ui.spacing_mut().item_spacing.y = 0.;
                ui.add_space(20.);
                let padding = if ui.available_width() < 860. { 16 } else { 24 };
                egui::Frame::NONE
                    .inner_margin(egui::Margin::symmetric(padding, 0))
                    .show(ui, |ui| {
                        self.device(ui);
                        separator(ui);
                        self.profiles(ui);
                        separator(ui);
                        self.interaction(ui);
                        separator(ui);
                        self.advanced(ui);
                        separator(ui);
                    });
            });
        let plan = self.plan().and_then(|k| {
            ensure!(
                self.source.is_empty() || k.build_id.is_some(),
                "Build the selected checkout first or enter an exact build ID"
            );
            Ok(k)
        });
        let mut error = plan
            .as_ref()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_else(|| self.error.clone());
        if error.is_empty()
            && doctor["host"] == false
            && !self.key.export_only
            && self.key.usbredir.is_none()
        {
            error = doctor["diagnosis"]
                .as_str()
                .unwrap_or("USB client unavailable")
                .into();
        }
        line(ui, area);
        let bar = inset(footer(r, 56.), 24.);
        let save = self.persistent && self.store.is_empty();
        let width = if save { 316. } else { 188. };
        let actions = tail(row(bar, 12., 32.), width);
        let cancel = control(
            &mut page,
            cell(actions, 0., 72.),
            "Cancel",
            Icon::None,
            egui::Color32::TRANSPARENT,
        )
        .clicked();
        let mut start_ui = child(&mut page, "start", rest(actions, 80.));
        if self.task.is_some() || plan.is_err() {
            start_ui.disable();
        }
        let create =
            save && button(&mut start_ui, cell(actions, 80., 76.), "Create", Icon::None).clicked();
        let launch = control(
            &mut start_ui,
            tail(actions, if save { 152. } else { 108. }),
            if save {
                "Create and start"
            } else {
                "Start key"
            },
            Icon::Run,
            PRIMARY,
        )
        .clicked();
        if (create || launch)
            && let Ok(k) = plan
        {
            self.submit(
                if create {
                    "Creating key…"
                } else {
                    "Starting key…"
                },
                Job::spawn(ui.ctx(), move || finish(k, save, launch)),
            );
        }
        let summary = cell(bar, 0., bar.width() - width - 12.);
        if self.task.is_some() {
            label(ui, summary, self.activity, body(), SUB);
        } else if !error.is_empty() {
            warning(ui, summary, &error);
        } else {
            let board = if self.display() {
                "Touchscreen"
            } else if !self.restore.is_empty() {
                "Snapshot"
            } else if !self.profile.is_empty() && self.preview.is_none() {
                "Profile"
            } else {
                "Button-only"
            };
            let extra = if !self.display() && self.key.auto {
                "    ·    Auto-confirm"
            } else if self.key.export_only {
                "    ·    Export only"
            } else {
                ""
            };
            label(
                ui,
                summary,
                format!(
                    "{}    ·    {}    ·    {board}{extra}",
                    self.name,
                    backend(&json!({"backend":self.key.backend.name()}))
                ),
                small(),
                INK,
            );
        }
        cancel
    }
}
fn finish(mut key: NewKey, save: bool, launch: bool) -> Result<Completion> {
    if save {
        let name = key.target.name.take().context("missing device name")?;
        let saved = library::create(&name, key.clone())?;
        let id = saved["id"]
            .as_str()
            .context("missing saved device ID")?
            .to_owned();
        if !launch {
            return Ok(Completion::Created(id));
        }
        key = NewKey {
            device: Some(id),
            export_only: key.export_only,
            wait_pcsc: key.wait_pcsc,
            auto: key.auto,
            auto_touch_ms: key.auto_touch_ms,
            free_button: key.free_button,
            record: key.record,
            usbredir: key.usbredir,
            sudo_usbip: key.sudo_usbip,
            cache: key.cache,
            ..defaults()
        };
    }
    let started = start(&key).with_context(|| {
        if save {
            "Saved in Library. Retry Start there"
        } else {
            "Could not start key"
        }
    })?;
    Ok(Completion::Started(PathBuf::from(
        started["control"]
            .as_str()
            .context("missing control address")?,
    )))
}

fn toggle_row(ui: &mut Ui, x: f32, value: &mut bool, name: &str) {
    let r = rest(band(ui, 28.), x);
    toggle(ui, r, value, name);
}

#[cfg(test)]
#[path = "form_tests.rs"]
mod tests;
