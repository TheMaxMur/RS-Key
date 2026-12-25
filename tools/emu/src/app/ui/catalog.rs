// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use library::{Catalog, Kind, commands};
#[derive(Default)]
pub(super) struct Browser {
    pub(super) draft: Option<form::Draft>,
    data: Value,
    tab: usize,
    selected: String,
    source: Option<String>,
    name: String,
    file: String,
    description: String,
    editing: String,
    confirm: bool,
    notice: String,
    job: Option<Job<Value>>,
    next: Option<Instant>,
}
impl Browser {
    fn reset_selection(&mut self) {
        self.selected.clear();
        self.source = None;
        self.confirm = false;
        self.name.clear();
        self.file.clear();
        self.notice.clear();
        self.next = None;
    }
    pub(super) fn browse(&mut self, kind: Kind) {
        self.reset_selection();
        self.tab = match kind {
            Kind::Device => 0,
            Kind::Snapshot => 1,
            Kind::Profile => 2,
        };
    }
    pub fn focus(&mut self, id: String) {
        self.reset_selection();
        self.tab = 0;
        self.selected = id;
    }
    pub fn selected_device(&self) -> Option<&str> {
        if self.tab == 0 && library::object_id(&self.selected) {
            Some(&self.selected)
        } else {
            self.source.as_deref()
        }
    }
    fn related(&mut self, id: String) {
        self.reset_selection();
        self.tab = 1;
        self.source = Some(id);
    }
    pub fn show(&mut self, ui: &mut Ui) -> Option<PathBuf> {
        let mut opened = None;
        if let Some(result) = Job::take(&mut self.job) {
            match result {
                Err(e) => self.notice = format!("{e:#}"),
                Ok(v) if v.is_array() => self.data = v,
                Ok(v) => {
                    self.notice = if let Some(backup) = v["backup"]["name"].as_str() {
                        format!("Previous state saved as {backup}")
                    } else {
                        if v["valid"] == true {
                            "Profile is valid".to_owned()
                        } else {
                            "Done".to_owned()
                        }
                    };
                    opened = v["control"].as_str().map(PathBuf::from);
                    self.next = None;
                    self.confirm = false;
                    if v["valid"] != true {
                        self.name.clear();
                        self.file.clear();
                    }
                }
            }
        }
        let mut job: Option<Box<dyn FnOnce() -> Result<Value> + Send>> = None;
        ui.spacing_mut().item_spacing.y = 8.;
        ui.heading("Library");
        if self.job.is_some() {
            ui.disable();
        }
        ui.horizontal(|ui| {
            for (i, title) in ["Devices", "Snapshots", "Profiles"].iter().enumerate() {
                if ui.selectable_value(&mut self.tab, i, *title).changed() {
                    self.reset_selection();
                }
            }
            if ui.button("Refresh").clicked() {
                self.next = None;
            }
        });
        ui.separator();
        let kind = [Kind::Device, Kind::Snapshot, Kind::Profile][self.tab];
        if let Some(source) = self.source.clone() {
            ui.horizontal(|ui| {
                let name = self.data[0]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|r| r["id"] == source)
                    .and_then(|r| r["name"].as_str())
                    .unwrap_or(&source);
                ui.label(format!("Snapshots of {name}"));
                if ui.button("Show all").clicked() {
                    self.reset_selection();
                }
            });
        }
        let rows = self.data[self.tab]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|v| self.source.as_ref().is_none_or(|id| v["source_id"] == *id))
            .collect::<Vec<_>>();
        egui::ScrollArea::vertical()
            .id_salt("library list")
            .max_height(ui.available_height() * 0.43)
            .show(ui, |ui| {
                if rows.is_empty() {
                    ui.weak("No entries yet");
                }
                egui::Grid::new("entries")
                    .num_columns(4)
                    .spacing([20., 10.])
                    .striped(true)
                    .show(ui, |ui| {
                        for v in &rows {
                            let name = v["name"].as_str().unwrap_or_default();
                            let selected = self.selected == name || v["id"] == self.selected;
                            if ui.selectable_label(selected, name).clicked() {
                                self.selected = v["id"].as_str().unwrap_or(name).into();
                                self.confirm = false;
                                self.name.clear();
                            }
                            ui.label(if v["process"] == true {
                                State::from_status(v).caption().0
                            } else if self.tab == 0 {
                                sidebar::idle(v).0
                            } else {
                                "Saved"
                            });
                            ui.label(v["backend"].as_str().unwrap_or_default());
                            ui.monospace(v["board"].as_str().unwrap_or_default());
                            ui.end_row();
                        }
                    });
            });
        ui.separator();
        let entry = rows
            .into_iter()
            .find(|r| r["name"] == self.selected || r["id"] == self.selected)
            .cloned();
        if let Some(row) = &entry {
            ui.horizontal_wrapped(|ui| {
                ui.strong(row["name"].as_str().unwrap_or_default());
                ui.monospace(row["id"].as_str().unwrap_or("Temporary instance"));
            });
            metadata::raw(ui, "Details", row);
            if row["unavailable"] == true {
                ui.colored_label(AMBER, "Check the device directory and access permissions.");
            }
            if row["interrupted"] == true {
                ui.colored_label(AMBER, "Previous session interrupted. Check the key before continuing or restore a known snapshot.");
            }
            if row["reserved"] == true && row["process"] != true {
                ui.weak("The key is in use. Waiting for the control endpoint.");
                ui.disable();
            }
            if let Some(source) = row["source_id"].as_str() {
                ui.weak(format!("Copied from {source}"));
            }
            if kind == Kind::Snapshot {
                if let Some(id) = row["id"].as_str() {
                    let saved = row["description"].as_str().unwrap_or_default();
                    if self.editing != id {
                        self.editing = id.into();
                        self.description = saved.into();
                    }
                    ui.horizontal_wrapped(|ui| {
                        editor::column(ui, 52., egui::Label::new("Note"));
                        ui.add(
                            editor::input(&mut self.description, 360.)
                                .hint_text("Optional note, no secrets"),
                        );
                        if ui
                            .add_enabled(self.description != saved, egui::Button::new("Save note"))
                            .clicked()
                        {
                            let text = self.description.clone();
                            let id = id.to_owned();
                            job = Some(Box::new(move || Catalog::open()?.describe(&id, &text)));
                        }
                    });
                }
                ui.label(format!(
                    "Firmware    {}    {}",
                    metadata::value(&row["revision"]),
                    metadata::value(&row["features"])
                ));
            }
            ui.horizontal_wrapped(|ui| {
                let mut key = defaults();
                let id = row["id"].as_str().unwrap_or_default().to_owned();
                if kind == Kind::Device
                    && !id.is_empty()
                    && ui.button("Related snapshots").clicked()
                {
                    self.related(id.clone());
                }
                if kind == Kind::Profile && ui.button("Configure new key").clicked() {
                    self.draft = Some(form::Draft::from_profile(&id, &self.name));
                }
                if let Some(control) = row["control"].as_str() {
                    if ui.button("Open").clicked() {
                        opened = Some(PathBuf::from(control))
                    }
                } else {
                    let title = if kind == Kind::Device {
                        "Start"
                    } else {
                        "Start temporary copy"
                    };
                    if ui.button(title).clicked() {
                        match kind {
                            Kind::Device => key.device = Some(id.clone()),
                            Kind::Snapshot => key.snapshot = Some(id.clone()),
                            Kind::Profile => key.profile = Some(format!("@{id}").into()),
                        }
                        if kind != Kind::Device {
                            key.target.name = Some(format!("trial-{}", &id[..8]));
                        }
                        job = Some(Box::new(move || start(&key)));
                    }
                }
            });
            if self.tab != 0 && kind == Kind::Device {
                return None;
            }
            ui.separator();
        }
        ui.horizontal_wrapped(|ui| {
            editor::column(ui, 52., egui::Label::new("Name"));
            if ui
                .add(editor::input(&mut self.name, 360.).hint_text("New name or target device"))
                .changed()
            {
                self.confirm = false;
            }
            if let Some(row) = &entry
                && let Some(s) = row["id"].as_str()
            {
                let id = s.to_owned();
                let name = self.name.clone();
                ui.add_enabled_ui(!name.is_empty(), |ui| {
                    if kind == Kind::Snapshot && ui.button("Create and start").clicked() {
                        job = Some(Box::new(move || {
                            let saved =
                                Catalog::open()?.duplicate(kind, &id, Kind::Device, &name)?;
                            let mut key = defaults();
                            key.device =
                                Some(saved["id"].as_str().context("missing device ID")?.into());
                            start(&key).context("Saved in Library. Retry Start there")
                        }));
                    } else if kind == Kind::Device
                        && ui
                            .button("Save snapshot")
                            .on_hover_text("A running key will briefly disconnect")
                            .clicked()
                    {
                        job = Some(Box::new(move || commands::snapshot(&id, &name)));
                    } else if kind != Kind::Profile && ui.button("Create copy").clicked() {
                        job = Some(Box::new(move || {
                            Catalog::open()?.duplicate(kind, &id, Kind::Device, &name)
                        }));
                    } else if ui.button("Rename").clicked() {
                        job = Some(Box::new(move || Catalog::open()?.rename(kind, &id, &name)));
                    }
                });
            }
        });
        ui.horizontal_wrapped(|ui| {
            editor::column(ui, 52., egui::Label::new("File"));
            if ui
                .add(
                    editor::input(&mut self.file, 360.)
                        .hint_text("Private .cfbk archive or profile .toml"),
                )
                .changed()
            {
                self.confirm = false;
            }
            if kind == Kind::Profile {
                let profile = path(&self.file).or_else(|| {
                    entry
                        .as_ref()?
                        .get("id")?
                        .as_str()
                        .map(|id| PathBuf::from(format!("@{id}")))
                });
                if ui
                    .add_enabled(
                        profile.is_some(),
                        egui::Button::new(if self.file.is_empty() {
                            "Validate selected"
                        } else {
                            "Validate file"
                        }),
                    )
                    .clicked()
                    && let Some(file) = profile
                {
                    job = Some(Box::new(move || {
                        library::Operation::Profile {
                            command: commands::Profiles::Validate { file },
                        }
                        .execute()
                    }));
                }
            }
            if ui
                .add_enabled(
                    !self.file.is_empty() && !self.name.is_empty(),
                    egui::Button::new("Import"),
                )
                .clicked()
            {
                let file = PathBuf::from(&self.file);
                let name = self.name.clone();
                job = Some(Box::new(move || {
                    if kind == Kind::Profile {
                        library::Operation::Profile {
                            command: commands::Profiles::Import { file, name },
                        }
                        .execute()
                    } else {
                        library::archive::import(&file, &name)
                    }
                }));
            }
        });
        if let Some(row) = &entry
            && let Some(s) = row["id"].as_str()
        {
            ui.add_space(12.);
            let target =
                self.data[0].as_array().into_iter().flatten().find(|r| {
                    r["id"].is_string() && (r["id"] == self.name || r["name"] == self.name)
                });
            if kind == Kind::Snapshot {
                ui.weak("Copies share the same USB identity. Use them one at a time.");
                if let Some(t) = target {
                    ui.label(format!(
                        "Replace {} ({}) after saving a backup",
                        self.name,
                        t["id"].as_str().unwrap_or_default()
                    ));
                }
            }
            if kind != Kind::Profile && !self.file.is_empty() {
                ui.weak(
                    "Export includes private credentials. Keep this archive out of test reports.",
                );
            }
            ui.checkbox(
                &mut self.confirm,
                "Confirm deletion, private export or replacement of a stopped key",
            );
            ui.add_enabled_ui(self.confirm, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let id = s.to_owned();
                    let file = PathBuf::from(&self.file);
                    if kind == Kind::Snapshot
                        && ui
                            .add_enabled(
                                target.is_some_and(|t| t["process"] != true),
                                egui::Button::new("Restore to named device"),
                            )
                            .clicked()
                        && let Some(target_id) = target.and_then(|t| t["id"].as_str())
                    {
                        let name = target_id.to_owned();
                        job = Some(Box::new(move || Catalog::open()?.restore(&name, &id)));
                    } else if kind != Kind::Profile
                        && ui
                            .add_enabled(
                                !self.file.is_empty(),
                                egui::Button::new("Export private copy"),
                            )
                            .clicked()
                    {
                        job = Some(Box::new(move || library::archive::export(kind, &id, &file)));
                    } else if ui.button("Delete selected").clicked() {
                        job = Some(Box::new(move || Catalog::open()?.remove_entry(kind, &id)));
                    }
                });
            });
        }
        if !self.notice.is_empty() {
            ui.label(&self.notice);
        }
        if self.job.is_none() {
            if let Some(work) = job {
                self.notice = "Working…".into();
                self.job = Some(Job::spawn(ui.ctx(), work));
            } else if self.next.is_none_or(|t| Instant::now() >= t) {
                self.next = Some(Instant::now() + Duration::from_secs(3));
                self.job = Some(Job::spawn(ui.ctx(), || {
                    Ok(json!([
                        commands::devices()?,
                        commands::list(Kind::Snapshot)?,
                        commands::list(Kind::Profile)?
                    ]))
                }));
            }
        }
        opened
    }
}
