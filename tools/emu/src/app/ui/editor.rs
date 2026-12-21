// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;
use std::io::Write;

pub(super) struct Preview {
    pub display: bool,
    pub card: bool,
    pub summary: String,
}

pub(super) struct Editor {
    data: Value,
    destination: String,
    error: String,
    saving: Option<Job<String>>,
}

impl Editor {
    pub fn load(file: Option<&Path>) -> Result<Self> {
        let data = if let Some(path) = file {
            profile::document(&std::fs::read_to_string(path)?)?
        } else {
            json!({"version":1})
        };
        Ok(Self {
            data,
            destination: String::new(),
            error: String::new(),
            saving: None,
        })
    }
    pub fn preview(&self) -> Preview {
        let board = self.data["build"]["board"].as_str().unwrap_or("default");
        let apps = ["device", "fido", "piv", "openpgp", "oath"]
            .into_iter()
            .filter(|k| self.data[*k].is_object())
            .collect::<Vec<_>>();
        let channels = self.data["usb"]["interfaces"].as_array();
        let interfaces = channels.map_or_else(
            || "fido, ccid, otp".into(),
            |items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            },
        );
        let functions = if apps.is_empty() {
            "factory".into()
        } else {
            apps.join(", ")
        };
        Preview {
            display: board != "default",
            card: channels.is_none_or(|a| a.iter().any(|v| v == "ccid")),
            summary: format!("{board} · USB {interfaces} · Setup {functions}"),
        }
    }
    fn save(&self) -> Result<()> {
        let dest = std::path::absolute(&self.destination)?;
        ensure!(
            self.data["device"]["pin"].is_null()
                || self.data["build"]["board"]
                    .as_str()
                    .is_some_and(|s| s != "default"),
            "Choose a touchscreen board for the screen PIN"
        );
        let text = toml::to_string_pretty(&self.data).context("invalid profile fields")?;
        profile::document(&text)?;
        let mut file =
            tempfile::NamedTempFile::new_in(dest.parent().context("missing directory")?)?;
        file.write_all(text.as_bytes())?;
        file.persist_noclobber(dest)
            .context("choose a new filename in an existing directory")?;
        Ok(())
    }
    fn secret(&mut self, ui: &mut egui::Ui, app: &str, field: &str, label: &str) {
        let value = &self.data[app][field];
        let mut enabled = !value.is_null();
        let mut reference = value.is_object();
        let mut text = if reference { &value["secret"] } else { value }
            .as_str()
            .unwrap_or_default()
            .to_owned();
        if ui.checkbox(&mut enabled, label).changed()
            && !enabled
            && let Some(table) = self.data[app].as_object_mut()
        {
            table.remove(field);
            if app == "fido" && field == "pin" {
                table.clear();
            }
            if table.is_empty()
                && let Some(doc) = self.data.as_object_mut()
            {
                doc.remove(app);
            }
        }
        if enabled {
            if ui.checkbox(&mut reference, "From file").changed() {
                text.clear();
            }
            ui.add(
                egui::TextEdit::singleline(&mut text)
                    .password(!reference)
                    .hint_text(if reference {
                        "Reference name"
                    } else {
                        "Test value"
                    }),
            );
            self.data[app][field] = if reference {
                json!({"secret":text})
            } else {
                json!(text)
            };
        }
        ui.end_row();
    }
    pub fn show(&mut self, ctx: &egui::Context, selected: &mut String) -> bool {
        let mut open = true;
        if let Some(result) = Job::take(&mut self.saving) {
            match result {
                Ok(file) => {
                    *selected = file;
                    return false;
                }
                Err(e) => self.error = format!("{e:#}"),
            }
        }
        egui::Window::new("Key profile")
            .open(&mut open)
            .collapsible(false)
            .vscroll(true)
            .show(ctx, |ui| {
                if self.saving.is_some() {
                    ui.disable();
                }
                hardware::show(ui, &mut self.data);
                let mut revision = self.data["build"]["revision"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                let mut features = self.data["build"]["features"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(",");
                ui.label("RS-Key revision");
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut revision)
                            .hint_text("Bundled, tag, branch or commit"),
                    )
                    .changed()
                {
                    if let Some(value) = super::field(&revision) {
                        self.data["build"]["revision"] = json!(value);
                    } else if let Some(table) = self.data["build"].as_object_mut() {
                        table.remove("revision");
                    }
                }
                ui.label("Cargo features");
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut features)
                            .hint_text("Separate names with commas"),
                    )
                    .changed()
                {
                    self.data["build"]["features"] =
                        json!(features.split(',').map(str::trim).collect::<Vec<_>>());
                    if features.is_empty()
                        && let Some(table) = self.data["build"].as_object_mut()
                    {
                        table.remove("features");
                    }
                }
                ui.label(
                    "Use test values only. A reference reads a named entry from the secrets file.",
                );
                egui::Grid::new("profile fields").show(ui, |ui| {
                    for (app, field, label) in [
                        ("device", "pin", "Screen PIN"),
                        ("fido", "pin", "FIDO Client PIN"),
                        ("piv", "pin", "PIV PIN"),
                        ("piv", "puk", "PIV PUK"),
                        ("openpgp", "user_pin", "OpenPGP user PIN"),
                        ("openpgp", "admin_pin", "OpenPGP admin PIN"),
                        ("oath", "password", "OATH password"),
                    ] {
                        self.secret(ui, app, field, label);
                    }
                });
                if self.data["fido"].get("pin").is_some() {
                    let mut min = self.data["fido"]["min_pin_length"].as_u64().unwrap_or(4);
                    let mut set = self.data["fido"]["min_pin_length"].is_number();
                    ui.horizontal(|ui| {
                        if ui.checkbox(&mut set, "Minimum PIN length").changed()
                            && !set
                            && let Some(table) = self.data["fido"].as_object_mut()
                        {
                            table.remove("min_pin_length");
                        }
                        if set {
                            ui.add(egui::DragValue::new(&mut min).range(4..=63));
                            self.data["fido"]["min_pin_length"] = json!(min);
                        }
                    });
                    let mut uv = self.data["fido"]["always_uv"] == true;
                    if ui
                        .checkbox(&mut uv, "Always require user verification")
                        .changed()
                    {
                        self.data["fido"]["always_uv"] = json!(uv);
                    }
                }
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label("Save as");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.destination)
                            .hint_text("New .toml file"),
                    );
                    if ui
                        .add_enabled(
                            !self.destination.is_empty(),
                            egui::Button::new("Save and select"),
                        )
                        .clicked()
                    {
                        let copy = Self {
                            data: self.data.clone(),
                            destination: self.destination.clone(),
                            error: String::new(),
                            saving: None,
                        };
                        self.saving = Some(Job::spawn(ctx, move || {
                            copy.save()?;
                            Ok(copy.destination)
                        }));
                    }
                });
                ui.colored_label(egui::Color32::LIGHT_RED, &self.error);
            });
        open || self.saving.is_some()
    }
}

#[cfg(test)]
#[path = "editor_tests.rs"]
mod tests;
