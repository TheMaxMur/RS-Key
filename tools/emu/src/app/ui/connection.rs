// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[derive(Default)]
pub(super) struct Connection {
    pub open: bool,
    pcsc: bool,
    backend: Backend,
    pending: Option<Job<Value>>,
    cancel: Arc<AtomicBool>,
    result: Value,
    #[cfg(target_os = "macos")]
    chooser: Option<Job<Option<String>>>,
    #[cfg(target_os = "macos")]
    message: String,
}

impl Connection {
    pub fn shutdown(&mut self) {
        self.cancel.store(true, Ordering::Release);
        if let Some(job) = self.pending.take() {
            job.wait();
        }
    }

    pub fn show(&mut self, ctx: &egui::Context, doctor: &mut Value) {
        if let Some(reply) = Job::take(&mut self.pending) {
            self.result = reply.unwrap_or_else(|e| json!({"connection":{"detail":e.to_string()}}));
        }
        if !self.open {
            return;
        }
        let modal = egui::Modal::new("connection".into()).show(ctx, |ui| {
            ui.set_width(490.);
            ui.heading("USB connection");
            ui.label(if doctor["host"] == true {"USB client detected"} else {"USB client unavailable"});
            if let Some(why) = doctor["diagnosis"].as_str() { ui.colored_label(AMBER,why); }
            #[cfg(target_os="linux")]
            if doctor["usb_helper"] == true {
                ui.label("The USB helper needs local administrator approval. Check group membership and /usr/share/cfbk-emu/cfbk-emu.sudoers.");
            }
            #[cfg(target_os="macos")]
            ui.add_enabled_ui(self.pending.is_none(), |ui| self.mac(ui, doctor));
            ui.separator();
            ui.label("Connect a temporary key, check its FIDO and OTP interfaces, then disconnect it. Saved keys stay untouched.");
            ui.add_enabled_ui(self.pending.is_none(), |ui| {
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.backend, Backend::Native, "Native");
                    ui.selectable_value(&mut self.backend, Backend::Picoem, "Picoem");
                    ui.checkbox(&mut self.pcsc,"Check PC/SC");
                });
            });
            if let Some(text) = self.result["connection"]["detail"].as_str() {
                let ok = self.result["ok"]==true;
                ui.colored_label(if ok { INK } else { AMBER }, text);
            }
            ui.horizontal(|ui| {
                if self.pending.is_some() {
                    ui.spinner();
                    if ui.button("Cancel check").clicked() { self.cancel.store(true, Ordering::Release); }
                } else if ui.button("Check connection").clicked() {
                    let mut key = defaults();
                    key.wait_pcsc = self.pcsc;
                    key.backend = self.backend;
                    key.timeout = Some(30);
                    self.result = Value::Null;
                    self.cancel = Arc::default();
                    let flag = self.cancel.clone();
                    self.pending = Some(Job::spawn(ctx, move || Ok(host::probe::check(&key, &flag))));
                }
                if ui.button("Close").clicked() { self.open = false; }
            });
        });
        if modal.should_close() {
            self.open = false;
        }
        if !self.open {
            self.cancel.store(true, Ordering::Release);
        }
    }

    #[cfg(target_os = "macos")]
    fn mac(&mut self, ui: &mut Ui, doctor: &mut Value) {
        use host::preferences as prefs;
        if let Some(choice) = Job::take(&mut self.chooser) {
            match choice.and_then(|selected| {
                selected
                    .map(|path| prefs::select(Path::new(&path)))
                    .transpose()
            }) {
                Ok(Some(())) => {
                    self.message.clear();
                    self.result = Value::Null;
                    *doctor = host::doctor();
                }
                Ok(None) => (),
                Err(e) => self.message = format!("{e:#}"),
            }
        }
        ui.monospace(doctor["client_path"].as_str().unwrap_or_default());
        if let Some(v) = doctor["client_version"].as_str() {
            ui.label(format!("MacUSBIP {v}"));
        }
        if doctor["client_override"] == true {
            ui.label("Using CFBK_EMU_MACUSBIP");
        }
        ui.horizontal(|ui| {
            ui.hyperlink_to(
                "Download MacUSBIP",
                "https://github.com/tarekwasfy01/MacUSBIP/releases/latest",
            );
            if ui
                .add_enabled(
                    self.chooser.is_none() && doctor["client_override"] != true,
                    egui::Button::new("Choose application…"),
                )
                .clicked()
            {
                self.chooser = Some(dialogs::browse(ui.ctx(), dialogs::Kind::File));
            }
        });
        ui.separator();
        if let Ok(dest) = prefs::cli_path() {
            let installed = prefs::installed(&dest);
            ui.label("Command-line tool");
            ui.monospace(dest.display().to_string());
            let found = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
                .map(|dir| dir.join("cfbk-emu"))
                .find(|file| file.is_file());
            match found {
                Some(p) if p != dest => {
                    ui.colored_label(AMBER, format!("First on PATH: {}", p.display()));
                }
                None if installed => {
                    ui.label("Add $HOME/.local/bin to your shell PATH.");
                }
                _ => (),
            }
            if !installed && dest.symlink_metadata().is_ok() {
                ui.colored_label(AMBER, "Another command already uses this path.");
            } else if ui
                .button(if installed {
                    "Remove command-line tool"
                } else {
                    "Install command-line tool"
                })
                .clicked()
            {
                self.message = match prefs::install(&dest, installed) {
                    Ok(()) if installed => "Link removed.".into(),
                    Ok(()) => "Link created. Open a new terminal to check your PATH.".into(),
                    Err(e) => format!("{e:#}"),
                };
            }
        }
        if !self.message.is_empty() {
            ui.label(&self.message);
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
#[path = "connection_tests.rs"]
mod tests;
