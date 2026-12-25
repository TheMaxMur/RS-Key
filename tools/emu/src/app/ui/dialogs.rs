// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    File,
    Folder,
}

pub(super) fn browse(ctx: &egui::Context, kind: Kind) -> Job<Option<String>> {
    Job::spawn(ctx, move || pick(kind))
}
pub(super) fn pick(kind: Kind) -> Result<Option<String>> {
    let output = choose(kind).context("Cannot open a file chooser. Enter the path directly")?;
    if !output.status.success() {
        if output.status.code() == Some(1)
            && (output.stderr.is_empty()
                || String::from_utf8_lossy(&output.stderr).contains("(-128)"))
        {
            return Ok(None);
        }
        bail!("File chooser unavailable. Enter the path directly.")
    }
    let path = String::from_utf8(output.stdout)?;
    Ok(field(path.trim_end_matches(['\n', '\r'])))
}

#[cfg(target_os = "macos")]
fn choose(kind: Kind) -> std::io::Result<std::process::Output> {
    Command::new("/usr/bin/osascript")
        .args([
            "-e",
            match kind {
                Kind::File => "POSIX path of (choose file)",
                Kind::Folder => "POSIX path of (choose folder)",
            },
        ])
        .output()
}
#[cfg(windows)]
fn choose(kind: Kind) -> std::io::Result<std::process::Output> {
    let dialog = match kind {
        Kind::File => {
            "$d=New-Object Windows.Forms.OpenFileDialog; if ($d.ShowDialog() -eq 'OK') { $d.FileName }"
        }
        Kind::Folder => {
            "$d=New-Object Windows.Forms.FolderBrowserDialog; if ($d.ShowDialog() -eq 'OK') { $d.SelectedPath }"
        }
    };
    Command::new("powershell.exe").args(["-NoProfile","-STA","-Command",
        &format!("$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); Add-Type -AssemblyName System.Windows.Forms; {dialog}")]).output()
}
#[cfg(not(any(windows, target_os = "macos")))]
fn choose(kind: Kind) -> std::io::Result<std::process::Output> {
    let mut chooser = Command::new("zenity");
    chooser.arg("--file-selection");
    if kind == Kind::Folder {
        chooser.arg("--directory");
    }
    match chooser.output() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Command::new("kdialog")
            .arg(if kind == Kind::File {
                "--getopenfilename"
            } else {
                "--getexistingdirectory"
            })
            .output(),
        result => result,
    }
}
#[derive(Default)]
pub(super) struct Recording {
    file: String,
    browse: Option<Job<Option<String>>>,
    load: Option<Job<inspector::Inspector>>,
    error: String,
    pub closed: bool,
}
impl Recording {
    pub fn show(&mut self, ctx: &egui::Context) -> Option<inspector::Inspector> {
        if let Some(result) = Job::take(&mut self.load) {
            match result {
                Ok(report) => return Some(report),
                Err(e) => self.error = e.to_string(),
            }
        }
        if let Some(result) = Job::take(&mut self.browse) {
            match result {
                Ok(Some(file)) => self.file = file,
                Ok(None) => (),
                Err(e) => self.error = e.to_string(),
            }
        }
        let modal = egui::Modal::new("open-report".into()).show(ctx, |ui| {
            ui.set_width(490.);
            ui.heading("Open recording");
            ui.label("Choose a report directory, JSON file or ZIP archive.");
            ui.add_enabled_ui(self.load.is_none() && self.browse.is_none(), |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.file)
                        .desired_width(f32::INFINITY)
                        .hint_text("Recording path"),
                );
                if !self.error.is_empty() {
                    ui.colored_label(BAD, &self.error);
                }
                ui.horizontal(|ui| {
                    for (name, kind) in [
                        ("Choose file…", Kind::File),
                        ("Choose folder…", Kind::Folder),
                    ] {
                        if ui.button(name).clicked() {
                            self.browse = Some(browse(ctx, kind));
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(!self.file.is_empty(), egui::Button::new("Open"))
                            .clicked()
                        {
                            let path = PathBuf::from(&self.file);
                            self.load = Some(Job::spawn(ctx, move || {
                                inspector::Inspector::from_report(&path)
                            }));
                        }
                        if ui.button("Cancel").clicked() {
                            self.closed = true;
                        }
                    });
                });
            });
            if self.load.is_some() {
                ui.label("Reading recording…");
            }
        });
        self.closed |= modal.should_close();
        None
    }
}
