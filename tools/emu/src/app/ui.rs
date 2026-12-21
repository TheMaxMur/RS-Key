// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

mod editor;
mod hardware;
mod inspector;
use super::*;
use eframe::egui;
use std::sync::mpsc::{self, Receiver};

pub fn open(key: Option<NewKey>, path: Option<PathBuf>) -> Result<()> {
    let key = key.unwrap_or_else(|| match Cli::parse_from(["rsk-emu", "start"]).cmd {
        Some(Cmd::Start(k)) => k,
        _ => unreachable!(),
    });
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([850., 640.]),
        ..Default::default()
    };
    let desktop = Desktop {
        profile: text(&key.profile),
        revision: key.revision.clone().unwrap_or_default(),
        build_id: key.build_id.clone().unwrap_or_default(),
        source: String::new(),
        features: key.features.clone().unwrap_or_default(),
        details: Value::Null,
        editor: None,
        preview: None,
        secrets: text(&key.secrets),
        restore: text(&key.restore),
        cycles: 1,
        cycle_active: false,
        interval: 0,
        timeout: 3600,
        report_path: String::new(),
        contact: None,
        store: text(&key.store),
        record: text(&key.record),
        name: key.target.name.clone().unwrap_or_else(|| "default".into()),
        key,
        selected: path,
        doctor: host::doctor(),
        status: Value::Null,
        message: String::new(),
        worker: None,
        refresh: Instant::now(),
        screen: None,
        inspector: Default::default(),
    };
    eframe::run_native(
        "RS-Key Emulator",
        options,
        Box::new(move |_| Ok(Box::new(desktop))),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))
}
fn text(p: &Option<PathBuf>) -> String {
    p.as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default()
}
fn path(s: &str) -> Option<PathBuf> {
    (!s.is_empty()).then(|| s.into())
}
fn field(text: &str) -> Option<String> {
    (!text.trim().is_empty()).then(|| text.trim().to_owned())
}
fn show_build(ui: &mut egui::Ui, data: &Value) {
    if let Some(rows) = data["backends"].as_object() {
        for (name, row) in rows {
            ui.label(format!(
                "{name} · run {} · build {} · {}",
                row["run_ready"], row["build_ready"], row["source"]
            ));
            if let Some(issues) = row["issues"].as_array() {
                for reason in issues {
                    ui.label(reason["detail"].as_str().unwrap_or_default());
                }
            }
        }
    } else {
        ui.label(format!("{} · {}", data["backend"], data["revision"]));
        ui.monospace(data["sha256"].as_str().unwrap_or_default());
    }
    ui.collapsing("Details", |ui| {
        ui.monospace(format!("{data:#}"));
    });
}
struct Desktop {
    key: NewKey,
    name: String,
    profile: String,
    revision: String,
    build_id: String,
    source: String,
    features: String,
    details: Value,
    editor: Option<editor::Editor>,
    preview: Option<editor::Preview>,
    secrets: String,
    restore: String,
    cycles: u32,
    cycle_active: bool,
    interval: u32,
    timeout: u32,
    report_path: String,
    contact: Option<(Instant, egui::Vec2)>,
    store: String,
    record: String,
    doctor: Value,
    status: Value,
    selected: Option<PathBuf>,
    message: String,
    worker: Option<Receiver<Result<Value>>>,
    refresh: Instant,
    screen: Option<egui::TextureHandle>,
    inspector: inspector::Inspector,
}
fn read_screen(address: &Path) -> Result<egui::ColorImage> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let mut frame = Value::Null;
    let mut data = Vec::new();
    while data.len() < 153600 {
        let reply = ipc::request(
            address,
            json!({"action":"frame","offset":data.len(),"frame":frame}),
        )?;
        frame = reply["frame"].clone();
        let bytes = STANDARD.decode(reply["data"].as_str().context("missing pixels")?)?;
        ensure!(!bytes.is_empty(), "empty image");
        data.extend(bytes);
    }
    ensure!(data.len() == 153600, "invalid panel image");
    let rgb = data
        .as_chunks::<2>()
        .0
        .iter()
        .flat_map(|p| {
            let v = u16::from_be_bytes([p[0], p[1]]);
            [
                ((v >> 11) * 255 / 31) as u8,
                (((v >> 5) & 63) * 255 / 63) as u8,
                ((v & 31) * 255 / 31) as u8,
            ]
        })
        .collect::<Vec<_>>();
    Ok(egui::ColorImage::from_rgb([240, 320], &rgb))
}
impl Desktop {
    fn select(&mut self, path: Option<PathBuf>) {
        self.selected = path;
        self.screen = None;
        self.contact = None;
        self.inspector = Default::default();
        self.status = Value::Null;
        self.refresh = Instant::now();
        self.message.clear();
    }
    fn task(&mut self, work: impl FnOnce() -> Result<Value> + Send + 'static) {
        let (tx, rx) = mpsc::channel();
        self.worker = Some(rx);
        self.message.clear();
        std::thread::spawn(move || {
            let _ = tx.send(work());
        });
    }
    fn send(&mut self, mut q: Value) {
        if let Some(p) = self.selected.clone() {
            q["session"] = self.status["session"].clone();
            q["attachment"] = self.status["attachment"].clone();
            self.task(move || ipc::request(&p, q));
        }
    }
    fn refresh(&mut self, ctx: &egui::Context) -> Result<()> {
        if let Some(rx) = &self.worker {
            let result = match rx.try_recv() {
                Ok(result) => result,
                Err(mpsc::TryRecvError::Empty) => return Ok(()),
                Err(_) => Err(anyhow::anyhow!("operation stopped")),
            };
            self.worker = None;
            self.cycle_active = false;
            let value = result?;
            if let Some(info) = value.get("diagnostics") {
                self.details = info.clone();
            } else if let Some(artifact) = value.get("artifact") {
                self.build_id = artifact["build_id"].as_str().unwrap_or_default().into();
                self.details = artifact.clone();
            } else if value["process"] == false {
                self.select(None);
            } else if let Some(address) = value["control"].as_str()
                && self.selected.is_none()
            {
                self.select(Some(address.into()));
            }
            self.refresh = Instant::now();
        }
        let Some(address) = &self.selected else {
            return Ok(());
        };
        if Instant::now() < self.refresh {
            return Ok(());
        }
        self.refresh = Instant::now() + Duration::from_millis(300);
        let status = ipc::request(address, json!({"action":"status"}))?;
        if self.status["session"] != status["session"]
            || self.status["attachment"] != status["attachment"]
            || self.status["request"] != status["request"]
        {
            self.contact = None;
            self.screen = None;
        }
        self.inspector.refresh(address, &status)?;
        self.status = status;
        if self.enabled("frame") {
            self.screen = Some(ctx.load_texture(
                "panel",
                read_screen(address)?,
                egui::TextureOptions::NEAREST,
            ));
        }
        Ok(())
    }
    fn enabled(&self, name: &str) -> bool {
        self.status["actions"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == name))
    }
    fn preview(&mut self) -> Result<()> {
        self.preview = path(&self.profile)
            .map(|p| editor::Editor::load(Some(&p)).map(|form| form.preview()))
            .transpose()?;
        Ok(())
    }
    fn create(&mut self, ui: &mut egui::Ui) {
        let backend = self.key.backend;
        let old_profile = self.profile.clone();
        let old_restore = self.restore.clone();
        ui.heading("New security key");
        ui.add_space(12.);
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.key.backend, Backend::Native, "Native");
            ui.selectable_value(&mut self.key.backend, Backend::Picoem, "Picoem");
        });
        egui::Grid::new("config")
            .spacing([14., 12.])
            .show(ui, |ui| {
                for (label, value, hint) in [
                    ("Name", &mut self.name, "default"),
                    ("Profile", &mut self.profile, "Optional TOML path"),
                    (
                        "Secrets",
                        &mut self.secrets,
                        "Optional file with referenced values",
                    ),
                    ("Restore", &mut self.restore, "Optional snapshot directory"),
                    ("Store", &mut self.store, "Leave blank for a temporary key"),
                    ("Record", &mut self.record, "Optional report directory"),
                ] {
                    ui.label(label);
                    ui.add(
                        egui::TextEdit::singleline(value)
                            .desired_width(350.)
                            .hint_text(hint),
                    );
                    ui.end_row();
                }
            });
        if self.profile != old_profile {
            self.preview = None;
        }
        if self.key.backend != backend || self.restore != old_restore || self.profile != old_profile
        {
            self.build_id.clear();
            self.details = Value::Null;
        }
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    !self.profile.is_empty(),
                    egui::Button::new("Preview profile"),
                )
                .clicked()
            {
                self.preview = None;
                match self.preview() {
                    Ok(()) => self.message.clear(),
                    Err(e) => self.message = e.to_string(),
                }
            }
            for (label, src) in [
                ("Create profile", None),
                ("Edit a copy", path(&self.profile)),
            ] {
                if ui
                    .add_enabled(
                        src.is_some() || label == "Create profile",
                        egui::Button::new(label),
                    )
                    .clicked()
                {
                    match editor::Editor::load(src.as_deref()) {
                        Ok(form) => self.editor = Some(form),
                        Err(e) => self.message = e.to_string(),
                    }
                }
            }
        });
        if let Some(p) = &self.preview {
            ui.label(&p.summary);
        }
        let mut lcd = self.preview.as_ref().map_or_else(
            || self.profile.is_empty() && self.key.board.as_deref() == Some("display"),
            |p| p.display,
        );
        if self.profile.is_empty()
            && self.restore.is_empty()
            && ui.checkbox(&mut lcd, "Touchscreen board").changed()
        {
            self.build_id.clear();
            self.details = Value::Null;
            self.key.board = lcd.then(|| "display".into());
        }
        if !lcd {
            ui.checkbox(&mut self.key.auto, "Confirm presence automatically");
            if self.key.auto {
                ui.add(
                    egui::DragValue::new(&mut self.key.auto_touch_ms)
                        .suffix(" ms before confirmation"),
                );
            } else {
                ui.checkbox(&mut self.key.free_button, "Enable physical button gestures");
            }
        }
        ui.checkbox(&mut self.key.export_only, "Export only (USB/IP)");
        if !self.key.export_only && self.preview.as_ref().is_none_or(|p| p.card) {
            ui.checkbox(&mut self.key.wait_pcsc, "Wait for PC/SC");
        }
        ui.add_space(12.);
        let mut check = false;
        let mut compile = false;
        let mut plan_changed = false;
        ui.collapsing("Device version and build", |ui|{
            egui::Grid::new("source").show(ui,|ui|{
                for (label,field,hint,affects_build) in [
                    ("Revision",&mut self.revision,"Bundled, or enter a tag, branch or SHA",true),
                    ("Local source",&mut self.source,"Optional trusted checkout",true),
                    ("Features",&mut self.features,"Comma-separated, or use the profile",true),
                    ("Build ID",&mut self.build_id,"Optional exact cached build",false),
                ] {
                    ui.label(label);
                    if ui.add(egui::TextEdit::singleline(field).hint_text(hint).desired_width(320.)).changed(){ self.details=Value::Null; plan_changed|=affects_build; }
                    ui.end_row();
                }
            });
            ui.checkbox(&mut self.key.offline,"Offline build");
            ui.label("Only build trusted sources. Cargo scripts and native workers run with your permissions.");
            ui.horizontal(|ui|{
                check=ui.button("Check prerequisites").clicked();
                compile=ui.button("Build from source").clicked();
            });
            if !self.details.is_null(){
                show_build(ui,&self.details);
            }
        });
        if plan_changed {
            self.build_id.clear();
            self.details = Value::Null;
        }
        if ui.button("Start key").clicked() || check || compile {
            self.key.revision = field(&self.revision);
            self.key.build_id = field(&self.build_id);
            self.key.features = field(&self.features);
            self.key.profile = path(&self.profile);
            self.key.store = path(&self.store);
            self.key.restore = path(&self.restore);
            self.key.secrets = path(&self.secrets);
            self.key.record = path(&self.record);
            if self.key.target.control.is_none() {
                self.key.target.name = Some(self.name.clone());
            }
            let mut k = self.key.clone();
            if k.profile.is_some() || k.restore.is_some() {
                k.board = None;
            }
            if k.profile.is_some()
                && let Err(e) = self.preview()
            {
                self.message = e.to_string();
                return;
            }
            if k.export_only || self.preview.as_ref().is_some_and(|p| !p.card) {
                k.wait_pcsc = false;
            }
            let display = k.board.is_some() || self.preview.as_ref().is_some_and(|p| p.display);
            if display {
                k.auto = false;
            }
            if k.auto || display {
                k.free_button = false;
            }
            let local = path(&self.source);
            if check {
                self.task(move || {
                    Ok(json!({"diagnostics":profile::doctor::check(&k,local.as_deref(),true).0}))
                });
            } else if compile {
                k.build_id = None;
                self.task(move || {
                    let (artifact, _) = profile::build(&k, local.as_deref(), &Default::default())?;
                    Ok(json!({"artifact": artifact}))
                });
            } else {
                self.task(move || start(&k));
            }
        }
    }
    fn manage(&mut self, ui: &mut egui::Ui) {
        ui.heading(if self.status["ready"] == true {
            "Connected"
        } else if self.status["host"] == false && self.status["usb"] == true {
            "Attached to external USB client"
        } else if self.status["listening"] == true {
            "Waiting for USB"
        } else {
            "Setting up the key"
        });
        ui.label(format!(
            "{}    attachment {}",
            self.status["backend"].as_str().unwrap_or_default(),
            self.status["attachment"]
        ));
        ui.collapsing("Device and build", |ui| {
            ui.label(format!("Session {}", self.status["session"]));
            ui.label(format!(
                "Board {} · {}",
                self.status["build"]["board"], self.status["build"]["presence"]
            ));
            ui.label(format!(
                "USB {} · {}",
                self.status["transport"], self.status["build"]["interfaces"]
            ));
            let build = &self.status["build"];
            ui.label(format!(
                "Emulator {} · RS-Key {}",
                build["version"], build["revision"]
            ));
            if let Some(id) = build["build_id"].as_str() {
                ui.monospace(id);
            }
            ui.label(format!(
                "Requested {} · Active features {}",
                build["requested_revision"], build["enabled"]
            ));
            ui.label(format!(
                "Control API {} · Target {}",
                build["control_api"], build["target"]
            ));
            if let Some(worker) = build.get("worker") {
                ui.monospace(worker.to_string());
            }
            ui.monospace(self.status["build"]["sha256"].as_str().unwrap_or_default());
        });
        for field in ["hid", "otp_hid", "reader", "record"] {
            if let Some(value) = self.status[field].as_str() {
                ui.label(value);
            }
        }
        if self.status["waiting"] == true {
            ui.strong("User presence requested");
            for (label, op) in [("Confirm", "touch"), ("Deny", "deny")] {
                if self.enabled(op) && ui.button(label).clicked() {
                    self.send(json!({"action":op,"request":self.status["request"]}));
                }
            }
        }
        ui.horizontal_wrapped(|ui| {
            for (label, op) in [
                if self.status["ready"] == true {
                    ("Disconnect", "disconnect")
                } else {
                    ("Connect", "connect")
                },
                ("Restart", "power-cycle"),
                ("Restore initial state", "restore"),
                ("Wake", "wake"),
                ("Stop", "stop"),
            ] {
                if self.enabled(op) && ui.button(label).clicked() {
                    self.send(json!({"action":op}));
                }
            }
        });
        ui.horizontal(|ui| {
            if self.status["record"].is_string() {
                if ui.button("Finish recording").clicked() {
                    self.send(json!({"action":"stop-recording"}));
                }
            } else {
                ui.add(egui::TextEdit::singleline(&mut self.record).hint_text("Report directory"));
                if ui
                    .add_enabled(!self.record.is_empty(), egui::Button::new("Record"))
                    .clicked()
                {
                    match std::path::absolute(&self.record) {
                        Ok(dir) => self.send(json!({"action":"record","directory":dir})),
                        Err(e) => self.message = e.to_string(),
                    }
                }
            }
        });
        ui.horizontal_wrapped(|ui|{
            if self.enabled("cycle") && self.status["ready"] == true {
                ui.add(egui::DragValue::new(&mut self.cycles).range(1..=1000).suffix(" cycles"));
                ui.add(egui::DragValue::new(&mut self.interval).range(0..=60000).suffix(" ms apart"));
                ui.add(egui::DragValue::new(&mut self.timeout).range(1..=86400).suffix(" s limit"));
                if ui.button("Reconnect").clicked() {
                    self.cycle_active = true;
                    self.send(json!({"action":"cycle","count":self.cycles,"interval":self.interval,"timeout":self.timeout}));
                }
            }
        });
        ui.separator();
        ui.horizontal_top(|ui| {
            if let Some(tex) = &self.screen {
                let image = ui.add(egui::Image::new(tex).sense(egui::Sense::click_and_drag()));
                if image.is_pointer_button_down_on()
                    && self.contact.is_none()
                    && let Some(p) = image.interact_pointer_pos()
                {
                    self.contact = Some((Instant::now(), p - image.rect.min));
                }
                if !image.is_pointer_button_down_on()
                    && let Some((at, v)) = self.contact.take()
                    && image.hovered()
                {
                    let duration = at.elapsed().as_millis().clamp(130, 10000);
                    self.send(
                        json!({"action":"press","duration":duration,"x":v.x as u32,"y":v.y as u32}),
                    );
                } else if image.clicked()
                    && self.contact.is_none()
                    && let Some(p) = image.interact_pointer_pos()
                {
                    let v = p - image.rect.min;
                    self.send(
                        json!({"action":"press","duration":130,"x":v.x as u32,"y":v.y as u32}),
                    );
                }
            }
            ui.vertical(|ui| self.inspector.show(ui));
        });
    }
}
impl eframe::App for Desktop {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        ctx.request_repaint_after(Duration::from_millis(120));
        if let Err(e) = self.refresh(ctx) {
            self.message = e.to_string();
        }
        let previous = self.profile.clone();
        if let Some(editor) = &mut self.editor
            && !editor.show(ctx, &mut self.profile)
        {
            self.editor = None;
            if self.profile != previous {
                self.build_id.clear();
                self.revision.clear();
                self.features.clear();
                self.details = Value::Null;
                self.preview = None;
                if let Err(e) = self.preview() {
                    self.message = e.to_string();
                }
            }
        }
        egui::SidePanel::left("keys")
            .default_width(195.)
            .show(ctx, |ui| {
                ui.heading("RS-Key");
                ui.label("Virtual USB keys");
                ui.separator();
                ui.add_enabled_ui(self.worker.is_none(), |ui| {
                    if ui.button("+ New key").clicked() {
                        self.select(None);
                    }
                    ui.separator();
                    ui.add(
                        egui::TextEdit::singleline(&mut self.report_path)
                            .hint_text("Directory, JSON or ZIP"),
                    );
                    if ui.button("Open recording").clicked() {
                        match inspector::Inspector::from_report(Path::new(&self.report_path)) {
                            Ok(view) => {
                                self.select(None);
                                self.inspector = view;
                            }
                            Err(e) => self.message = e.to_string(),
                        }
                    }
                    ui.separator();
                    match endpoints() {
                        Ok(paths) => {
                            for p in paths {
                                if ui
                                    .selectable_label(
                                        Some(&p) == self.selected.as_ref(),
                                        p.file_stem().unwrap_or_default().to_string_lossy(),
                                    )
                                    .clicked()
                                {
                                    self.select(Some(p));
                                }
                            }
                        }
                        Err(e) => {
                            ui.label(e.to_string());
                        }
                    }
                });
                ui.separator();
                if ui.button("Check USB client").clicked() {
                    self.doctor = host::doctor();
                }
                ui.label(
                    self.doctor["diagnosis"]
                        .as_str()
                        .unwrap_or("USB client available"),
                );
                ui.separator();
                ui.label("Closing this window leaves running keys connected.");
            });
        egui::CentralPanel::default().show(ctx, |ui| {
            if !self.message.is_empty() {
                ui.colored_label(egui::Color32::LIGHT_RED, &self.message);
            }
            if self.worker.is_some() {
                ui.spinner();
                if self.cycle_active
                    && ui.button("Cancel reconnects").clicked()
                    && let Some(address) = self.selected.clone()
                {
                    let session = self.status["session"].clone();
                    std::thread::spawn(move || {
                        ipc::request(&address, json!({"action":"cancel-cycle","session":session}))
                    });
                }
            }
            ui.add_enabled_ui(self.worker.is_none(), |ui| {
                if self.inspector.saved() {
                    self.inspector.show(ui);
                } else if self.selected.is_some() {
                    self.manage(ui);
                } else {
                    egui::ScrollArea::vertical().show(ui, |ui| self.create(ui));
                }
            });
        });
    }
}
