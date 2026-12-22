// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;
use std::sync::mpsc::{self, Receiver};

pub(super) struct Job<T>(Receiver<Result<T>>);
impl<T: Send + 'static> Job<T> {
    pub fn spawn(ctx: &egui::Context, work: impl FnOnce() -> Result<T> + Send + 'static) -> Self {
        let ctx = ctx.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(work());
            ctx.request_repaint();
        });
        Self(rx)
    }
    pub fn take(slot: &mut Option<Self>) -> Option<Result<T>> {
        let result = match slot.as_ref()?.0.try_recv() {
            Ok(value) => value,
            Err(mpsc::TryRecvError::Empty) => return None,
            Err(_) => Err(anyhow::anyhow!("Operation stopped")),
        };
        *slot = None;
        Some(result)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Tab {
    #[default]
    Workspace,
    Events,
    Build,
    Tests,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum State {
    Starting,
    Ready,
    Waiting,
    Disconnected,
    Export,
    External,
    Stopped,
    Unavailable,
}
impl State {
    pub(super) fn from_status(s: &Value) -> Self {
        if s["process"] == false {
            Self::Stopped
        } else if s["fault"] == true {
            Self::Unavailable
        } else if s["waiting"] == true {
            Self::Waiting
        } else if s["ready"] == true {
            Self::Ready
        } else if s["host"] == false && s["usb"] == true {
            Self::External
        } else if s["host"] == false && s["listening"] == true {
            Self::Export
        } else if s["listening"] == true && s["usb"] == false {
            Self::Disconnected
        } else {
            Self::Starting
        }
    }
    pub fn caption(self) -> (&'static str, egui::Color32) {
        match self {
            Self::Starting => ("Starting", SUB),
            Self::Ready => ("Connected", GOOD),
            Self::Waiting => ("Awaiting input", AMBER),
            Self::Disconnected => ("Disconnected", MUTED),
            Self::Export => ("Exporting", BLUE),
            Self::External => ("External USB", GOOD),
            Self::Stopped => ("Stopped", MUTED),
            Self::Unavailable => ("Unavailable", BAD),
        }
    }
}

struct Sample {
    status: Value,
    prompt: Value,
    rows: Vec<Value>,
    frame: Option<Vec<u8>>,
    error: Option<String>,
}
fn observe(path: &Path, session: &Value, cursor: u64, display: bool) -> Result<Sample> {
    let s = ipc::request(path, json!({"action":"status"}))?;
    let owner = s["session"].as_str().context("missing session")?;
    let after = if session == owner { cursor } else { 0 };
    let mut error = (s["fault"] == true).then(|| {
        "The device worker stopped. Inspect Events or choose Restart to boot the key again."
            .to_owned()
    });
    let rows = if s["series"].is_object() {
        vec![]
    } else {
        inspector::events(path, owner, after, s["seq"].as_u64().unwrap_or_default()).unwrap_or_else(
            |e| {
                error = Some(e.to_string());
                vec![]
            },
        )
    };
    let prompt = if s["waiting"] == true {
        ipc::request(
            path,
            json!({"action":"prompt","session":owner,"attachment":s["attachment"]}),
        )?
    } else {
        Value::Null
    };
    let frame = if display && enabled(&s, "frame") {
        match read_screen(path, &s) {
            Ok(pixels) => Some(pixels),
            Err(e) => {
                error = Some(e.to_string());
                None
            }
        }
    } else {
        None
    };
    Ok(Sample {
        status: s,
        rows,
        frame,
        error,
        prompt,
    })
}

pub(super) fn enabled(s: &Value, op: &str) -> bool {
    s["actions"]
        .as_array()
        .is_some_and(|a| a.iter().any(|v| v == op))
}
fn read_screen(address: &Path, s: &Value) -> Result<Vec<u8>> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let mut frame = Value::Null;
    let mut bytes = Vec::with_capacity(panel::SIZE);
    while bytes.len() < panel::SIZE {
        let offset = bytes.len();
        let reply = ipc::request(
            address,
            json!({"action":"frame","preview":true,"session":s["session"],"attachment":s["attachment"],"offset":offset,"frame":frame}),
        )?;
        ensure!(
            reply["offset"] == offset
                && reply["frame"].is_string()
                && (offset == 0 || frame == reply["frame"]),
            "inconsistent panel frame"
        );
        frame = reply["frame"].clone();
        STANDARD.decode_vec(
            reply["data"].as_str().context("missing pixels")?,
            &mut bytes,
        )?;
        ensure!(
            bytes.len() > offset && bytes.len() <= panel::SIZE,
            "invalid panel image"
        );
    }
    Ok(bytes)
}
fn image(bytes: &[u8]) -> egui::ColorImage {
    let pixels = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| {
            let v = u16::from_be_bytes(*p);
            egui::Color32::from_rgb(
                ((v >> 11) * 255 / 31) as u8,
                (((v >> 5) & 63) * 255 / 63) as u8,
                ((v & 31) * 255 / 31) as u8,
            )
        })
        .collect();
    egui::ColorImage::new([panel::WIDTH, panel::HEIGHT], pixels)
}

pub(super) struct Device {
    pub path: PathBuf,
    pub status: Value,
    pub prompt: Value,
    pub tab: Tab,
    pub inspector: inspector::Inspector,
    pub message: String,
    pub fault: Option<String>,
    pub screen: Option<egui::TextureHandle>,
    pixels: Vec<u8>,
    pub contact: Option<(Instant, [u32; 2])>,
    pub confirm: Option<workspace::Destructive>,
    pub tests: tests_tab::Settings,
    pub activity: Option<&'static str>,
    pub cancel: Option<Job<Value>>,
    pub browse: Option<Job<Option<String>>>,
    command: Option<Job<Value>>,
    next: Instant,
    sample: Option<Job<Sample>>,
    offline: bool,
    refreshing: bool,
    pub present: bool,
}
impl Device {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            status: Value::Null,
            prompt: Value::Null,
            tab: Tab::Workspace,
            inspector: Default::default(),
            message: String::new(),
            fault: None,
            screen: None,
            pixels: vec![],
            contact: None,
            confirm: None,
            tests: Default::default(),
            activity: None,
            cancel: None,
            browse: None,
            command: None,
            next: Instant::now(),
            sample: None,
            offline: false,
            refreshing: false,
            present: true,
        }
    }
    pub fn name(&self) -> &str {
        self.status["name"]
            .as_str()
            .or_else(|| self.path.file_stem()?.to_str())
            .unwrap_or("Key")
    }
    pub fn state(&self) -> State {
        if self.offline {
            State::Unavailable
        } else {
            State::from_status(&self.status)
        }
    }
    pub fn active(&self) -> bool {
        !self.offline && self.status["process"] == true
    }
    pub fn busy(&self) -> bool {
        self.refreshing || self.command.is_some() || self.status["series"].is_object()
    }
    pub fn can(&self, name: &str) -> bool {
        self.active()
            && !self.busy()
            && (self.status["controller"].is_null()
                || matches!(name, "take-control" | "resume" | "stop" | "panel" | "frame"))
            && enabled(&self.status, name)
            && !(name == "press" && self.status["touch_pending"] == true)
    }
    pub fn send(&mut self, ctx: &egui::Context, label: &'static str, q: Value) {
        let Some(op) = q["action"].as_str() else {
            return;
        };
        if !self.can(op) {
            return;
        }
        let endpoint = self.path.clone();
        let request = command(&self.status, q);
        self.command = Some(Job::spawn(ctx, move || ipc::request(&endpoint, request)));
        self.message.clear();
        self.activity = Some(label);
        self.contact = None;
    }
    pub fn clear_frame(&mut self) {
        self.screen = None;
        self.pixels.clear();
        self.contact = None;
    }
    fn accept(&mut self, ctx: &egui::Context, sample: Sample) -> Result<()> {
        let s = sample.status;
        if s["session"] != self.status["session"] {
            self.inspector = inspector::Inspector::live(&s);
            self.confirm = None;
            self.message.clear();
            self.tests = Default::default();
            self.cancel = None;
            self.browse = None;
            self.clear_frame();
        }
        if s["request"] != self.status["request"] || s["attachment"] != self.status["attachment"] {
            self.clear_frame();
            self.confirm = None;
        }
        if s["paused"] == true && s["pause_id"] != self.status["pause_id"] {
            self.tab = Tab::Events;
        }
        self.status = s;
        self.prompt = sample.prompt;
        self.offline = false;
        self.refreshing = false;
        self.fault = sample.error;
        self.inspector.append(&sample.rows)?;
        if let Some(bytes) = sample.frame
            && bytes != self.pixels
        {
            let frame = image(&bytes);
            self.pixels = bytes;
            let opts = egui::TextureOptions::NEAREST;
            if let Some(tex) = self.screen.as_mut() {
                tex.set(frame, opts);
            } else {
                self.screen = Some(ctx.load_texture("panel", frame, opts));
            }
        }
        Ok(())
    }
    pub fn update(&mut self, ctx: &egui::Context, selected: bool) {
        if let Some(result) = Job::take(&mut self.browse) {
            match result {
                Ok(Some(v)) => self.tests.path = v,
                Ok(None) => (),
                Err(e) => self.message = e.to_string(),
            }
        }
        if let Some(Err(e)) = Job::take(&mut self.cancel) {
            self.message = e.to_string();
        }
        if let Some(result) = Job::take(&mut self.command) {
            self.activity = None;
            self.next = Instant::now();
            // A read begun before the action must never enable a second response.
            self.sample = None;
            self.refreshing = true;
            match result {
                Err(e) => self.message = e.to_string(),
                Ok(row) if row["process"] == false => {
                    self.refreshing = false;
                    self.offline = false;
                    self.status = row;
                    self.clear_frame();
                    return;
                }
                Ok(_) => (),
            }
        }
        if let Some(result) = Job::take(&mut self.sample) {
            match result {
                Ok(sample) => {
                    if let Err(e) = self.accept(ctx, sample) {
                        self.fault = Some(e.to_string())
                    }
                }
                Err(e) => {
                    if self.status["process"] == false {
                        return;
                    }
                    self.offline = true;
                    self.fault = Some(e.to_string());
                    self.clear_frame();
                }
            }
        }
        if self.sample.is_some()
            || (!self.present && (self.state() == State::Stopped || self.offline && !selected))
        {
            return;
        }
        // An input repaint consumes the previous timer even when no poll is due.
        if self.next > Instant::now() {
            ctx.request_repaint_after(self.next.saturating_duration_since(Instant::now()));
            return;
        }
        let path = self.path.clone();
        let owner = self.status["session"].clone();
        let cursor = self.inspector.cursor();
        let frame = selected && self.tab == Tab::Workspace;
        let interval = if self.offline {
            1000
        } else if !selected {
            400
        } else if frame && self.status["panel"] == true {
            50
        } else {
            140
        };
        self.next = Instant::now() + Duration::from_millis(interval);
        ctx.request_repaint_after(Duration::from_millis(interval));
        self.sample = Some(Job::spawn(ctx, move || {
            observe(&path, &owner, cursor, frame)
        }));
    }
}

fn command(s: &Value, mut q: Value) -> Value {
    q["session"] = s["session"].clone();
    q["attachment"] = s["attachment"].clone();
    if q["action"] == "take-control" {
        q["control_epoch"] = s["control_epoch"].clone();
    } else if q["action"] == "resume" {
        q["pause_id"] = s["pause_id"].clone();
    }
    if matches!(
        q["action"].as_str(),
        Some("touch" | "deny" | "press" | "button")
    ) {
        q["request"] = s["request"].clone();
    }
    q
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
