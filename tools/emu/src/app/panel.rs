// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use engine::Engine;
mod input;
mod pixels;
pub use input::prepare;
use pixels::{Frame, Screen};
fn read(engine: &mut Engine) -> Result<Vec<u8>> {
    let data = engine.panel("panel-read")?;
    ensure!(
        data.is_ascii() && data.len() == 2 * SIZE,
        "incomplete frame"
    );
    Ok((0..SIZE)
        .map(|i| u8::from_str_radix(&data[i * 2..i * 2 + 2], 16))
        .collect::<Result<_, _>>()?)
}

#[derive(Default)]
struct Capture {
    id: String,
    frame: Vec<u8>,
    safe: bool,
}

#[derive(Default)]
pub struct Panel {
    // A continuous desktop viewer must not evict an SDK's in-flight chunks.
    capture: Capture,
    preview: Capture,
    known: bool,
    current: Option<Screen>,
    candidate: Option<(Screen, u64)>,
    consumed: Option<Screen>,
    pub prompt: Value,
    pub touch_pending: bool,
    next: Option<Instant>,
}
pub fn info(engine: &mut Engine) -> Result<Value> {
    let mut row = json!({});
    for pair in engine.panel("panel")?.split_whitespace() {
        let (key, value) = pair.split_once('=').context("invalid panel state")?;
        row[key] = json!(value);
    }
    if row["pwm_enabled"] == "true" && row["backlight"] == "0" {
        row["sleeping"] = json!("true");
    }
    row["input_ready"] =
        json!(row["writes"].as_str() != Some("0") && row["touch_reports"].as_str() != Some("0"));
    Ok(row)
}
pub(super) const WIDTH: usize = 240;
pub(super) const HEIGHT: usize = 320;
pub(super) const SIZE: usize = WIDTH * HEIGHT * 2;
const STABLE_REPORTS: u64 = 2;
impl Panel {
    pub fn new(known: bool) -> Self {
        Self {
            known,
            ..Default::default()
        }
    }
    pub fn invalidate(&mut self) {
        self.candidate = None;
        self.current = None;
        self.capture.id.clear();
        self.preview.id.clear();
        self.prompt = Value::Null;
        self.next = None;
    }
    pub fn observe(&mut self, engine: &mut Engine, session: &str, attachment: u64) -> Result<()> {
        if self.next.is_some_and(|t| t > Instant::now()) {
            return Ok(());
        }
        let state = info(engine)?;
        self.touch_pending = state["touch_pending"] == "true";
        let screen = if state["sleeping"] == "false" && state["input_ready"] == true {
            Frame::from(&read(engine)?).describe()
        } else {
            None
        };
        self.sample(
            screen,
            input::metric(&state, "touch_reports")?,
            session,
            attachment,
        )
    }

    fn sample(
        &mut self,
        screen: Option<Screen>,
        reports: u64,
        session: &str,
        attachment: u64,
    ) -> Result<()> {
        // Prompt recognition reads the whole screen. Leave time for control
        // clients between samples, even if a read overran the interval.
        self.next = Some(Instant::now() + Duration::from_millis(50));
        if screen.is_none() {
            self.candidate = None;
            self.consumed = None;
        }
        if self.current == screen {
            return Ok(());
        }
        self.current = None;
        self.prompt = Value::Null;
        let candidate = self.candidate.take();
        if let Some(screen) = screen
            && Some(&screen) != self.consumed.as_ref()
        {
            // A partial redraw can already have a readable keypad while the
            // footer still belongs to the previous prompt.
            let since = candidate
                .filter(|(prior, at)| *prior == screen && *at <= reports)
                .map_or(reports, |(_, at)| at);
            if reports - since < STABLE_REPORTS {
                self.candidate = Some((screen, since));
                return Ok(());
            }
            let (actions, choices) = match screen.kind {
                "pin" if screen.purpose == "unlock" => (vec!["enter-pin"], vec![]),
                "pin" => (vec!["enter-pin", "deny"], vec![]),
                "selection" => (vec!["select"], vec!["set", "skip"]),
                _ => (vec!["approve", "deny"], vec![]),
            };
            self.prompt = json!({"request":format!("{session}/{attachment}/{}",id()?),"session":session,"attachment":attachment,"kind":screen.kind,"purpose":screen.purpose,"actions":actions,"choices":choices});
            self.current = Some(screen);
        }
        Ok(())
    }
    fn consume(
        &mut self,
        op: &str,
        wait_for_dismissal: impl FnOnce(&Screen) -> Result<()>,
    ) -> Result<()> {
        self.consumed = self.current.take();
        self.invalidate();
        // A second identical request can arrive before the first redraw.
        // Keep the old prompt spent even if the display stops responding.
        if op == "deny" {
            wait_for_dismissal(self.consumed.as_ref().context("missing prompt")?)?;
            self.consumed = None;
        }
        Ok(())
    }
    pub fn action(&mut self, engine: &mut Engine, op: &str, q: &Value) -> Result<Value> {
        match op {
            "select" | "enter-pin" | "approve" | "deny" => {
                let screen = self.current.as_ref().context("stale: no active prompt")?;
                ensure!(
                    self.prompt["request"] == q["request"],
                    "stale: prompt changed"
                );
                input::apply(engine, screen, op, q)?;
                self.consume(op, |previous| input::dismissed(engine, previous))?;
            }
            "panel" => return info(engine),
            "frame" => {
                let capture = if q["preview"] == true {
                    &mut self.preview
                } else {
                    &mut self.capture
                };
                let offset = q
                    .get("offset")
                    .map_or(Some(0), Value::as_u64)
                    .context("invalid offset")? as usize;
                ensure!(offset < SIZE, "invalid frame offset");
                if offset == 0 {
                    capture.id.clear();
                    capture.frame = read(engine)?;
                    capture.safe = q["safe"] == true;
                    if capture.safe {
                        ensure!(
                            self.known
                                && Frame::from(&capture.frame)
                                    .describe()
                                    .is_some_and(|s| s.purpose == "onboarding")
                                && capture.frame == read(engine)?,
                            "forbidden: only stable onboarding may be saved"
                        );
                    }
                    capture.id = id()?;
                }
                ensure!(
                    q["safe"] != true || capture.safe,
                    "forbidden: unclassified screen"
                );
                ensure!(
                    !capture.id.is_empty() && (offset == 0 || q["frame"] == capture.id),
                    "stale: frame expired"
                );
                return Ok(
                    json!({"frame":capture.id,"safe":capture.safe,"width":WIDTH,"height":HEIGHT,"format":"rgb565be","size":SIZE,
                "offset":offset,"data":STANDARD.encode(&capture.frame[offset..(offset+32768).min(SIZE)])}),
                );
            }
            "wake" => {
                engine.panel("panel-wake down")?;
                let result = input::advance(engine, "emulated_ns", 180_000_000);
                engine.panel("panel-wake up")?;
                result?;
            }
            "press" => {
                let (x, y, ms) = (
                    q["x"].as_u64().context("missing x")?,
                    q["y"].as_u64().context("missing y")?,
                    q["duration"].as_u64().context("missing duration")?,
                );
                ensure!(
                    x < WIDTH as u64 && y < HEIGHT as u64 && (1..=60000).contains(&ms),
                    "invalid display contact"
                );
                engine.panel(&format!("panel-touch {x} {y} {ms}"))?;
                self.touch_pending = true;
            }
            "release" => {
                engine.panel("panel-release")?;
            }
            _ => bail!("unsupported: unknown panel action"),
        }
        self.capture.id.clear();
        self.preview.id.clear();
        Ok(json!({"delivered":true}))
    }
}
