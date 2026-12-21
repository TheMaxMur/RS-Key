// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;
use pixels::{Frame, Screen};
use std::thread::sleep;

pub(super) fn metric(info: &Value, field: &str) -> Result<u64> {
    Ok(info[field]
        .as_str()
        .context("missing display counter")?
        .parse()?)
}
fn wait(engine: &mut Engine, condition: impl Fn(&Frame) -> bool) -> Result<()> {
    let until = Instant::now() + Duration::from_secs(250);
    loop {
        if condition(&Frame::from(&read(engine)?)) {
            return Ok(());
        }
        ensure!(Instant::now() < until, "display prompt timed out");
        sleep(Duration::from_millis(100));
    }
}
pub fn advance(engine: &mut Engine, field: &str, n: u64) -> Result<()> {
    advance_until(engine, field, n, |_| Ok(true))
}
pub(super) fn dismissed(engine: &mut Engine, previous: &Screen) -> Result<()> {
    advance_until(engine, "touch_reports", STABLE_REPORTS, |engine| {
        let next = Frame::from(&read(engine)?).describe();
        Ok(next.is_none_or(|s| s.kind != previous.kind || s.purpose != previous.purpose))
    })
}
fn advance_until(
    engine: &mut Engine,
    field: &str,
    n: u64,
    ready: impl Fn(&mut Engine) -> Result<bool>,
) -> Result<()> {
    let until = Instant::now() + Duration::from_secs(60);
    let start = info(engine)?;
    let target = metric(&start, field)?.saturating_add(n);
    loop {
        sleep(Duration::from_millis(25));
        let current = info(engine)?;
        ensure!(
            start["power_ups"] == current["power_ups"],
            "stale: display rebooted"
        );
        if metric(&current, field)? >= target {
            if ready(engine)? {
                return Ok(());
            }
            ensure!(Instant::now() < until, "denied prompt did not close");
        } else {
            ensure!(Instant::now() < until, "touch controller did not advance");
        }
    }
}
fn tap(engine: &mut Engine, x: u32, y: u32, ms: u64) -> Result<()> {
    engine.panel(&format!("panel-touch {x} {y} {ms}"))?;
    advance(engine, "emulated_ns", (ms + 110) * 1_000_000)
}
fn digits(engine: &mut Engine, pin: &str, purpose: &str) -> Result<()> {
    ensure!(
        !pin.is_empty() && pin.len() <= 63 && pin.bytes().all(|c| c.is_ascii_digit()),
        "expected numeric device PIN"
    );
    let scope = if purpose == "unlock" {
        tap(engine, 120, 200, 320)?;
        wait(engine, |f| {
            f.describe().is_some_and(|s| s.purpose == "device")
        })?;
        "device"
    } else {
        purpose
    };
    advance(engine, "touch_reports", STABLE_REPORTS)?;
    for ch in pin.bytes().map(Some).chain([None]) {
        let pad = Frame::from(&read(engine)?)
            .describe()
            .filter(|s| s.purpose == scope)
            .and_then(|s| s.pad)
            .context("stale: keypad changed")?;
        let (x, y) = ch.map_or((191, 273), |c| pad[usize::from(c - b'0')]);
        tap(engine, x, y, 90)?;
    }
    Ok(())
}
pub fn apply(engine: &mut Engine, screen: &Screen, op: &str, q: &Value) -> Result<()> {
    advance(engine, "touch_reports", STABLE_REPORTS)?;
    ensure!(
        Frame::from(&read(engine)?).describe().as_ref() == Some(screen),
        "stale: prompt changed"
    );
    match (op, screen.kind) {
        ("select", "selection") => match q["choice"].as_str() {
            Some("set") => tap(engine, 120, 200, 320),
            Some("skip") => tap(engine, 120, 272, 320),
            _ => bail!("invalid panel choice"),
        },
        ("enter-pin", "pin") => digits(
            engine,
            q["pin"].as_str().context("missing PIN")?,
            screen.purpose,
        ),
        ("approve", "confirmation") => tap(
            engine,
            170,
            272,
            if screen.purpose == "hold" { 1100 } else { 140 },
        ),
        ("deny", "confirmation") => tap(engine, 50, 272, 140),
        ("deny", "pin") if screen.purpose != "unlock" => tap(engine, 28, 23, 140),
        _ => bail!("unsupported: action does not match prompt"),
    }
}
pub fn prepare(engine: &mut Engine, pin: &str, verify: bool) -> Result<()> {
    let expected = if verify { "unlock" } else { "onboarding" };
    wait(engine, |frame| {
        frame.describe().is_some_and(|s| s.purpose == expected)
    })
    .context("initial display")?;
    advance(engine, "touch_reports", STABLE_REPORTS)?;
    if verify {
        digits(engine, pin, "unlock")?;
    } else {
        tap(engine, 120, 200, 320)?;
        for label in ["Choose a PIN", "Re-enter to confirm"] {
            wait(engine, |frame| frame.label(label)).context(label)?;
            digits(engine, pin, "device")?;
        }
    }
    wait(engine, |frame| frame.label("Device PIN set")).context("waiting for home")
}
