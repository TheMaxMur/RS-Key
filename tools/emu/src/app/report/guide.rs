// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Compare device observations from a new owner. Never execute recorded commands.
use super::*;

fn observation(row: &Value) -> Option<Value> {
    let name = row["event"].as_str()?;
    match name {
        "connected" | "disconnected" | "restore" | "power-cycle" | "confirmed" | "denied"
        | "cancelled" | "timeout" | "step" | "prompt-closed" => Some(json!({"event":name})),
        "input" => Some(json!({"event":name,"action":row["action"]})),
        "button" => Some(json!({"event":name,"down":row["down"]})),
        "prompt" => Some(json!({"event":name,"kind":row["kind"],"purpose":row["purpose"]})),
        _ => None,
    }
}

pub(super) fn plan(data: &Value) -> Result<Vec<Value>> {
    let rows = data["events"].as_array().context("missing events")?;
    let mut steps = rows.iter().filter_map(observation).collect::<Vec<_>>();
    // Stopping the original owner unplugged USB as part of teardown.
    if rows.last().is_some_and(|r| r["event"] == "stopped")
        && steps.last().is_some_and(|r| r["event"] == "disconnected")
    {
        steps.pop();
    }
    Ok(steps)
}

fn hint(step: &Value, next: Option<&Value>) -> &'static str {
    match step["event"].as_str() {
        Some("prompt") => "Repeat the operation in your application or navigate to the prompt.",
        Some("input" | "button") => "Use the device window or another terminal for input.",
        Some("step") => "Repeat the application step and mark it with cfbk-emu step.",
        Some("disconnected") if next.is_some_and(|e| e["event"] == "restore") => "cfbk-emu restore",
        Some("disconnected") if next.is_some_and(|e| e["event"] == "power-cycle") => {
            "cfbk-emu restart"
        }
        Some(event) => template(event, Language::Cli).unwrap_or("Wait for the device event."),
        None => "Wait for the device event.",
    }
}

pub fn follow(path: &Path, control: &Path, timeout: u64) -> Result<Value> {
    let data = load(path)?;
    ensure!(
        data["complete"] == true && data["truncated"] == false,
        "inspect incomplete recordings with show-trace"
    );
    let status = ipc::request(control, json!({"action":"status"}))?;
    let recording = status["record"].as_str().context("use reproduce first")?;
    let current = load(Path::new(recording))?;
    ensure!(
        current["source_session"].is_string()
            && current["source_session"] == data["session"]
            && current["session"] == status["session"],
        "wrong reproduction session"
    );
    let steps = plan(&data)?;
    let mut matched = 0;
    let mut cursor = 0;
    let mut start = Instant::now();
    let limit = Duration::from_secs(timeout);
    let mut notified = None;
    while let Some(step) = steps.get(matched) {
        if notified != Some(matched) {
            eprintln!(
                "Step {}/{}: {step}  {}",
                matched + 1,
                steps.len(),
                hint(step, steps.get(matched + 1))
            );
            notified = Some(matched);
        }
        let left = limit.saturating_sub(start.elapsed());
        ensure!(!left.is_zero(), "timeout waiting for {step}");
        let rows = ipc::request(
            control,
            json!({"action":"events","session":status["session"],
            "after":cursor,"timeout":left.as_secs_f64().min(1.0)}),
        )?;
        ensure!(start.elapsed() <= limit, "timeout waiting for {step}");
        for row in rows.as_array().context("invalid event list")? {
            cursor = row["seq"].as_u64().context("missing sequence")?;
            if let Some(actual) = observation(row) {
                let Some(expected) = steps.get(matched) else {
                    break;
                };
                ensure!(
                    actual == *expected,
                    "step {}: expected {expected}, observed {actual}",
                    matched + 1
                );
                matched += 1;
                start = Instant::now();
            }
        }
    }
    Ok(json!({"session":status["session"],"matched":matched,"record":recording}))
}
