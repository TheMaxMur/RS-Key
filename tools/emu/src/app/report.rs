// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Device observations only. An application owns its assertions and test verdicts.
use super::*;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};
const MAX: usize = 4096;
const MAX_BYTES: u64 = 4 * 1024 * 1024;
pub struct Recording {
    pub directory: PathBuf,
    data: Value,
    rows: Vec<Value>,
    omitted: u64,
    start: Instant,
}
impl Recording {
    pub fn new(root: &Path, session: &str, build: &Value, transport: &str) -> Result<Self> {
        let mut directory = std::path::absolute(root)?.join(session);
        if directory.exists() {
            directory.set_file_name(id()?);
        }
        store::private(&directory)?;
        ensure!(
            directory.read_dir()?.next().is_none(),
            "recording already exists"
        );
        let mut data = json!({"version":2,"session":session,"build":build,"transport":transport,
            "backend":build["backend"],"clock":"monotonic-ms","os":std::env::consts::OS,"arch":std::env::consts::ARCH,
            "started":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs()});
        if let Ok(source) = std::env::var("CFBK_EMU_SOURCE_SESSION")
            && source.len() == 32
            && source.bytes().all(|c| c.is_ascii_hexdigit())
        {
            data["source_session"] = json!(source);
        }
        let mut r = Self {
            directory,
            data,
            rows: vec![],
            omitted: 0,
            start: Instant::now(),
        };
        r.add(&json!({"event":"start"}));
        r.save(false)?;
        Ok(r)
    }
    pub fn add(&mut self, row: &Value) {
        if let Some(n) = row["attempt"].as_u64() {
            self.data["attempt"] = json!(n);
        }
        if self.rows.len() >= MAX - 1 {
            self.omitted += 1;
            return;
        }
        self.rows.push(sample(
            row,
            self.rows.last(),
            self.start.elapsed().as_millis(),
        ));
    }
    pub fn save(&mut self, complete: bool) -> Result<()> {
        self.data["complete"] = json!(complete);
        self.data["truncated"] = json!(self.omitted != 0);
        self.data["omitted"] = json!(self.omitted);
        self.data["duration_ms"] = json!(self.start.elapsed().as_millis());
        self.data["stats"] = summary(&self.rows);
        self.data["events"] = Value::Array(self.rows.clone());
        let data = serde_json::to_string(&self.data)?;
        ensure!(
            data.len() <= MAX_BYTES as usize,
            "device recording too large"
        );
        let html =
            include_str!("report.html").replace("REPORT_JSON", &data.replace('<', "\\u003c"));
        let mut archive = ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let manifest = serde_json::to_string(&json!({"format":"cfbk-emu","version":2,
            "files":{"report.json":"device configuration, summary and events","index.html":"offline viewer"},
            "origin":self.data["build"]["origin"],"custom_image":self.data["build"]["custom_image"],
            "private_state_included":false}))?;
        for (name, bytes) in [
            ("manifest.json", manifest.as_bytes()),
            ("report.json", data.as_bytes()),
            ("index.html", html.as_bytes()),
        ] {
            if name != "manifest.json" {
                write(&self.directory, name, bytes)?;
            }
            archive.start_file(name, SimpleFileOptions::default())?;
            archive.write_all(bytes)?;
        }
        write(
            &self.directory,
            "trace.zip",
            &archive.finish()?.into_inner(),
        )?;
        self.data["events"] = Value::Null;
        Ok(())
    }
    pub fn finish(mut self, normal: bool) -> Result<()> {
        let mut terminal =
            json!({"event":if normal{"stopped"}else{"lost"},"ms":self.start.elapsed().as_millis()});
        if self.omitted == 0 {
            terminal = sample(
                &terminal,
                self.rows.last(),
                self.start.elapsed().as_millis(),
            );
        } else {
            terminal["gap"] = json!(self.omitted);
        }
        self.rows.push(terminal);
        self.save(normal)
    }
}
pub(super) fn sample(row: &Value, previous: Option<&Value>, ms: u128) -> Value {
    let mut item = json!({"ms":ms,"event":row["event"]});
    for key in [
        "seq",
        "attachment",
        "request",
        "down",
        "iteration",
        "attempt",
        "controller",
        "control_epoch",
        "fault",
        "step",
        "elapsed_ms",
        "elapsed_us",
        "completed",
        "count",
        "kind",
        "purpose",
        "protocol",
        "applet",
        "operation",
        "request_seq",
        "origin_seq",
        "status_code",
        "result",
        "length",
        "endpoint",
        "up",
        "uv",
        "rk",
        "credential_count",
        "action",
        "usb",
        "waiting",
        "interval_ms",
        "timeout_s",
    ] {
        if let Some(value) = row.get(key) {
            item[key] = value.clone();
        }
    }
    let before = previous
        .map(|r| r["after"].clone())
        .unwrap_or_else(|| json!({"usb":false,"attachment":0,"waiting":false}));
    let mut after = before.clone();
    for field in [
        "usb",
        "attachment",
        "down",
        "waiting",
        "controller",
        "control_epoch",
        "fault",
    ] {
        if let Some(value) = row.get(field) {
            after[field] = value.clone();
        }
    }
    match row["event"].as_str() {
        Some("waiting" | "prompt") => {
            after["waiting"] = json!(true);
            after["request"] = row["request"].clone();
            if row["event"] == "waiting" || row["purpose"] == "button" {
                after["presence_indicator"] = json!(true);
            } else {
                after["screen"] = if row["purpose"] == "onboarding" {
                    json!("onboarding")
                } else {
                    Value::Null
                };
            }
        }
        Some("confirmed" | "cancelled" | "denied" | "timeout" | "prompt-closed") => {
            after["waiting"] = json!(false);
            after["request"] = Value::Null;
            if after["presence_indicator"] == true {
                after["presence_indicator"] = json!(false);
            }
            after["screen"] = Value::Null;
        }
        Some("recording") => {
            after["request"] = row["request"].clone();
            if row["purpose"] == "onboarding" {
                after["screen"] = json!("onboarding");
            } else if row["purpose"] == "button" {
                after["presence_indicator"] = row["waiting"].clone();
            }
        }
        _ => {}
    }
    item["before"] = before;
    item["after"] = after;

    item
}
fn write(dir: &Path, name: &str, body: &[u8]) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(body)?;
    tmp.persist(dir.join(name))?;
    Ok(())
}
fn summary(rows: &[Value]) -> Value {
    let mut counts = BTreeMap::new();
    let mut requests = BTreeMap::new();
    let mut exchanges = BTreeMap::new();
    let mut latencies = vec![];
    let mut service = vec![];
    let mut unmatched_responses = 0;
    let mut waits = vec![];
    let mut cycles = vec![];
    let mut connects = vec![];
    let mut disconnects = vec![];
    let mut unmatched = 0_u64;
    let mut first_failure = None;
    for row in rows {
        let Some(event) = row["event"].as_str() else {
            continue;
        };
        // The worker clock includes confirmation time. Only exchanges with
        // no observed prompt can be used to estimate device service latency.
        match event {
            "usb-request" => {
                if let Some(seq) = row["seq"].as_u64() {
                    exchanges.insert(seq, !requests.is_empty());
                }
            }
            "waiting" | "prompt" => {
                for waits in exchanges.values_mut() {
                    *waits = true;
                }
            }
            "usb-response" => {
                match row["request_seq"]
                    .as_u64()
                    .and_then(|seq| exchanges.remove(&seq))
                {
                    Some(waited) => {
                        if let Some(us) = row["elapsed_us"].as_u64() {
                            latencies.push(us);
                            if !waited {
                                service.push(us);
                            }
                        }
                    }
                    None => unmatched_responses += 1,
                }
            }
            _ => {}
        }
        if let Some(n) = row["elapsed_ms"].as_u64() {
            match event {
                "cycle-ready" => cycles.push(n),
                "connected" => connects.push(n),
                "disconnected" => disconnects.push(n),
                _ => {}
            }
        }
        if first_failure.is_none()
            && matches!(
                event,
                "restore-failed"
                    | "cycle-failed"
                    | "cycle-timeout"
                    | "connect-failed"
                    | "disconnect-failed"
                    | "backend-failed"
                    | "lost"
            )
        {
            first_failure = Some(
                json!({"event":event,"ms":row["ms"],"iteration":row["iteration"],"seq":row["seq"]}),
            );
        }
        *counts.entry(event).or_insert(0_u64) += 1;
        if let (Some(request), Some(ms)) = (row["request"].as_str(), row["ms"].as_u64()) {
            match event {
                "waiting" | "prompt" => {
                    requests.entry(request).or_insert(ms);
                }
                "confirmed" | "denied" | "cancelled" | "timeout" | "prompt-closed" => {
                    if let Some(t) = requests.remove(request) {
                        waits.push(ms.saturating_sub(t))
                    } else {
                        unmatched += 1;
                    }
                }
                _ => {}
            }
        }
    }
    fn timings(mut values: Vec<u64>) -> Value {
        values.sort_unstable();
        let quantile =
            |percent: usize| values.get((values.len() * percent).div_ceil(100).saturating_sub(1));
        json!({"n":values.len(),"median":quantile(50),"p95":quantile(95),"max":values.last()})
    }
    json!({"counts":counts,"usb_service_us":timings(service),"usb_exchange_us":timings(latencies),
        "open_exchanges":exchanges.len(),"unmatched_responses":unmatched_responses,"connect_ms":timings(connects),"disconnect_ms":timings(disconnects),
        "first_failure":first_failure,"open_requests":requests.len(),"unmatched_ends":unmatched,"presence_ms":timings(waits),"reconnect_ms":timings(cycles)})
}
pub fn load(path: &Path) -> Result<Value> {
    let mut file = path.to_owned();
    if path.is_dir() {
        file = path.join("report.json");
        if !file.exists() {
            let found = fs::read_dir(path)?
                .filter_map(|e| e.ok())
                .map(|e| e.path().join("report.json"))
                .filter(|p| p.is_file())
                .collect::<Vec<_>>();
            ensure!(found.len() == 1, "select one recording directory");
            file = found[0].clone();
        }
    }
    let mut data = vec![];
    let input = File::open(&file)?;
    if file.extension().is_some_and(|s| s == "zip") {
        let mut zip = ZipArchive::new(input)?;
        let name = if zip
            .file_names()
            .any(|n| n.is_ok_and(|name| name == "report.json"))
        {
            "report.json"
        } else {
            "trace.json"
        };
        zip.by_name(name)?
            .take(MAX_BYTES + 1)
            .read_to_end(&mut data)?;
    } else {
        input.take(MAX_BYTES + 1).read_to_end(&mut data)?;
    }
    ensure!(data.len() <= MAX_BYTES as usize, "report too large");
    let value: Value = serde_json::from_slice(&data)?;
    ensure!(
        matches!(value["version"].as_u64(), Some(1 | 2)),
        "unsupported report version"
    );
    let rows = value["events"].as_array().context("missing events")?;
    let mut last = 0;
    for row in rows {
        let ms = row["ms"].as_u64().context("missing event timestamp")?;
        ensure!(
            row["event"].is_string() && ms >= last,
            "invalid event order"
        );
        last = ms;
    }
    ensure!(
        !rows.is_empty() && rows.len() <= MAX,
        "invalid timeline size"
    );
    Ok(value)
}
pub fn show(path: &Path, timeline: bool) -> Result<Value> {
    let mut data = load(path)?;
    if !timeline {
        data["stats"] = summary(data["events"].as_array().context("events")?);
        data.as_object_mut().context("report")?.remove("events");
        data["source"] = json!(path);
    }
    Ok(data)
}
#[derive(Clone, Copy, ValueEnum)]
pub enum Language {
    Cli,
    Python,
    TypeScript,
}

fn template(event: &str, lang: Language) -> Option<&'static str> {
    let lines = match event {
        "connected" => ["cfbk-emu connect", "key.connect()", "await key.connect()"],
        "disconnected" => [
            "cfbk-emu disconnect",
            "key.disconnect()",
            "await key.disconnect()",
        ],
        "confirmed" => [
            "cfbk-emu touch",
            "key.touch(key.wait_for_touch())",
            "await key.presence().touch()",
        ],
        "denied" => [
            "cfbk-emu deny",
            "key.deny(key.wait_for_touch())",
            "await key.presence().deny()",
        ],
        "restore" => ["cfbk-emu restore", "key.restore()", "await key.restore()"],
        "power-cycle" => [
            "cfbk-emu restart",
            "key.power_cycle()",
            "await key.powerCycle()",
        ],
        "enter-pin" => [
            "cfbk-emu enter-pin --pin-file <private-file>",
            "key.pin(purpose).enter(test_pin)",
            "await key.pin(purpose).enter(testPin)",
        ],
        _ => return None,
    };
    Some(match lang {
        Language::Cli => lines[0],
        Language::Python => lines[1],
        Language::TypeScript => lines[2],
    })
}

pub fn codegen(path: &Path, language: Language) -> Result<()> {
    let data = load(path)?;
    let mut disconnected = false;
    let rows = data["events"].as_array().context("events")?;
    for (i, row) in rows.iter().enumerate() {
        let mut event = row["event"].as_str().unwrap_or_default();
        if event == "disconnected"
            && rows
                .get(i + 1)
                .is_some_and(|next| next["event"] == "stopped")
        {
            continue;
        }
        if event == "connected" && !disconnected {
            continue;
        }
        if event == "connected" || event == "disconnected" {
            disconnected = event == "disconnected";
        }
        if event == "input" && row["action"] == "enter-pin" {
            event = "enter-pin";
        }
        if let Some(line) = template(event, language) {
            println!("{line}");
        }
    }
    Ok(())
}

pub fn compare(original: &Path, repeat: &Path) -> Result<Value> {
    let a = load(original)?;
    let b = load(repeat)?;
    let left = a["events"].as_array().context("events")?;
    let right = b["events"].as_array().context("events")?;
    let mut differences = 0;
    let mut first = None;
    for i in 0..left.len().max(right.len()) {
        let l = &a["events"][i];
        let r = &b["events"][i];
        if ["event", "action", "purpose", "iteration", "usb", "down"]
            .iter()
            .any(|k| l[*k] != r[*k])
        {
            differences += 1;
            first.get_or_insert(i);
        }
    }
    let changed: Vec<_> = ["os", "arch", "transport", "backend", "build"]
        .into_iter()
        .filter(|k| a[*k] != b[*k])
        .collect();
    Ok(
        json!({"configuration_changes":changed,"first_difference":first,"different_events":differences,
        "duration_ms":[a["duration_ms"],b["duration_ms"]],"stats":[summary(left),summary(right)],
        "full_history":a["complete"]==true && b["complete"]==true && a["truncated"]==false && b["truncated"]==false}),
    )
}

mod guide;
pub use guide::follow;

pub fn reproduce(path: &Path, mut key: NewKey, check_only: bool) -> Result<Value> {
    let data = load(path)?;
    ensure!(data["version"] == 2, "legacy trace is view-only");
    ensure!(
        key.store.is_none(),
        "reproduction must use a disposable copy"
    );
    let source = data["session"].as_str().context("missing source session")?;
    ensure!(
        source.len() == 32 && source.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid source session"
    );
    ensure!(
        data["os"] == std::env::consts::OS && data["arch"] == std::env::consts::ARCH,
        "different platform"
    );
    key.backend = match data["backend"].as_str() {
        Some("native") => Backend::Native,
        Some("picoem") => Backend::Picoem,
        _ => bail!("unknown backend"),
    };
    let origin = &data["build"]["origin"];
    ensure!(
        origin != "snapshot" || key.restore.is_some(),
        "supply the original --restore snapshot separately"
    );
    ensure!(
        origin != "profile" || key.restore.is_some() || key.profile.is_some(),
        "supply the original --profile or --restore snapshot separately"
    );
    ensure!(
        data["build"]["custom_image"] != true || key.image.is_some(),
        "supply the recorded --image separately"
    );
    ensure!(
        origin == "factory" || origin == "snapshot" || origin == "profile",
        "missing initial configuration"
    );
    ensure!(
        data["transport"]
            == if key.usbredir.is_some() {
                "usbredir"
            } else {
                "usbip"
            },
        "different transport"
    );
    ensure!(
        data["build"]["host"] == (!key.export_only && key.usbredir.is_none()),
        "different host attachment policy"
    );
    if key.profile.is_none()
        && key.restore.is_none()
        && key.board.is_none()
        && data["build"]["board"] == profile::DISPLAY
    {
        key.board = Some("display".into());
    }
    ensure!(
        data["build"]["auto_touch_ms"].as_u64().unwrap_or_default() == u64::from(key.auto_touch_ms),
        "different automatic response delay"
    );
    if let Some(id) = data["build"]["build_id"].as_str() {
        ensure!(
            key.build_id.as_deref().is_none_or(|s| s == id),
            "different build id"
        );
        key.build_id = Some(id.into());
    }
    let build = profile::resolve(&key)?;
    for field in [
        "sha256",
        "board",
        "features",
        "interfaces",
        "presence",
        "vid",
        "pid",
    ] {
        ensure!(
            data["build"][field] == build.metadata[field],
            "different build: {field}"
        );
    }
    for field in ["build_id", "revision", "source_hash", "enabled", "target"] {
        if let Some(recorded) = data["build"].get(field) {
            ensure!(
                *recorded == build.metadata[field],
                "different build: {field}"
            );
        }
    }
    if check_only {
        return Ok(json!({"source_session":source,"backend":key.backend.name(),
            "transport":data["transport"],"build":build.metadata,"started":false,
            "mode":if key.restore.is_some() {"snapshot"} else {"configuration"},
            "steps":guide::plan(&data)?}));
    }
    if key.record.is_none() {
        key.record = Some(PathBuf::from("artifacts"));
    }
    let mut result = spawn_owner(&key, Some(source))?;
    result["source_session"] = data["session"].clone();
    result["mode"] = json!(if key.restore.is_some() {
        "snapshot"
    } else {
        "configuration"
    });
    result["instructions"] =
        json!("Open the timeline and perform the application steps again. No input was replayed.");
    Ok(result)
}

#[cfg(test)]
#[path = "report_tests.rs"]
mod tests;
