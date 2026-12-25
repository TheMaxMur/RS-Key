// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use engine::Engine;
use report::Recording;
use std::collections::VecDeque;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread::sleep;

// Reserve the top bit of a JSON safe integer for client-selected breakpoints.
const CLIENT_PAUSE_IDS: std::ops::Range<u64> = (1 << 52)..(1 << 53);

struct Series {
    worker: std::thread::ThreadId,
    count: u64,
    completed: u64,
    started: Instant,
    next: Instant,
    deadline: Instant,
    interval: Duration,
    cancelled: bool,
}

pub struct Owner {
    series: Option<Series>,
    options: NewKey,
    build: profile::Build,
    storage: store::Workspace,
    host: Option<host::Host>,
    engine: Option<Engine>,
    session: String,
    created: Instant,
    seq: u64,
    attempt: Option<u32>,
    attachment: u64,
    connected: bool,
    pending: Option<String>,
    automatic: Option<(Instant, u64)>,
    controller: Option<&'static str>,
    fault: bool,
    interrupted: bool,
    pause_id: Option<u64>,
    control_epoch: u64,
    reconnect: bool,
    lease: Option<(String, Instant)>,
    down: Option<Instant>,
    exchanges: std::collections::BTreeMap<u64, u64>,
    queue: VecDeque<Value>,
    record: Option<Recording>,
    panel: panel::Panel,
    stopped: bool,
    check_at: Instant,
    save_at: Instant,
    external: bool,
    exported: bool,
}

impl Owner {
    fn new(options: NewKey) -> Result<Self> {
        let mut build = profile::resolve(&options)?;
        build.metadata["factory"] = json!(
            options.profile.is_none()
                && options.store.is_none()
                && options.restore.is_none()
                && options.image.is_none()
        );
        build.metadata["origin"] = json!(if options.restore.is_some() || options.store.is_some() {
            "snapshot"
        } else if options.profile.is_some() {
            "profile"
        } else {
            "factory"
        });
        build.metadata["custom_image"] = json!(options.image.is_some());
        build.metadata["host"] = json!(options.usbredir.is_none() && !options.export_only);
        let mut storage = store::Workspace::open(&options, &build)?;
        let external = options.export_only || options.usbredir.is_some();
        if build.settings != json!({}) || build.phy != cfbk_phy::PhyData::default() {
            super::provision::apply(&options, &build, &storage.root)?;
            build.settings = Value::Null;
        }
        storage.commit(&build, &options)?;
        if options.store.is_none() {
            storage.freeze()?;
        }
        let session = id()?;
        build.metadata["device_id"] = json!(options.device.as_ref().unwrap_or(&session));
        let transport = if options.usbredir.is_some() {
            "usbredir"
        } else {
            "usbip"
        };
        let record = options
            .record
            .as_ref()
            .map(|dir| Recording::new(dir, &session, &build.metadata, transport))
            .transpose()?;
        let mut owner = Self {
            series: None,
            options,
            session,
            build,
            storage,
            external,
            exported: false,
            record,
            host: None,
            engine: None,
            created: Instant::now(),
            seq: 0,
            attempt: None,
            attachment: 0,
            connected: false,
            pending: None,
            automatic: None,
            controller: None,
            fault: false,
            interrupted: false,
            pause_id: None,
            control_epoch: 0,
            reconnect: true,
            lease: None,
            down: None,
            exchanges: Default::default(),
            queue: VecDeque::new(),
            panel: panel::Panel::default(),
            stopped: false,
            check_at: Instant::now(),
            save_at: Instant::now(),
        };
        if owner.options.device.is_some() && owner.storage.begin_session()? {
            owner.interrupted = true;
            owner.event("previous-session-interrupted", json!({}));
        }
        owner.boot()?;
        Ok(owner)
    }
    fn boot(&mut self) -> Result<()> {
        let engine = Engine::spawn(&self.options, &self.build, &self.storage.root)?;
        self.engine = Some(engine);
        self.panel = panel::Panel::new(self.options.image.is_none());
        self.exported = false;
        if self.build.display && self.options.backend == Backend::Picoem {
            self.event("panel-starting", json!({}));
            return Ok(());
        }
        self.attach_export()
    }
    fn attach_export(&mut self) -> Result<()> {
        let deadline = self.deadline();
        self.engine
            .as_mut()
            .context("missing backend")?
            .ready(deadline, &self.build.usb)?;
        self.exported = true;
        let reconnect = std::mem::replace(&mut self.reconnect, true);
        self.event("listening", json!({}));
        if !self.external && reconnect {
            self.connect()?
        }
        Ok(())
    }
    fn deadline(&self) -> Instant {
        Instant::now() + Duration::from_secs(self.options.timeout_seconds())
    }
    fn engine(&mut self) -> Result<&mut Engine> {
        self.engine.as_mut().context("lost: backend is offline")
    }
    fn event(&mut self, event: &str, mut row: Value) {
        self.seq += 1;
        row["event"] = json!(event);
        row["ms"] = json!(self.created.elapsed().as_millis());
        row["seq"] = json!(self.seq);
        row["attachment"] = json!(self.attachment);
        row["session"] = json!(self.session);
        row["usb"] = json!(self.connected);
        row["controller"] = json!(self.controller);
        row["control_epoch"] = json!(self.control_epoch);
        row["fault"] = json!(self.fault);
        if let Some(attempt) = self.attempt {
            row["attempt"] = json!(attempt);
        }
        if let Some(active) = &self.series {
            row["iteration"] = json!(active.completed + 1);
        }
        if let Some(record) = &mut self.record {
            record.add(&row);
        }
        if self.queue.len() >= 128 {
            self.queue.pop_front();
        }
        self.queue.push_back(row)
    }
    fn pending_end(&mut self, event: &str) {
        self.automatic = None;
        if let Some(request) = self.pending.take() {
            self.event(event, json!({"request":request}));
        }
    }
    fn connection(&mut self, attached: bool, started: Option<Instant>) {
        if self.connected == attached {
            return;
        }
        let request = self.pending.clone();
        self.pending_end("cancelled");
        if let Some(id) = self.pause_id.take() {
            self.event("pause-interrupted", json!({"pause_id":id}));
        }
        self.exchanges.clear();
        self.panel.invalidate();
        self.connected = attached;
        if attached {
            self.attachment += 1;
        }
        let mut detail = json!({"request":request});
        if let Some(at) = started {
            detail["elapsed_ms"] = json!(at.elapsed().as_millis());
        }
        self.event(
            if attached {
                "connected"
            } else {
                "disconnected"
            },
            detail,
        );
        if attached && let Some(host) = &self.host {
            self.event(
                "ready",
                json!({"hid":host.ports.hid,"reader":host.ports.reader}),
            );
        }
    }
    fn connect(&mut self) -> Result<()> {
        ensure!(
            !self.connected && !self.external && self.exported,
            "state: cannot connect this key"
        );
        let port = self.engine()?.port;
        let started = Instant::now();
        let deadline = self
            .series
            .as_ref()
            .map_or_else(|| self.deadline(), |s| self.deadline().min(s.deadline));
        #[cfg(windows)]
        if self.interrupted && self.attachment == 0 {
            host::wait_for_removal(&self.options, &self.build.usb, deadline)?;
        }
        self.host = Some(
            match host::Host::connect(&self.options, &self.build.usb, port, deadline) {
                Ok(host) => host,
                Err(e) => {
                    self.event(
                        "connect-failed",
                        json!({"elapsed_ms":started.elapsed().as_millis()}),
                    );
                    return Err(e);
                }
            },
        );
        self.connection(true, Some(started));
        self.check_at = Instant::now() + Duration::from_secs(2);
        Ok(())
    }
    fn disconnect(&mut self) -> Result<()> {
        if self.down.is_some() {
            self.edge("cancel")?;
        }
        let started = Instant::now();
        let result = self.host.take().map(|mut host| host.close()).transpose();
        if result.is_err() {
            self.event(
                "disconnect-failed",
                json!({"elapsed_ms":started.elapsed().as_millis()}),
            );
        }
        self.connection(false, result.is_ok().then_some(started));
        result.map(|_| ())
    }
    fn revoke_lease(&mut self) {
        if self.lease.take().is_some() {
            self.controller = None;
            self.control_epoch += 1;
            self.event("control-released", json!({"request":self.pending}));
        }
    }
    fn release(&mut self) -> Result<()> {
        if self.panel.touch_pending {
            self.engine()?.panel("panel-release")?;
            self.event("input", json!({"action":"release","request":self.pending}));
        }
        self.revoke_lease();
        if self.down.is_some() {
            self.edge("cancel")?;
        }
        Ok(())
    }
    fn edge(&mut self, verb: &str) -> Result<()> {
        self.engine()?.send(&format!("button {verb}"))?;
        self.wait_edge(verb == "down", Duration::from_secs(3))
    }
    fn wait_edge(&mut self, down: bool, timeout: Duration) -> Result<()> {
        let until = Instant::now() + timeout;
        loop {
            if let Some(row) = self.engine()?.next_event() {
                self.observe(&row)?;
                if row["button"] == down {
                    return Ok(());
                }
            }
            ensure!(
                Instant::now() < until,
                "timeout: unacknowledged button edge"
            );
            sleep(Duration::from_millis(3));
        }
    }
    fn observe(&mut self, row: &Value) -> Result<()> {
        if let Some(event) = row.get("usb_event") {
            let mut data = event["data"].clone();
            if let Some(id) = event["id"].as_u64() {
                if self.exchanges.len() >= 128 {
                    self.exchanges.pop_first();
                }
                self.exchanges.insert(id, self.seq + 1);
                self.event("usb-request", data);
            } else if let Some(seq) = event["reply"]
                .as_u64()
                .and_then(|id| self.exchanges.get(&id))
            {
                data["request_seq"] = json!(seq);
                if let Some(origin) = event["origin"]
                    .as_u64()
                    .and_then(|id| self.exchanges.get(&id))
                {
                    data["origin_seq"] = json!(origin);
                }
                self.event("usb-response", data);
            }
        } else if let Some(down) = row["button"].as_bool() {
            self.down = down.then(Instant::now);
            self.event("button", json!({"down":down}));
        } else if self.external
            && let Some(s) = row["usbredir"].as_str().or(row["usbip"].as_str())
        {
            self.connection(s == "attached", None);
        } else if let Some(n) = row["request"].as_u64() {
            let token = format!("{}/{}/{n}", self.session, self.attachment);
            if row["waiting"] == true && self.connected {
                self.pending_end("cancelled");
                self.pending = Some(token.clone());
                self.event("waiting", json!({"request":token}));
                self.event("prompt",json!({"request":token,"kind":"presence","purpose":"button","actions":self.actions().into_iter().filter(|a|matches!(*a,"touch"|"deny")).collect::<Vec<_>>()}));
                if self.options.auto {
                    let delay = Duration::from_millis(self.options.auto_touch_ms.into());
                    self.automatic = Some((Instant::now() + delay, n));
                }
            } else if self.pending.as_ref() == Some(&token) {
                self.pending_end(if row["reason"] == "timeout" {
                    "timeout"
                } else {
                    "cancelled"
                });
            }
        }
        Ok(())
    }
    fn refresh(&mut self) -> Result<()> {
        if self.fault {
            return Ok(());
        }
        match self.tick() {
            Err(e)
                if self.engine.is_none()
                    || self.engine.as_mut().is_some_and(|eng| eng.alive().is_err()) =>
            {
                self.fail_backend();
                Err(e)
            }
            result => result,
        }
    }
    fn fail_backend(&mut self) {
        let request = self.pending.clone();
        self.down = None;
        self.pause_id = None;
        self.reconnect = true;
        self.revoke_lease();
        self.series = None;
        let detached = self.disconnect().is_ok();
        self.engine.take();
        self.fault = true;
        self.exported = false;
        self.event(
            "backend-failed",
            json!({"detached":detached,"request":request}),
        );
        if let Some(record) = self.record.take()
            && let Err(error) = record.finish(false)
        {
            eprintln!("cfbk-emu: could not finalize failed recording: {error}");
        }
    }
    fn snapshot(&mut self, q: &Value) -> Result<Value> {
        ensure!(
            self.pending.is_none()
                && self.down.is_none()
                && !self.panel.touch_pending
                && (!self.external || !self.connected),
            "busy: complete the request or stop the device first"
        );
        let name = q["name"]
            .as_str()
            .filter(|n| library::valid(n))
            .context("invalid snapshot name")?;
        let source = self
            .options
            .device
            .clone()
            .context("requires a saved key")?;
        library::Catalog::open()?.available(library::Kind::Snapshot, name)?;
        let exported = self.exported;
        self.reconnect = self.connected;
        self.disconnect()?;
        self.engine.take();
        let result = library::save_running(&source, name, &self.storage.root);
        self.event(
            if result.is_ok() {
                "snapshot-saved"
            } else {
                "snapshot-failed"
            },
            json!({}),
        );
        let boot = self.boot().and_then(|_| {
            if exported && !self.exported {
                self.attach_export()?;
            }
            Ok(())
        });
        if let Err(e) = boot {
            self.fail_backend();
            match result {
                Ok(_) => bail!("saved: snapshot {name} saved, restart failed: {e}"),
                Err(copy) => bail!("lost: snapshot failed: {copy}, restart failed: {e}"),
            }
        }
        result
    }
    fn tick(&mut self) -> Result<()> {
        self.engine()?.alive()?;
        while let Some(row) = self.engine()?.next_event() {
            self.observe(&row)?;
        }
        if let Some((due, n)) = self.automatic
            && Instant::now() >= due
        {
            self.engine()?.send(&format!("touch {n}"))?;
            self.pending_end("confirmed");
        }
        if self.build.display {
            if !self.exported && self.engine()?.exported() {
                self.attach_export()?;
            }
            let engine = self.engine.as_mut().context("panel offline")?;
            self.panel.observe(engine, &self.session, self.attachment)?;
            let current = self.panel.prompt["request"].as_str().map(str::to_owned);
            if current != self.pending {
                self.pending_end("prompt-closed");
                if current.is_some() {
                    self.event("prompt", self.panel.prompt.clone());
                }
                self.pending = current;
            }
        }
        if self
            .lease
            .as_ref()
            .is_some_and(|(_, until)| Instant::now() >= *until)
            || self
                .down
                .is_some_and(|t| t.elapsed() > Duration::from_secs(10))
        {
            self.release()?;
        }
        if Instant::now() >= self.check_at {
            if let Some(host) = &mut self.host
                && host.check().is_err()
            {
                self.disconnect()?;
                self.event("usb-lost", json!({}));
            }
            self.check_at = Instant::now() + Duration::from_secs(2);
        }
        if Instant::now() >= self.save_at {
            if let Some(r) = &mut self.record {
                r.save(false)?;
            }
            self.save_at = Instant::now() + Duration::from_secs(2);
        }
        Ok(())
    }
    fn actions(&self) -> Vec<&'static str> {
        if self.fault {
            return vec!["status", "events", "stop", "power-cycle", "stop-recording"];
        }
        let mut actions = vec![
            "status",
            "capabilities",
            "record",
            "stop-recording",
            "events",
            "stop",
            "claim",
            "take-control",
            "pause",
            "resume",
            "yield",
            "prompt",
            "step",
        ];
        if !self.external {
            actions.extend([
                "connect",
                "disconnect",
                "power-cycle",
                "cycle",
                "cancel-cycle",
            ]);
        }
        if self.options.device.is_some() && (!self.external || !self.connected) {
            actions.push("snapshot");
        }
        if self.options.store.is_none() {
            actions.push("restore");
        }
        if self.build.display {
            actions.extend([
                "frame",
                "panel",
                "wake",
                "press",
                "release",
                "approve",
                "select",
                "enter-pin",
                "deny",
            ]);
        } else if !self.options.auto {
            actions.push("touch");
            if self.options.backend == Backend::Native {
                actions.push("deny");
            }
            if self.options.free_button {
                actions.push("button");
            }
        }
        actions
    }
    fn status(&self) -> Value {
        let ports = self.host.as_ref().map(|h| &h.ports);
        let interfaces = self
            .build
            .usb
            .observed_interfaces(self.external, self.options.wait_pcsc);
        let mut row = json!({"control":self.options.target.path(true).ok(),"session":self.session,"seq":self.seq,"attachment":self.attachment,
        "backend":self.options.backend.name(),"transport":if self.options.usbredir.is_some(){"usbredir"}else{"usbip"},
        "ready":self.connected && !self.external,"waiting":self.pending.is_some(),"request":self.pending,"actions":self.actions(),
        "series":self.series.as_ref().map(|s|json!({"completed":s.completed,"count":s.count})),
        "host":!self.external,"build":self.build.metadata,"interfaces":interfaces,
        "touch_pending":self.panel.touch_pending,"interrupted":self.interrupted,
        "device_id":self.options.device,"controller":self.controller,"control_epoch":self.control_epoch,"pause_id":self.pause_id,"paused":self.pause_id.is_some(),"fault":self.fault,"process":!self.stopped,"listening":self.exported,"panel":self.build.display,"name":self.options.target.name.as_deref().unwrap_or("default"),"export_port":self.engine.as_ref().map(|e|e.port),
        "usb":self.connected,"hid":ports.and_then(|p|p.hid.as_ref()),"otp_hid":ports.and_then(|p|p.otp.as_ref()),
        "reader":ports.and_then(|p|p.reader.as_ref()),"keyboard":self.engine.as_ref().is_some_and(|e| e.keyboard),"button":self.options.free_button.then_some(self.down.is_some()),
        "record":self.record.as_ref().map(|r|&r.directory)});
        row["state"] = json!(state::State::from_status(&row).label());
        row
    }
    fn events(&self, q: &Value, start: Instant) -> Result<Option<Value>> {
        let after = q["after"].as_u64().context("missing cursor")?;
        let timeout = q
            .get("timeout")
            .map_or(Some(0.0), Value::as_f64)
            .context("invalid timeout")?;
        ensure!((0.0..=30.).contains(&timeout), "invalid timeout");
        ensure!(
            q["session"] == self.session
                && after <= self.seq
                && self.seq - after <= self.queue.len() as u64,
            "gap: refresh status and cursor"
        );
        if after == self.seq && !self.stopped && start.elapsed().as_secs_f64() < timeout {
            return Ok(None);
        }
        let mut rows = Vec::new();
        let mut budget = 60_000usize;
        for row in self
            .queue
            .iter()
            .filter(|e| e["seq"].as_u64().is_some_and(|seq| seq > after))
            .take(32)
        {
            let mut item = row.clone();
            if q["local_details"] != true
                && let Some(fields) = item.as_object_mut()
            {
                for &k in requests::LIVE_FIELDS {
                    fields.remove(k);
                }
            }
            let size = serde_json::to_vec(&item)?.len() + 1;
            if size > budget {
                break;
            }
            budget -= size;
            rows.push(item);
        }
        Ok(Some(Value::Array(rows)))
    }
    fn advance_series(&mut self) -> Result<Option<Value>> {
        let mut active = self.series.take().context("no series")?;
        let now = Instant::now();
        if active.cancelled || now >= active.deadline {
            self.event(
                if active.cancelled{"cycle-interrupted"}else{"cycle-timeout"},
                json!({"completed":active.completed,"count":active.count,"iteration":active.completed+1,"elapsed_ms":active.started.elapsed().as_millis()}),
            );
            bail!(
                "{}: completed {} of {} reconnects",
                if active.cancelled {
                    "cancelled"
                } else {
                    "timeout"
                },
                active.completed,
                active.count
            )
        }
        if now < active.next {
            self.series = Some(active);
            return Ok(None);
        }
        let started = Instant::now();
        let count = active.count;
        self.series = Some(active);
        self.event("cycle", json!({"count":count}));
        let result = self.disconnect().and_then(|_| self.connect());
        active = self.series.take().context("lost series")?;
        let elapsed = started.elapsed();
        if Instant::now() >= active.deadline {
            self.event("cycle-timeout",json!({"completed":active.completed,"iteration":active.completed+1,"elapsed_ms":elapsed.as_millis()}));
            if let Err(e) = result {
                bail!("timeout: reconnect failed at deadline: {e}")
            }
            bail!("timeout: reconnect finished after deadline")
        }
        if let Err(e) = result {
            self.event(
                "cycle-failed",
                json!({"elapsed_ms":elapsed.as_millis(),"iteration":active.completed+1}),
            );
            return Err(e);
        }
        active.completed += 1;
        self.event(
            "cycle-ready",
            json!({"elapsed_ms":elapsed.as_millis(),"iteration":active.completed}),
        );

        if active.count == active.completed {
            self.event("cycle-finished",json!({"completed":active.completed,"elapsed_ms":active.started.elapsed().as_millis()}));
            return Ok(Some(self.status()));
        }
        active.next = Instant::now() + active.interval;
        self.series = Some(active);
        Ok(None)
    }
    pub fn apply(&mut self, q: &Value, start: Instant) -> Result<Option<Value>> {
        let op = q["action"].as_str().context("missing action")?;
        if op == "events" {
            return self.events(q, start);
        }
        ensure!(!self.stopped, "stale: key has stopped");
        self.refresh()?;
        if self.fault
            && !matches!(
                op,
                "stop" | "status" | "capabilities" | "stop-recording" | "power-cycle"
            )
        {
            bail!("lost: backend offline, restart the device")
        }
        if let Some(active) = &self.series {
            if op == "cycle" && std::thread::current().id() == active.worker {
                return self.advance_series();
            }
            ensure!(
                matches!(
                    op,
                    "stop"
                        | "cancel-cycle"
                        | "status"
                        | "capabilities"
                        | "prompt"
                        | "panel"
                        | "frame"
                ),
                "busy: reconnect in progress"
            );
        }
        if matches!(op, "status" | "capabilities") {
            return Ok(Some(self.status()));
        }
        ensure!(
            self.actions().contains(&op),
            "unsupported: unavailable for this configuration"
        );
        ensure!(
            (q.get("session").is_none() || q["session"] == self.session)
                && (q.get("attachment").is_none()
                    || q["attachment"] == self.attachment && q["session"] == self.session),
            "stale: key or attachment changed"
        );
        if matches!(op, "press" | "button")
            && let Some(request) = q.get("request")
        {
            ensure!(request == &json!(self.pending), "stale: prompt changed");
        }
        if op == "prompt" && self.build.display {
            return Ok(Some(self.panel.prompt.clone()));
        }
        if op == "prompt" {
            return Ok(Some(self.pending.as_ref().map_or(Value::Null,|request|json!({"kind":"presence","purpose":"button","request":request,
                "actions":self.actions().into_iter().filter(|a|matches!(*a,"touch"|"deny")).collect::<Vec<_>>(),
                "session":self.session,"attachment":self.attachment}))));
        }
        if op == "take-control" {
            ensure!(
                q["session"] == self.session && q["attachment"] == self.attachment,
                "stale: select current key first"
            );
            ensure!(
                q.get("control_epoch")
                    .is_none_or(|epoch| *epoch == self.control_epoch),
                "stale: controller changed"
            );
            self.release()?;
            self.automatic = None;
            self.event("control-revoked", json!({"request":self.pending}));
            return Ok(Some(self.status()));
        }
        if op == "claim" {
            if self.lease.is_none() && q.get("lease").is_none() {
                self.controller = Some(match q["client"].as_str() {
                    Some("python") => "python",
                    Some("node") => "node",
                    Some("gui") => "gui",
                    _ => "client",
                });
                self.control_epoch += 1;
                self.event("control-claimed", json!({"request":self.pending}));
            }
            let token = match (&self.lease, q["lease"].as_str()) {
                (None, None) => id()?,
                (Some((token, _)), Some(s)) if token == s => token.clone(),
                (_, Some(_)) => bail!("stale: expired lease"),
                _ => bail!("busy: another controller owns input"),
            };
            self.lease = Some((token.clone(), Instant::now() + Duration::from_secs(15)));
            return Ok(Some(json!({"lease":token,"seconds":15})));
        }
        if !matches!(op, "panel" | "frame" | "stop" | "resume") {
            match (self.lease.as_ref(), q["lease"].as_str()) {
                (Some((active, _)), Some(token)) if active == token => {}
                (_, Some(_)) => bail!("stale: control was released"),
                (Some(_), None) => bail!("busy: input belongs to another controller"),
                (None, None) if op == "yield" => bail!("stale: no active lease"),
                (None, None) => {}
            }
        }
        match op {
            "stop" => {
                self.stopped = true;
            }
            "step" => {
                if let Some(value) = q.get("attempt") {
                    let attempt = value
                        .as_u64()
                        .and_then(|n| u32::try_from(n).ok())
                        .filter(|n| *n > 0)
                        .context("invalid attempt")?;
                    ensure!(
                        self.attempt.is_none_or(|n| n == attempt),
                        "stale: attempt changed"
                    );
                    self.attempt = Some(attempt);
                }
                self.event("step", json!({"step":self.seq+1,"request":self.pending}));
                return Ok(Some(json!({"step":self.seq})));
            }
            "snapshot" => return self.snapshot(q).map(Some),
            "pause" => {
                ensure!(self.pause_id.is_none(), "busy: already paused");
                ensure!(
                    q.get("request").is_none_or(|v| *v == json!(self.pending)),
                    "stale: prompt changed"
                );
                self.pause_id = Some(match q.get("pause_id") {
                    None => self.seq + 1,
                    Some(id) => id
                        .as_u64()
                        .filter(|id| CLIENT_PAUSE_IDS.contains(id))
                        .context("invalid client pause_id")?,
                });
                self.event(op, json!({"request":self.pending,"pause_id":self.pause_id}));
            }
            "resume" => {
                ensure!(
                    q.get("pause_id").is_none_or(|v| *v == json!(self.pause_id)),
                    "stale: breakpoint changed"
                );
                let pause_id = self.pause_id.take().context("state: key is not paused")?;
                self.event(op, json!({"request":self.pending,"pause_id":pause_id}));
            }
            "yield" => self.release()?,
            "touch" | "deny" if !self.build.display => {
                let token = self.pending.as_deref().context("stale: no active prompt")?;
                ensure!(q["request"] == token, "stale: request changed");
                let line = format!(
                    "{op} {}",
                    token.rsplit('/').next().context("invalid request")?
                );
                self.engine()?.send(&line)?;
                self.pending_end(if op == "touch" { "confirmed" } else { "denied" });
            }
            "button" => self.button(q)?,
            "connect" => self.connect()?,
            "disconnect" => self.disconnect()?,
            "record" => {
                ensure!(self.record.is_none(), "busy: recording already active");
                let dir = Path::new(q["directory"].as_str().context("missing directory")?);
                ensure!(dir.is_absolute(), "use an absolute recording directory");
                let transport = if self.options.usbredir.is_some() {
                    "usbredir"
                } else {
                    "usbip"
                };
                self.record = Some(Recording::new(
                    dir,
                    &self.session,
                    &self.build.metadata,
                    transport,
                )?);
                let purpose = if self.build.display {
                    self.panel.prompt["purpose"].clone()
                } else {
                    json!("button")
                };
                self.event("recording", json!({"request":self.pending,"waiting":self.pending.is_some(),"down":self.down.is_some(),"purpose":purpose}));
            }
            "stop-recording" => {
                if let Some(expected) = q.get("record") {
                    ensure!(
                        self.record
                            .as_ref()
                            .is_some_and(|r| json!(r.directory) == *expected),
                        "stale: recording changed"
                    );
                }
                let record = self.record.take().context("no recording")?;
                let directory = record.directory.clone();
                record.finish(true)?;
                return Ok(Some(json!({"record":directory})));
            }
            "cancel-cycle" => self.series.as_mut().context("no series")?.cancelled = true,
            "cycle" => {
                let number = |field: &str, default: u64| {
                    q.get(field)
                        .map_or(Some(default), Value::as_u64)
                        .context("invalid cycle option")
                };
                let count = number("count", 1)?;
                let interval = number("interval", 0)?;
                let timeout = number("timeout", 3600)?;
                ensure!(
                    (1..=1000).contains(&count)
                        && self.connected
                        && interval <= 60000
                        && (1..=86400).contains(&timeout),
                    "invalid cycle options or disconnected key"
                );
                self.event(
                    "cycle-started",
                    json!({"count":count,"interval_ms":interval,"timeout_s":timeout}),
                );
                self.series = Some(Series {
                    worker: std::thread::current().id(),
                    started: start,
                    next: start,
                    deadline: start + Duration::from_secs(timeout),
                    interval: Duration::from_millis(interval),
                    completed: 0,
                    count,
                    cancelled: false,
                });
                return self.advance_series();
            }
            "restore" | "power-cycle" => {
                let request = self.pending.clone();
                // A failed copy must leave the current USB attachment and worker intact.
                let prepared = if op == "restore" {
                    match self.storage.prepare_restore() {
                        Ok(copy) => Some(copy),
                        Err(error) => {
                            self.event("restore-failed", json!({"request":request}));
                            return Err(error);
                        }
                    }
                } else {
                    None
                };
                self.disconnect()?;
                self.engine.take();
                if let Some(copy) = prepared {
                    self.storage.install(copy);
                }
                self.fault = false;
                self.event(op, json!({"request":request}));
                if let Err(e) = self.boot() {
                    self.fail_backend();
                    return Err(e);
                }
            }
            _ => {
                let engine = self.engine.as_mut().context("backend offline")?;
                let result = self.panel.action(engine, op, q)?;
                if !matches!(op, "frame" | "panel") {
                    self.event("input", json!({"action":op,"request":self.pending}));
                }
                return Ok(Some(result));
            }
        }
        Ok(Some(self.status()))
    }
    fn button(&mut self, q: &Value) -> Result<()> {
        ensure!(self.connected, "state: key is disconnected");
        let gesture = q["gesture"].as_str().context("missing gesture")?;
        if matches!(gesture, "down" | "up") {
            ensure!(self.lease.is_some(), "busy: claim input first");
            if self.down.is_some() != (gesture == "down") {
                self.edge(gesture)?
            }
            return Ok(());
        }
        let count = q["count"].as_u64().unwrap_or(1);
        let duration =
            q["duration"]
                .as_u64()
                .unwrap_or(if gesture == "click" { 120 } else { 1000 });
        let interval = q["interval"].as_u64().unwrap_or(160);
        ensure!(
            matches!(gesture, "click" | "hold")
                && self.down.is_none()
                && (1..=10).contains(&count)
                && (count == 1 || gesture == "click")
                && (20..=10000).contains(&duration)
                && (20..=5000).contains(&interval)
                && duration * count + interval * (count - 1) <= 10000,
            "invalid gesture or button already held"
        );
        for i in 0..count {
            if i > 0 {
                sleep(Duration::from_millis(interval))
            }
            let hold = Duration::from_millis(duration);
            if self.options.backend == Backend::Picoem {
                // Both edges belong to the board clock, even on a translated CPU.
                self.engine()?.send(&format!("button pulse {duration}"))?;
                let edges = self
                    .wait_edge(true, Duration::from_secs(3))
                    .and_then(|()| self.wait_edge(false, hold + Duration::from_secs(5)));
                if let Err(e) = edges {
                    self.edge("cancel")?;
                    return Err(e);
                }
            } else {
                self.edge("down")?;
                sleep(hold);
                self.edge("up")?;
            }
        }
        Ok(())
    }
    fn finish(&mut self, normal: bool) -> Result<()> {
        if let Some(s) = self.series.take() {
            self.event("cycle-interrupted",json!({"completed":s.completed,"count":s.count,"iteration":s.completed+1,"elapsed_ms":s.started.elapsed().as_millis()}));
        }
        let result = self.disconnect();
        self.engine.take();
        if let Some(record) = self.record.take() {
            record.finish(normal && !self.fault && result.is_ok())?;
        }
        result?;
        if self.options.device.is_some() {
            self.storage.end_session()?;
        }
        Ok(())
    }
}
pub(super) fn stop_flag() -> Result<Arc<AtomicBool>> {
    let stopping = Arc::new(AtomicBool::new(false));
    #[cfg(unix)]
    for sig in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        signal_hook::flag::register(sig, stopping.clone())?;
    }
    Ok(stopping)
}

pub(super) fn initialize(options: NewKey) -> Result<()> {
    let mut key = Owner::new(options)?;
    if key.build.display {
        // USB can stay offline until the user completes onboarding.
        panel::info(key.engine()?)?;
    }
    key.finish(true)
}
pub fn serve(mut options: NewKey) -> Result<()> {
    let watch = if options.supervised {
        Some(
            options
                .target
                .control
                .as_ref()
                .context("supervision requires private control")?
                .with_extension("live"),
        )
    } else {
        None
    };
    // A supervised saved key is discoverable by name. Its creator still owns
    // a separate liveness file, which an observer cannot renew by polling.
    if options.device.is_some() && options.supervised {
        options.target.control = None;
    }
    let mut guard = library::select(&mut options)?;
    let mut check = Instant::now();
    // Serialize the name check and socket reservation with saved-key publication.
    let catalog = if options.device.is_none() && options.target.control.is_none() {
        let catalog = library::Catalog::open()?;
        let name = options.target.name.as_deref().unwrap_or("default");
        ensure!(
            !catalog
                .entries(library::Kind::Device)?
                .iter()
                .any(|e| e.name().eq_ignore_ascii_case(name)),
            "name belongs to a saved key"
        );
        Some(catalog)
    } else {
        None
    };
    let stopping = stop_flag()?;
    let (endpoint, listener) = ipc::bind(&options.target.path(true)?)?;
    drop(catalog);
    let owner = Owner::new(options)?;
    if owner.options.device.is_none() {
        guard.take();
    }
    let _active = guard;
    let row = owner.status();
    let shared = Arc::new(Mutex::new(owner));
    let stop_reply = ipc::listen(listener, &shared);
    endpoint.ready()?;
    println!("{row}");
    loop {
        sleep(Duration::from_millis(15));
        let mut owner = shared
            .lock()
            .map_err(|_| anyhow::anyhow!("owner stopped"))?;
        if let Some(path) = watch.as_ref()
            && Instant::now() >= check
        {
            check = Instant::now() + Duration::from_secs(2);
            if !path
                .metadata()
                .and_then(|m| m.modified())
                .is_ok_and(|t| t.elapsed().unwrap_or_default() < Duration::from_secs(45))
            {
                owner.event("creator-lost", json!({}));
                return owner.finish(false);
            }
        }
        if owner.stopped || stopping.load(Ordering::Relaxed) {
            let result = owner.finish(true);
            if owner.stopped {
                // A controller that never reads its reply cannot keep the owner alive.
                const STOP_REPLY_TIMEOUT: Duration = Duration::from_secs(2);
                let _ = stop_reply.recv_timeout(STOP_REPLY_TIMEOUT);
            }
            return result;
        }
        if let Err(e) = owner.refresh()
            && !owner.fault
        {
            owner.finish(false)?;
            return Err(e);
        }
    }
}
pub fn prepare(mut args: NewKey, dest: &Path) -> Result<Value> {
    ensure!(
        args.profile.is_some() && args.store.is_none() && !dest.exists(),
        "use prepare DEST with a profile and a new destination"
    );
    // Let the workspace and backend drop normally even when Ctrl+C hits the whole group.
    let stopping = stop_flag()?;
    let temp = tempfile::tempdir()?;
    args.store = Some(temp.path().join("store"));
    args.export_only = true;
    let mut key = match Owner::new(args) {
        Err(e) if stopping.load(Ordering::Relaxed) => {
            return Err(e.context("preparation interrupted"));
        }
        result => result?,
    };
    key.finish(!stopping.load(Ordering::Relaxed))?;
    let path = key.storage.root.clone();
    drop(key);
    store::snapshot(&path, dest, &stopping)
}
