// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Single-owner panel endpoint. Only the device thread touches the display.

use crate::image::inspect::{Command, parse};
use std::cell::Cell;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

type Reply = Sender<Result<String, String>>;
const LIMIT: Duration = Duration::from_secs(3);

fn panel_command(line: &str) -> Result<Command, String> {
    match parse(line)? {
        cmd @ (Command::Panel
        | Command::PanelRead
        | Command::PanelTouch { .. }
        | Command::PanelRelease
        | Command::PanelWake(_)) => Ok(cmd),
        _ => Err("panel operations only".into()),
    }
}

fn request(
    mut stream: UnixStream,
    submit: &impl Fn(Command, Reply) -> bool,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(LIMIT))?;
    stream.set_write_timeout(Some(LIMIT))?;
    let mut line = String::new();
    BufReader::new(&stream).take(100).read_line(&mut line)?;
    if !line.ends_with('\n') {
        return writeln!(stream, "error invalid request");
    }
    let result = panel_command(&line).and_then(|command| {
        let (reply, rx) = mpsc::channel();
        if !submit(command, reply) {
            return Err("display stopped".into());
        }
        rx.recv_timeout(LIMIT).map_err(|_| "display busy")?
    });
    match result {
        Ok(body) => writeln!(stream, "ok {body}"),
        Err(error) => writeln!(stream, "error {error}"),
    }
}

pub fn listen(
    path: &Path,
    submit: impl Fn(Command, Reply) -> bool + Send + 'static,
) -> Result<(), String> {
    let dir = path.parent().ok_or("missing socket directory")?;
    let meta = dir.symlink_metadata().map_err(|e| e.to_string())?;
    if !meta.is_dir() || meta.permissions().mode() & 0o077 != 0 {
        return Err("panel socket needs a private directory".into());
    }
    let listener = UnixListener::bind(path).map_err(|e| e.to_string())?;
    std::thread::spawn(move || {
        for stream in listener.incoming().map_while(Result::ok) {
            let _ = request(stream, &submit);
        }
    });
    Ok(())
}

pub struct Remote {
    start: Instant,
    pending: Receiver<(Instant, Command, Reply)>,
    point: Option<(rsk_ui::Point, Instant)>,
    wake: bool,
    reports: u64,
    frame: u64,
}

impl Remote {
    pub fn new(path: &Path) -> Result<Self, String> {
        let (tx, pending) = mpsc::sync_channel(1);
        listen(path, move |cmd, reply| {
            tx.try_send((Instant::now(), cmd, reply)).is_ok()
        })?;
        Ok(Self {
            start: Instant::now(),
            pending,
            point: None,
            wake: false,
            reports: 0,
            frame: 0,
        })
    }

    pub fn refresh(&mut self, duty: u16, pixels: impl Fn() -> String) {
        self.frame += 1;
        while let Ok((received, cmd, reply)) = self.pending.try_recv() {
            if received.elapsed() >= LIMIT {
                continue;
            }
            let data = match cmd {
                Command::Panel => format!(
                    "width={} height={} sleeping={} enabled=true writes={} backlight={duty} touch_reports={} emulated_ns={}",
                    rsk_ui::PANEL_W,
                    rsk_ui::PANEL_H,
                    duty == 0,
                    self.frame,
                    self.reports,
                    self.start.elapsed().as_nanos()
                ),
                Command::PanelRead => pixels(),
                Command::PanelTouch { x, y, hold_ms } => {
                    self.point = Some((
                        rsk_ui::Point { x, y },
                        Instant::now() + Duration::from_millis(hold_ms),
                    ));
                    "held=touch".into()
                }
                Command::PanelRelease => {
                    self.point = None;
                    "released=touch".into()
                }
                Command::PanelWake(down) => {
                    self.wake = down;
                    format!("wake_pressed={down}")
                }
                _ => continue,
            };
            let _ = reply.send(Ok(data));
        }
    }

    pub fn sample(&mut self, wake: &Cell<bool>) -> Option<rsk_ui::Point> {
        wake.set(self.wake);
        self.reports += 1;
        self.point
            .filter(|(_, until)| Instant::now() < *until)
            .map(|(p, _)| p)
    }
}

#[cfg(test)]
#[path = "surface_tests.rs"]
mod tests;
