// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Single-owner panel endpoint. Only the device thread touches the display.

use crate::commands::{Command, parse};
use std::cell::Cell;
use std::io::{BufRead, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::rc::Rc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::task::{Poll, Waker};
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
    input: &mut impl BufRead,
    mut output: impl Write,
    submit: &impl Fn(Command, Reply) -> bool,
) -> std::io::Result<bool> {
    let mut line = String::new();
    if input.take(100).read_line(&mut line)? == 0 {
        return Ok(false);
    }
    if !line.ends_with('\n') {
        writeln!(output, "error invalid request")?;
        return Ok(false);
    }
    let result = panel_command(&line).and_then(|command| {
        let (reply, rx) = mpsc::channel();
        if !submit(command, reply) {
            return Err("display stopped".into());
        }
        rx.recv_timeout(LIMIT).map_err(|_| "display busy")?
    });
    match result {
        Ok(body) => writeln!(output, "ok {body}")?,
        Err(error) => writeln!(output, "error {error}")?,
    }
    output.flush()?;
    Ok(true)
}

#[cfg(unix)]
fn socket_request(
    stream: UnixStream,
    submit: &impl Fn(Command, Reply) -> bool,
) -> std::io::Result<bool> {
    stream.set_read_timeout(Some(LIMIT))?;
    stream.set_write_timeout(Some(LIMIT))?;
    request(&mut std::io::BufReader::new(&stream), &stream, submit)
}

pub fn listen(
    path: &Path,
    submit: impl Fn(Command, Reply) -> bool + Send + 'static,
) -> Result<(), String> {
    if path == Path::new("-") {
        // Inherited pipes keep the panel private without a filesystem socket.
        std::thread::spawn(move || {
            let mut input = std::io::stdin().lock();
            while let Some(line) = crate::native_bus::read(&mut input) {
                if !matches!(
                    request(&mut line.as_bytes(), std::io::stdout(), &submit),
                    Ok(true)
                ) {
                    break;
                }
            }
            crate::owner_closed();
        });
        return Ok(());
    }
    #[cfg(unix)]
    return listen_unix(path, submit);
    #[cfg(not(unix))]
    Err("use --panel-stdio on this platform".into())
}

#[cfg(unix)]
fn listen_unix(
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
            let _ = socket_request(stream, &submit);
        }
    });
    Ok(())
}

/// The panel belongs to one executor. A request can arrive before its first poll.
#[derive(Default)]
pub struct Requests {
    executor: OnceLock<Waker>,
    pending: AtomicBool,
}

impl Requests {
    fn notify(&self) {
        self.pending.store(true, Ordering::Release);
        if let Some(waker) = self.executor.get() {
            waker.wake_by_ref();
        }
    }

    pub async fn pump(&self, refresh: impl Fn()) {
        std::future::poll_fn(|cx| {
            self.executor.get_or_init(|| cx.waker().clone());
            if self.pending.swap(false, Ordering::Acquire) {
                refresh();
            }
            Poll::Pending::<()>
        })
        .await
    }
}

pub struct Remote {
    start: Instant,
    pending: Receiver<(Instant, Command, Reply)>,
    point: Option<(cfbk_ui::Point, Instant)>,
    wake: Rc<Cell<bool>>,
    reports: u64,
    frame: u64,
}

impl Remote {
    pub fn new(path: &Path, wake: Rc<Cell<bool>>, requests: Arc<Requests>) -> Result<Self, String> {
        let (tx, pending) = mpsc::sync_channel(1);
        listen(path, move |cmd, reply| {
            if tx.try_send((Instant::now(), cmd, reply)).is_err() {
                return false;
            }
            requests.notify();
            true
        })?;
        Ok(Self {
            start: Instant::now(),
            pending,
            point: None,
            wake,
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
                    "width={} height={} sleeping={} enabled=true writes={} backlight={duty} touch_reports={} touch_pending={} emulated_ns={}",
                    cfbk_ui::PANEL_W,
                    cfbk_ui::PANEL_H,
                    duty == 0,
                    self.frame,
                    self.reports,
                    self.point.is_some(),
                    self.start.elapsed().as_nanos()
                ),
                Command::PanelRead => pixels(),
                Command::PanelTouch { x, y, hold_ms } => {
                    self.point = Some((
                        cfbk_ui::Point { x, y },
                        Instant::now() + Duration::from_millis(hold_ms),
                    ));
                    "held=touch".into()
                }
                Command::PanelRelease => {
                    if let Some((_, until)) = &mut self.point {
                        *until = Instant::now();
                    }
                    "released=touch".into()
                }
                Command::PanelWake(down) => {
                    self.wake.set(down);
                    format!("wake_pressed={down}")
                }
                _ => continue,
            };
            let _ = reply.send(Ok(data));
        }
    }

    pub fn sample(&mut self) -> Option<cfbk_ui::Point> {
        self.reports += 1;
        // A new screen arms on an empty report, not when the hold timer expires.
        self.point = self.point.filter(|(_, until)| Instant::now() < *until);
        self.point.map(|(p, _)| p)
    }
}

#[cfg(test)]
#[path = "surface_tests.rs"]
mod tests;
