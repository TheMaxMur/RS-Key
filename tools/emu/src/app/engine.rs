// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Child;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver};
use std::thread;

pub struct Engine {
    child: Child,
    pub port: u16,
    pub keyboard: bool,
    input: mpsc::SyncSender<String>,
    bridge: bridge::Lifetime,
    output: Receiver<String>,
    events: Receiver<String>,
    socket: Option<PathBuf>,
    log: std::fs::File,
}
impl profile::Build {
    pub fn command(&self) -> Command {
        let mut cmd = Command::new(&self.executable);
        cmd.arg("raw").env_remove("CFBK_EMU_LOCAL_DISPLAY");
        if let Some(serial) = &self.identity {
            cmd.args(["--serial", serial]);
        }
        // The firmware reads its USB identity from EF_PHY after provisioning.
        if let Some(path) = &self.image {
            cmd.arg("--image").arg(path);
        } else if self.usb.ids().0 == 0x1050 {
            cmd.arg("--yubico");
        }
        cmd
    }
}

fn configure_keyboard(
    cmd: &mut Command,
    key: &NewKey,
    usb: &profile::Usb,
    requested: bool,
) -> bool {
    let enabled = requested
        && key.free_button
        && usb.has("otp")
        && (key.export_only || key.usbredir.is_some());
    if !enabled {
        cmd.env_remove(crate::otp_kbd::KEYBOARD_ENV);
    }
    enabled
}

impl Engine {
    pub fn spawn(options: &NewKey, b: &profile::Build, root: &Path) -> Result<Self> {
        let mut cmd = b.command();
        cmd.env_remove("CFBK_EMU_OWNER_BUS")
            .env("CFBK_EMU_OWNED", "1")
            .env("CFBK_EMU_INSPECT_USB", "1")
            .env_remove("CFBK_EMU_USB_PROFILE")
            .env_remove("CFBK_EMU_OWNER_EVENTS")
            .env_remove("CFBK_EMU_FACTORY")
            .arg("--store")
            .arg(root.join(format!("{}.store", options.backend.name())))
            .args(["--fido-port", "0", "--ccid-port", "0"])
            .env("CFBK_EMU_EVENTS", "2")
            .env_remove("CFBK_EMU_BUTTON");
        let keyboard = configure_keyboard(&mut cmd, options, &b.usb, crate::otp_kbd::requested());
        if b.display {
            cmd.args(["--display", "--headless", "--panel-stdio"]);
        } else {
            cmd.arg("--touch");

            if options.free_button {
                cmd.env("CFBK_EMU_BUTTON", "1");
            }
        }
        if options.export_only {
            cmd.env("CFBK_EMU_OWNER_EVENTS", "1");
        }
        let port = if let Some(path) = &options.usbredir {
            ensure!(cfg!(unix), "usbredir needs Unix");
            store::private(path.parent().context("missing USB directory")?)?;
            ensure!(
                path.symlink_metadata().is_err(),
                "USB socket already exists"
            );
            if b.image.is_some() {
                cmd.arg("--usbredir").arg(path);
            }
            0
        } else if b.image.is_none() {
            0
        } else {
            let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
            cmd.args(["--usbip", &format!("127.0.0.1:{port}")]);
            if b.display && !options.export_only && options.image.is_none() {
                cmd.env("CFBK_EMU_LOCAL_DISPLAY", "1");
            }
            port
        };
        if b.image.is_some() {
            cmd.args(["--clock", "usb"]);
        } else {
            cmd.env("CFBK_EMU_OWNER_BUS", "1")
                .env("CFBK_EMU_USB_PROFILE", serde_json::to_string(&b.usb)?);
        }
        let mut engine = Self::launch(
            cmd,
            port,
            options.usbredir.clone(),
            b,
            true,
            Instant::now() + Duration::from_secs(options.timeout_seconds()),
        )?;
        engine.keyboard = keyboard;
        Ok(engine)
    }
    pub(super) fn launch(
        mut cmd: Command,
        port: u16,
        socket: Option<PathBuf>,
        b: &profile::Build,
        export: bool,
        until: Instant,
    ) -> Result<Self> {
        let log = tempfile::tempfile()?;
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(log.try_clone()?)
            .spawn()?;
        let mut writer = child.stdin.take().context("missing input pipe")?;
        let lines = child.stdout.take().context("missing output pipe")?;
        let bridge = bridge::Lifetime::default();
        let (input, requests) = mpsc::sync_channel::<String>(256);
        let failed = bridge.fail();
        thread::spawn(move || {
            for line in requests {
                if writeln!(writer, "{line}")
                    .and_then(|_| writer.flush())
                    .is_err()
                {
                    failed.store(true, Ordering::Release);
                    break;
                }
            }
        });
        // A fast factory worker can send its handshake and both endpoints
        // before the owner has read a single line.
        const STARTUP_LINES: usize = 3;
        let (tx, output) = mpsc::sync_channel(STARTUP_LINES);
        let (ev, events) = mpsc::sync_channel(256);
        let event_sender = ev.clone();
        let (reply, bus) = mpsc::sync_channel(256);
        let failed = bridge.fail();
        thread::spawn(move || {
            let mut reader = BufReader::new(lines);
            loop {
                let mut line = String::new();
                if (&mut reader)
                    .take(crate::native_bus::LIMIT)
                    .read_line(&mut line)
                    .is_err()
                    || !line.ends_with('\n')
                {
                    break;
                }
                let line = line.trim_end();
                if let Some(msg) = line.strip_prefix('@') {
                    let Ok(packet) = serde_json::from_str(msg) else {
                        break;
                    };
                    if reply.try_send(packet).is_err() {
                        break;
                    }
                } else {
                    let send = if line.starts_with('{') { &ev } else { &tx };
                    if line.starts_with("{\"usb_event\":") {
                        let _ = ev.try_send(line.to_owned());
                        continue;
                    }
                    if send.try_send(line.to_owned()).is_err() {
                        break;
                    }
                }
            }
            failed.store(true, Ordering::Release);
        });
        let mut engine = Self {
            child,
            input,
            output,
            events,
            port,
            log,
            keyboard: false,
            socket: None,
            bridge,
        };
        if b.image.is_none() {
            let line = engine
                .output
                .recv_timeout(until.saturating_duration_since(Instant::now()))
                .context("native handshake failed")?;
            let actual: Value =
                serde_json::from_str(line.strip_prefix('!').context("missing native handshake")?)?;
            ensure!(
                actual == b.metadata["worker"],
                "incompatible native worker, rebuild this variant"
            );
            if export {
                engine.port = engine.bridge.export(
                    socket.as_deref(),
                    engine.input.clone(),
                    bus,
                    event_sender,
                    until,
                )?;
            }
        }
        engine.socket = socket;
        Ok(engine)
    }
    pub fn alive(&mut self) -> Result<()> {
        if let Some(exit) = self.child.try_wait()? {
            use std::io::Seek;
            self.log.rewind()?;
            let mut reason = String::new();
            (&self.log).take(2048).read_to_string(&mut reason)?;
            let message = reason
                .lines()
                .find(|line| line.starts_with("cfbk-emu: "))
                .unwrap_or("backend exited");
            bail!("lost: {message} ({exit})")
        }
        self.bridge.check()
    }
    pub fn exported(&self) -> bool {
        if let Some(socket) = &self.socket {
            return socket.exists();
        }
        TcpStream::connect(("127.0.0.1", self.port)).is_ok()
    }
    pub fn ready(&mut self, until: Instant, usb: &profile::Usb) -> Result<()> {
        loop {
            self.alive()?;
            ensure!(Instant::now() < until, "USB export timed out");
            if let Some(path) = &self.socket {
                if path.exists() {
                    return Ok(());
                }
            } else if let Ok(mut sock) = TcpStream::connect(("127.0.0.1", self.port)) {
                sock.set_read_timeout(Some(Duration::from_secs(3)))?;
                sock.write_all(&[1, 17, 128, 5, 0, 0, 0, 0])?;
                let mut reply = [0; 324];
                sock.read_exact(&mut reply)?;
                ensure!(
                    reply[..12] == [1, 17, 0, 5, 0, 0, 0, 0, 0, 0, 0, 1]
                        && &reply[268..277] == b"cfbk-emu\0",
                    "unexpected USB/IP export"
                );
                let vid = u16::from_be_bytes([reply[312], reply[313]]);
                let pid = u16::from_be_bytes([reply[314], reply[315]]);
                ensure!(
                    usb.ids() == (vid, pid),
                    "USB export identity mismatch ({vid:04x}:{pid:04x})"
                );
                sock.read_exact(&mut vec![0; 4 * usize::from(reply[323])])?;
                return Ok(());
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
    pub fn send(&mut self, line: &str) -> Result<()> {
        ensure!(!line.contains(['\n', '\r']), "invalid input frame");
        self.input
            .try_send(line.to_owned())
            .map_err(|_| anyhow::anyhow!("lost: device input unavailable"))?;
        Ok(())
    }
    pub fn next_event(&self) -> Option<Value> {
        self.events
            .try_recv()
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
    }
    pub fn endpoint(&self, kind: &str, until: Instant) -> Result<u16> {
        let line = self
            .output
            .recv_timeout(until.saturating_duration_since(Instant::now()))
            .context("factory image did not start")?;
        let (label, port) = line.split_once(' ').context("invalid setup endpoint")?;
        ensure!(label == kind, "unexpected setup endpoint");
        Ok(port.parse()?)
    }
    pub fn panel(&mut self, command: &str) -> Result<String> {
        self.send(command)?;
        let line = self
            .output
            .recv_timeout(Duration::from_secs(8))
            .context("display not responding")?;
        Ok(line
            .strip_prefix("ok ")
            .context("invalid display response")?
            .to_owned())
    }
}
impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(path) = &self.socket {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(test)]
#[path = "engine_tests.rs"]
mod tests;
