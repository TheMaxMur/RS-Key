// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, ChildStdin};
use std::sync::mpsc::{self, Receiver};
use std::thread;

pub struct Engine {
    child: Child,
    pub port: u16,
    input: ChildStdin,
    output: Receiver<String>,
    events: Receiver<String>,
    socket: Option<PathBuf>,
    log: std::fs::File,
}
impl Engine {
    pub fn spawn(options: &NewKey, b: &profile::Build, root: &Path) -> Result<Self> {
        let mut cmd = Command::new(&b.executable);
        cmd.env("RSK_EMU_OWNED", "1")
            .env_remove("RSK_EMU_USB_PROFILE")
            .env_remove("RSK_EMU_OWNER_EVENTS")
            .env_remove("RSK_EMU_FACTORY")
            .arg("raw")
            .arg("--store")
            .arg(root.join(format!("{}.store", options.backend.name())))
            .args(["--fido-port", "0", "--ccid-port", "0"])
            .env("RSK_EMU_EVENTS", "2")
            .env_remove("RSK_EMU_BUTTON")
            .env_remove("RSK_EMU_TYPE_OTP");
        if let Some(serial) = &b.identity {
            cmd.args(["--serial", serial]);
        }
        if b.display {
            cmd.args(["--display", "--headless", "--panel-stdio"]);
        } else {
            cmd.arg("--touch");

            if options.free_button {
                cmd.env("RSK_EMU_BUTTON", "1");
            }
        }
        if options.export_only {
            cmd.env("RSK_EMU_OWNER_EVENTS", "1");
        }
        let port = if let Some(path) = &options.usbredir {
            ensure!(cfg!(unix), "usbredir needs Unix");
            store::private(path.parent().context("missing USB directory")?)?;
            ensure!(
                path.symlink_metadata().is_err(),
                "USB socket already exists"
            );
            cmd.arg("--usbredir").arg(path);
            0
        } else {
            let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
            cmd.args(["--usbip", &format!("127.0.0.1:{port}")]);
            port
        };
        if let Some(path) = &b.image {
            cmd.arg("--image").arg(path);
            if !b.display {
                cmd.args(["--clock", "usb"]);
            }
        } else {
            cmd.env("RSK_EMU_USB_PROFILE", serde_json::to_string(&b.usb)?);
            if b.usb.ids().0 == 0x1050 {
                cmd.arg("--yubico");
            }
        }
        Self::launch(cmd, port, options.usbredir.clone())
    }
    pub(super) fn launch(mut cmd: Command, port: u16, socket: Option<PathBuf>) -> Result<Self> {
        let log = tempfile::tempfile()?;
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(log.try_clone()?)
            .spawn()?;
        let input = child.stdin.take().context("missing input pipe")?;
        let lines = child.stdout.take().context("missing output pipe")?;
        let (tx, output) = mpsc::sync_channel(2);
        let (ev, events) = mpsc::sync_channel(256);
        thread::spawn(move || {
            for line in BufReader::new(lines).lines().map_while(Result::ok) {
                let send = if line.starts_with('{') { &ev } else { &tx };
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            child,
            input,
            output,
            events,
            port,
            log,
            socket,
        })
    }
    pub fn alive(&mut self) -> Result<()> {
        if let Some(exit) = self.child.try_wait()? {
            use std::io::Seek;
            self.log.rewind()?;
            let mut reason = String::new();
            (&self.log).take(2048).read_to_string(&mut reason)?;
            let message = reason
                .lines()
                .find(|line| line.starts_with("rsk-emu: "))
                .unwrap_or("backend exited");
            bail!("lost: {message} ({exit})")
        }
        Ok(())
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
                        && &reply[268..276] == b"rsk-emu\0",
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
        writeln!(self.input, "{line}")?;
        self.input.flush()?;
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
