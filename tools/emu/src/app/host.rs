// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Match the imported controller before reporting a HID path.
use super::*;
use profile::Usb;
use std::thread::sleep;
#[cfg(target_os = "macos")]
mod mac;
#[cfg(target_os = "macos")]
pub(super) mod preferences;
pub(super) mod probe;
#[cfg(target_os = "macos")]
use mac as os;
#[cfg(target_os = "macos")]
pub(super) use mac::guard_import;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(windows, test))]
mod pnp;
#[cfg(any(target_os = "linux", windows))]
mod vhci;
#[cfg(any(target_os = "linux", windows))]
use vhci as os;
#[cfg(windows)]
pub(super) use vhci::wait_for_removal;

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Ports {
    pub hid: Option<String>,
    pub otp: Option<String>,
    pub reader: Option<String>,
}

impl Usb {
    fn observe_reader(&self, requested: bool) -> bool {
        self.has("ccid") && (requested || !(self.has("fido") || self.has("otp")))
    }

    pub fn observed_interfaces(&self, external: bool, pcsc: bool) -> Vec<&'static str> {
        let mut ports = vec![];
        if !external {
            if self.has("fido") {
                ports.push("hid");
            }
            if self.observe_reader(pcsc) {
                ports.push("reader");
            }
            if self.has("otp") {
                ports.push("otp_hid");
            }
        }
        ports
    }
}

pub fn doctor() -> Value {
    let check = os::available();
    let row = json!({"os":std::env::consts::OS,"arch":std::env::consts::ARCH,"version":env!("CFBK_RELEASE_VERSION"),
    "native":true,"picoem":!profile::ELF.is_empty(),"display_image":!profile::SCREEN.is_empty(),
    "host":check.is_ok(),"diagnosis":check.err().map(|e|e.to_string())});
    #[cfg(target_os = "macos")]
    let row = preferences::describe(row);
    #[cfg(target_os = "linux")]
    let row = linux::describe(row);
    row
}

// The importing account owns the USB/IP port records. An unprivileged
// lookup can succeed but omit the exporter URL needed to verify ownership.
#[cfg(any(target_os = "linux", test))]
fn linux_command(sudo: bool, port: u16, args: &[&str]) -> Command {
    let mut cmd = if sudo {
        let mut cmd = Command::new("sudo");
        cmd.args(["-n", "usbip"]);
        cmd
    } else {
        Command::new("usbip")
    };
    cmd.arg(format!("--tcp-port={port}")).args(args);
    cmd
}

// Linux enumerates every VHCI port for a single lookup. A device arriving
// on any port can interrupt that snapshot. Never replay a state change.
#[cfg(any(target_os = "linux", all(unix, test)))]
fn linux_output(
    args: &[&str],
    mut run: impl FnMut() -> std::io::Result<std::process::Output>,
    mut pause: impl FnMut(Duration),
) -> std::io::Result<std::process::Output> {
    let mut out = run()?;
    if args == ["port"] {
        for delay in [50, 100, 200, 400, 800] {
            if out.status.success() {
                break;
            }
            pause(Duration::from_millis(delay));
            out = run()?;
        }
    }
    Ok(out)
}

// USB/IP can forget the port before Windows removes its PnP tree. Wait
// before taking the reader baseline. A matching serial never proves ownership.
#[cfg(any(windows, test))]
fn wait_for_pnp(until: Instant, mut present: impl FnMut() -> Result<bool>) -> Result<()> {
    while Instant::now() < until {
        let busy = present()?;
        let remaining = until.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        if !busy {
            return Ok(());
        }
        sleep(remaining.min(Duration::from_millis(250)));
    }
    bail!("timeout: waiting for Windows to remove the previous USB device")
}

fn readers() -> Result<Vec<std::ffi::CString>> {
    let context = pcsc::Context::establish(pcsc::Scope::System).context("PC/SC unavailable")?;
    #[cfg(windows)]
    if !os::reader_present()? {
        return Ok(vec![]);
    }
    context
        .list_readers_owned()
        .context("cannot list PC/SC readers")
}
fn card(names: &[std::ffi::CString]) -> Result<Option<String>> {
    let current = readers()?;
    let added: Vec<_> = current.iter().filter(|n| !names.contains(n)).collect();
    ensure!(added.len() <= 1, "ambiguous new PC/SC readers");
    let Some(name) = added.first() else {
        return Ok(None);
    };
    let ctx = pcsc::Context::establish(pcsc::Scope::System)?;
    let mut states = [pcsc::ReaderState::new(
        name.as_c_str(),
        pcsc::State::UNAWARE,
    )];
    if ctx.get_status_change(Duration::ZERO, &mut states).is_err() {
        return Ok(None);
    }
    let bits = states[0].event_state();
    Ok((bits.contains(pcsc::State::PRESENT)
        && !bits.intersects(pcsc::State::MUTE | pcsc::State::UNAVAILABLE | pcsc::State::UNKNOWN))
    .then(|| name.to_string_lossy().into_owned()))
}

// A Windows Plug and Play query can take longer than an input lease.
// Only one observer may run, and it must finish before the port is reused.
#[cfg(any(windows, test))]
#[derive(Default)]
struct Probe(Option<std::thread::JoinHandle<Result<()>>>);

#[cfg(any(windows, test))]
impl Probe {
    fn schedule(&mut self, check: impl FnOnce() -> Result<()> + Send + 'static) -> Result<()> {
        if self.0.as_ref().is_some_and(|job| !job.is_finished()) {
            return Ok(());
        }
        self.finish()?;
        self.0 = Some(std::thread::Builder::new().spawn(check)?);
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        if let Some(job) = self.0.take() {
            job.join()
                .map_err(|_| anyhow::anyhow!("USB observer stopped"))??;
        }
        Ok(())
    }
}

pub struct Host {
    link: os::Link,
    pub ports: Ports,
    usb: Usb,
    wait_pcsc: bool,
    closed: bool,
    #[cfg(windows)]
    probe: Probe,
}
impl Host {
    pub fn connect(args: &NewKey, usb: &Usb, port: u16, until: Instant) -> Result<Self> {
        Self::connect_cancellable(
            args,
            usb,
            port,
            until,
            &std::sync::atomic::AtomicBool::new(false),
        )
    }
    fn connect_cancellable(
        args: &NewKey,
        usb: &Usb,
        port: u16,
        until: Instant,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<Self> {
        use std::sync::atomic::Ordering;
        os::available()?;
        let wait_pcsc = usb.observe_reader(args.wait_pcsc);
        let previous = if wait_pcsc { readers()? } else { vec![] };
        ensure!(
            !cancel.load(Ordering::Acquire) && Instant::now() < until,
            "USB check interrupted"
        );
        let link = os::Link::connect(port, args, usb)?;
        let mut host = Self {
            link,
            ports: Ports::default(),
            usb: usb.clone(),
            wait_pcsc,
            closed: false,
            #[cfg(windows)]
            probe: Probe::default(),
        };
        let mut waiting_for_reader = false;
        while Instant::now() < until {
            ensure!(!cancel.load(Ordering::Acquire), "USB check cancelled");
            if let Some(mut found) = host.link.find(usb, wait_pcsc)? {
                if wait_pcsc {
                    found.reader = card(&previous)?;
                    waiting_for_reader = found.reader.is_none();
                    if waiting_for_reader {
                        sleep(Duration::from_millis(150));
                        continue;
                    }
                }
                ensure!(Instant::now() < until, "USB readiness deadline exceeded");
                host.ports = found;
                return Ok(host);
            }
            sleep(Duration::from_millis(100));
        }
        if waiting_for_reader {
            return Err(probe::Issue::Card.into());
        }
        #[cfg(target_os = "linux")]
        if let Some(issue) = host.link.denied {
            return Err(issue.into());
        }
        bail!("virtual USB interfaces did not become ready")
    }
    pub fn check(&mut self) -> Result<()> {
        #[cfg(windows)]
        {
            let mut link = self.link.clone();
            let usb = self.usb.clone();
            let ports = self.ports.clone();
            let pcsc = self.wait_pcsc;
            self.probe
                .schedule(move || Self::verify(&mut link, &usb, pcsc, &ports))
        }
        #[cfg(not(windows))]
        Self::verify(&mut self.link, &self.usb, self.wait_pcsc, &self.ports)
    }
    fn verify(link: &mut os::Link, usb: &Usb, pcsc: bool, ports: &Ports) -> Result<()> {
        let now = link.find(usb, pcsc)?.context("lost USB controller")?;
        ensure!(
            now.hid == ports.hid && now.otp == ports.otp,
            "USB interfaces changed"
        );
        if let Some(reader) = &ports.reader {
            ensure!(
                readers()?.iter().any(|r| r.to_string_lossy() == *reader),
                "lost PC/SC reader"
            );
        }
        Ok(())
    }
    pub fn close(&mut self) -> Result<()> {
        // A dropped Host must not detach a second time after the port was reused.
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        #[cfg(windows)]
        let observed = self.probe.finish();
        self.link.close()?;
        // PC/SC can retain the reader after the USB controller disappears.
        // A reconnect must not include our old name among unrelated readers.
        if let Some(reader) = self.ports.reader.take() {
            let end = Instant::now() + Duration::from_secs(8);
            while readers()?.iter().any(|r| r.to_string_lossy() == reader) {
                ensure!(
                    Instant::now() < end,
                    "PC/SC reader still present after USB detach"
                );
                sleep(Duration::from_millis(50));
            }
        }
        #[cfg(windows)]
        observed?;
        Ok(())
    }
}
impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

#[cfg(test)]
#[path = "host_tests.rs"]
mod tests;
