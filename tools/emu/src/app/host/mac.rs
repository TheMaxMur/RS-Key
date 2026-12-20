// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;
use plist::{Dictionary, Value as Plist};
use std::process::Child;

fn program() -> PathBuf {
    std::env::var_os("RSK_EMU_MACUSBIP")
        .or_else(|| std::env::var_os("RSK_LAB_MACUSBIP"))
        .map_or_else(
            || PathBuf::from("/Applications/USBIP Client.app/Contents/MacOS/USBIPMac"),
            PathBuf::from,
        )
}
pub fn available() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let exe = program();
    ensure!(
        exe.is_absolute() && exe.is_file() && exe.metadata()?.permissions().mode() & 0o111 != 0,
        "install MacUSBIP or set RSK_EMU_MACUSBIP to the absolute USBIPMac executable"
    );
    Ok(())
}
fn descendants<'a>(node: &'a Dictionary, all: &mut Vec<&'a Dictionary>) {
    if let Some(children) = node
        .get("IORegistryEntryChildren")
        .and_then(Plist::as_array)
    {
        for child in children.iter().filter_map(Plist::as_dictionary) {
            all.push(child);
            descendants(child, all);
        }
    }
}
fn number(d: &Dictionary, k: &str) -> Option<u64> {
    d.get(k)?.as_unsigned_integer()
}
fn string<'a>(d: &'a Dictionary, k: &str) -> Option<&'a str> {
    d.get(k)?.as_string()
}
fn registry() -> Result<Vec<Dictionary>> {
    for _ in 0..3 {
        let out = Command::new("/usr/sbin/ioreg")
            .args(["-a", "-l", "-r", "-c", "AppleUSBUserHCIUserClient"])
            .output()?;
        if out.status.success() {
            return if out.stdout.is_empty() {
                Ok(vec![])
            } else {
                Ok(plist::from_bytes(&out.stdout)?)
            };
        }
        sleep(Duration::from_millis(50));
    }
    bail!("IORegistry unavailable")
}
pub struct Link {
    client: Option<Child>,
    entry: Option<u64>,
}
impl Link {
    pub fn connect(port: u16, _: &NewKey, _: &Usb) -> Result<Self> {
        let client = Command::new(program())
            .args([
                "--usbip-cli",
                "attach",
                &format!("127.0.0.1:{port}"),
                "rsk-emu",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(Self {
            client: Some(client),
            entry: None,
        })
    }
    pub fn find(&mut self, usb: &Usb, pcsc: bool) -> Result<Option<Ports>> {
        let client = self.client.as_mut().context("MacUSBIP detached")?;
        ensure!(
            client.try_wait()?.is_none(),
            "MacUSBIP stopped, check USB permissions"
        );
        let pid = format!("pid {},", client.id());
        let mut result = None;
        for controller in registry()? {
            if !string(&controller, "IOUserClientCreator").is_some_and(|s| s.starts_with(&pid)) {
                continue;
            }
            let mut nodes = vec![];
            descendants(&controller, &mut nodes);
            for dev in nodes {
                if string(dev, "IOObjectClass") != Some("IOUSBHostDevice") {
                    continue;
                }
                let (vid, product) = usb.ids();
                if number(dev, "idVendor") != Some(vid.into())
                    || number(dev, "idProduct") != Some(product.into())
                {
                    continue;
                }
                let entry = number(dev, "IORegistryEntryID").context("missing USB parent")?;
                ensure!(
                    self.entry.is_none_or(|id| id == entry) && result.is_none(),
                    "unexpected USB parent change"
                );
                self.entry = Some(entry);
                let mut tree = vec![];
                descendants(dev, &mut tree);
                let hid = |page: u64, usage: u64| -> Result<Option<String>> {
                    let mut matches = tree.iter().filter(|node| {
                        string(node, "IOObjectClass") == Some("AppleUserHIDDevice")
                            && number(node, "PrimaryUsagePage") == Some(page)
                            && number(node, "PrimaryUsage") == Some(usage)
                    });
                    let found = matches
                        .next()
                        .and_then(|d| number(d, "IORegistryEntryID"))
                        .map(|n| n.to_string());
                    ensure!(matches.next().is_none(), "ambiguous virtual HID");
                    Ok(found)
                };
                let ports = Ports {
                    hid: hid(0xf1d0, 1)?,
                    otp: hid(1, 6)?,
                    reader: None,
                };
                if usb.has("fido") && ports.hid.is_none() || usb.has("otp") && ports.otp.is_none() {
                    continue;
                }
                if pcsc
                    && !tree
                        .iter()
                        .any(|d| string(d, "IORegistryEntryName") == Some("usbsmartcardreaderd"))
                {
                    continue;
                }
                result = Some(ports);
            }
        }
        Ok(result)
    }
    pub fn close(&mut self) -> Result<()> {
        if let Some(mut child) = self.client.take() {
            if child.try_wait()?.is_none() {
                Command::new("/bin/kill")
                    .args(["-INT", &child.id().to_string()])
                    .status()?;
                let end = Instant::now() + Duration::from_secs(6);
                while child.try_wait()?.is_none() {
                    if Instant::now() > end {
                        child.kill()?;
                        child.wait()?;
                        bail!("MacUSBIP did not exit on detach")
                    }
                    sleep(Duration::from_millis(50))
                }
            }
            if let Some(id) = self.entry.take() {
                let end = Instant::now() + Duration::from_secs(8);
                while registry()?.iter().any(|owner| {
                    let mut all = vec![];
                    descendants(owner, &mut all);
                    all.iter()
                        .any(|d| number(d, "IORegistryEntryID") == Some(id))
                }) {
                    ensure!(Instant::now() < end, "MacUSBIP controller still present");
                    sleep(Duration::from_millis(50))
                }
            }
        }
        Ok(())
    }
}
