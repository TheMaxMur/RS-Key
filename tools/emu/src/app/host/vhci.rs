// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! USB/IP attachment owned by this process. Verify the loopback exporter
//! every time, since a controller port can be reused after a disconnect.
use super::*;

#[cfg(windows)]
fn client() -> PathBuf {
    PathBuf::from(std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into()))
        .join(r"USBip\usbip.exe")
}

#[cfg(windows)]
pub(super) fn reader_present() -> Result<bool> {
    // In a Windows service session WinSCard can return a Win32 error
    // instead of SCARD_E_NO_READERS_AVAILABLE for the empty inventory.
    let script = r#"$ErrorActionPreference='Stop'
Get-PnpDevice -PresentOnly | Where-Object { $_.Class -eq 'SmartCardReader' } | Select-Object -First 1 -ExpandProperty InstanceId"#;
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()?;
    ensure!(output.status.success(), "PnP reader lookup failed");
    Ok(!output.stdout.is_empty())
}

pub fn available() -> Result<()> {
    #[cfg(target_os = "linux")]
    ensure!(
        Path::new("/sys/devices/platform/vhci_hcd.0").is_dir()
            && Command::new("usbip").arg("version").output().is_ok(),
        "install usbip and load vhci_hcd"
    );
    #[cfg(windows)]
    ensure!(
        client().is_file(),
        "install usbip-win2 and its signed driver"
    );
    Ok(())
}
#[cfg(windows)]
fn identity(args: &NewKey, usb: &Usb) -> String {
    let (vid, pid) = usb.ids();
    let serial = usb
        .serial
        .as_deref()
        .unwrap_or(if args.backend == Backend::Native {
            "rs-key-emu"
        } else {
            "rs-key-0001"
        });
    format!(r"USB\VID_{vid:04X}&PID_{pid:04X}\{}", serial.to_uppercase())
}

#[cfg(windows)]
pub(crate) fn wait_for_removal(args: &NewKey, usb: &Usb, until: Instant) -> Result<()> {
    let root = identity(args, usb);
    wait_for_pnp(until, || Link::present(&root))
}

#[cfg_attr(windows, derive(Clone))]
pub struct Link {
    port: u16,
    local: Option<u32>,
    #[cfg(target_os = "linux")]
    sudo: bool,
    #[cfg(windows)]
    root: String,
}
impl Link {
    fn run(&self, args: &[&str]) -> Result<String> {
        #[cfg(target_os = "linux")]
        let mut cmd = linux_command(self.sudo, self.port, args);
        #[cfg(windows)]
        let mut cmd = {
            let mut cmd = Command::new(client());
            if args.starts_with(&["attach"]) {
                cmd.args(["-t", &self.port.to_string()]);
            }
            cmd.args(args);
            cmd
        };
        #[cfg(target_os = "linux")]
        let out = linux_output(args, || cmd.output(), sleep)?;
        #[cfg(windows)]
        let out = cmd.output()?;
        ensure!(
            out.status.success(),
            "USB/IP {} failed ({}): {}",
            args[0],
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
    fn peer(&self) -> Result<Option<(u32, String)>> {
        let text = self.run(&["port"])?;
        let url = format!("usbip://127.0.0.1:{}/rsk-emu", self.port);
        let mut current = None;
        for line in text.lines() {
            if let Some(header) = line.trim_start().strip_prefix("Port ") {
                current = header
                    .split_once(':')
                    .and_then(|(v, _)| v.parse::<u32>().ok());
            }
            if line.split_whitespace().any(|word| word == url) {
                let port = current.context("USB/IP missing controller port")?;
                ensure!(
                    self.local.is_none_or(|id| id == port),
                    "USB/IP controller changed"
                );
                return Ok(Some((port, line.to_owned())));
            }
        }
        Ok(None)
    }
    pub fn connect(port: u16, args: &NewKey, _usb: &Usb) -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let link = Self {
                port,
                local: None,
                sudo: args.sudo_usbip,
            };
            if link.sudo {
                link.run(&["port"])?;
            }
            link.run(&["attach", "-r", "127.0.0.1", "-b", "rsk-emu"])?;
            Ok(link)
        }
        #[cfg(windows)]
        {
            let mut link = Self {
                port,
                local: None,
                root: identity(args, _usb),
            };
            ensure!(
                !Self::present(&link.root)?,
                "device identity already present"
            );
            let reply = link.run(&[
                "attach",
                "-r",
                "127.0.0.1",
                "-b",
                "rsk-emu",
                "--once",
                "--terse",
            ])?;
            link.local = Some(
                reply
                    .trim()
                    .parse::<u8>()
                    .context("missing USB/IP port")?
                    .into(),
            );
            Ok(link)
        }
    }
    #[cfg(windows)]
    fn present(root: &str) -> Result<bool> {
        Ok(Self::nodes()?.iter().any(|row| row["id"] == root))
    }
    #[cfg(windows)]
    fn nodes() -> Result<Vec<Value>> {
        let script = r#"$ErrorActionPreference='Stop'
Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -match 'VID_[0-9A-F]{4}&PID_' } | ForEach-Object {
  $parent=(Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName DEVPKEY_Device_Parent).Data
  [pscustomobject]@{ id=$_.InstanceId.ToUpperInvariant(); parent=$parent.ToUpperInvariant(); ready=($_.Status -eq 'OK') } | ConvertTo-Json -Compress
}"#;
        let output = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()?;
        ensure!(output.status.success(), "PnP lookup failed");
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(|line| Ok(serde_json::from_str(line)?))
            .collect()
    }
    pub fn find(&mut self, usb: &Usb, _pcsc: bool) -> Result<Option<Ports>> {
        let Some((port, _line)) = self.peer()? else {
            return Ok(None);
        };
        self.local = Some(port);
        let mut ports = Ports::default();
        #[cfg(target_os = "linux")]
        {
            use std::fs;
            let mut parent = None;
            for word in _line.split_whitespace().filter(|s| {
                s.contains('-')
                    && s.chars()
                        .all(|c| c.is_ascii_digit() || matches!(c, '-' | '.'))
            }) {
                let Ok(p) = Path::new("/sys/bus/usb/devices").join(word).canonicalize() else {
                    continue;
                };
                if p.starts_with("/sys/devices/platform/vhci_hcd.0") {
                    parent = Some(p);
                }
            }
            let Some(parent) = parent else {
                return Ok(None);
            };
            let number = |field: &str| -> Result<u16> {
                Ok(u16::from_str_radix(
                    fs::read_to_string(parent.join(field))?.trim(),
                    16,
                )?)
            };
            ensure!(
                usb.ids() == (number("idVendor")?, number("idProduct")?),
                "unexpected USB identity"
            );
            if usb.has("fido") || usb.has("otp") {
                for entry in fs::read_dir("/sys/class/hidraw")? {
                    let entry = entry?;
                    let Ok(node) = entry.path().join("device").canonicalize() else {
                        continue;
                    };
                    if !node.starts_with(&parent) {
                        continue;
                    }
                    let descriptor = fs::read(node.join("report_descriptor"))?;
                    let field = if descriptor.starts_with(&[6, 0xd0, 0xf1]) {
                        &mut ports.hid
                    } else if descriptor.starts_with(&[5, 1, 9, 6]) {
                        &mut ports.otp
                    } else {
                        continue;
                    };
                    let path = Path::new("/dev").join(entry.file_name());
                    if fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&path)
                        .is_err()
                    {
                        continue;
                    }
                    ensure!(
                        field.replace(path.display().to_string()).is_none(),
                        "ambiguous virtual HID"
                    );
                }
            }
        }
        #[cfg(windows)]
        {
            let nodes = Self::nodes()?;
            if !nodes
                .iter()
                .any(|r| r["id"] == self.root && r["ready"] == true)
            {
                return Ok(None);
            }
            let mut index = 0;
            for kind in ["otp", "fido", "ccid"] {
                if !usb.has(kind) {
                    continue;
                }
                let suffix = format!("&MI_{index:02X}");
                index += 1;
                let parent = if usb.interfaces.as_ref().is_some_and(|v| v.len() == 1) {
                    Some(self.root.as_str())
                } else {
                    nodes
                        .iter()
                        .find(|r| {
                            r["parent"] == self.root
                                && r["ready"] == true
                                && r["id"].as_str().is_some_and(|s| s.contains(&suffix))
                        })
                        .and_then(|r| r["id"].as_str())
                };
                let Some(parent) = parent else {
                    return Ok(None);
                };
                if kind == "ccid" {
                    continue;
                }
                let mut found = nodes
                    .iter()
                    .filter(|r| r["parent"] == parent && r["ready"] == true)
                    .filter_map(|r| r["id"].as_str())
                    .filter(|s| s.starts_with("HID\\"));
                let Some(name) = found.next() else {
                    return Ok(None);
                };
                ensure!(found.next().is_none(), "ambiguous virtual interface");
                let path = format!(
                    r"\\?\{}#{{4d1e55b2-f16f-11cf-88cb-001111000030}}",
                    name.replace('\\', "#")
                )
                .to_lowercase();
                if kind == "otp" {
                    ports.otp = Some(path)
                } else {
                    ports.hid = Some(path)
                }
            }
        }
        if usb.has("fido") && ports.hid.is_none() || usb.has("otp") && ports.otp.is_none() {
            return Ok(None);
        }
        Ok(Some(ports))
    }
    pub fn close(&mut self) -> Result<()> {
        if let Some((port, _)) = self.peer()? {
            self.run(&["detach", "-p", &port.to_string()])?;
        }
        self.local = None;
        Ok(())
    }
}
