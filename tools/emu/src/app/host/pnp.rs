// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! One parent/child snapshot per check. Querying WMI once per HID on the
//! machine can outlive both the startup deadline and the owner.
use super::*;
use serde::Deserialize;

#[derive(Deserialize)]
struct Inventory {
    #[serde(rename = "Device")]
    devices: Vec<Node>,
}

#[derive(Deserialize)]
pub(super) struct Node {
    #[serde(rename = "@InstanceId", alias = "id")]
    pub id: String,
    #[serde(rename = "Parent", alias = "parent", default)]
    parent: String,
    #[serde(rename = "Status", alias = "status", default)]
    status: String,
    #[serde(rename = "ClassName", alias = "class", default)]
    pub class: String,
}

pub(super) fn parse(bytes: &[u8]) -> Result<Vec<Node>> {
    // PnPUtil can use the console code page for localized descriptions.
    // The device identifiers and class names we match are ASCII.
    let xml = String::from_utf8_lossy(bytes);
    let mut snapshot: Inventory = quick_xml::de::from_str(&xml).context("invalid PnP snapshot")?;
    ensure!(!snapshot.devices.is_empty(), "empty PnP snapshot");
    for node in &mut snapshot.devices {
        node.id.make_ascii_uppercase();
        node.parent.make_ascii_uppercase();
    }
    Ok(snapshot.devices)
}

#[cfg(windows)]
pub(super) fn nodes() -> Result<Vec<Node>> {
    use std::io::{Read, Seek};
    use std::os::windows::process::CommandExt;

    let system =
        PathBuf::from(std::env::var_os("SystemRoot").context("missing Windows directory")?)
            .join("System32");
    let mut file = tempfile::tempfile()?;
    let mut child = Command::new(system.join("pnputil.exe"))
        .args([
            "/enum-devices",
            "/connected",
            "/relations",
            "/format",
            "xml",
        ])
        .creation_flags(0x08000000) // CREATE_NO_WINDOW
        .stdout(file.try_clone()?)
        .stdin(Stdio::null())
        .spawn()?;
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait()? {
            if status.success() {
                file.rewind()?;
                let mut bytes = vec![];
                file.take(16 * 1024 * 1024).read_to_end(&mut bytes)?;
                return parse(&bytes);
            }
            // Older Windows builds lack /format xml.
            ensure!(status.code() == Some(87), "PnP inventory failed ({status})");
            return legacy(&system);
        }
        if Instant::now() >= end {
            let _ = child.kill();
            child.wait()?;
            bail!("timeout: Windows PnP inventory")
        }
        sleep(Duration::from_millis(10));
    }
}

#[cfg(windows)]
fn legacy(system: &Path) -> Result<Vec<Node>> {
    let script = r#"$ErrorActionPreference='Stop'
$nodes = Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -match 'VID_[0-9A-F]{4}&PID_' -or $_.Class -eq 'SmartCardReader' }
$parents = @{}
if ($nodes) {
    Get-PnpDeviceProperty -InstanceId $nodes.InstanceId -KeyName DEVPKEY_Device_Parent | ForEach-Object { $parents[$_.InstanceId]=$_.Data }
}
foreach ($n in $nodes) {
    [pscustomobject]@{ id=$n.InstanceId.ToUpperInvariant(); parent=([string]$parents[$n.InstanceId]).ToUpperInvariant(); status=$(if ($n.Status -eq 'OK') {'Started'} else {'Unavailable'}); class=[string]$n.Class } | ConvertTo-Json -Compress
}"#;
    let output = Command::new(system.join(r"WindowsPowerShell\v1.0\powershell.exe"))
        .args(["-NonInteractive", "-NoProfile", "-Command", script])
        .output()?;
    ensure!(output.status.success(), "PnP lookup failed");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| Ok(serde_json::from_str(line)?))
        .collect()
}

pub(super) fn ports(nodes: &[Node], root: &str, usb: &Usb) -> Result<Option<Ports>> {
    if !nodes.iter().any(|r| r.id == root && r.status == "Started") {
        return Ok(None);
    }
    let mut ports = Ports::default();
    for (index, kind) in ["otp", "fido", "ccid"]
        .into_iter()
        .filter(|k| usb.has(k))
        .enumerate()
    {
        let suffix = format!("&MI_{index:02X}");
        let parent = if usb.interfaces.as_ref().is_some_and(|v| v.len() == 1) {
            root
        } else {
            let mut candidates = nodes.iter().filter(|r| {
                r.parent == root
                    && r.status == "Started"
                    && r.id
                        .split('\\')
                        .nth(1)
                        .is_some_and(|component| component.ends_with(&suffix))
            });
            let Some(node) = candidates.next() else {
                return Ok(None);
            };
            ensure!(candidates.next().is_none(), "ambiguous virtual interface");
            &node.id
        };
        if kind == "ccid" {
            continue;
        }
        let mut found = nodes
            .iter()
            .filter(|r| r.parent == parent && r.status == "Started" && r.id.starts_with("HID\\"));
        let Some(node) = found.next() else {
            return Ok(None);
        };
        ensure!(found.next().is_none(), "ambiguous virtual HID");
        let path = format!(
            r"\\?\{}#{{4d1e55b2-f16f-11cf-88cb-001111000030}}",
            node.id.replace('\\', "#")
        )
        .to_lowercase();
        if kind == "otp" {
            ports.otp = Some(path)
        } else {
            ports.hid = Some(path)
        }
    }
    Ok(Some(ports))
}
