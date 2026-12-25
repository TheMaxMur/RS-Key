// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use std::os::unix::fs::MetadataExt;

const HELPER: &str = "/usr/libexec/cfbk-emu-usb";

pub(super) fn helper() -> bool {
    !rustix::process::getuid().is_root() && Path::new(HELPER).is_file()
}

pub(super) fn command(port: u16, args: &[&str]) -> Result<Command> {
    let mut cmd = Command::new("sudo");
    cmd.args(["-n", "--", HELPER, &port.to_string()]);
    match args {
        ["attach", "-r", "127.0.0.1", "-b", "cfbk-emu"] => cmd.arg("attach"),
        ["port"] => cmd.arg("port"),
        ["grant"] => cmd.arg("grant"),
        ["detach", "-p", port] => cmd.args(["detach", port]),
        _ => bail!("invalid local USB operation"),
    };
    Ok(cmd)
}

pub(super) fn describe(mut row: Value) -> Value {
    row["vhci_hcd"] = json!(Path::new("/sys/devices/platform/vhci_hcd.0").is_dir());
    row["usb_helper"] = json!(helper());
    row["usb_client"] = json!(client());
    row
}

fn client() -> bool {
    Command::new("usbip")
        .arg("version")
        .output()
        .is_ok_and(|out| out.status.success())
}

pub(super) fn available() -> Result<()> {
    ensure!(client(), "Install the usbip client for this kernel");
    ensure!(
        Path::new("/sys/devices/platform/vhci_hcd.0").is_dir(),
        "Load the vhci_hcd kernel module"
    );
    Ok(())
}

// The port can disappear before udev removes the old device nodes. Never
// wait for a later device which inherited a recycled hidraw number.
#[derive(Default)]
pub(super) struct Nodes(Vec<(PathBuf, u64)>);
impl Nodes {
    pub fn remember(&mut self, path: &Path) -> Result<()> {
        let ino = path.metadata()?.ino();
        if !self.0.iter().any(|(node, id)| node == path && *id == ino) {
            self.0.push((path.to_owned(), ino));
        }
        Ok(())
    }
    pub fn removed(&self) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        for (path, ino) in &self.0 {
            loop {
                match path.metadata() {
                    Ok(st) if st.ino() != *ino => break,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                    Err(e) => return Err(e.into()),
                    _ => {}
                }
                ensure!(
                    Instant::now() < deadline,
                    "HID still present after USB detach"
                );
                sleep(Duration::from_millis(20));
            }
        }
        Ok(())
    }
}
