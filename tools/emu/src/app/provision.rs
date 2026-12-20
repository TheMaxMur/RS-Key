// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Configure a new private workspace, then reopen it to check the settings.
//! The child picks loopback ports. No host USB enumeration is involved.
use super::*;
use rsk_secret::Secret;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

mod card;
mod fido;

pub(crate) fn factory_listener(host: &str, port: u16, kind: &str) -> std::io::Result<TcpListener> {
    if std::env::var_os("RSK_EMU_FACTORY").is_none() {
        return TcpListener::bind((host, port));
    }
    let l = TcpListener::bind(("127.0.0.1", 0))?;
    println!("{kind} {}", l.local_addr()?.port());
    Ok(l)
}
fn prepare(args: &NewKey, b: &profile::Build, root: &Path, verify: bool) -> Result<()> {
    let fido = b.settings.get("fido").is_some();
    let card_settings = ["piv", "openpgp", "oath"]
        .iter()
        .any(|k| b.settings.get(*k).is_some());
    ensure!(
        !fido || b.usb.has("fido"),
        "FIDO provisioning needs FIDO HID"
    );
    ensure!(
        !card_settings || b.usb.has("ccid"),
        "card provisioning needs CCID"
    );
    let card =
        card_settings || (b.phy != rsk_phy::PhyData::default() && (!verify || b.usb.has("ccid")));
    if verify && !card && !fido && !b.display {
        let mut opts = args.clone();
        opts.usbredir = None;
        opts.export_only = true;
        let mut engine = engine::Engine::spawn(&opts, b, root)?;
        return engine.ready(Instant::now() + Duration::from_secs(args.timeout), &b.usb);
    }
    let mut command = Command::new(&b.executable);
    command
        .arg("raw")
        .arg("--store")
        .arg(root.join(format!("{}.store", args.backend.name())))
        .args([
            "--fido-port",
            if fido { "1" } else { "0" },
            "--ccid-port",
            if card { "1" } else { "0" },
        ])
        .env("RSK_EMU_FACTORY", "1")
        .env("RSK_EMU_OWNED", "1")
        .env_remove("RSK_EMU_OWNER_EVENTS")
        .env_remove("RSK_EMU_EVENTS")
        .env_remove("RSK_EMU_BUTTON")
        .env_remove("RSK_EMU_TYPE_OTP")
        .env_remove("RSK_EMU_USB_PROFILE");
    if let Some(serial) = &b.identity {
        command.args(["--serial", serial]);
    }
    if let Some(image) = &b.image {
        command.arg("--image").arg(image);
    }
    if b.usb.ids().0 == 0x1050 {
        command.arg("--yubico");
    }
    let button = !b.display && b.image.is_some() && !verify && b.phy != rsk_phy::PhyData::default();
    if button {
        command.arg("--touch");
    }
    if b.display {
        ensure!(
            args.image.is_none(),
            "cannot identify setup prompts on a custom firmware image"
        );
        command.args(["--display", "--headless", "--panel-stdio"]);
    }
    let until = Instant::now() + Duration::from_secs(args.timeout);
    let mut factory = engine::Engine::launch(command, 0, None)?;
    let hid = fido.then(|| factory.endpoint("fido", until)).transpose()?;
    let ccid = card.then(|| factory.endpoint("ccid", until)).transpose()?;
    if b.display
        && let Some(pin) = b.settings["device"]["pin"].as_str()
    {
        panel::prepare(&mut factory, pin, verify)?;
    }
    let connect = |port: u16| -> Result<TcpStream> {
        let sock = TcpStream::connect(("127.0.0.1", port))?;
        let limit = Some(until.saturating_duration_since(Instant::now()));
        sock.set_read_timeout(limit)?;
        sock.set_write_timeout(limit)?;
        sock.set_nodelay(true)?;
        Ok(sock)
    };
    let (approval, prompt) = std::sync::mpsc::channel();
    let configure = || -> Result<()> {
        if let Some(port) = hid {
            fido::configure(connect(port)?, &b.settings["fido"], verify)
                .context("FIDO provisioning")?;
        }
        if let Some(port) = ccid {
            card::configure(
                connect(port)?,
                &b.settings,
                &b.phy,
                verify,
                button.then_some(approval),
            )
            .context("card provisioning")?;
        }
        Ok(())
    };
    if !b.display && !button {
        return configure();
    }
    // Only the isolated, newly created key can receive setup approvals.
    std::thread::scope(|scope| {
        let job = scope.spawn(configure);
        let mut screen = panel::Panel::new(true);
        while !job.is_finished() {
            if Instant::now() >= until {
                drop(factory);
                bail!("timed out setting up the device");
            }
            if button {
                if prompt.try_recv().is_ok() {
                    factory.send("touch")?;
                }
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
            screen.observe(&mut factory, "factory", 0)?;
            if screen.prompt["kind"] == "confirmation" && screen.prompt["purpose"] == "hold" {
                let request = json!({"request":screen.prompt["request"]});
                screen.action(&mut factory, "approve", &request)?;
            } else if screen.prompt["purpose"] == "onboarding" && b.settings.get("device").is_none()
            {
                let request = json!({"request":screen.prompt["request"],"choice":"skip"});
                screen.action(&mut factory, "select", &request)?;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        job.join()
            .map_err(|_| anyhow::anyhow!("setup interrupted"))?
    })
}
pub fn apply(args: &NewKey, build: &profile::Build, root: &Path) -> Result<()> {
    let staging = tempfile::Builder::new()
        .prefix("factory-")
        .tempdir_in(root)?;
    for verify in [false, true] {
        if build.display
            && build.phy == rsk_phy::PhyData::default()
            && build
                .settings
                .as_object()
                .is_some_and(|v| v.len() == 1 && v.contains_key("device"))
        {
            let pin = build.settings["device"]["pin"]
                .as_str()
                .context("missing device.pin")?;
            let mut opts = args.clone();
            opts.usbredir = None;
            opts.export_only = true;
            let mut engine = engine::Engine::spawn(&opts, build, staging.path())?;
            panel::prepare(&mut engine, pin, verify)?;
        } else {
            prepare(args, build, staging.path(), verify)?;
        }
    }
    for file in std::fs::read_dir(staging.path())? {
        let file = file?;
        ensure!(file.file_type()?.is_file(), "unexpected setup data");
        std::fs::rename(file.path(), root.join(file.file_name()))?;
    }
    Ok(())
}
