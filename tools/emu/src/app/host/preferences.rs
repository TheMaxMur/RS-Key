// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Application settings live outside the importable device library.
use super::*;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;

const DEFAULT: &str = "/Applications/USBIP Client.app/Contents/MacOS/USBIPMac";
fn home() -> Result<PathBuf> {
    let path = PathBuf::from(std::env::var_os("HOME").context("missing HOME")?);
    ensure!(path.is_absolute(), "expected an absolute home directory");
    Ok(path)
}

fn preference() -> Result<PathBuf> {
    Ok(home()?.join("Library/Application Support/cfb-Key Emulator/macusbip.json"))
}

pub(super) fn program() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("CFBK_EMU_MACUSBIP") {
        return Ok(path.into());
    }
    let Ok(file) = preference() else {
        return Ok(DEFAULT.into());
    };
    if !file.try_exists()? {
        return Ok(DEFAULT.into());
    }
    let path: PathBuf = serde_json::from_slice(&fs::read(file)?)?;
    version(&path)?;
    Ok(path)
}

pub(super) fn available() -> Result<()> {
    check(&program()?)
}

fn check(exe: &Path) -> Result<()> {
    ensure!(
        exe.is_absolute() && exe.is_file(),
        "Choose USBIP Client.app or set CFBK_EMU_MACUSBIP to the absolute USBIPMac executable"
    );
    ensure!(
        exe.metadata()?.permissions().mode() & 0o111 != 0,
        "USBIPMac has no execute permission"
    );
    Ok(())
}

fn version(exe: &Path) -> Result<String> {
    check(exe)?;
    let dir = exe
        .parent()
        .and_then(Path::parent)
        .context("expected USBIP Client.app")?;
    let info: plist::Dictionary = plist::from_file(dir.join("Info.plist"))?;
    ensure!(
        info.get("CFBundleIdentifier")
            .and_then(plist::Value::as_string)
            == Some("com.tarekwqasfy.usbip")
            && info
                .get("CFBundleExecutable")
                .and_then(plist::Value::as_string)
                == Some("USBIPMac"),
        "Choose the MacUSBIP application"
    );
    Ok(info
        .get("CFBundleShortVersionString")
        .and_then(plist::Value::as_string)
        .context("missing MacUSBIP version")?
        .to_owned())
}

pub(in crate::app) fn select(app: &Path) -> Result<()> {
    ensure!(
        std::env::var_os("CFBK_EMU_MACUSBIP").is_none(),
        "CFBK_EMU_MACUSBIP overrides the saved location"
    );
    let path = app.join("Contents/MacOS/USBIPMac");
    version(&path)?;
    let file = preference()?;
    let dir = file.parent().context("missing preferences directory")?;
    store::private(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(&serde_json::to_vec(&path)?)?;
    tmp.persist(file)?;
    Ok(())
}

pub(super) fn describe(mut row: Value) -> Value {
    let configured = preference()
        .ok()
        .and_then(|path| fs::read(path).ok())
        .and_then(|v| serde_json::from_slice::<PathBuf>(&v).ok());
    let path = std::env::var_os("CFBK_EMU_MACUSBIP")
        .map(PathBuf::from)
        .or(configured)
        .unwrap_or_else(|| DEFAULT.into());
    row["client_path"] = json!(path);
    row["client_version"] = json!(version(&path).ok());
    row["client_override"] = json!(std::env::var_os("CFBK_EMU_MACUSBIP").is_some());
    row
}

pub(in crate::app) fn cli_path() -> Result<PathBuf> {
    Ok(home()?.join(".local/bin/cfbk-emu"))
}

pub(in crate::app) fn installed(link: &Path) -> bool {
    std::env::current_exe().is_ok_and(|exe| fs::read_link(link).is_ok_and(|dest| dest == exe))
}

pub(in crate::app) fn install(link: &Path, remove: bool) -> Result<()> {
    if remove {
        ensure!(
            installed(link),
            "This link does not belong to this installation"
        );
        fs::remove_file(link)?;
    } else {
        fs::create_dir_all(link.parent().context("missing bin directory")?)?;
        std::os::unix::fs::symlink(std::env::current_exe()?, link)
            .context("Cannot install CLI. Existing files and links are never replaced")?;
    }
    Ok(())
}
