// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Shared by application packaging and explicit builds of local checkouts.
use std::{fs, io, path::Path};
use zip::{ZipWriter, write::SimpleFileOptions};
pub const ROOTS: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    ".cargo/config.toml",
    "LICENSE",
    "firmware",
    "rsk-wipe",
    "crates",
    "tools/emu/Cargo.toml",
    "tools/emu/Cargo.lock",
    "tools/emu/chip",
    "tools/emu/native",
    "tools/emu/src",
    "third_party/ibm-plex",
    "third_party/crypto-bigint",
    "third_party/p256",
    "third_party/p384",
    "third_party/sequential-storage",
];

fn add(root: &Path, path: &Path, zip: &mut ZipWriter<fs::File>) -> io::Result<()> {
    let name = path
        .to_str()
        .ok_or(io::ErrorKind::InvalidInput)?
        .replace('\\', "/");
    let file = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(io::ErrorKind::InvalidInput)?;
    let source = root.join(path);
    let meta = source.symlink_metadata()?;
    if meta.is_dir() {
        if matches!(
            file,
            "target" | ".git" | "tests" | "benches" | "examples" | "__pycache__"
        ) || matches!(
            name.as_str(),
            "tools/emu/src/app" | "tools/emu/src/image" | "tools/emu/chip/src"
        ) {
            return Ok(());
        }
        let mut files = fs::read_dir(source)?
            .map(|e| e.map(|f| f.file_name()))
            .collect::<io::Result<Vec<_>>>()?;
        files.sort();
        for f in files {
            add(root, &path.join(f), zip)?
        }
    } else if meta.is_file()
        && (matches!(
            file,
            "Cargo.toml"
                | "Cargo.lock"
                | "README.md"
                | "LICENSE"
                | "LICENSE-APACHE"
                | "LICENSE-MIT"
                | "LICENSE.txt"
        ) || matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("rs" | "x" | "ld" | "S" | "s" | "c" | "h")
        ) || name == ".cargo/config.toml"
            || (name.starts_with("firmware/boards/") && name.ends_with(".toml")))
    {
        zip.start_file(&name, SimpleFileOptions::default())?;
        io::copy(&mut fs::File::open(source)?, zip)?;
    }
    Ok(())
}
pub fn pack(root: &Path, path: &Path) -> io::Result<()> {
    let mut zip = ZipWriter::new(fs::File::create(path)?);
    for f in ROOTS {
        // Firmware releases before the standalone Native worker or the board
        // crate can still provide the two TrustZone images for Picoem.
        if matches!(*f, "tools/emu/native" | "tools/emu/chip") && !root.join(f).try_exists()? {
            continue;
        }
        add(root, Path::new(f), &mut zip)
            .map_err(|e| io::Error::new(e.kind(), format!("{f}: {e}")))?;
    }
    zip.finish()?.sync_all()
}
