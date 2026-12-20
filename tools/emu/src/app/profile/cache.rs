// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Only the explicit build command can evaluate a local flake. Device
//! creation only reads previously built artifacts from a private cache.
use super::*;
use std::io::Write;

pub(super) fn effective(features: &[String]) -> Result<Vec<String>> {
    let emu: toml::Table = toml::from_str(include_str!("../../../Cargo.toml"))?;
    let firmware: toml::Table = toml::from_str(include_str!("../../../../../firmware/Cargo.toml"))?;
    let fido: toml::Table =
        toml::from_str(include_str!("../../../../../crates/rsk-fido/Cargo.toml"))?;
    let mut enabled = features.to_vec();
    let mut i = 0;
    while i < enabled.len() {
        let name = enabled[i].clone();
        ensure!(
            emu["features"].get(&name).is_some() && firmware["features"].get(&name).is_some(),
            "unsupported device feature"
        );
        if let Some(deps) = fido["features"].get(&name).and_then(toml::Value::as_array) {
            for dep in deps.iter().filter_map(toml::Value::as_str) {
                if fido["features"].get(dep).is_some() && !enabled.iter().any(|s| s == dep) {
                    enabled.push(dep.to_owned());
                }
            }
        }
        i += 1;
    }
    enabled.sort();
    enabled.dedup();
    Ok(enabled)
}

fn cache_dir(args: &NewKey) -> Result<PathBuf> {
    if let Some(path) = &args.cache {
        return Ok(std::path::absolute(path)?);
    }
    let home = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|v| PathBuf::from(v).join(".cache")))
        .context("provide a private --cache directory")?;
    Ok(home.join("rsk-emu"))
}

const BUILD: &str = r#"
let
  project = builtins.getFlake (builtins.getEnv "RSK_EMU_SOURCE");
  system = builtins.currentSystem;
  spec = builtins.fromJSON (builtins.getEnv "RSK_EMU_BUILD");
  stock = project.packages.${system}.rsk-emu;
in assert builtins.hashFile "sha256" "${stock}/bin/rsk-emu" == spec.owner;
   project.lib.${system}.emulatorBuild { inherit (spec) backend board features; }
"#;

fn checked(dir: &Path) -> Result<PathBuf> {
    store::private(dir)?;
    let path = dir.join("artifact");
    ensure!(
        path.symlink_metadata()?.is_file()
            && digest(&path)? == fs::read_to_string(dir.join("sha256"))?,
        "invalid cached artifact"
    );
    Ok(path)
}

pub(super) fn artifact(
    args: &NewKey,
    board: &str,
    features: &[String],
    source: Option<&Path>,
) -> Result<PathBuf> {
    let spec=json!({"owner":digest(std::env::current_exe()?)?,"board":board,"backend":args.backend.name(),"features":features}).to_string();
    let cache = cache_dir(args)?;
    let key = format!("{:x}", Sha256::digest(spec.as_bytes()));
    let dir = cache.join(&key);
    if cache.exists() {
        store::private(&cache)?;
    }
    if dir.exists() {
        return checked(&dir);
    }
    ensure!(!args.offline, "offline build not found");
    let source = source
        .context("missing build, use rsk-emu build --source PATH with the matching checkout")?;
    ensure!(
        !cfg!(windows),
        "custom builds require Nix on Linux or macOS"
    );
    store::private(&cache)?;
    let work = tempfile::Builder::new()
        .prefix("build-")
        .tempdir_in(&cache)?;
    let link = work.path().join("result");
    let src = source.canonicalize()?;
    ensure!(src.join("flake.nix").is_file(), "expected a local checkout");
    let status = Command::new("nix")
        .args([
            "build",
            "--impure",
            "--no-write-lock-file",
            "--expr",
            BUILD,
            "-o",
        ])
        .arg(&link)
        .env("RSK_EMU_SOURCE", format!("git+file://{}", src.display()))
        .env("RSK_EMU_BUILD", spec)
        .status()
        .context("requires Nix with flakes")?;
    ensure!(
        status.success(),
        "cannot build selected artifact from this checkout"
    );
    let entry = work.path().join("entry");
    store::private(&entry)?;
    let artifact = entry.join("artifact");
    fs::copy(
        link.join(match args.backend {
            Backend::Native => "bin/rsk-emu",
            Backend::Picoem => "lab-firmware.elf",
        }),
        &artifact,
    )?;
    fs::File::create_new(entry.join("sha256"))?.write_all(digest(&artifact)?.as_bytes())?;
    if let Err(e) = fs::rename(&entry, &dir)
        && !dir.exists()
    {
        return Err(e.into());
    }
    checked(&dir)
}

#[cfg(test)]
#[path = "cache_tests.rs"]
mod tests;
