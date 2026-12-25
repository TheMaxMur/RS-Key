// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! cargo emu builds the desktop binary and its default devices from one checkout.
#[path = "../../build_env.rs"]
mod build_env;
#[path = "../../../../scripts/build/compose.rs"]
mod compose;

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

fn cargo(operation: &str) -> Command {
    let mut cmd = Command::new("cargo");
    build_env::reset(&mut cmd);
    cmd.arg(operation);
    cmd
}

fn capture(command: &mut Command) -> Result<String> {
    let out = command.output()?;
    ensure!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8(out.stdout)?.trim().to_owned())
}

fn digest(file: &Path) -> Result<String> {
    Ok(format!(
        "{:x}",
        Sha256::digest(fs::read(file).with_context(|| file.display().to_string())?)
    ))
}

fn picoem(host: &str) -> Result<(String, PathBuf)> {
    let data: Value = serde_json::from_str(&capture(cargo("metadata").args([
        "--format-version",
        "1",
        "--locked",
        "--manifest-path",
        "tools/emu/Cargo.toml",
        "--filter-platform",
        host,
    ]))?)?;
    let package = data["packages"]
        .as_array()
        .context("missing packages")?
        .iter()
        .find(|p| p["name"] == "rp2350-emu")
        .context("missing rp2350-emu")?;
    let source = package["source"]
        .as_str()
        .context("expected pinned Picoem git revision")?;
    let path = Path::new(
        package["manifest_path"]
            .as_str()
            .context("missing manifest")?,
    )
    .ancestors()
    .nth(3)
    .context("invalid Picoem checkout")?;
    Ok((source.to_owned(), path.to_owned()))
}

fn board(dir: &Path, display: bool) -> Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let plan = compose::Plan {
        out: dir,
        work: dir,
        secure_features: if display { "display" } else { "" },
        ns_probes: vec![],
        partition: true,
    };
    Ok(compose::compose(plan, |tree| {
        let mut cmd = cargo(if tree { "tree" } else { "build" });
        if display {
            cmd.env("FLASH_SIZE", "16M").env("LED_KIND", "none");
        }
        cmd
    })?)
}

fn main() -> Result<()> {
    env::set_current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.."))?;
    let opts: Vec<_> = env::args().skip(1).collect();
    ensure!(
        opts.is_empty() || opts == ["doctor"] || opts == ["images"] || opts == ["host"],
        "usage: cargo emu [doctor|images|host]"
    );
    let rust = capture(Command::new("rustc").arg("-vV"))?;
    let host = rust
        .lines()
        .find_map(|s| s.strip_prefix("host: "))
        .context("missing host triple")?;
    let (source, checkout) = picoem(host)?;
    let dir = env::current_dir()?.join("target/cfbk-emu");
    let revision = env::var("CFBK_SOURCE_REVISION")
        .ok()
        .or_else(|| capture(Command::new("git").args(["rev-parse", "HEAD"])).ok())
        .unwrap_or_else(|| "unknown".into());
    let rom_dir = checkout.join("roms/rp2350");
    let rom = rom_dir.join("bootrom-combined.bin");
    let rom_hash = digest(&rom)?;
    ensure!(
        rom_hash == fs::read_to_string(rom.with_extension("bin.sha256"))?.trim(),
        "BootROM checksum mismatch"
    );
    if opts == ["doctor"] {
        if !rust.starts_with("rustc 1.99.1 ") {
            eprintln!(
                "Firmware layout was checked with Rust 1.99.1. Other compilers can fail the SRAM placement checks."
            );
        }
        for (tool, arg) in [
            (build_env::ARM_GCC, "--version"),
            ("arm-none-eabi-objcopy", "--version"),
            ("arm-none-eabi-nm", "--version"),
            ("flip-link", "--help"),
            ("picotool", "version"),
        ] {
            let output = Command::new(tool)
                .arg(arg)
                .output()
                .with_context(|| format!("install {tool}"))?;
            ensure!(
                tool == "flip-link" || output.status.success(),
                "{tool} did not run"
            );
            if tool == build_env::ARM_GCC {
                build_env::check_gateway(Path::new(tool))?;
            }
            println!("{tool} found");
        }
        let lib = capture(Command::new("rustc").args([
            "--print",
            "target-libdir",
            "--target",
            compose::TARGET,
        ]))?;
        ensure!(
            fs::read_dir(lib).is_ok_and(|mut dir| dir
                .any(|f| f.is_ok_and(|f| f.file_name().to_string_lossy().starts_with("libcore-")))),
            "install target {}",
            compose::TARGET
        );
        if cfg!(target_os = "linux") {
            ensure!(
                Command::new("pkg-config")
                    .args(["--exists", "libpcsclite"])
                    .status()?
                    .success(),
                "install libpcsclite development files"
            );
        }
        println!("{host} + {}\n{source}\nBootROM {rom_hash}", compose::TARGET);
        return Ok(());
    }
    let licenses = dir.join("licenses");
    fs::create_dir_all(&licenses)?;
    for file in ["LICENSE-AGPL", "LICENSE-APACHE", "LICENSE-MIT", "NOTICE"] {
        fs::copy(checkout.join(file), licenses.join(file))?;
    }
    fs::copy(rom_dir.join("LICENSE.TXT"), licenses.join("bootrom.txt"))?;
    fs::copy("LICENSE", licenses.join("LICENSE"))?;
    // The host jobs reuse the exact same images. No board toolchain runs
    // in the Windows, macOS or portable Linux packaging environment.
    let assets = dir.join("images");
    let inputs = assets.join("inputs.json");
    let button = assets.join("button.elf");
    let panel = assets.join("display.elf");
    let host_only = opts == ["host"];
    if !host_only {
        fs::create_dir_all(&assets)?;
        fs::copy(board(&dir.join("button"), false)?, &button)?;
        fs::copy(board(&dir.join("display"), true)?, &panel)?;
    }
    let firmware = json!({"revision":revision,"picoem":source,"bootrom":rom_hash,
        "button":digest(&button)?,"display":digest(&panel)?,
        "button_features":[],"display_features":["display"]});
    if host_only {
        let expected: Value = serde_json::from_slice(&fs::read(&inputs)?)?;
        ensure!(
            revision != "unknown" && firmware == expected,
            "firmware inputs differ from this checkout"
        );
    } else {
        fs::write(&inputs, serde_json::to_string_pretty(&firmware)?)?;
        if opts == ["images"] {
            println!("{}", assets.display());
            return Ok(());
        }
    }
    let mut crates = std::collections::BTreeSet::new();
    for row in capture(cargo("tree").args([
        "--locked",
        "--manifest-path",
        "tools/emu/Cargo.toml",
        "-p",
        "cfbk-emu",
        "--target",
        host,
        "--edges",
        "normal",
        "--prefix",
        "none",
        "--format",
        "{p}",
    ]))?
    .lines()
    {
        let mut words = row.split_whitespace();
        let name = words.next().context("missing crate name")?;
        let version = words
            .next()
            .and_then(|v| v.strip_prefix('v'))
            .context("missing cargo version")?;
        if name != "cfbk-emu" {
            crates.insert((name.to_owned(), version.to_owned()));
        }
    }
    let mut cmd = cargo("build");
    cmd.args([
        "--locked",
        "--target",
        host,
        "--manifest-path",
        "tools/emu/Cargo.toml",
        "--release",
        "--target-dir",
    ])
    .arg(dir.join("host"))
    .env("CFBK_EMU_ELF", &button)
    .env("CFBK_EMU_DISPLAY_ELF", &panel)
    .env("CFBK_EMU_ROM", &rom)
    .env("CFBK_SOURCE_REVISION", &revision);
    ensure!(cmd.status()?.success(), "emulator build failed");
    let exe = format!("cfbk-emu{}", env::consts::EXE_SUFFIX);
    let bin = dir.join(&exe);
    fs::copy(dir.join("host").join(host).join("release").join(exe), &bin)?;
    let cap: Value = serde_json::from_str(&capture(
        Command::new(&bin).args(["raw", "--capabilities"]),
    )?)?;
    let manifest = json!({"version":cap["version"],"host":host,"revision":revision,"picoem":source,
        "crates":crates,"rustc":rust,"profile":"release","button_features":[],"display_features":["display"],
        "sha256":{"button":digest(&button)?,"display":digest(&panel)?,"bootrom":rom_hash,"binary":digest(&bin)?}});
    fs::write(
        dir.join("build.json"),
        serde_json::to_string_pretty(&manifest)?,
    )?;
    println!("{}", bin.display());
    Ok(())
}
