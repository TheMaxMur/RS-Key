// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Host-side composition shared by the standalone emulator and scripts/build.sh.
use std::fs;
use std::io::{self, Error};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const TARGET: &str = "thumbv8m.main-none-eabihf";

pub struct Plan<'a> {
    pub out: &'a Path,
    pub work: &'a Path,
    pub secure_features: &'a str,
    pub ns_probes: Vec<&'static str>,
    pub partition: bool,
}

fn run(cmd: &mut Command, name: &str) -> io::Result<()> {
    let status = cmd
        .status()
        .map_err(|e| Error::other(format!("{name}: {e}")))?;
    if !status.success() {
        return Err(Error::other(format!("{name} failed ({status})")));
    }
    Ok(())
}

pub fn compose(plan: Plan<'_>, cargo: impl Fn(bool) -> Command) -> io::Result<PathBuf> {
    let out = plan.out;
    let secure = out.join("secure");
    let ns = out.join("nonsecure");
    let secure_import = out.join("secure-import.a");
    let ns_import = out.join("ns-import.a");
    let raw = out.join("nonsecure.bin");
    let image = secure.join(TARGET).join("release/firmware");
    let build = |query: bool, nonsecure: bool| {
        let dir = if nonsecure { &ns } else { &secure };
        let mut cmd = cargo(query);
        cmd.env_remove("CFBK_TZ_STAGE")
            .env_remove("CFBK_TZ_NS_IMAGE")
            .env("CARGO_TARGET_DIR", dir)
            .env(
                "CFBK_TZ_IMPLIB",
                if nonsecure {
                    &ns_import
                } else {
                    &secure_import
                },
            )
            .env("CFBK_TZ_SECURE_MEMORY", out.join("secure-memory.x"))
            .env("CFBK_TZ_NS_MEMORY", out.join("nonsecure-memory.x"))
            .args(["--locked", "--target", TARGET]);
        if !query {
            cmd.arg("--release").arg("--target-dir").arg(dir);
        }
        if nonsecure {
            cmd.args(["-p", "firmware-ns"]);
        } else {
            cmd.args(["-p", "firmware", "--features", plan.secure_features]);
        }
        cmd
    };

    run(
        build(false, false).env("CFBK_TZ_STAGE", "import"),
        "secure import",
    )?;
    fs::copy(&image, out.join("import.elf"))?;
    fs::copy(&secure_import, &ns_import)?;
    // Cargo resolves optional dependencies and aliases. The NS transport
    // must inherit the resolved OTP policy even when enabled indirectly.
    let tree = build(true, false)
        .args([
            "--edges",
            "normal,build",
            "--invert",
            "cfbk-otp",
            "--depth",
            "0",
            "--prefix",
            "none",
            "--format",
            "{f}",
            "--color",
            "never",
        ])
        .output()?;
    if !tree.status.success() {
        return Err(Error::other(format!(
            "resolve OTP features: {}",
            String::from_utf8_lossy(&tree.stderr)
        )));
    }
    let mut features = plan.ns_probes;
    if String::from_utf8_lossy(&tree.stdout)
        .trim()
        .split(',')
        .any(|s| s == "strict-config")
    {
        features.push("strict-config");
    }
    if plan
        .secure_features
        .split([',', ' '])
        .any(|f| f == "pqc-long-attestation")
    {
        features.push("pqc-long-attestation");
    }
    let mut nonsecure = build(false, true);
    if !features.is_empty() {
        nonsecure.arg("--features").arg(features.join(","));
    }
    run(&mut nonsecure, "non-secure link")?;
    run(
        Command::new("arm-none-eabi-objcopy")
            .args(["-O", "binary"])
            .arg(ns.join(TARGET).join("release/firmware-ns"))
            .arg(&raw),
        "non-secure image extraction",
    )?;
    run(
        build(false, false)
            .env("CFBK_TZ_STAGE", "final")
            .env("CFBK_TZ_NS_IMAGE", &raw),
        "secure final link",
    )?;
    if fs::read(ns_import)? != fs::read(secure_import)? {
        return Err(Error::other("TrustZone gateway mismatch"));
    }
    let combined = plan.work.join("combined.elf");
    if plan.partition {
        partition(&image, plan.work, &combined)?;
    } else {
        eprintln!("TrustZone build: omitting partition table and BOOTSEL storage fence");
        fs::copy(image, &combined)?;
    }
    Ok(combined)
}

fn partition(image: &Path, work: &Path, combined: &Path) -> io::Result<()> {
    let symbols = Command::new("arm-none-eabi-nm").arg(image).output()?;
    if !symbols.status.success() {
        return Err(Error::other("cannot read KV partition symbols"));
    }
    let text = String::from_utf8_lossy(&symbols.stdout);
    let address = |name: &str| {
        text.lines()
            .find(|row| row.split_whitespace().nth(2) == Some(name))
            .and_then(|row| row.split_whitespace().next())
            .and_then(|s| u32::from_str_radix(s, 16).ok())
            .ok_or_else(|| Error::other(format!("missing KV partition symbol {name}")))
    };
    let start = address("__kvmain_start")?;
    let end = address("__kvcnt_end")?;
    if start == 0 || end <= start || !start.is_multiple_of(4096) || !end.is_multiple_of(4096) {
        return Err(Error::other(format!(
            "invalid KV partition bounds {start:#010x}..{end:#010x}"
        )));
    }
    let size = end - start;
    let table = work.join("partitions.json");
    // Only numeric offsets enter the table. BOOTSEL may update the
    // unpartitioned table but has no access to the store.
    fs::write(
        &table,
        format!(
            r#"{{
      "version":[1,0],
      "unpartitioned":{{"families":["absolute"],"permissions":{{"secure":"rw","nonsecure":"","bootloader":"rw"}}}},
      "partitions":[
        {{"name":"cfb-Key Firmware","id":0,"start":0,"size":{start},"families":["rp2350-arm-s"],
          "permissions":{{"secure":"rw","nonsecure":"rw","bootloader":"rw"}}}},
        {{"name":"cfb-Key Store","id":1,"start":{start},"size":{size},"families":["data"],
          "permissions":{{"secure":"rw","nonsecure":"","bootloader":""}},"link":["owner",0],
          "ignored_during_arm_boot":true,"ignored_during_riscv_boot":true}}
      ]
    }}"#
        ),
    )?;
    let result = Command::new("picotool")
        .args(["partition", "create"])
        .arg(table)
        .arg(combined)
        .arg(image)
        .args(["-t", "elf"])
        .output()?;
    if !result.status.success() {
        return Err(Error::other(format!(
            "partition table: {} {}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        )));
    }
    eprintln!(
        "TrustZone build: store fenced at {start:#010x}..{end:#010x} ({} KiB), NSBOOT denied",
        size / 1024
    );
    Ok(())
}
