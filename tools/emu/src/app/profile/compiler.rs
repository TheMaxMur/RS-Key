// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Build only the selected device. Work in a private copy even for a local fork.
use super::*;
pub const ARM: &str = "thumbv8m.main-none-eabihf";
pub fn target(backend: Backend) -> &'static str {
    if backend == Backend::Native {
        env!("RSK_HOST")
    } else {
        ARM
    }
}
pub fn tools(backend: Backend) -> Vec<&'static str> {
    let mut list = vec!["rustc", "cargo"];
    if backend == Backend::Picoem {
        list.extend([
            "flip-link",
            "arm-none-eabi-objcopy",
            "arm-none-eabi-nm",
            "picotool",
        ])
    } else {
        list.push(if cfg!(target_env = "msvc") {
            "link"
        } else {
            "cc"
        })
    }
    list
}
pub fn program(name: &str) -> Result<PathBuf> {
    let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .filter(|p| p.is_absolute())
        .map(|p| p.join(&file))
        .find(|p| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                p.metadata()
                    .is_ok_and(|st| st.is_file() && st.permissions().mode() & 0o111 != 0)
            }
            #[cfg(not(unix))]
            {
                p.is_file()
            }
        })
        .with_context(|| format!("install {name} and check PATH"))
}
pub fn inspect(name: &str) -> Result<String> {
    if name == "flip-link" {
        return Ok(format!("sha256 {}", digest(program(name)?)?));
    }
    let mut cmd = Command::new(program(name)?);
    cmd.env("RUSTUP_AUTO_INSTALL", "0");
    match name {
        "picotool" => {
            cmd.arg("version");
        }
        "link" => {
            cmd.arg("/?");
        }
        "rustc" => {
            cmd.arg("-vV");
        }
        _ => {
            cmd.arg("--version");
        }
    }
    let output = cmd
        .output()
        .with_context(|| format!("install {name} and check PATH"))?;
    ensure!(output.status.success(), "cannot run {name}");
    let info = String::from_utf8_lossy(&output.stdout);
    let version = info.lines().next().context("missing version")?;
    if matches!(name, "cargo" | "rustc") {
        let mut parts = version
            .split_whitespace()
            .nth(1)
            .context("invalid Rust version")?
            .split('.');
        let mut next = || {
            parts
                .next()
                .and_then(|s| s.parse::<u32>().ok())
                .context("invalid Rust version")
        };
        ensure!((next()?, next()?) >= (1, 90), "Rust 1.90 or later required");
    }
    if name == "rustc" {
        ensure!(
            info.lines()
                .any(|l| l == format!("host: {}", env!("RSK_HOST"))),
            "rustc host must match {}",
            env!("RSK_HOST")
        );
    }
    Ok(version.to_owned())
}
pub fn check_target(backend: Backend) -> Result<()> {
    let t = target(backend);
    let out = Command::new(program("rustc")?)
        .env("RUSTUP_AUTO_INSTALL", "0")
        .args(["--print", "target-libdir", "--target", t])
        .output()?;
    ensure!(
        out.status.success()
            && fs::read_dir(String::from_utf8(out.stdout)?.trim())
                .is_ok_and(|mut dir| dir.any(|item| item
                    .is_ok_and(|i| i.file_name().to_string_lossy().starts_with("libcore-")))),
        "install Rust target {t}"
    );
    Ok(())
}
pub fn fingerprint(backend: Backend) -> Result<Value> {
    let mut v = json!({});
    for tool in tools(backend) {
        v[tool] = json!(inspect(tool)?)
    }
    check_target(backend)?;
    Ok(v)
}
fn run(c: &mut Command, what: &str) -> Result<()> {
    let status = c
        .stdout(Stdio::inherit())
        .status()
        .with_context(|| format!("cannot start {what}"))?;
    ensure!(
        status.success(),
        "{what} failed ({status}), check dependencies and the offline cache"
    );
    Ok(())
}
pub fn cargo(args: &NewKey, root: &Path, operation: &str) -> Command {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(root)
        .arg(operation)
        .arg("--locked")
        .args(["--target", target(args.backend)]);
    if args.offline {
        cmd.env("RUSTUP_AUTO_INSTALL", "0")
            .env("CARGO_NET_OFFLINE", "true")
            .arg("--offline");
    }
    for (name, _) in std::env::vars_os() {
        let key = name.to_string_lossy();
        if key.starts_with("RSK_TZ_")
            || key.starts_with("PK_DISPLAY_")
            || key.starts_with("CARGO_PROFILE_")
            || key.starts_with("CARGO_TARGET_")
            || key.starts_with("RUSTC_")
            || matches!(
                key.as_ref(),
                "RUSTFLAGS"
                    | "CARGO_ENCODED_RUSTFLAGS"
                    | "BOARD"
                    | "FLASH_SIZE"
                    | "LED_KIND"
                    | "DISPLAY_TP_CHIP"
                    | "FAKE_DEVK"
                    | "FAKE_MKEK"
                    | "VIDPID"
                    | "USB_VID"
                    | "USB_PID"
                    | "USB_MANUFACTURER"
                    | "USB_PRODUCT"
                    | "FW_VERSION"
                    | "KVMAIN"
                    | "PRESENCE_PIN"
                    | "PRESENCE_ACTIVE_HIGH"
                    | "WAKE_PIN"
            )
        {
            cmd.env_remove(name);
        }
    }
    cmd
}
pub fn compile(args: &NewKey, root: &Path, plan: &Value, id: &str) -> Result<PathBuf> {
    let out = root.join("out");
    let board = plan["board"].as_str().context("missing board")?;
    let features: Vec<String> = serde_json::from_value(plan["features"].clone())?;
    if args.backend == Backend::Native {
        let mut cmd = cargo(args, root, "build");
        cmd.args([
            "--release",
            "--manifest-path",
            "tools/emu/native/Cargo.toml",
            "--target-dir",
        ])
        .arg(&out)
        .arg("--features")
        .arg(features.join(","))
        .env("RSK_BUILD_ID", id)
        .env("RSK_DEVICE_BOARD", board)
        .env(
            "RSK_DEVICE_REVISION",
            plan["revision"].as_str().context("missing revision")?,
        );
        run(&mut cmd, "native worker build")?;
        return Ok(out
            .join(target(args.backend))
            .join("release")
            .join(format!("rsk-native{}", std::env::consts::EXE_SUFFIX)));
    }
    firmware(args, root, &out, board, features)
}

fn firmware(
    args: &NewKey,
    root: &Path,
    out: &Path,
    board: &str,
    mut features: Vec<String>,
) -> Result<PathBuf> {
    fs::create_dir_all(out)?;
    if board != "default" {
        features.push("display".into())
    }
    let secure = out.join("secure");
    let ns = out.join("nonsecure");
    let secure_import = out.join("secure-import.a");
    let ns_import = out.join("ns-import.a");
    let raw = out.join("nonsecure.bin");
    let image = secure.join(ARM).join("release/firmware");
    let build = |stage: &str| {
        let mut cmd = cargo(args, root, if stage == "tree" { "tree" } else { "build" });
        let nonsecure = stage == "ns";
        let dir = if nonsecure { &ns } else { &secure };
        cmd.env("CARGO_TARGET_DIR", dir)
            .env(
                "RSK_TZ_IMPLIB",
                if nonsecure {
                    &ns_import
                } else {
                    &secure_import
                },
            )
            .env("RSK_TZ_SECURE_MEMORY", out.join("secure-memory.x"))
            .env("RSK_TZ_NS_MEMORY", out.join("nonsecure-memory.x"));
        if stage != "tree" {
            cmd.arg("--release").arg("--target-dir").arg(dir);
        }
        if board != "default" {
            cmd.env("FLASH_SIZE", "16M").env("LED_KIND", "none");
        }
        if board.ends_with("-v2") {
            cmd.env("DISPLAY_TP_CHIP", "cst3530");
        }
        if nonsecure {
            cmd.args(["-p", "firmware-ns"]);
        } else {
            cmd.args(["-p", "firmware", "--features", &features.join(",")]);
            cmd.env("RSK_TZ_STAGE", stage);
        }
        cmd
    };
    run(&mut build("import"), "secure import")?;
    fs::copy(&secure_import, &ns_import)?;
    let tree = build("tree")
        .args([
            "--edges",
            "normal,build",
            "--invert",
            "rsk-otp",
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
    ensure!(tree.status.success(), "failed to resolve OTP configuration");
    let mut nonsecure = build("ns");
    if String::from_utf8(tree.stdout)?
        .trim()
        .split(',')
        .any(|s| s == "strict-config")
    {
        nonsecure.args(["--features", "strict-config"]);
    }
    run(&mut nonsecure, "non-secure link")?;
    run(
        Command::new("arm-none-eabi-objcopy")
            .args(["-O", "binary"])
            .arg(ns.join(ARM).join("release/firmware-ns"))
            .arg(&raw),
        "non-secure image extraction",
    )?;
    run(
        build("final").env("RSK_TZ_NS_IMAGE", &raw),
        "secure final link",
    )?;
    ensure!(
        fs::read(ns_import)? == fs::read(secure_import)?,
        "TrustZone gateway mismatch"
    );
    let symbols = Command::new("arm-none-eabi-nm").arg(&image).output()?;
    ensure!(symbols.status.success(), "cannot read storage bounds");
    let text = String::from_utf8(symbols.stdout)?;
    let address = |name: &str| -> Result<u64> {
        let row = text
            .lines()
            .find(|row| row.split_whitespace().nth(2) == Some(name))
            .context("missing KV partition symbol")?;
        Ok(u64::from_str_radix(
            row.split_whitespace().next().context("missing address")?,
            16,
        )?)
    };
    let start = address("__kvmain_start")?;
    let end = address("__kvcnt_end")?;
    ensure!(
        start > 0 && end > start && start.is_multiple_of(4096) && end.is_multiple_of(4096),
        "invalid KV partition bounds"
    );
    let table = out.join("partitions.json");
    fs::write(&table,json!({"version":[1,0],"unpartitioned":{"families":["absolute"],"permissions":{"secure":"rw","nonsecure":"","bootloader":"rw"}},
    "partitions":[{"name":"RS-Key Firmware","id":0,"start":0,"size":start,"families":["rp2350-arm-s"],"permissions":{"secure":"rw","nonsecure":"rw","bootloader":"rw"}},
    {"name":"RS-Key Store","id":1,"start":start,"size":end-start,"families":["data"],"permissions":{"secure":"rw","nonsecure":"","bootloader":""},"link":["owner",0],"ignored_during_arm_boot":true,"ignored_during_riscv_boot":true}]}).to_string())?;
    let combined = out.join("combined.elf");
    let result = Command::new("picotool")
        .args(["partition", "create"])
        .arg(&table)
        .arg(&combined)
        .arg(image)
        .args(["-t", "elf"])
        .output()?;
    ensure!(
        result.status.success(),
        "partition table: {} {}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(combined)
}
