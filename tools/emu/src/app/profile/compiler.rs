// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Build only the selected device. Work in a private copy even for a local fork.
use super::*;
#[path = "../../../../../scripts/build/compose.rs"]
mod compose;
use compose::TARGET as ARM;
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
    let info = String::from_utf8_lossy(&output.stdout);
    inspect_version(name, output.status.code(), &info)
}

fn inspect_version(name: &str, code: Option<i32>, info: &str) -> Result<String> {
    // MSVC 14.44 returns 1100 after printing help. The MSYS namesake
    // reports a missing operand instead.
    const MSVC_HELP: i32 = 1100;
    if name == "link" && code != Some(0) {
        ensure!(
            code == Some(MSVC_HELP)
                && info.starts_with("Microsoft (R) Incremental Linker")
                && info.contains("/OUT:"),
            "use the MSVC Developer Command Prompt and check where.exe link"
        );
    } else {
        ensure!(code == Some(0), "cannot run {name}");
    }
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

#[cfg(test)]
#[path = "compiler_tests.rs"]
mod tests;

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
    cmd.current_dir(root).arg(operation);
    if args.backend == Backend::Native {
        cmd.arg("--locked").args(["--target", target(args.backend)]);
    }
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
                    | "LED_PIN"
                    | "LED_ORDER"
                    | "LED_POWER_PIN"
                    | "MAX_LEDS"
                    | "USR_LED_PIN"
                    | "USR_LED_ACTIVE_HIGH"
                    | "WAKE_ACTIVE_HIGH"
                    | "XOSC_DELAY_MULT"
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
    let plan = compose::Plan {
        out,
        work: out,
        secure_features: &features.join(","),
        ns_probes: vec![],
        partition: true,
    };
    Ok(compose::compose(plan, |query| {
        let mut cmd = cargo(args, root, if query { "tree" } else { "build" });
        if board != "default" {
            cmd.env("FLASH_SIZE", "16M").env("LED_KIND", "none");
        }
        if board.ends_with("-v2") {
            cmd.env("DISPLAY_TP_CHIP", "cst3530");
        }
        cmd
    })?)
}
