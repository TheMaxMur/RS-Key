// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

mod inputs;
use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf};
fn main() {
    println!("cargo:rustc-check-cfg=cfg(native_worker)");
    println!("cargo:rustc-env=RSK_HOST={}", env::var("TARGET").unwrap());
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    for item in inputs::ROOTS {
        println!("cargo:rerun-if-changed={}", root.join(item).display());
    }
    let sources = out.join("source.zip");
    inputs::pack(&root, &sources).expect("pack device sources");
    println!(
        "cargo:rustc-env=RSK_INPUT_HASH={:x}",
        Sha256::digest(fs::read(sources).unwrap())
    );
    println!("cargo:rerun-if-env-changed=RSK_SOURCE_REVISION");
    let rev = env::var("RSK_SOURCE_REVISION")
        .ok()
        .or_else(|| {
            let git = root.join(".git");
            if !git.is_dir() {
                return None;
            }
            println!("cargo:rerun-if-changed={}", git.join("HEAD").display());
            if let Ok(refname) = fs::read_to_string(git.join("HEAD"))
                && let Some(r) = refname.strip_prefix("ref: ")
            {
                println!("cargo:rerun-if-changed={}", git.join(r.trim()).display());
            }
            let output = std::process::Command::new("git")
                .current_dir(&root)
                .args(["rev-parse", "HEAD"])
                .output()
                .ok()?;
            output
                .status
                .success()
                .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        })
        .unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=RSK_SOURCE_REVISION={rev}");
    for name in ["RSK_EMU_ELF", "RSK_EMU_DISPLAY_ELF", "RSK_EMU_ROM"] {
        println!("cargo:rerun-if-env-changed={name}");
        let dest = out.join(name);
        if dest.exists() {
            fs::remove_file(&dest).expect("replace previous packed resource");
        }
        if let Some(src) = env::var_os(name) {
            println!("cargo:rerun-if-changed={}", PathBuf::from(&src).display());
            fs::write(dest, fs::read(src).expect("read firmware resource"))
                .expect("pack firmware resource");
        } else {
            fs::write(dest, []).unwrap()
        }
    }
}
