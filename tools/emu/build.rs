// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

mod inputs;
use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf};
fn tagged_version(root: &std::path::Path) -> Option<String> {
    let git = root.join(".git");
    if !git.exists() {
        return None;
    }
    println!("cargo:rerun-if-changed={}", git.join("refs/tags").display());
    let tag = std::process::Command::new("git")
        .current_dir(root)
        .args(["describe", "--tags", "--exact-match", "--match", "v[0-9]*"])
        .output()
        .ok()?;
    tag.status.success().then_some(())?;
    Some(
        String::from_utf8(tag.stdout)
            .ok()?
            .trim()
            .strip_prefix('v')?
            .to_owned(),
    )
}

fn main() {
    println!("cargo:rustc-check-cfg=cfg(native_worker)");
    println!("cargo:rustc-env=CFBK_HOST={}", env::var("TARGET").unwrap());
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        // Derive the PE timestamp and PDB identity from the image contents.
        println!("cargo:rustc-link-arg-bin=cfbk-emu=/Brepro");
        println!("cargo:rustc-link-arg-bin=cfbk-emu=/PDBALTPATH:%_PDB%");
    }
    println!("cargo:rerun-if-env-changed=CFBK_RELEASE_VERSION");
    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let version = env::var("CFBK_RELEASE_VERSION")
        .ok()
        .or_else(|| tagged_version(&source))
        .unwrap_or_else(|| "0.0.0-dev".to_owned());
    let numbers = version.strip_suffix("-dev").unwrap_or(&version);
    assert!(
        numbers.split('.').count() == 3
            && numbers
                .split('.')
                .all(|v| { v.parse::<u32>().is_ok_and(|n| n.to_string() == v) }),
        "expected X.Y.Z release version"
    );
    println!("cargo:rustc-env=CFBK_RELEASE_VERSION={version}");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let root = source;
    for item in inputs::ROOTS {
        println!("cargo:rerun-if-changed={}", root.join(item).display());
    }
    let sources = out.join("source.zip");
    inputs::pack(&root, &sources).expect("pack device sources");
    println!(
        "cargo:rustc-env=CFBK_INPUT_HASH={:x}",
        Sha256::digest(fs::read(sources).unwrap())
    );
    println!("cargo:rerun-if-env-changed=CFBK_SOURCE_REVISION");
    let rev = env::var("CFBK_SOURCE_REVISION")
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
    println!("cargo:rustc-env=CFBK_SOURCE_REVISION={rev}");
    for name in ["CFBK_EMU_ELF", "CFBK_EMU_DISPLAY_ELF", "CFBK_EMU_ROM"] {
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
