// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use std::{env, fs, path::PathBuf};
fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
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
