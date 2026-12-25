// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use std::env;
fn main() {
    println!("cargo:rustc-check-cfg=cfg(native_worker)");
    println!("cargo:rustc-env=CFBK_HOST={}", env::var("TARGET").unwrap());
    println!("cargo:rustc-cfg=native_worker");
    for name in ["CFBK_BUILD_ID", "CFBK_DEVICE_BOARD", "CFBK_DEVICE_REVISION"] {
        println!("cargo:rerun-if-env-changed={name}")
    }
}
