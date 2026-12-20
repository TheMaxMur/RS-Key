// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use std::env;
fn main() {
    println!("cargo:rustc-check-cfg=cfg(native_worker)");
    println!("cargo:rustc-env=RSK_HOST={}", env::var("TARGET").unwrap());
    println!("cargo:rustc-cfg=native_worker");
    for name in ["RSK_BUILD_ID", "RSK_DEVICE_BOARD", "RSK_DEVICE_REVISION"] {
        println!("cargo:rerun-if-env-changed={name}")
    }
}
