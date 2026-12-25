// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

fn main() {
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let memory = std::env::var("CFBK_TZ_NS_MEMORY").expect("build Secure first");
    std::fs::copy(&memory, out.join("memory.x")).unwrap();
    println!("cargo:rerun-if-changed={memory}");
    println!("cargo:rerun-if-env-changed=CFBK_TZ_NS_MEMORY");
    println!("cargo:rustc-link-search={}", out.display());
    let import = std::env::var("CFBK_TZ_IMPLIB").expect("build Secure first");
    println!("cargo:rustc-link-arg={import}");
    println!("cargo:rerun-if-changed={import}");
    println!("cargo:rerun-if-env-changed=CFBK_TZ_IMPLIB");
    if std::env::var_os("CARGO_FEATURE_TEST_HOSTILE_ACCESS").is_some() {
        let address = std::env::var("CFBK_TZ_PROBE_ADDRESS").expect("probe address");
        let address = u32::from_str_radix(address.trim_start_matches("0x"), 16).unwrap();
        let access = std::env::var_os("CFBK_TZ_PROBE_ACCESS").unwrap_or_else(|| "read".into());
        let write = match access.to_str() {
            Some("read") => false,
            Some("write") => true,
            _ => panic!("CFBK_TZ_PROBE_ACCESS must be read or write"),
        };
        std::fs::write(out.join("probe_address.rs"), format!("// SPDX-License-Identifier: AGPL-3.0-only\n// Copyright (C) 2026 cfb-Key contributors\npub const PROBE_ADDRESS: u32 = {address};\npub const PROBE_WRITE: bool = {write};\n")).unwrap();
    }
    println!("cargo:rerun-if-env-changed=CFBK_TZ_PROBE_ADDRESS");
    println!("cargo:rerun-if-env-changed=CFBK_TZ_PROBE_ACCESS");
}
