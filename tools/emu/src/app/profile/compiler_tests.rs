// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

#[test]
fn only_picoem_needs_the_trustzone_c_compiler() {
    assert!(tools(Backend::Picoem).contains(&"arm-none-eabi-gcc"));
    assert!(!tools(Backend::Native).contains(&"arm-none-eabi-gcc"));
}

#[cfg(unix)]
#[test]
fn a_version_banner_does_not_prove_the_c_frontend_works() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let gcc = tmp.path().join(build_env::ARM_GCC);
    std::fs::write(&gcc, "#!/bin/sh\n[ \"$1\" = --version ]\n").unwrap();
    std::fs::set_permissions(&gcc, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        Command::new(&gcc)
            .arg("--version")
            .status()
            .unwrap()
            .success()
    );
    let error = build_env::check_gateway(&gcc).unwrap_err();
    assert!(error.to_string().contains("cc1"));
}

#[test]
fn msvc_link_help_is_a_version_probe_only_for_the_linker() {
    let version = "Microsoft (R) Incremental Linker Version 14.44.35228.0";
    let help = format!("{version}\r\n  /OUT:filename\r\n");
    for code in [0, 1100] {
        assert_eq!(inspect_version("link", Some(code), &help).unwrap(), version);
    }
    assert!(inspect_version("link", Some(1100), "unrelated tool").is_err());
    assert!(inspect_version("link", Some(1100), version).is_err());
    assert!(inspect_version("link", Some(1), &help).is_err());
    assert!(inspect_version("link", None, &help).is_err());
    assert!(inspect_version("cc", Some(1100), &help).is_err());
}
