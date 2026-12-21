// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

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
