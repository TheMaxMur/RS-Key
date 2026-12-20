// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

#[test]
fn conformance_dependencies_come_from_the_applet_and_trace_is_not_a_device_feature() {
    let features = effective(&["ea-conformance-rpid".to_string()]).unwrap();
    assert_eq!(
        features,
        ["ea-conformance-rpid", "fido-conformance", "strict-up"]
    );
    assert!(effective(&["security-trace".to_string()]).is_err());
    assert!(effective(&["raw-sdl".to_string()]).is_err());
}

#[test]
fn a_damaged_cache_entry_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let entry = root.path().join("build");
    store::private(&entry).unwrap();
    let artifact = entry.join("artifact");
    fs::write(&artifact, "one").unwrap();
    fs::write(entry.join("sha256"), digest(&artifact).unwrap()).unwrap();
    assert_eq!(checked(&entry).unwrap(), artifact);
    fs::write(&artifact, "two").unwrap();
    assert!(checked(&entry).is_err());
}
