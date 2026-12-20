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
    let plan = json!({"target":"test"});
    let id = hash(&plan);
    let entry = root.path().join(&id);
    store::private(&entry).unwrap();
    let artifact = entry.join(artifact_name());
    fs::write(&artifact, "one").unwrap();
    File::create_new(entry.join("lease")).unwrap();
    let manifest = json!({"plan":plan,"build_id":id,"sha256":digest(&artifact).unwrap()});
    fs::write(entry.join("manifest.json"), manifest.to_string()).unwrap();
    fs::write(entry.join("checksum"), hash(&manifest)).unwrap();
    assert_eq!(checked(&entry).unwrap().path, artifact);
    fs::write(&artifact, "two").unwrap();
    assert!(checked(&entry).is_err());
    fs::write(&artifact, "one").unwrap();
    fs::write(entry.join("manifest.json"), "{}").unwrap();
    assert!(checked(&entry).is_err());
}

#[test]
fn refs_are_data_and_cannot_override_git_options() {
    for name in ["main", "v0.5.0", "feature/usb", "238fade"] {
        source::validate(name).unwrap();
    }
    for name in [
        "--help",
        "./file",
        "x..y",
        "main:tag",
        "a b",
        "a~1",
        "https://example.invalid",
        "",
    ] {
        assert!(source::validate(name).is_err())
    }
}
