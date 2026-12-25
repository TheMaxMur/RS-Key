// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

#[test]
fn host_only_updates_preserve_the_builtin_device_but_do_not_substitute_builds() {
    let current = json!({"source":"builtin", "board":"default", "features":[],
        "sha256":"a".repeat(64), "source_hash":"b".repeat(64)});
    let saved = json!({"board":"default", "features":[], "source_hash":current["source_hash"],
        "artifacts":{"native":"c".repeat(64),"picoem":"c".repeat(64)}});
    assert!(compatible(&saved, "native", &current));
    assert!(!compatible(&saved, "picoem", &current));
    for (field, value) in [
        ("board", json!("display")),
        ("features", json!(["strict-up"])),
        ("source_hash", json!("d".repeat(64))),
        ("build_id", json!("pinned")),
        ("requested_revision", json!("develop")),
        ("artifacts", json!({})),
    ] {
        let mut other = saved.clone();
        other[field] = value;
        assert!(!compatible(&other, "native", &current), "{field}");
    }
    let mut custom = current;
    custom["source"] = json!("local");
    assert!(!compatible(&saved, "native", &custom));
    custom["sha256"] = saved["artifacts"]["native"].clone();
    assert!(compatible(&saved, "native", &custom));
}
