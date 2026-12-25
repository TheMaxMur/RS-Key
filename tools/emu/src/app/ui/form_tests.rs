// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

#[test]
fn validate_name_paths_and_presence_before_launch() {
    let mut draft = Draft::default();
    let default = draft.plan().unwrap();
    assert!(!default.auto && !default.free_button && !default.export_only);
    assert_eq!(default.target.name.as_deref(), Some("default"));
    draft.name = "../invalid".into();
    assert!(draft.plan().is_err());
    draft.name = "desk-a".into();
    draft.secrets = "secrets.toml".into();
    assert!(draft.plan().is_err());
    draft.profile = "profile.toml".into();
    draft.restore = "copy".into();
    assert!(draft.plan().is_err());
    draft.restore.clear();
    draft.key.auto = true;
    draft.key.free_button = true;
    draft.key.wait_pcsc = true;
    draft.preview = Some(editor::Preview {
        display: true,
        card: false,
        summary: String::new(),
    });
    let display = draft.plan().unwrap();
    assert!(!display.auto && !display.free_button && !display.wait_pcsc);
    draft.preview = None;
    draft.key.export_only = true;
    let other = draft.plan().unwrap();
    assert!(other.auto && !other.free_button && !other.wait_pcsc);
    assert!(draft.key.wait_pcsc && draft.key.free_button);
}

#[test]
fn changing_sources_invalidates_an_explicit_build() {
    let mut draft = Draft::default();
    for file in [File::Restore, File::Profile, File::Source, File::Store] {
        draft.build_id = "previous".into();
        draft.details = json!({"ok":true});
        draft.changed(file);
        assert!(draft.build_id.is_empty() && draft.details.is_null());
    }
}
