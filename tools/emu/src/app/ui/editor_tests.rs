// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

#[test]
fn edits_preserve_references_and_leading_zeroes_and_never_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("profile.toml");
    let mut editor = Editor::load(None).unwrap();
    editor.data["build"] = json!({"revision":"develop","features":["strict-up"]});
    editor.data["piv"] = json!({"pin":"001234","puk":{"secret":"unblock"}});
    editor.data["usb"] = json!({"interfaces":["ccid"]});
    editor.destination = dest.display().to_string();
    editor.save().unwrap();
    assert_eq!(Editor::load(Some(&dest)).unwrap().data, editor.data);
    editor.data["piv"]["pin"] = json!("changed");
    assert!(editor.save().is_err());
    assert_eq!(
        Editor::load(Some(&dest)).unwrap().data["piv"]["pin"],
        "001234"
    );
}
