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

#[test]
fn reject_invalid_device_fields_before_saving_a_profile() {
    for case in [
        "[presence]\ntimeout=9",
        "[identity]\nchip_id='abcd'",
        "[build]\nboard='unknown'",
        "[usb]\ninterfaces=['ccid']\n[fido]\npin='1357'",
    ] {
        assert!(
            profile::document(&format!("version=1\n{case}")).is_err(),
            "{case}"
        );
    }
}

#[test]
fn preview_and_redraw_preserve_the_mixed_profile_without_showing_values() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("mixed.toml");
    let mut editor = Editor::load(None).unwrap();
    editor.data = json!({"version":1,"build":{"board":profile::DISPLAY_V2},
        "presence":{"timeout":27},"identity":{"chip_id":"1234567890abcdef"},
        "usb":{"vid":0x1209,"pid":0xf1d2,"interfaces":["fido","ccid"]},
        "device":{"pin":{"secret":"private-ref"}},"fido":{"pin":"003399","min_pin_length":5,"always_uv":true}});
    editor.destination = dest.display().to_string();
    let expected = editor.data.clone();
    let ctx = egui::Context::default();
    for section in [
        Section::Hardware,
        Section::Firmware,
        Section::Applications,
        Section::Credentials,
    ] {
        editor.section = section;
        let _ = ctx.run(Default::default(), |ctx| {
            assert!(editor.show(ctx, &mut String::new()));
        });
        assert_eq!(editor.data, expected);
    }
    editor.save().unwrap();
    let reloaded = Editor::load(Some(&dest)).unwrap();
    assert_eq!(reloaded.data, expected);
    let summary = reloaded.preview();
    assert!(summary.card && summary.display);
    assert!(summary.summary.contains("fido"));
    assert!(!summary.summary.contains("003399") && !summary.summary.contains("private-ref"));
}
