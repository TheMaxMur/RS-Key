// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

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

#[test]
fn profile_fields_fit_the_dialog_and_leave_save_visible() {
    for size in [vec2(1024., 768.), vec2(1440., 900.)] {
        let ctx = egui::Context::default();
        style::configure(&ctx);
        ctx.memory_mut(|m| m.set_everything_is_visible(true));
        let mut editor = Editor::load(None).unwrap();
        editor.data["piv"] = json!({"pin":"001234","puk":{"secret":"unblock"}});
        for (section, count) in [
            (Section::Hardware, 5),
            (Section::Credentials, 3),
            (Section::Firmware, 2),
        ] {
            editor.section = section;
            let mut draw = || {
                ctx.run(
                    egui::RawInput {
                        screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, size)),
                        ..Default::default()
                    },
                    |ctx| {
                        editor.show(ctx, &mut String::new());
                    },
                )
            };
            for _ in 0..5 {
                let _ = draw();
            }
            let frame = draw();
            let fields = frame
                .shapes
                .iter()
                .filter_map(|s| match &s.shape {
                    egui::Shape::Rect(r) if r.fill == FIELD && r.rect.width() > 10. => {
                        Some((r.rect, s.clip_rect))
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
            assert_eq!(fields.len(), count, "{fields:?}");
            let start = fields[0].0.left();
            for (i, (r, clip)) in fields.into_iter().enumerate() {
                if i < count - 1 {
                    assert!((r.left() - start).abs() <= 1., "unaligned fields");
                }
                assert!(
                    r.width() >= 300.
                        && r.height() >= 31.
                        && clip.expand(1.).contains_rect(r)
                        && r.right() <= size.x
                        && r.left() >= 0.
                        && r.width() < 680.,
                    "{r:?} in {clip:?}"
                );
            }
        }
    }
}
