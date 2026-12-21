// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

#[test]
fn cursor_tracks_the_last_event_even_if_status_was_older() {
    let mut inspector = Inspector {
        session: "a".into(),
        ..Default::default()
    };
    let event = |seq| json!({"session":"a","seq":seq,"event":"connected","usb":true,"ms":seq});
    inspector.append(&[event(1), event(2)]).unwrap();
    inspector.append(&[event(2), event(5)]).unwrap();
    assert_eq!(inspector.rows.len(), 3);
    assert_eq!(inspector.rows[2]["gap"], 2);
    assert!(inspector.rows[2]["before"].is_null());
    assert_eq!(inspector.cursor, 5);
    assert!(inspector.append(&[json!({"session":"b","seq":6})]).is_err());
    for seq in 6..=600 {
        inspector.append(&[event(seq)]).unwrap();
    }
    assert_eq!(inspector.rows.len(), HISTORY);
    assert_eq!(inspector.rows.back().unwrap()["ms"], 600);
}

#[test]
fn inspect_a_saved_session_without_an_owner() {
    let tmp = tempfile::tempdir().unwrap();
    let mut record =
        report::Recording::new(tmp.path(), "a", &json!({"backend":"native"}), "usbip").unwrap();
    let zip = record.directory.join("trace.zip");
    record.add(&json!({"event":"waiting","request":"p","usb":true}));
    record.finish(false).unwrap();
    let mut inspector = Inspector::from_report(&zip).unwrap();
    assert!(inspector.saved());
    assert_eq!(inspector.rows.back().unwrap()["before"]["request"], "p");
    let ctx = egui::Context::default();
    let _ = ctx.run(Default::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| inspector.show(ui));
    });
}

#[test]
fn filters_keep_visible_selection_and_latest_restores_follow() {
    let mut view = Inspector::live(&json!({"session":"a"}));
    let event = |i| json!({"session":"a","seq":i,"event":"cycle-ready","iteration":i,"request":format!("token-{i}")});
    view.append(&[event(1), event(2)]).unwrap();
    view.filter();
    assert_eq!(view.selected, Some(1));
    view.select(0);
    view.append(&[event(3)]).unwrap();
    view.filter();
    assert_eq!(view.selected, Some(0));
    for (needle, i) in [("TOKEN-2", 1), ("3", 2), ("cycle", 2)] {
        view.filter = needle.into();
        view.dirty = true;
        view.filter();
        assert_eq!(view.selected, Some(i));
    }
    view.category = Some("USB");
    view.dirty = true;
    view.filter();
    assert!(view.selected.is_none());
    view.category = None;
    view.dirty = true;
    view.filter();
    view.latest();
    assert!(view.follow);
    assert_eq!(view.selected, Some(2));
}
