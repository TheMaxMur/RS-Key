// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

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

#[test]
fn live_request_keeps_the_decoded_fields_beside_masked_bytes_at_both_sizes() {
    let mut view = Inspector::live(&json!({"session":"a"}));
    view.append(&[
        json!({"session":"a","seq":1,"ms":3,"event":"usb-request",
        "protocol":"CTAPHID","operation":"MakeCredential","rp_id":"virtual.example","endpoint":1,"length":83,
        "raw":"90 01 ** ","masked":true,"algorithms":[-7],"extensions":["credProtect"]}),
        json!({"session":"a","seq":2,"ms":4,"event":"waiting"}),
    ])
    .unwrap();
    view.filter = "VIRTUAL.EXAMPLE".into();
    view.category = Some("CTAPHID");
    for (width, height) in [(1024., 768.), (1440., 900.)] {
        let ctx = egui::Context::default();
        let frame = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(width - 218., height - 160.),
                )),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| view.show(ui));
            },
        );
        assert_eq!(view.indices, [0]);
        let text = frame
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join(" ");
        for field in [
            "MakeCredential",
            "CTAPHID   ·   USB OUT 1   ·   83 bytes",
            "virtual.example",
            "ES256",
            "credProtect",
            "Raw · hex",
        ] {
            assert!(text.contains(field), "{field} at {width}: {text}");
        }
        assert_eq!(
            text.matches("MakeCredential").count(),
            2,
            "one row and one heading: {text}"
        );
        assert!(!text.contains("90 01"), "hex starts collapsed");
    }
}

#[test]
fn find_matching_applets_across_card_and_otp_interfaces() {
    let mut view = Inspector::live(&json!({"session":"a"}));
    view.append(&[
        json!({"session":"a","seq":1,"event":"usb-request","protocol":"CCID","applet":"PIV",
            "operation":"GET DATA","object":"5FC105","raw":"6F 00","ms":1}),
        json!({"session":"a","seq":2,"event":"usb-request","protocol":"OTP HID","applet":"OTP",
            "operation":"HMAC challenge · slot 1","slot":"30","ms":2}),
    ])
    .unwrap();
    for (needle, group, seq) in [
        ("piv", "CCID", 0),
        ("5fc105", "CCID", 0),
        ("otp", "OTP HID", 1),
    ] {
        view.filter = needle.into();
        view.category = Some(group);
        view.dirty = true;
        view.filter();
        assert_eq!(view.indices, [seq]);
    }
    assert_eq!(
        request_title(&view.rows[0]).as_deref(),
        Some("PIV · GET DATA")
    );
    assert_eq!(view.rows[0]["raw"], "6F 00");
}

#[test]
fn the_filtered_response_shows_both_sides_and_the_assembled_info() {
    let mut view = Inspector::live(&json!({"session":"a"}));
    view.append(&[
        json!({"session":"a","seq":10,"ms":0,"event":"usb-request","applet":"FIDO","operation":"GetInfo","protocol":"CCID","endpoint":2,"length":6,"raw":"80 10 "}),
        json!({"session":"a","seq":11,"ms":1,"event":"usb-response","request_seq":10,"applet":"FIDO","operation":"GetInfo","protocol":"CCID","status_code":"6100","result":"More data available","length":258,"raw":"80 ** 61 00 "}),
        json!({"session":"a","seq":12,"ms":2,"event":"usb-request","applet":"FIDO","operation":"GET RESPONSE","protocol":"CCID","raw":"00 C0 "}),
        json!({"session":"a","seq":13,"ms":3,"event":"usb-response","request_seq":12,"origin_seq":10,"applet":"FIDO","operation":"GET RESPONSE","protocol":"CCID","endpoint":3,"status_code":"9000","result":"Success","length":36,"raw":"80 90 00 ","assembled":"00 A1 ** ","decoded":{"versions":["FIDO_2_3"],"options":{"clientPin":true}}}),
    ]).unwrap();
    view.filter = "clientPin".into();
    view.filter();
    assert_eq!(view.indices, [3]);
    let frame = egui::Context::default().run(egui::RawInput::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| view.show(ui));
    });
    let text = frame
        .shapes
        .iter()
        .filter_map(|s| match &s.shape {
            egui::Shape::Text(t) => Some(t.galley.text()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(" ");
    for label in [
        "FIDO · GetInfo",
        "Request #10",
        "Response #11",
        "Response #13",
        "FIDO_2_3",
        "Enabled options",
        "Assembled CTAP · hex",
    ] {
        assert!(text.contains(label), "{label}: {text}");
    }
    assert!(!text.contains("00 A1"));
    view.filter = "#10".into();
    view.dirty = true;
    view.filter();
    assert_eq!(view.indices, [0, 1, 3]);
}
