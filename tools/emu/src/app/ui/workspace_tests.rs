// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

#[test]
fn touches_cover_every_pixel_in_a_scaled_or_native_frame() {
    for scale in [0.5, 1.0, 1.5] {
        let r = Rect::from_min_size(egui::pos2(21., 41.), vec2(240., 320.) * scale);
        assert_eq!(point(r, r.min), [0, 0]);
        assert_eq!(point(r, r.center()), [120, 160]);
        assert_eq!(point(r, r.max), [239, 319]);
    }
}

#[test]
fn stopped_owner_never_advertises_the_last_live_attachment() {
    let mut device = Device::new("one".into());
    device.status = json!({"name":"one","process":false,"ready":true,"usb":true,"attachment":2,
        "backend":"native","transport":"usbip","panel":false,"record":"/old",
        "series":{"count":10,"completed":4}});
    let frame = egui::Context::default().run(Default::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            show(
                ui,
                &mut device,
                Rect::from_min_size(egui::Pos2::ZERO, vec2(1200., 872.)),
            );
        });
    });
    let text = frame
        .shapes
        .iter()
        .filter_map(|s| match &s.shape {
            egui::Shape::Text(t) => Some(t.galley.text()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(text.contains(&"Stopped"), "{text:?}");
    assert!(
        !text.iter().any(
            |s| s.contains("attached") || matches!(*s, "Active" | "4 / 10" | "Manual presence")
        ),
        "{text:?}"
    );
}
