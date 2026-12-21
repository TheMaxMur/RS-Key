// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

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
