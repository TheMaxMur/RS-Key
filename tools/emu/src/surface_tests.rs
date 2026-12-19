// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

#[test]
fn only_panel_commands_reach_the_device() {
    for s in [
        "panel",
        "panel-read",
        "panel-release",
        "panel-touch 239 319 1",
        "panel-wake up",
    ] {
        assert!(panel_command(s).is_ok(), "{s}");
    }
    for s in [
        "where",
        "usb-reset",
        "status",
        "begin",
        "panel-touch 240 0 1",
        "panel-touch 1 1 0",
        "panel-touch 0 320 2",
    ] {
        assert!(panel_command(s).is_err(), "{s}");
    }
}
