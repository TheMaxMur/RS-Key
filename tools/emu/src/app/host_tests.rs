// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

#[test]
fn observed_ports_follow_the_host_readiness_policy() {
    let card = Usb {
        interfaces: Some(vec!["ccid".into()]),
        ..Usb::default()
    };
    assert!(card.observe_reader(false));
    assert_eq!(card.observed_interfaces(false, false), ["reader"]);
    assert!(card.observed_interfaces(true, true).is_empty());

    let all = Usb::default();
    assert_eq!(all.observed_interfaces(false, false), ["hid", "otp_hid"]);
    assert_eq!(
        all.observed_interfaces(false, true),
        ["hid", "reader", "otp_hid"]
    );
    assert!(all.observed_interfaces(true, false).is_empty());
}
