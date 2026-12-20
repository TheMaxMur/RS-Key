// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

#[test]
fn keyboard_stops_at_ticket_length() {
    let mut queue = Some(Pending {
        bytes: rsk_secret::Secret::new([b'a'; rsk_otp::ticket::MAX_TICKET]),
        length: 1,
        encode: true,
        position: 0,
    });
    assert_eq!(next_key(&mut queue), rsk_usb::kbd::keystroke(b'a', true));
    assert!(queue.is_none());
    assert_eq!(next_key(&mut queue), None);
}
