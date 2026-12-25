// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

#[test]
fn keyboard_stops_at_ticket_length() {
    let mut queue = Some(Pending {
        bytes: cfbk_secret::Secret::new([b'a'; cfbk_otp::ticket::MAX_TICKET]),
        length: 1,
        encode: true,
        position: 0,
    });
    assert_eq!(next_key(&mut queue), cfbk_usb::kbd::keystroke(b'a', true));
    assert!(queue.is_none());
    assert_eq!(next_key(&mut queue), None);
}
