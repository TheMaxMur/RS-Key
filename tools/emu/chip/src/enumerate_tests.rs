// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use std::sync::{Arc, Mutex};

use super::super::usb::UsbCore;
use super::*;

fn host() -> Hc {
    Hc::new(Arc::new(Mutex::new(UsbCore::new(Arc::default()))))
}

/// Two HID interfaces; the FIDO one is the second.
fn config() -> Vec<u8> {
    let hid = |number: u8, ep: u8| {
        let mut d = vec![9, 4, number, 0, 2, 3, 0, 0, 0];
        d.extend([9, 0x21, 0x11, 1, 0, 1, DESC_REPORT, 34, 0]);
        d.extend([7, 5, 0x80 | ep, 3, 64, 0, 5]);
        d.extend([7, 5, ep, 3, 64, 0, 5]);
        d
    };
    let body = [hid(0, 1), hid(1, 2)].concat();
    let total = u8::try_from(9 + body.len()).unwrap();
    [vec![9, DESC_CONFIG, total, 0, 2, 1, 0, 0x80, 50], body].concat()
}

fn device() -> Vec<u8> {
    let mut d = vec![0; usize::from(DEVICE_DESC_LEN)];
    d[..2].copy_from_slice(&[18, DESC_DEVICE]);
    d
}

fn waiting(next: Result<Next, String>) -> Configure {
    match next {
        Ok(Next::Waiting(c)) => c,
        _ => panic!("the configuration did not go on"),
    }
}

#[test]
fn the_fido_interface_is_found_by_its_report_descriptor() {
    let mut hc = host();
    let c = Configure::start(&mut hc);
    let c = waiting(c.advance(device(), &mut hc));
    let c = waiting(c.advance(config()[..9].to_vec(), &mut hc));
    let c = waiting(c.advance(config(), &mut hc));
    let c = waiting(c.advance(vec![0x05, 0x01], &mut hc));
    let Ok(Next::Described(dev)) = c.advance(vec![0x06, 0xD0, 0xF1, 0x09, 0x01], &mut hc) else {
        panic!("a report descriptor is still missing");
    };
    assert_eq!(dev.fido, Some((2, 2)));
    let Configure::SetConfig { id, dev } = Configure::set(dev, &mut hc) else {
        panic!("no SET_CONFIGURATION");
    };
    let c = Configure::SetConfig { id, dev };
    assert!(c.waits_on(id) && !c.waits_on(id + 1));
    assert!(matches!(
        c.advance(Vec::new(), &mut hc),
        Ok(Next::Configured(_))
    ));
}

#[test]
fn a_short_or_unasked_answer_is_an_error() {
    let mut hc = host();
    let c = Configure::start(&mut hc);
    let c = waiting(c.advance(device(), &mut hc));
    assert!(c.advance(vec![9, 2, 9], &mut hc).is_err());
    for idle in [Configure::Idle, Configure::Done, Configure::Failed] {
        assert!(!idle.waits_on(0));
        assert!(idle.advance(Vec::new(), &mut hc).is_err());
    }
}
