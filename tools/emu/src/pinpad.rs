// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! CCID Secure VERIFY mirrors the consent and reference checks of the firmware worker.

use cfbk_sdk::{Confirm, PinEntry, Presence, UserPresence};
use cfbk_secret::Secret;
use cfbk_usb::ccid::{
    SECURE_ERR_CANCELLED, SECURE_ERR_TIMEOUT, SECURE_STATUS_FAILED, SECURE_STATUS_OK,
};
use cfbk_usb::secure_pin::{MAX_PIN, PIV_PIN_P2, assemble_verify, parse_secure};
use std::cell::RefCell;

pub trait Pad: UserPresence {
    const AVAILABLE: bool;
    fn collect(&mut self, title: &'static str, out: &mut [u8]) -> PinEntry;
}

impl Pad for crate::presence::EmuPresence {
    const AVAILABLE: bool = false;

    fn collect(&mut self, _: &'static str, _: &mut [u8]) -> PinEntry {
        PinEntry::Unsupported
    }
}

impl<P: cfbk_ui::scene::FrameTarget, T: cfbk_display::TouchPad, H: cfbk_display::Hooks> Pad
    for cfbk_display::TouchPresence<'_, P, T, H>
{
    const AVAILABLE: bool = true;

    fn collect(&mut self, title: &'static str, out: &mut [u8]) -> PinEntry {
        self.collect_pin_titled(title, 6, out)
    }
}

pub fn verify<PR: Pad, S: cfbk_fs::Storage, R: cfbk_sdk::Rng + 'static, V: cfbk_vendor::Platform>(
    data: &[u8],
    card: &mut cfbk_device::CcidApplets<'_, S, R, V>,
    presence: &RefCell<PR>,
    now: u64,
) -> Vec<u8> {
    let failed = |code| vec![SECURE_STATUS_FAILED, code];
    let Some(req) = parse_secure(data) else {
        return failed(0);
    };
    let p2 = req.apdu_template.get(3).copied().unwrap_or(0);
    if !PR::AVAILABLE || req.operation != 0 || !card.pin_ref_ready(p2) {
        return failed(0);
    }
    let title = match p2 {
        cfbk_openpgp::consts::PW1_MODE81 => "OpenPGP Sign PIN",
        cfbk_openpgp::consts::PW1_MODE82 => "OpenPGP PIN",
        cfbk_openpgp::consts::PW3_MODE83 => "OpenPGP Admin PIN",
        PIV_PIN_P2 => cfbk_display::piv_ref_title(cfbk_piv::PinRef::Pin),
        _ => return failed(0),
    };
    if !matches!(
        presence
            .borrow_mut()
            .request_ceremony(Confirm::titled("Allow host PIN entry?")),
        Presence::Confirmed
    ) {
        return failed(SECURE_ERR_CANCELLED);
    }
    let mut pin = Secret::<[u8; MAX_PIN]>::zeroed();
    let mut apdu = Secret::<[u8; 5 + MAX_PIN]>::zeroed();
    let len = match presence.borrow_mut().collect(title, pin.expose_mut()) {
        PinEntry::Entered(n) => pin
            .expose()
            .get(..n)
            .and_then(|digits| assemble_verify(req.apdu_template, digits, apdu.expose_mut())),
        PinEntry::Cancelled | PinEntry::Declined => return failed(SECURE_ERR_CANCELLED),
        PinEntry::Timeout => return failed(SECURE_ERR_TIMEOUT),
        PinEntry::Unsupported => return failed(0),
    };
    pin.wipe();
    let Some(len) = len else {
        return failed(0);
    };
    card.reset_chaining();
    let mut result = vec![SECURE_STATUS_OK, 0];
    result.extend_from_slice(card.handle_apdu(&apdu.expose()[..len], now));
    apdu.wipe();
    result
}
