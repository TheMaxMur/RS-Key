// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! The device side shared by USB/IP and usbredir.

use crate::usbip::{Ret, Urb};
use std::sync::mpsc::Sender;

/// Asynchronous so a long-lived HID interrupt read cannot block CCID.
pub trait UrbSink {
    /// A host imported the device; completions go on `rets` until [`Self::detach`].
    fn attach(&mut self, rets: Sender<Ret>);

    /// Take one URB. Returns at once — the answer travels back on the channel
    /// whenever the device produces it.
    fn submit(&mut self, urb: Urb);

    /// The host gave up on `seqnum`. `true` if it was still pending: that is the
    /// difference between `-ECONNRESET` and a plain 0 on the wire.
    fn unlink(&mut self, seqnum: u32) -> bool;

    /// Revoke the current USB session without disconnecting or cycling power.
    fn reset(&mut self);

    /// The host went away. Fail anything still pending and forget the channel.
    fn detach(&mut self);
}

/// Only the OTP command byte crosses the observation channel. Programming
/// and challenge reports can carry secrets, even in a fragmented transfer.
#[cfg(not(native_worker))]
#[derive(Default)]
pub struct Inspection {
    otp: rsk_otp::hid::FrameRx,
}

#[cfg(not(native_worker))]
impl Inspection {
    pub fn reset(&mut self) {
        self.otp.scrub();
    }

    pub fn observe(&mut self, urb: &Urb) -> Option<String> {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        use rsk_otp::hid::RxOutcome;
        use serde_json::json;

        if urb.dir_in || urb.out.is_empty() || urb.out.len() > 16_384 {
            return None;
        }
        if urb.ep != 0 {
            return Some(json!({"ep":urb.ep,"out":STANDARD.encode(&urb.out)}).to_string());
        }
        // SET_REPORT, feature report on the OTP keyboard (interface 0).
        if !matches!(urb.setup, [0x21, 9, _, 3, 0, 0, 8, 0]) {
            return None;
        }
        let mut payload = rsk_secret::Secret::zeroed();
        let report = urb.out.as_slice().try_into().ok()?;
        let decoded = self.otp.feed(report, &mut payload);
        payload.wipe();
        match decoded {
            RxOutcome::Frame { slot } => Some(json!({"otp_slot":slot}).to_string()),
            _ => None,
        }
    }
}
