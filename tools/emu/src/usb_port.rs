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
    #[cfg_attr(
        not(any(unix, test)),
        expect(dead_code, reason = "only usbredir delivers bus resets")
    )]
    fn reset(&mut self);

    /// The host went away. Fail anything still pending and forget the channel.
    fn detach(&mut self);
}
