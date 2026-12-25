// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! The three flags the socket threads and the device thread share.

use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};

/// Who a presence wait belongs to, mirroring `firmware/src/presence.rs`. A wait
/// with no scope is nobody's: the display's own on-panel ceremonies are not a
/// transport's to report or to cancel.
pub const SCOPE_NONE: u8 = 0;
pub const SCOPE_FIDO: u8 = 1;
pub const SCOPE_CCID: u8 = 2;
pub const SCOPE_OTP: u8 = 3;

#[derive(Default)]
pub struct Signals {
    /// Set while the device thread waits for a touch, so the CTAPHID connection
    /// streams `STATUS_UPNEEDED` rather than `STATUS_PROCESSING` — that is what
    /// makes a client say "touch your security key".
    up_pending: AtomicBool,
    #[cfg(test)]
    up_requested: AtomicBool,
    /// Which transport that wait belongs to ([`SCOPE_FIDO`] &c).
    ///
    /// One presence backend serves every transport, so an unscoped flag tells
    /// BOTH the FIDO keepalive and the OTP status frame that a touch is pending
    /// whichever asked for it — a FIDO client saying "touch your security key"
    /// for an OpenPGP signature, and the OTP status byte announcing a wait
    /// `tests/77_otp_touch_wait.py` would then read as its own.
    /// `cfbk_device::presence::Arbiter` keeps a wait scope for exactly this.
    wait_scope: AtomicU8,
    /// The CTAPHID channel whose command the device thread is running; 0 = idle.
    active_cid: AtomicU32,
    /// The channel a `CTAPHID_CANCEL` was last seen on.
    ///
    /// Both are channel ids, and the touch is aborted only when they match, so a
    /// second process on its own channel cannot cancel this one's ceremony. A
    /// single global "cancel requested" boolean is exactly the bug audit run-31
    /// filed as HIGH.
    cancel_cid: AtomicU32,
    /// An OTP frame command owns the presence wait.
    ///
    /// One presence backend serves every transport, so without a scope a FIDO
    /// `CTAPHID_CANCEL` would end an OTP challenge's touch wait and the OTP dummy
    /// write would end a FIDO ceremony. `cfbk_device::presence::Arbiter` splits them
    /// the same way, for the same reason.
    otp_wait: AtomicBool,
    /// The host asked to end that wait — the dummy write, or the next command.
    otp_cancel: AtomicBool,
}

impl Signals {
    pub fn set_up_pending(&self, v: bool) {
        #[cfg(test)]
        if v {
            self.up_requested.store(true, Ordering::Relaxed);
        }
        self.up_pending.store(v, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn up_was_requested(&self) -> bool {
        self.up_requested.load(Ordering::Relaxed)
    }

    /// Whose the next presence wait is. Set by the job dispatcher, which is the
    /// only place that knows which transport asked — the presence backend serves
    /// all of them through one object.
    pub fn set_wait_scope(&self, scope: u8) {
        self.wait_scope.store(scope, Ordering::Release);
    }

    /// Is a touch pending *for `scope`*? A transport asking about someone else's
    /// wait gets `false`, which is the whole point.
    pub fn up_pending_for(&self, scope: u8) -> bool {
        self.up_pending.load(Ordering::Acquire) && self.wait_scope.load(Ordering::Acquire) == scope
    }

    /// Claim the device for `cid`, clearing any cancel left over from before this
    /// command — a CANCEL that arrived while the device was idle is not an answer
    /// to a ceremony that had not started.
    pub fn begin(&self, cid: u32) {
        self.cancel_cid.store(0, Ordering::Release);
        self.active_cid.store(cid, Ordering::Release);
    }

    pub fn end(&self) {
        self.active_cid.store(0, Ordering::Release);
        self.up_pending.store(false, Ordering::Release);
    }

    pub fn request_cancel(&self, cid: u32) {
        self.cancel_cid.store(cid, Ordering::Release);
    }

    /// Drop a cancel no ceremony consumed — both the channel's and the OTP
    /// transport's, as the board's arbiter has one flag for the two. Every wait
    /// clears it on the way in and on the way out, exactly as
    /// `cfbk_device::presence::ButtonWait` does, so a CANCEL that raced the end of
    /// one ceremony cannot end the next.
    pub fn clear_cancel(&self) {
        self.cancel_cid.store(0, Ordering::Release);
        self.otp_cancel.store(false, Ordering::Release);
    }

    /// Cancel whatever command is in flight.
    ///
    /// `CtapHid`'s cancel hook is a `fn()` and carries no channel, but it is only
    /// called for a `CTAPHID_CANCEL` whose cid it has already matched against the
    /// in-flight one — so this is the same scoping the per-channel form gives, and
    /// with nothing in flight (`active_cid` 0) it cancels nothing.
    ///
    /// "In flight" is the *device's*, though, and `--usbip` and the socket share
    /// one: a USB/IP client's CANCEL ends whichever ceremony is running, even one
    /// the socket transport started. Two transports at once is the only way there.
    pub fn cancel_active(&self) {
        self.cancel_cid
            .store(self.active_cid.load(Ordering::Acquire), Ordering::Release);
    }

    /// Claim the presence wait for an OTP frame command, dropping any cancel left
    /// over from before it.
    pub fn begin_otp(&self) {
        self.otp_cancel.store(false, Ordering::Release);
        self.otp_wait.store(true, Ordering::Release);
    }

    pub fn end_otp(&self) {
        self.otp_wait.store(false, Ordering::Release);
    }

    /// End the OTP wait, if one is what is running.
    pub fn cancel_otp(&self) {
        if self.otp_wait.load(Ordering::Acquire) {
            self.otp_cancel.store(true, Ordering::Release);
        }
    }

    /// Whether the in-flight command has been cancelled by its own transport: a
    /// FIDO `CTAPHID_CANCEL` on the channel that owns the ceremony, or the OTP
    /// host moving on from a challenge waiting for its press.
    ///
    /// The OTP arm is scoped as well, because `otp_wait` is raised by the
    /// transport *before* the job is queued — so it is up while an OTP frame waits
    /// behind somebody else's ceremony, and without the scope a dummy write would
    /// end that one. `cfbk_device::presence::Arbiter::cancel_otp_wait` gates the
    /// same rule on the writing side.
    pub fn cancelled(&self) -> bool {
        let active = self.active_cid.load(Ordering::Acquire);
        if active != 0 && self.cancel_cid.load(Ordering::Acquire) == active {
            return true;
        }
        self.wait_scope.load(Ordering::Acquire) == SCOPE_OTP
            && self.otp_wait.load(Ordering::Acquire)
            && self.otp_cancel.load(Ordering::Acquire)
    }
}

#[cfg(test)]
#[path = "signals_tests.rs"]
mod tests;
