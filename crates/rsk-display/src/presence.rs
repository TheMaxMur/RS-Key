// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! The touch presence backend: trusted Approve/Deny prompts for host ceremonies.

use super::gates::PinScope;
use super::*;

/// The on-screen presence backend — what the firmware's `presence::Presence`
/// alias names on the `display` build. Holds the shared [`Ui`]; renders a
/// trusted Approve/Deny prompt and block-waits a tap.
pub struct TouchPresence<'a, P, T, H>
where
    P: rsk_ui::scene::FrameTarget,
    T: TouchPad,
    H: Hooks,
{
    ui: &'a RefCell<Ui<'a, P, T, H>>,
}

/// Outcome of a confirm wait. Unlike the BOOTSEL button, the screen has a real
/// decline gesture (the Deny button) → [`Outcome::Declined`].
enum Outcome {
    Confirmed,
    Declined,
    Timeout,
    Cancelled,
}

impl<'a, P, T, H> Ui<'a, P, T, H>
where
    P: rsk_ui::scene::FrameTarget,
    T: TouchPad,
    H: Hooks,
{
    /// Arm the presence indicator while retaining this request's cancellation.
    /// The dispatch boundary already cleared older requests; exit restores the LED.
    fn ceremony_begin(&mut self) -> u8 {
        let saved = self.hooks.led_status();
        self.hooks.set_led_status(rsk_led::STATUS_TOUCH);
        self.hooks.set_up_pending(true);
        saved
    }

    /// Common exit: clear the presence flags, briefly hold the ambient status
    /// screen back (so a hand-off to a following modal — pad, approve hold —
    /// doesn't flash idle), note activity so a long ceremony doesn't immediately
    /// sleep, and restore the LED.
    fn ceremony_end(&mut self, saved_led: u8) {
        self.hooks.set_up_pending(false);
        self.hooks.set_cancel_requested(false);
        AMBIENT_QUIET_UNTIL_MS.store(
            (Instant::now().as_millis() as u32).wrapping_add(AMBIENT_QUIET_MS),
            Ordering::Relaxed,
        );
        note_activity();
        self.hooks.set_led_status(saved_led);
    }
}

impl<'a, P, T, H> TouchPresence<'a, P, T, H>
where
    P: rsk_ui::scene::FrameTarget,
    T: TouchPad,
    H: Hooks,
{
    pub fn new(ui: &'a RefCell<Ui<'a, P, T, H>>) -> Self {
        Self { ui }
    }

    /// The standard-key BOOTSEL typed-ticket gesture has no analogue on the touch
    /// board (the screen is the interface), so the click-counter never fires.
    pub fn poll_pressed(&mut self) -> bool {
        false
    }

    /// Render `confirm` and block-wait for an Allow/Deny tap, a `CTAPHID_CANCEL`,
    /// or the presence timeout, then hand the panel back to the status loop. Sets
    /// the up-pending flag so the CTAPHID keepalive reports `UPNEEDED`, and polls
    /// the cancel flag each iteration — the same cross-executor contract the
    /// BOOTSEL wait honours through `rsk_device::presence::Arbiter`.
    /// Refines `RSKeyTrustedDisplay!ConfirmNamesTheOperation` — SEC-DISP-001.
    /// Refines `RSKeyTrustedDisplay!StaleTouchApprovesNothing` — SEC-DISP-002.
    fn confirm_wait(&mut self, confirm: Confirm<'_>) -> Outcome {
        let saved = self.ui.borrow_mut().ceremony_begin();

        let prompt = ConfirmPrompt::new(confirm.title, confirm.primary, confirm.secondary);
        let start = Instant::now();
        let timeout = Duration::from_millis(self.ui.borrow().hooks.presence_timeout_ms() as u64);
        let outcome = {
            // Held across the whole wait. The wait is synchronous, so the status
            // loop can't run (let alone borrow) until we return the panel.
            let mut u = self.ui.borrow_mut();
            // A host ceremony can arrive while the panel slept — restore it so the
            // trusted prompt is actually visible, and count it as activity.
            u.wake();
            note_activity();
            let _ = rsk_ui::render(&mut u.frame(), &Screen::Confirm(prompt));
            u.shown = None; // force the status loop to repaint once we release it
            // Debounce: the CST328 reports a level, not an edge, so a finger still
            // down from a previous ceremony would start filling this hold on the
            // first poll — one press approving two ceremonies. Every other modal
            // waits for release for the same reason; so does the button build.
            u.touch.wait_release_ceremony(start, timeout);
            // Deny is a single tap; Approve is a deliberate hold that fills the button
            // as it builds (an accidental brush can't approve). The base button was
            // painted by the `render(Screen::Confirm)` above; the fill then grows in
            // place (no per-poll card clear → no flicker). Lifting the finger — or
            // sliding off the button — repaints the base, clearing the fill.
            let mut hold_start: Option<Instant> = None;
            let mut last_num: u16 = 0;
            loop {
                if u.hooks.cancel_requested() {
                    break Outcome::Cancelled;
                }
                // The power button sleeps (and auto-locks) from a host confirm prompt too;
                // aborting the ceremony (→ Cancelled) is the safe outcome, like a decline —
                // no signature is ever produced without the deliberate on-screen hold.
                if u.sleep_button_pressed() {
                    break Outcome::Cancelled;
                }
                match u.touch.read().and_then(rsk_ui::hit_confirm) {
                    Some(Button::Deny) => break Outcome::Declined,
                    Some(Button::Allow) => {
                        let held = hold_start.get_or_insert_with(Instant::now).elapsed();
                        let num = held.as_millis().min(HOLD_MS) as u16;
                        assert!(
                            rsk_ui::render_hold_fill(
                                &mut u.panel,
                                ALLOW_RECT,
                                "Hold to approve",
                                last_num,
                                num,
                                HOLD_MS as u16,
                                rsk_ui::theme::APPROVE,
                            )
                            .is_ok(),
                            "direct display presentation failed"
                        );
                        last_num = num;
                        if held >= Duration::from_millis(HOLD_MS) {
                            break Outcome::Confirmed;
                        }
                    }
                    // Finger lifted or slid off the buttons: reset a building hold.
                    None => {
                        if hold_start.take().is_some() {
                            assert!(
                                rsk_ui::render_hold_button(
                                    &mut u.panel,
                                    ALLOW_RECT,
                                    "Hold to approve",
                                    rsk_ui::theme::APPROVE,
                                )
                                .is_ok(),
                                "direct display presentation failed"
                            );
                            last_num = 0;
                        }
                    }
                }
                if u.hooks.cancel_requested() {
                    break Outcome::Cancelled;
                }
                if start.elapsed() >= timeout {
                    break Outcome::Timeout;
                }
                block_for(Duration::from_millis(TOUCH_POLL_MS));
            }
        };

        self.ui.borrow_mut().ceremony_end(saved);
        outcome
    }

    /// The WebAuthn registration ceremony: the design's "Save new passkey?" card, with
    /// Cancel / Save (a tap, not a hold — registration is the lower-stakes action; the
    /// deliberate hold is reserved for the sign-in approve). Save confirms.
    fn run_add_passkey(&mut self, confirm: Confirm<'_>) -> Outcome {
        let rp = Label::clamp_domain(confirm.primary);
        let account = Label::clamp(confirm.secondary);
        let saved = self.ui.borrow_mut().ceremony_begin();
        let start = Instant::now();
        let timeout = Duration::from_millis(self.ui.borrow().hooks.presence_timeout_ms() as u64);
        let outcome = {
            let mut u = self.ui.borrow_mut();
            u.wake();
            note_activity();
            let _ = rsk_ui::render_add_passkey(&mut u.frame(), &rp, &account);
            u.shown = None;
            // Save is a single tap and this loop polls before any delay, so without
            // a release wait a finger already down approves the card in the same
            // frame it is painted — too fast to read. See confirm_wait above.
            u.touch.wait_release_ceremony(start, timeout);
            loop {
                if u.hooks.cancel_requested() {
                    break Outcome::Cancelled;
                }
                // Save is a single tap, so the deadline must be tested BEFORE the read:
                // an expired ceremony that still sees a finger on ALLOW_RECT would read
                // the leftover press as a fresh approval (`confirm_wait`'s hold can't).
                if start.elapsed() >= timeout {
                    break Outcome::Timeout;
                }
                // The power button sleeps (and auto-locks) from the registration card too,
                // abandoning it (→ Cancelled) like a lifted finger that times out.
                if u.sleep_button_pressed() {
                    break Outcome::Cancelled;
                }
                match u.touch.read().and_then(rsk_ui::hit_confirm) {
                    Some(Button::Allow) => break Outcome::Confirmed,
                    Some(Button::Deny) => break Outcome::Declined,
                    None => {}
                }
                if u.hooks.cancel_requested() {
                    break Outcome::Cancelled;
                }
                block_for(Duration::from_millis(TOUCH_POLL_MS));
            }
        };
        self.ui.borrow_mut().ceremony_end(saved);
        outcome
    }

    /// Collect a PIN on the on-screen pad for the host built-in-UV path (clientPIN 0x06).
    /// The pad loop lives on [`Ui`] (which owns the panel + touch); borrow the shared
    /// `Ui` and run it there, so the host path and a display-initiated gate
    /// ([`Local::run_delete`]) share one implementation.
    fn collect_pin_impl(&mut self, min_len: usize, out: &mut [u8]) -> rsk_sdk::PinEntry {
        // No up-front "N tries remaining" caption here, unlike the local unlock gate: the
        // worker holds `fs` *and* `rng` (and `presence`, and `fido_state`) borrowed across
        // this CTAP call (clientPIN 0x06 → get_uv_token), so reading either from anything
        // this reaches is a panic on the trusted display — #107 was the scrambled pad
        // drawing its order from `rng`. The placeholder dots (sized from `min_len`) still
        // show; the host already exposes the retry count via getPINRetries / getUVRetries.
        let expected = min_len.min(u8::MAX as usize) as u8;
        // The host built-in-UV PIN is the FIDO clientPIN — name it, so the user knows it
        // isn't the device-unlock or PIV PIN (the reported confusion behind a reset).
        self.ui.borrow_mut().collect_pin(
            PinScope::Fido.pin_title(),
            None,
            min_len,
            expected,
            out,
            false,
        )
    }

    /// Collect a PIN on the on-screen pad for a host CCID secure-PIN-entry request
    /// (OpenPGP / PIV VERIFY over a pinpad reader). Like `Self::collect_pin_impl`
    /// but with a per-PIN `title` so the trusted screen names which PIN is asked for.
    /// The host is waiting on this exact PIN (its `PC_to_RDR_Secure` is in flight,
    /// the CCID transport streaming time-extensions), so it blocks to the presence
    /// timeout (`yield_to_host = false`), exactly like the FIDO built-in-UV path. The
    /// worker holds `fs`, `rng`, `presence` and `fido_state` borrowed across this call,
    /// so this — like `collect_pin_impl` — must never read any of them. The `Ui` it holds
    /// keeps none of them but a [`crate::PinBit`] try-borrow of the store, which cannot
    /// wait: the `rng` half of that is #107.
    pub fn collect_pin_titled(
        &mut self,
        title: &'static str,
        min_len: usize,
        out: &mut [u8],
    ) -> rsk_sdk::PinEntry {
        let expected = min_len.min(u8::MAX as usize) as u8;
        self.ui
            .borrow_mut()
            .collect_pin(title, None, min_len, expected, out, false)
    }
}

impl<'a, P, T, H> rsk_sdk::UserPresence for TouchPresence<'a, P, T, H>
where
    P: rsk_ui::scene::FrameTarget,
    T: TouchPad,
    H: Hooks,
{
    /// A smartcard touch policy: the trusted Approve/Deny prompt and nothing
    /// else. No closing "Approved" card — OpenPGP/PIV call this once per
    /// signature, so the pop would be both wrong-worded and a latency
    /// regression. These applets are reached over CCID, which carries no
    /// `CTAPHID_CANCEL`, so a cancel is a non-confirmation like a timeout.
    fn request(&mut self, confirm: rsk_sdk::Confirm<'_>) -> rsk_sdk::Presence {
        match self.confirm_wait(confirm) {
            Outcome::Confirmed => rsk_sdk::Presence::Confirmed,
            Outcome::Declined => rsk_sdk::Presence::Declined,
            Outcome::Timeout | Outcome::Cancelled => rsk_sdk::Presence::Timeout,
        }
    }

    fn request_ceremony(&mut self, confirm: rsk_sdk::Confirm<'_>) -> rsk_sdk::Presence {
        // The design's incoming ceremony, picked by the request kind:
        //  - Register (makeCredential) → "Save new passkey?" card (Cancel/Save tap)
        //  - Generic (sign-in / selection / probe) → the trusted Approve/Hold prompt
        let outcome = match confirm.kind {
            rsk_sdk::ConfirmKind::Register => self.run_add_passkey(confirm),
            rsk_sdk::ConfirmKind::Generic => self.confirm_wait(confirm),
        };
        match outcome {
            Outcome::Confirmed => {
                // A granted host ceremony gets the design's brief "Approved" pop.
                // Scoped to the ceremony ask — one per make/getAssertion, or per
                // pinpad gate — NOT the shared `confirm_wait`: OpenPGP/PIV touch
                // policies come in through `request` once per signature, and paying
                // this ~0.4 s there would be a latency regression. The ceremony
                // borrow is already released, so this re-borrow is safe.
                self.ui
                    .borrow_mut()
                    .show_success(SuccessKind::Approved, Some(150));
                rsk_sdk::Presence::Confirmed
            }
            Outcome::Declined => rsk_sdk::Presence::Declined,
            Outcome::Timeout => rsk_sdk::Presence::Timeout,
            Outcome::Cancelled => rsk_sdk::Presence::Cancelled,
        }
    }

    // Every ceremony paints the `Confirm` it is asking about, so a tap approves that
    // operation and no other — the CTAP 2.1 §6.6 exemption from the reset window.
    fn shows_confirm(&self) -> bool {
        true
    }

    // The trusted display has an on-screen PIN pad, so built-in UV is available and
    // getInfo advertises `options.uv` — the PIN is typed here, never on the host.
    fn uv_available(&self) -> bool {
        true
    }

    fn collect_pin(&mut self, min_len: usize, out: &mut [u8]) -> rsk_sdk::PinEntry {
        self.collect_pin_impl(min_len, out)
    }

    fn collect_app_pin(
        &mut self,
        purpose: rsk_sdk::presence::PinPurpose,
        min_len: usize,
        out: &mut [u8],
    ) -> rsk_sdk::PinEntry {
        self.collect_pin_titled(purpose.title(), min_len, out)
    }

    fn collect_device_pin(&mut self, min_len: usize, out: &mut [u8]) -> rsk_sdk::PinEntry {
        // Name the *device* PIN, not the clientPIN: this pad stands in for the vendor
        // gate on a device whose only PIN is the one onboarding set, and a mislabelled
        // pad is the reported cause of the PIN confusion behind a factory reset. Blocks
        // to the presence timeout like every other host-awaited pad (`yield_to_host`
        // false) — the host's vendor command is in flight waiting on this exact PIN.
        let expected = min_len.min(u8::MAX as usize) as u8;
        self.ui.borrow_mut().collect_pin(
            PinScope::Device.pin_title(),
            None,
            min_len,
            expected,
            out,
            false,
        )
    }
}

#[cfg(test)]
#[path = "presence_tests.rs"]
mod tests;
