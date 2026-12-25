// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use std::vec::Vec;

use super::*;
use crate::tests::{Env, PIN, Pad, WRONG_PIN, center, dev, nowhere, pin_entry};

// These scripts test retry consumption; loaded rendering must not expire an entry.
const RETRY_ENTRY_TIMEOUT_MS: u32 = 5_000;

#[test]
fn every_pad_names_which_credential_it_is_collecting() {
    // The reported confusion behind a factory reset: one bare "Enter PIN" served
    // the device lock, the FIDO clientPIN and the PIV PIN alike.
    let titles = [
        PinScope::Device.pin_title(),
        PinScope::Fido.pin_title(),
        piv_ref_title(cfbk_piv::PinRef::Pin),
        piv_ref_title(cfbk_piv::PinRef::Puk),
    ];
    for (i, a) in titles.iter().enumerate() {
        assert!(!a.is_empty());
        for b in &titles[i + 1..] {
            assert_ne!(a, b, "two PIN scopes share a screen header");
        }
    }
}

#[test]
fn a_gate_with_no_pin_set_opens_without_a_pad() {
    let env = Env::new();
    let mut ui = env.ui(Pad::idle());
    let frames = ui.panel.frames;
    assert!(env.local(&mut ui).local_pin_gate(PinScope::Device));
    assert_eq!(
        ui.panel.frames, frames,
        "there is nothing to verify against"
    );
}

#[test]
fn the_correct_pin_opens_the_gate() {
    let env = Env::new();
    env.set_device_pin(PIN);
    let mut ui = env.ui(Pad::taps(&pin_entry(PIN)));
    assert!(env.local(&mut ui).local_pin_gate(PinScope::Device));
    assert_eq!(
        cfbk_fido::passkeys::device_pin_retries_left(&mut env.fs.borrow_mut()),
        Some(cfbk_fido::consts::MAX_PIN_RETRIES),
        "a correct PIN restores the whole budget"
    );
}

#[test]
fn a_wrong_pin_re_prompts_and_the_right_one_still_opens_it() {
    let env = Env::new();
    env.set_device_pin(PIN);
    let mut taps = pin_entry(WRONG_PIN);
    taps.extend(pin_entry(PIN));
    let mut ui = env.ui(Pad::taps(&taps));
    assert!(env.local(&mut ui).local_pin_gate(PinScope::Device));
    assert_eq!(
        cfbk_fido::passkeys::device_pin_retries_left(&mut env.fs.borrow_mut()),
        Some(cfbk_fido::consts::MAX_PIN_RETRIES)
    );
}

#[test]
fn a_declined_pad_leaves_the_gate_shut() {
    let env = Env::new();
    env.set_device_pin(PIN);
    let mut ui = env.ui(Pad::taps(&[center(cfbk_ui::PIN_CANCEL_RECT)]));
    assert!(!env.local(&mut ui).local_pin_gate(PinScope::Device));
    assert_eq!(
        cfbk_fido::passkeys::device_pin_retries_left(&mut env.fs.borrow_mut()),
        Some(cfbk_fido::consts::MAX_PIN_RETRIES),
        "a decline is not an attempt"
    );
}

/// Past the latch a fused key that did not read shuts the gate before the PIN is
/// compared: the fuse refused it, so no retry is spent and nothing opens.
#[test]
fn past_the_latch_an_unread_key_shuts_the_gate_without_an_attempt() {
    fn unread(_: &mut [u8; 32]) -> bool {
        false
    }
    let mut env = Env::new();
    env.set_device_pin(PIN);
    env.keys.mkek_source = Some(cfbk_crypto::FusedKey::latched(unread));
    let mut ui = env.ui(Pad::taps(&pin_entry(PIN)));
    assert!(!env.local(&mut ui).local_pin_gate(PinScope::Device));
    assert_eq!(
        cfbk_fido::passkeys::device_pin_retries_left(&mut env.fs.borrow_mut()),
        Some(cfbk_fido::consts::MAX_PIN_RETRIES),
        "a refusal of the fuse is not an attempt"
    );
}

#[test]
fn a_spent_retry_budget_shuts_the_gate_for_good() {
    // The persistent counter is the real anti-bruteforce gate, and the panel is
    // held to exactly the same one the USB path is.
    let env = Env::new();
    env.set_device_pin(PIN);
    let budget = cfbk_fido::consts::MAX_PIN_RETRIES as usize;
    let mut taps = Vec::new();
    for _ in 0..budget {
        taps.extend(pin_entry(WRONG_PIN));
    }
    taps.push(nowhere());
    let mut ui = env.ui(Pad::taps(&taps));
    ui.hooks.presence_ms = RETRY_ENTRY_TIMEOUT_MS;
    // Dismiss the blocked notice after the entries; a queued host could yield early.
    assert!(!env.local(&mut ui).local_pin_gate(PinScope::Device));
    assert_eq!(
        cfbk_fido::passkeys::device_pin_retries_left(&mut env.fs.borrow_mut()),
        Some(0)
    );
    let mut reference = env.ui(Pad::idle());
    cfbk_ui::render_pin_blocked(&mut env.local(&mut reference).frame()).unwrap();
    assert!(
        ui.panel
            .frame_hashes
            .contains(&reference.panel.raster_hash()),
        "exhausting retries must explain the blocked PIN"
    );

    let mut taps = pin_entry(PIN);
    taps.push(nowhere());
    let mut ui = env.ui(Pad::taps(&taps));
    ui.hooks.presence_ms = RETRY_ENTRY_TIMEOUT_MS;
    assert!(
        !env.local(&mut ui).local_pin_gate(PinScope::Device),
        "the right PIN does not revive a spent counter"
    );
}

#[test]
fn the_two_pin_scopes_have_separate_counters() {
    // The device PIN gates local control; the clientPIN is WebAuthn's. Grinding one
    // must not spend the other's budget.
    let env = Env::new();
    env.set_device_pin(PIN);
    cfbk_fido::passkeys::store_local_pin(&dev(), &mut env.fs.borrow_mut(), PIN)
        .expect("the fixture PIN must satisfy the clientPIN floor");
    let mut ui = env.ui(Pad::taps(&pin_entry(WRONG_PIN)));
    assert!(!env.local(&mut ui).local_pin_gate(PinScope::Device));
    assert_eq!(
        cfbk_fido::passkeys::device_pin_retries_left(&mut env.fs.borrow_mut()),
        Some(cfbk_fido::consts::MAX_PIN_RETRIES - 1),
        "the control: without this the pad could have compared nothing"
    );
    assert_eq!(
        cfbk_fido::passkeys::pin_retries_left(&mut env.fs.borrow_mut()),
        Some(cfbk_fido::consts::MAX_PIN_RETRIES),
        "the FIDO clientPIN's budget is untouched"
    );
    assert_eq!(
        ui.hooks.pin_failed, 0,
        "a wrong device PIN is no CTAP event"
    );
}

/// A wrong clientPIN at the pad must end a host's outstanding `pinUvAuthToken`.
/// This gate is only ever the current-PIN prompt of the on-device FIDO-PIN change,
/// i.e. `changePIN`'s old-PIN check performed at the panel — and over USB that
/// check drops the token (`0x08B4`, measured on a YubiKey 5.7.4 four times per
/// door). Nothing signalled here, so the same wrong PIN killed the token from one
/// side of the device and not the other.
#[test]
fn a_wrong_clientpin_at_the_pad_ends_the_host_token() {
    let env = Env::new();
    cfbk_fido::passkeys::store_local_pin(&dev(), &mut env.fs.borrow_mut(), PIN)
        .expect("the fixture PIN must satisfy the clientPIN floor");
    let mut ui = env.ui(Pad::taps(&pin_entry(WRONG_PIN)));
    assert!(!env.local(&mut ui).local_pin_gate(PinScope::Fido));
    assert_eq!(
        cfbk_fido::passkeys::pin_retries_left(&mut env.fs.borrow_mut()),
        Some(cfbk_fido::consts::MAX_PIN_RETRIES - 1),
        "the control: the pad really did compare and spend an attempt"
    );
    assert_eq!(ui.hooks.pin_failed, 1);
}

/// The correct clientPIN, and a decline, are not failed comparisons.
#[test]
fn only_a_failed_comparison_ends_the_host_token() {
    let env = Env::new();
    cfbk_fido::passkeys::store_local_pin(&dev(), &mut env.fs.borrow_mut(), PIN)
        .expect("the fixture PIN must satisfy the clientPIN floor");
    let mut ui = env.ui(Pad::taps(&pin_entry(PIN)));
    assert!(env.local(&mut ui).local_pin_gate(PinScope::Fido));
    assert_eq!(ui.hooks.pin_failed, 0, "the right PIN ends nothing");

    let mut ui = env.ui(Pad::taps(&[center(cfbk_ui::PIN_CANCEL_RECT)]));
    assert!(!env.local(&mut ui).local_pin_gate(PinScope::Fido));
    assert_eq!(ui.hooks.pin_failed, 0, "a decline is not an attempt");
}

/// Every comparison the pad makes signals, down to the one that blocks the PIN —
/// that last attempt is compared, and over USB it drops the token too. The attempt
/// *after* the budget is spent is turned away before any comparison, and the wire
/// path leaves an outstanding token alone there, so it must not signal.
#[test]
fn a_pad_entry_that_compares_nothing_ends_nothing() {
    let env = Env::new();
    cfbk_fido::passkeys::store_local_pin(&dev(), &mut env.fs.borrow_mut(), PIN)
        .expect("the fixture PIN must satisfy the clientPIN floor");
    let budget = cfbk_fido::consts::MAX_PIN_RETRIES as usize;
    let mut taps = Vec::new();
    for _ in 0..budget {
        taps.extend(pin_entry(WRONG_PIN));
    }
    taps.push(nowhere());
    let mut ui = env.ui(Pad::taps(&taps));
    ui.hooks.presence_ms = RETRY_ENTRY_TIMEOUT_MS;
    assert!(!env.local(&mut ui).local_pin_gate(PinScope::Fido));
    assert_eq!(
        cfbk_fido::passkeys::pin_retries_left(&mut env.fs.borrow_mut()),
        Some(0)
    );
    assert_eq!(
        ui.hooks.pin_failed, budget,
        "every compared attempt signals, the blocking one included"
    );

    // A fresh visit to a spent counter compares nothing.
    let mut taps = pin_entry(PIN);
    taps.push(nowhere());
    let mut ui = env.ui(Pad::taps(&taps));
    ui.hooks.presence_ms = RETRY_ENTRY_TIMEOUT_MS;
    assert!(!env.local(&mut ui).local_pin_gate(PinScope::Fido));
    assert_eq!(ui.hooks.pin_failed, 0);
}

#[test]
fn unlocking_needs_the_device_pin() {
    let env = Env::new();
    env.set_device_pin(PIN);
    let mut ui = env.ui(Pad::taps(&pin_entry(PIN)));
    assert!(ui.locked, "a key with a PIN boots locked");
    env.local(&mut ui).run_unlock();
    assert!(!ui.locked);
}

#[test]
fn a_wrong_pin_leaves_the_panel_locked() {
    let env = Env::new();
    env.set_device_pin(PIN);
    let mut ui = env.ui(Pad::taps(&pin_entry(WRONG_PIN)));
    ui.hooks.presence_ms = 100;
    env.local(&mut ui).run_unlock();
    assert!(ui.locked);
}

#[test]
fn skipping_the_onboarding_offer_is_remembered() {
    // The offer is one-time: the choice rides `EF_DISPLAY` so a reboot does not
    // re-ask, and only a factory reset (which wipes the record) brings it back.
    let env = Env::new();
    let mut ui = env.ui(Pad::idle());
    assert!(ui.onboarding);
    env.local(&mut ui)
        .run_onboarding(center(cfbk_ui::ONBOARD_SKIP_RECT));
    assert!(!ui.onboarding);
    assert!(ui.pin_declined);

    let mut buf = [0u8; cfbk_ui::DISPLAY_CONF_LEN];
    let n = env
        .fs
        .borrow_mut()
        .read(EF_DISPLAY, &mut buf)
        .expect("the choice was persisted");
    let mut cfg = cfbk_ui::DisplayConfig::default();
    cfg.apply_block(&buf[..n]);
    assert!(cfg.pin_declined);
}

#[test]
fn a_missed_tap_leaves_the_onboarding_offer_standing() {
    // The offer must never be lost silently — a tap between the buttons re-shows it
    // on the next idle frame.
    let env = Env::new();
    let mut ui = env.ui(Pad::idle());
    env.local(&mut ui).run_onboarding(nowhere());
    assert!(ui.onboarding);
    assert!(!ui.pin_declined);
    assert!(
        !env.fs.borrow_mut().has_data(EF_DISPLAY),
        "and costs no write"
    );
}

#[test]
fn setting_a_pin_from_onboarding_finishes_the_offer() {
    let env = Env::new();
    // New + Confirm, on a device with no PIN yet — the gate in front is a no-op.
    let mut taps = pin_entry(PIN);
    taps.extend(pin_entry(PIN));
    let mut ui = env.ui(Pad::taps(&taps));
    env.local(&mut ui)
        .run_onboarding(center(cfbk_ui::ONBOARD_SET_RECT));
    assert!(
        matches!(
            cfbk_fido::passkeys::spend_and_verify_device_pin(&dev(), &mut env.fs.borrow_mut(), PIN),
            cfbk_fido::passkeys::LocalPin::Ok
        ),
        "the PIN stored is the one the user typed, digit for digit"
    );
    assert!(!ui.onboarding);
    assert!(!ui.pin_declined, "setting a PIN is not declining one");
    assert!(ui.home_pin_set, "and Home's card knows it now");
}

#[test]
fn an_abandoned_pin_set_leaves_the_offer_standing() {
    let env = Env::new();
    let mut ui = env.ui(Pad::taps(&[center(cfbk_ui::PIN_CANCEL_RECT)]));
    env.local(&mut ui)
        .run_onboarding(center(cfbk_ui::ONBOARD_SET_RECT));
    assert!(!cfbk_fido::passkeys::device_pin_is_set(
        &mut env.fs.borrow_mut()
    ));
    assert!(ui.onboarding, "the offer is re-shown, not consumed");
}
