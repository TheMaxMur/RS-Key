// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use crate::tests::{Env, NEW_PIN, PIN, Pad, center, dev, nowhere, pin_entry};
use cfbk_piv::{PinRef, files};

fn provision(env: &Env) {
    files::scan_files(&dev(), &mut env.fs.borrow_mut(), &mut *env.rng.borrow_mut()).unwrap();
}

fn default(which: PinRef) -> &'static [u8] {
    match which {
        PinRef::Pin => b"123456",
        PinRef::Puk => b"12345678",
    }
}

fn verify(env: &Env, which: PinRef, pin: &[u8]) -> cfbk_sdk::Sw {
    cfbk_piv::verify_reference(
        &dev(),
        &mut env.fs.borrow_mut(),
        which,
        cfbk_piv::pad_pin(pin).unwrap().expose(),
    )
}

#[test]
fn the_piv_menu_materializes_defaults_and_runs_each_subflow() {
    for selection in 0..4 {
        let env = Env::new();
        let mut ui = env.ui(Pad::taps(&[
            center(cfbk_ui::row_rect(cfbk_ui::PIV_KEYGEN_PICK_TOP, selection)),
            center(if selection == 3 {
                cfbk_ui::TITLE_BACK_RECT
            } else {
                cfbk_ui::PIN_CANCEL_RECT
            }),
            nowhere(),
            center(cfbk_ui::TITLE_BACK_RECT),
        ]));
        env.local(&mut ui).run_piv_pins();
        assert_eq!(verify(&env, PinRef::Pin, b"123456"), cfbk_sdk::Sw::OK);
        assert_eq!(verify(&env, PinRef::Puk, b"12345678"), cfbk_sdk::Sw::OK);
        assert!(!ui.panel.oob);
    }
}

#[test]
fn each_piv_pin_menu_action_changes_only_its_selected_reference() {
    for selection in 0..3 {
        let env = Env::new();
        provision(&env);
        if selection == 2 {
            for _ in 0..3 {
                assert_ne!(verify(&env, PinRef::Pin, NEW_PIN), cfbk_sdk::Sw::OK);
            }
        }
        let current = if selection == 0 {
            PinRef::Pin
        } else {
            PinRef::Puk
        };
        let mut taps = vec![center(cfbk_ui::row_rect(
            cfbk_ui::PIV_KEYGEN_PICK_TOP,
            selection,
        ))];
        taps.extend(pin_entry(default(current)));
        taps.extend(pin_entry(NEW_PIN));
        taps.extend(pin_entry(NEW_PIN));
        taps.extend([
            nowhere(),
            center(cfbk_ui::TITLE_BACK_RECT),
            center(cfbk_ui::TITLE_BACK_RECT),
        ]);
        let mut ui = env.ui(Pad::taps(&taps));
        ui.hooks.presence_ms = 5000;
        env.local(&mut ui).run_piv_pins();
        assert_eq!(ui.hooks.piv_changed, 1);
        let changed = if selection == 1 {
            PinRef::Puk
        } else {
            PinRef::Pin
        };
        let other = if selection == 1 {
            PinRef::Pin
        } else {
            PinRef::Puk
        };
        assert_eq!(
            cfbk_piv::reference_retries_left(&mut env.fs.borrow_mut(), changed),
            Some(3)
        );
        assert_eq!(verify(&env, changed, NEW_PIN), cfbk_sdk::Sw::OK);
        assert_eq!(verify(&env, other, default(other)), cfbk_sdk::Sw::OK);
    }
}

#[test]
fn the_piv_menu_yields_on_host_requests_and_power() {
    for power in [false, true] {
        let env = Env::new();
        let mut ui = env.ui(Pad::taps(&[nowhere()]));
        ui.hooks.host_pending = !power;
        if power {
            ui.hooks.press_wake(1);
        }
        env.local(&mut ui).run_piv_pins();
        assert_eq!(ui.asleep, power);
    }
}

#[test]
fn changing_each_reference_verifies_the_old_secret_and_accepts_the_new_one_over_the_host_seam() {
    for which in [PinRef::Pin, PinRef::Puk] {
        let env = Env::new();
        provision(&env);
        let mut taps = pin_entry(default(which));
        taps.extend(pin_entry(NEW_PIN));
        taps.extend(pin_entry(NEW_PIN));
        let mut ui = env.ui(Pad::taps(&taps));
        ui.hooks.presence_ms = 3000;
        env.local(&mut ui).run_change_piv_ref(which);
        assert_eq!(ui.hooks.piv_changed, 1);
        assert_approval_was_delivered(&env, &ui);
        assert_eq!(verify(&env, which, NEW_PIN), cfbk_sdk::Sw::OK);
        assert_ne!(verify(&env, which, default(which)), cfbk_sdk::Sw::OK);
        let other = match which {
            PinRef::Pin => PinRef::Puk,
            PinRef::Puk => PinRef::Pin,
        };
        assert_eq!(verify(&env, other, default(other)), cfbk_sdk::Sw::OK);
    }
}

#[test]
fn cancel_at_either_new_pin_step_keeps_the_reference() {
    for confirm in [false, true] {
        let env = Env::new();
        provision(&env);
        let mut taps = pin_entry(default(PinRef::Pin));
        if confirm {
            taps.extend(pin_entry(NEW_PIN));
        }
        taps.push(center(cfbk_ui::PIN_CANCEL_RECT));
        let mut ui = env.ui(Pad::taps(&taps));
        ui.hooks.presence_ms = 3000;
        env.local(&mut ui).run_change_piv_ref(PinRef::Pin);
        assert_eq!(
            verify(&env, PinRef::Pin, default(PinRef::Pin)),
            cfbk_sdk::Sw::OK
        );
    }
}

#[test]
fn mismatch_reprompts_until_the_new_piv_pin_is_confirmed() {
    let env = Env::new();
    let mut taps = pin_entry(PIN);
    taps.extend(pin_entry(NEW_PIN));
    taps.extend(pin_entry(NEW_PIN));
    taps.extend(pin_entry(NEW_PIN));
    let mut ui = env.ui(Pad::taps(&taps));
    ui.hooks.presence_ms = 3000;
    assert_eq!(
        ui.collect_new_piv_pin("PIV PIN").unwrap().expose(),
        cfbk_piv::pad_pin(NEW_PIN).unwrap().expose()
    );
}

#[test]
fn wrong_piv_pin_spends_one_retry_before_cancel() {
    let env = Env::new();
    provision(&env);
    let mut taps = pin_entry(NEW_PIN);
    taps.push(center(cfbk_ui::PIN_CANCEL_RECT));
    let mut ui = env.ui(Pad::taps(&taps));
    ui.hooks.presence_ms = 3000;
    let mut scratch = [0; 8];
    assert!(
        env.local(&mut ui)
            .gate_piv_ref(PinRef::Pin, &mut scratch)
            .is_none()
    );
    assert_eq!(
        cfbk_piv::reference_retries_left(&mut env.fs.borrow_mut(), PinRef::Pin),
        Some(2)
    );
    assert_eq!(
        cfbk_piv::reference_retries_left(&mut env.fs.borrow_mut(), PinRef::Puk),
        Some(3)
    );
}

#[test]
fn a_blocked_reference_does_not_open_even_with_the_correct_value() {
    let env = Env::new();
    provision(&env);
    for _ in 0..3 {
        assert_ne!(verify(&env, PinRef::Pin, NEW_PIN), cfbk_sdk::Sw::OK);
    }
    let mut ui = env.ui(Pad::taps(&pin_entry(default(PinRef::Pin))));
    ui.hooks.host_pending = true;
    let mut scratch = [0; 8];
    assert!(
        env.local(&mut ui)
            .gate_piv_ref(PinRef::Pin, &mut scratch)
            .is_none()
    );
    assert_eq!(
        cfbk_piv::reference_retries_left(&mut env.fs.borrow_mut(), PinRef::Pin),
        Some(0)
    );
}

#[test]
fn the_puk_unblocks_the_pin_and_restores_the_retry_budget() {
    let env = Env::new();
    provision(&env);
    for _ in 0..3 {
        assert_ne!(verify(&env, PinRef::Pin, NEW_PIN), cfbk_sdk::Sw::OK);
    }
    let mut taps = pin_entry(default(PinRef::Puk));
    taps.extend(pin_entry(NEW_PIN));
    taps.extend(pin_entry(NEW_PIN));
    let mut ui = env.ui(Pad::taps(&taps));
    ui.hooks.presence_ms = 3000;
    env.local(&mut ui).run_unblock_piv_pin();
    let mut reference = env.ui(Pad::idle());
    cfbk_ui::render_success(
        &mut env.local(&mut reference).frame(),
        SuccessKind::Approved,
        false,
    )
    .unwrap();
    assert!(
        ui.panel
            .frame_hashes
            .contains(&reference.panel.raster_hash()),
        "a completed unblock must show its success"
    );
    assert_eq!(
        cfbk_piv::reference_retries_left(&mut env.fs.borrow_mut(), PinRef::Pin),
        Some(3)
    );
    assert_eq!(verify(&env, PinRef::Pin, NEW_PIN), cfbk_sdk::Sw::OK);
    assert_eq!(
        verify(&env, PinRef::Puk, default(PinRef::Puk)),
        cfbk_sdk::Sw::OK
    );
}

#[test]
fn cancelling_unblock_at_the_gate_or_new_pin_step_changes_nothing() {
    for gate in [false, true] {
        let env = Env::new();
        provision(&env);
        let mut taps = if gate {
            vec![]
        } else {
            pin_entry(default(PinRef::Puk))
        };
        taps.push(center(cfbk_ui::PIN_CANCEL_RECT));
        let mut ui = env.ui(Pad::taps(&taps));
        ui.hooks.presence_ms = 3000;
        env.local(&mut ui).run_unblock_piv_pin();
        assert_eq!(
            verify(&env, PinRef::Pin, default(PinRef::Pin)),
            cfbk_sdk::Sw::OK
        );
        assert_eq!(
            verify(&env, PinRef::Puk, default(PinRef::Puk)),
            cfbk_sdk::Sw::OK
        );
    }
}

#[test]
fn an_unread_fused_key_spends_no_piv_retry() {
    let mut env = Env::new();
    provision(&env);
    env.keys.mkek_source = Some(FusedKey::latched(|_| false));
    let mut ui = env.ui(Pad::taps(&pin_entry(default(PinRef::Pin))));
    let mut scratch = [0; 8];
    assert!(
        env.local(&mut ui)
            .gate_piv_ref(PinRef::Pin, &mut scratch)
            .is_none()
    );
    assert_eq!(
        cfbk_piv::reference_retries_left(&mut env.fs.borrow_mut(), PinRef::Pin),
        Some(3)
    );
}

#[test]
fn protecting_the_management_key_requires_device_pin_and_hold() {
    let env = Env::new();
    env.set_device_pin(PIN);
    let mut ui = env.ui(Pad::taps(&[center(cfbk_ui::PIN_CANCEL_RECT)]));
    env.local(&mut ui).run_protect_mgm_key();
    assert!(!env.fs.borrow_mut().has_data(files::EF_PIVMAN_DATA));
    let mut taps = pin_entry(PIN);
    taps.push(center(cfbk_ui::TITLE_BACK_RECT));
    let mut ui = env.ui(Pad::taps(&taps));
    env.local(&mut ui).run_protect_mgm_key();
    assert!(!env.fs.borrow_mut().has_data(files::EF_PIVMAN_DATA));
    let mut ui = env.ui(Pad::taps_then_hold(
        &pin_entry(PIN),
        center(cfbk_ui::DEL_HOLD_RECT),
    ));
    env.local(&mut ui).run_protect_mgm_key();
    assert_eq!(ui.hooks.piv_changed, 1);
    assert_approval_was_delivered(&env, &ui);
    let mut admin = [0; 64];
    let n = env
        .fs
        .borrow_mut()
        .read(files::EF_PIVMAN_DATA, &mut admin)
        .unwrap();
    assert_eq!(&admin[..n], &[0x80, 3, 0x81, 1, 2]);
    assert_eq!(
        verify(&env, PinRef::Pin, default(PinRef::Pin)),
        cfbk_sdk::Sw::OK
    );
}

#[test]
fn an_unread_fused_key_or_refused_write_cannot_protect_the_management_key() {
    {
        let mut env = Env::new();
        env.keys.mkek_source = Some(FusedKey::latched(|_| false));
        let mut samples = vec![None; 4];
        samples.extend(core::iter::repeat_n(
            Some(center(cfbk_ui::DEL_HOLD_RECT)),
            3 * (HOLD_MS / TOUCH_POLL_MS) as usize,
        ));
        let mut ui = env.ui(Pad::script(&samples));
        let generation = env.fs.borrow().write_gen();
        env.local(&mut ui).run_protect_mgm_key();
        assert_eq!(env.fs.borrow().write_gen(), generation);
        assert_eq!(ui.hooks.piv_changed, 0);
        assert_eq!(ui.hooks.pin_changed, 0);
    }
    let (backend, medium) = cfbk_fs::storage::faults::Cut::new();
    let env = Env::over(backend);
    files::scan_files(&dev(), &mut env.fs.borrow_mut(), &mut *env.rng.borrow_mut()).unwrap();
    let mut samples = vec![None; 4];
    samples.extend(core::iter::repeat_n(
        Some(center(cfbk_ui::DEL_HOLD_RECT)),
        3 * (HOLD_MS / TOUCH_POLL_MS) as usize,
    ));
    let mut ui = env.ui(Pad::script(&samples));
    let generation = env.fs.borrow().write_gen();
    let fids = [
        files::key_fid(files::SLOT_CARDMGM).get(),
        files::EF_PIVMAN_DATA,
        cfbk_fs::EF_META,
    ];
    let before = fids.map(|fid| medium.value(fid));
    medium.arm(0);
    Local::new(&mut ui, env.cells()).run_protect_mgm_key();
    assert_ne!(env.fs.borrow().write_gen(), generation);
    assert_eq!(fids.map(|fid| medium.value(fid)), before);
    assert_eq!(ui.hooks.pin_changed, 0);
}

#[test]
fn unequal_piv_confirmation_lengths_do_not_change_either_reference() {
    let env = Env::new();
    provision(&env);
    let mut taps = pin_entry(PIN);
    taps.extend(pin_entry(b"4816297"));
    taps.push(center(cfbk_ui::PIN_CANCEL_RECT));
    let mut ui = env.ui(Pad::taps(&taps));
    let generation = env.fs.borrow().write_gen();
    assert!(env.local(&mut ui).collect_new_piv_pin("PIV PIN").is_none());
    assert_eq!(env.fs.borrow().write_gen(), generation);
}

#[test]
fn the_piv_menu_can_cancel_without_a_device_key_and_sleep_inside_a_pin_subflow() {
    use crate::tests::{PanelSignal, SignalAfterTouches};
    {
        let mut env = Env::new();
        env.keys.mkek_source = Some(FusedKey::latched(|_| false));
        let mut ui = env.ui(Pad::taps(&[center(cfbk_ui::TITLE_BACK_RECT)]));
        let generation = env.fs.borrow().write_gen();
        env.local(&mut ui).run_piv_pins();
        assert_eq!(env.fs.borrow().write_gen(), generation);
    }
    let env = Env::new();
    provision(&env);
    let generation = env.fs.borrow().write_gen();
    let Ui {
        panel, hooks, info, ..
    } = env.ui(Pad::idle());
    let mut samples = std::collections::VecDeque::from([None; 4]);
    samples.extend([
        Some(center(cfbk_ui::row_rect(cfbk_ui::PIV_KEYGEN_PICK_TOP, 0))),
        None,
        None,
        None,
        None,
    ]);
    let touch = SignalAfterTouches {
        samples,
        signal: std::rc::Rc::clone(&hooks.signal),
        event: PanelSignal::Wake,
        sent: false,
    };
    let mut ui = Ui::new(panel, touch, hooks, info, env.cells());
    Local::new(&mut ui, env.cells()).run_piv_pins();
    assert!(ui.asleep);
    assert_eq!(env.fs.borrow().write_gen(), generation);
}

std::thread_local! {
    static LATE_FUSED_READS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

fn one_fused_read(output: &mut [u8; 32]) -> bool {
    LATE_FUSED_READS.with(|reads| {
        let count = reads.get();
        reads.set(count + 1);
        if count == 0 {
            output.fill(0x66);
            true
        } else {
            false
        }
    })
}

#[test]
fn a_late_fused_read_failure_abandons_piv_change_and_unblock() {
    for unblock in [false, true] {
        let mut env = Env::new();
        let key = [0x66; 32];
        let mut fused_device = dev();
        fused_device.otp_key = Some(&key);
        fused_device.latched = true;
        files::scan_files(
            &fused_device,
            &mut env.fs.borrow_mut(),
            &mut *env.rng.borrow_mut(),
        )
        .unwrap();
        env.keys.mkek_source = Some(FusedKey::latched(one_fused_read));
        LATE_FUSED_READS.with(|reads| reads.set(0));
        let mut taps = pin_entry(if unblock {
            default(PinRef::Puk)
        } else {
            default(PinRef::Pin)
        });
        taps.extend(pin_entry(NEW_PIN));
        taps.extend(pin_entry(NEW_PIN));
        let mut ui = env.ui(Pad::taps(&taps));
        ui.hooks.presence_ms = 3000;
        let mut before = [0; 256];
        let length = env
            .fs
            .borrow_mut()
            .read(files::EF_PIN, &mut before)
            .unwrap();
        if unblock {
            env.local(&mut ui).run_unblock_piv_pin();
        } else {
            env.local(&mut ui).run_change_piv_ref(PinRef::Pin);
        }
        assert_eq!(LATE_FUSED_READS.with(core::cell::Cell::get), 2);
        let mut after = [0; 256];
        assert_eq!(
            env.fs.borrow_mut().read(files::EF_PIN, &mut after),
            Some(length)
        );
        assert_eq!(&after[..length], &before[..length]);
        assert_eq!(
            cfbk_piv::verify_reference(
                &fused_device,
                &mut env.fs.borrow_mut(),
                PinRef::Pin,
                cfbk_piv::pad_pin(default(PinRef::Pin)).unwrap().expose()
            ),
            cfbk_sdk::Sw::OK
        );
    }
}

fn assert_approval_was_delivered(env: &Env, ui: &crate::tests::TestUi<'_>) {
    let mut reference = env.ui(Pad::idle());
    cfbk_ui::render_success(&mut reference.frame(), SuccessKind::Approved, false).unwrap();
    cfbk_ui::render_success_circle(&mut reference.panel, SuccessKind::Approved, 100).unwrap();
    assert!(
        ui.panel.pixels() == reference.panel.pixels(),
        "a successful PIV action must deliver the approval frame"
    );
}

#[test]
fn a_wrong_piv_reference_can_be_retried_with_the_correct_value() {
    for which in [PinRef::Pin, PinRef::Puk] {
        let env = Env::new();
        provision(&env);
        let mut taps = pin_entry(NEW_PIN);
        taps.extend(pin_entry(default(which)));
        let mut ui = env.ui(Pad::taps(&taps));
        ui.hooks.presence_ms = 3000;
        let mut scratch = [0; 8];
        let value = env
            .local(&mut ui)
            .gate_piv_ref(which, &mut scratch)
            .expect("one wrong attempt must not block the retry");
        assert_eq!(
            value.expose(),
            cfbk_piv::pad_pin(default(which)).unwrap().expose()
        );
        assert_eq!(
            cfbk_piv::reference_retries_left(&mut env.fs.borrow_mut(), which),
            Some(3)
        );
    }
}
