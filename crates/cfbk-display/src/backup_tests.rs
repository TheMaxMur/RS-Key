// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use crate::tests::{Env, PIN, Pad, WRONG_PIN, center, dev, nowhere, pin_entry};
use crate::tests::{PanelSignal, SignalAfterTouches};
use std::collections::VecDeque;
use std::rc::Rc;
use std::vec;

#[path = "backup_page_tests.rs"]
mod pages;

const SEED: [u8; 32] = [0x5A; 32];

fn provision<S: cfbk_fs::Storage>(env: &Env<S>) {
    cfbk_fido::seed::encrypt_keydev_f1(&dev(), &mut env.fs.borrow_mut(), &SEED).unwrap();
    env.fs
        .borrow_mut()
        .put(cfbk_fido::consts::EF_AUDIT_ENABLED, &[1])
        .unwrap();
}

#[cfg(not(feature = "fips-profile"))]
#[test]
fn an_unread_locked_seed_probe_withholds_reveal_even_when_plain_seed_survived() {
    use cfbk_fido::consts::EF_KEY_DEV_ENC;
    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let env = Env::over(backend);
    provision(&env);
    env.set_device_pin(PIN);
    let locked = cfbk_fido::seed::seal_seed_locked(&mut *env.rng.borrow_mut(), &[0x11; 32], &SEED);
    env.fs
        .borrow_mut()
        .put_key(EF_KEY_DEV_ENC, cfbk_fs::Sealed::wrap(&locked))
        .unwrap();
    let mut ui = env.ui(Pad::idle());
    assert!(env.local(&mut ui).load_backup().can_reveal);
    let generation = env.fs.borrow().write_gen();
    medium.stick(Some(EF_KEY_DEV_ENC.get()));
    let view = env.local(&mut ui).load_backup();
    assert!(view.has_seed && view.exportable && !view.sealed);
    assert!(!view.can_reveal);
    assert_eq!(env.fs.borrow().write_gen(), generation);
    medium.stick(None);
    assert!(env.local(&mut ui).load_backup().can_reveal);
}

fn held_then_taps(before: &[cfbk_ui::Point], after: &[cfbk_ui::Point]) -> Pad {
    let mut samples = vec![None; 4];
    for &point in before {
        samples.push(Some(point));
        samples.extend([None; 4]);
    }
    let polls = 3 * (HOLD_MS / TOUCH_POLL_MS) as usize;
    samples.extend(vec![Some(center(cfbk_ui::DEL_HOLD_RECT)); polls]);
    samples.extend([None; 4]);
    for &point in after {
        samples.push(Some(point));
        samples.extend([None; 4]);
    }
    Pad::script(&samples)
}

fn exports(env: &Env) -> usize {
    let mut count = 0;
    cfbk_fido::journal::for_each_event(&dev(), &mut env.fs.borrow_mut(), |event| {
        if event.event == cfbk_fido::journal::EV_BACKUP_EXPORT {
            count += 1;
        }
        true
    });
    count
}

#[cfg(not(feature = "fips-profile"))]
#[test]
fn a_power_press_or_host_request_closes_revealed_words_and_every_parent_modal() {
    for event in [PanelSignal::Wake, PanelSignal::HostRequest] {
        let env = Env::new();
        provision(&env);
        env.set_device_pin(PIN);
        let Ui {
            panel,
            mut hooks,
            info,
            ..
        } = env.ui(Pad::idle());
        hooks.presence_ms = 3000;
        let mut points = vec![center(cfbk_ui::BACKUP_REVEAL_RECT)];
        points.extend(pin_entry(PIN));
        points.push(center(cfbk_ui::FMT_PHRASE_RECT));
        let mut samples = VecDeque::from([None; 4]);
        for point in points {
            samples.extend([Some(point), None, None, None, None]);
        }
        samples.extend(vec![
            Some(center(cfbk_ui::DEL_HOLD_RECT));
            3 * (HOLD_MS / TOUCH_POLL_MS) as usize
        ]);
        samples.extend([None; 4]);
        let touch = SignalAfterTouches {
            samples,
            signal: Rc::clone(&hooks.signal),
            event,
            sent: false,
        };
        let mut ui = Ui::new(panel, touch, hooks, info, env.cells());
        let started = Instant::now();
        Local::new(&mut ui, env.cells()).run_backup();
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(exports(&env), 1);
        assert_eq!(ui.asleep, event == PanelSignal::Wake);
        assert!(!ui.panel.oob);
        if ui.asleep {
            assert!(
                ui.panel
                    .area_pixels(cfbk_ui::Rect::new(0, 0, cfbk_ui::PANEL_W, cfbk_ui::PANEL_H))
                    .iter()
                    .all(|&pixel| pixel == Rgb565::BLACK)
            );
        }
    }
}

#[test]
fn backup_actions_require_an_exportable_seed_and_device_pin() {
    let env = Env::new();
    let mut ui = env.ui(Pad::idle());
    let view = env.local(&mut ui).load_backup();
    assert!(!view.has_seed);
    assert!(!view.can_reveal);
    provision(&env);
    assert!(!env.local(&mut ui).load_backup().can_reveal);
    env.set_device_pin(PIN);
    let view = env.local(&mut ui).load_backup();
    assert!(view.has_seed);
    assert_eq!(view.can_reveal, !cfg!(feature = "fips-profile"));
    assert!(cfbk_fido::passkeys::mark_backup_sealed(
        &mut env.fs.borrow_mut()
    ));
    let view = env.local(&mut ui).load_backup();
    assert!(view.sealed);
    assert!(!view.can_reveal);
}

#[test]
fn backup_status_exits_on_back_host_request_and_power_without_exporting() {
    for exit in 0..3 {
        let env = Env::new();
        provision(&env);
        let mut ui = env.ui(Pad::taps(&[nowhere(), center(cfbk_ui::TITLE_BACK_RECT)]));
        ui.hooks.host_pending = exit == 1;
        if exit == 2 {
            ui.hooks.press_wake(1);
        }
        env.local(&mut ui).run_backup();
        assert_eq!(exports(&env), 0);
        assert_eq!(ui.asleep, exit == 2);
        assert!(!ui.panel.oob);
        assert!(!cfbk_fido::passkeys::backup_sealed(&mut env.fs.borrow_mut()));
    }
}

#[test]
#[cfg(not(feature = "fips-profile"))]
fn backup_actions_return_to_status_after_the_pin_is_declined() {
    for action in [cfbk_ui::BACKUP_REVEAL_RECT, cfbk_ui::BACKUP_SEAL_RECT] {
        let env = Env::new();
        provision(&env);
        env.set_device_pin(PIN);
        let mut ui = env.ui(Pad::taps(&[
            center(action),
            center(cfbk_ui::PIN_CANCEL_RECT),
            center(cfbk_ui::TITLE_BACK_RECT),
        ]));
        env.local(&mut ui).run_backup();
        assert_eq!(exports(&env), 0);
        assert!(!cfbk_fido::passkeys::backup_sealed(&mut env.fs.borrow_mut()));
        assert!(ui.panel.frames >= 4);
    }
}

#[test]
fn each_recovery_format_returns_to_the_chooser_after_cancellation() {
    for format in [cfbk_ui::FMT_PHRASE_RECT, cfbk_ui::FMT_SHARES_RECT] {
        let env = Env::new();
        provision(&env);
        let mut ui = env.ui(Pad::taps(&[
            center(format),
            center(cfbk_ui::TITLE_BACK_RECT),
            center(cfbk_ui::TITLE_BACK_RECT),
        ]));
        env.local(&mut ui).run_reveal_recovery();
        assert_eq!(exports(&env), 0);
        assert!(ui.panel.frames >= 4);
    }
}

#[test]
fn shares_require_a_completed_hold_and_a_readable_seed() {
    for unread in 0..3 {
        let mut env = Env::new();
        if unread != 0 {
            provision(&env);
        }
        if unread == 1 {
            env.keys.mkek_source = Some(FusedKey::latched(|_| false));
        }
        let pad = if unread == 2 {
            Pad::taps(&[
                center(cfbk_ui::PICK_CONTINUE_RECT),
                center(cfbk_ui::TITLE_BACK_RECT),
            ])
        } else {
            held_then_taps(&[center(cfbk_ui::PICK_CONTINUE_RECT)], &[])
        };
        let mut ui = env.ui(pad);
        let entropy = env.rng.borrow().served.len();
        env.local(&mut ui).reveal_shares();
        assert_eq!(exports(&env), 0);
        assert_eq!(env.rng.borrow().served.len(), entropy);
    }
}

#[test]
fn the_share_pages_close_on_host_requests_and_power() {
    for power in [false, true] {
        let env = Env::new();
        let mut ui = env.ui(Pad::idle());
        ui.hooks.host_pending = !power;
        if power {
            ui.hooks.press_wake(1);
        }
        env.local(&mut ui).show_shares(
            &[[0; cfbk_slip39::WORDS_PER_SHARE]; cfbk_slip39::MAX_SHARES],
            2,
        );
        assert_eq!(ui.asleep, power);
        assert!(!ui.panel.oob);
    }
}

#[test]
fn a_declined_or_wrong_pin_reveals_and_seals_nothing() {
    for seal in [false, true] {
        let env = Env::new();
        provision(&env);
        env.set_device_pin(PIN);
        let mut taps = pin_entry(WRONG_PIN);
        taps.push(center(cfbk_ui::PIN_CANCEL_RECT));
        let mut ui = env.ui(Pad::taps(&taps));
        let entropy = env.rng.borrow().served.len();
        if seal {
            env.local(&mut ui).run_seal_backup();
        } else {
            env.local(&mut ui).run_reveal_recovery();
        }
        assert_eq!(exports(&env), 0);
        assert!(!cfbk_fido::passkeys::backup_sealed(&mut env.fs.borrow_mut()));
        assert_eq!(
            cfbk_fido::passkeys::device_pin_retries_left(&mut env.fs.borrow_mut()),
            Some(cfbk_fido::consts::MAX_PIN_RETRIES - 1)
        );
        assert_eq!(env.rng.borrow().served.len(), entropy);
    }
}

#[test]
fn a_recovery_chooser_returns_without_exporting_when_no_format_is_selected() {
    for exit in 0..3 {
        let env = Env::new();
        provision(&env);
        let mut ui = env.ui(Pad::taps(&[nowhere(), center(cfbk_ui::TITLE_BACK_RECT)]));
        ui.hooks.host_pending = exit == 1;
        if exit == 2 {
            ui.hooks.press_wake(1);
        }
        env.local(&mut ui).run_reveal_recovery();
        assert_eq!(exports(&env), 0);
        assert_eq!(ui.asleep, exit == 2);
    }
}

#[test]
fn a_phrase_requires_a_completed_hold_and_a_readable_seed() {
    let env = Env::new();
    provision(&env);
    let mut ui = env.ui(Pad::taps(&[center(cfbk_ui::TITLE_BACK_RECT)]));
    env.local(&mut ui).reveal_phrase();
    assert_eq!(exports(&env), 0);

    let mut ui = env.ui(held_then_taps(
        &[],
        &[
            center(cfbk_ui::PAGER_NEXT_RECT),
            center(cfbk_ui::PAGER_PREV_RECT),
            nowhere(),
            center(cfbk_ui::TITLE_BACK_RECT),
        ],
    ));
    env.local(&mut ui).reveal_phrase();
    assert_eq!(exports(&env), 1);
    assert!(!ui.panel.oob);
    assert!(ui.panel.frames >= 4);
    assert_eq!(
        cfbk_fido::passkeys::load_keydev(&dev(), &mut env.fs.borrow_mut())
            .unwrap()
            .expose(),
        &SEED
    );
}

#[test]
fn a_completed_hold_with_no_seed_exports_nothing() {
    let env = Env::new();
    let mut ui = env.ui(held_then_taps(&[], &[]));
    let frames = ui.panel.frames;
    env.local(&mut ui).reveal_phrase();
    assert_eq!(exports(&env), 0);
    assert_eq!(ui.panel.frames, frames + 1);
}

#[test]
fn an_unread_fused_key_cannot_reveal_the_phrase() {
    let mut env = Env::new();
    provision(&env);
    env.keys.mkek_source = Some(cfbk_crypto::FusedKey::latched(|_| false));
    let mut ui = env.ui(held_then_taps(&[], &[]));
    let frames = ui.panel.frames;
    env.local(&mut ui).reveal_phrase();
    assert_eq!(exports(&env), 0);
    assert_eq!(ui.panel.frames, frames + 1);
}

#[test]
fn share_picker_cancellation_never_draws_entropy() {
    for exit in 0..3 {
        let env = Env::new();
        provision(&env);
        let mut ui = env.ui(Pad::taps(&[nowhere(), center(cfbk_ui::TITLE_BACK_RECT)]));
        let entropy = env.rng.borrow().served.len();
        ui.hooks.host_pending = exit == 1;
        if exit == 2 {
            ui.hooks.press_wake(1);
        }
        env.local(&mut ui).reveal_shares();
        assert_eq!(env.rng.borrow().served.len(), entropy);
        assert_eq!(exports(&env), 0);
    }
}

#[test]
fn shares_are_generated_after_confirmation_and_preserve_the_master_seed() {
    let env = Env::new();
    provision(&env);
    let mut ui = env.ui(held_then_taps(
        &[
            center(cfbk_ui::PICK_T_PLUS_RECT),
            center(cfbk_ui::PICK_N_PLUS_RECT),
            center(cfbk_ui::PICK_T_MINUS_RECT),
            center(cfbk_ui::PICK_N_MINUS_RECT),
            center(cfbk_ui::PICK_CONTINUE_RECT),
        ],
        &[
            center(cfbk_ui::PAGER_NEXT_RECT),
            center(cfbk_ui::PAGER_NEXT_RECT),
            center(cfbk_ui::PAGER_NEXT_RECT),
            center(cfbk_ui::PAGER_PREV_RECT),
            nowhere(),
            center(cfbk_ui::TITLE_BACK_RECT),
        ],
    ));
    let entropy = env.rng.borrow().served.len();
    env.local(&mut ui).reveal_shares();
    assert_eq!(exports(&env), 1);
    assert!(env.rng.borrow().served.len() > entropy);
    assert!(!ui.panel.oob);
    assert!(ui.panel.frames >= 10);
    assert_eq!(
        cfbk_fido::passkeys::load_keydev(&dev(), &mut env.fs.borrow_mut())
            .unwrap()
            .expose(),
        &SEED
    );
}

#[test]
fn sealing_requires_pin_and_confirmation_and_changes_the_backup_status() {
    let env = Env::new();
    provision(&env);
    env.set_device_pin(PIN);
    let mut ui = env.ui(held_then_taps(&pin_entry(PIN), &[]));
    ui.hooks.presence_ms = 3_000;
    env.local(&mut ui).run_seal_backup();
    assert!(cfbk_fido::passkeys::backup_sealed(&mut env.fs.borrow_mut()));
    assert!(!env.local(&mut ui).load_backup().can_reveal);
    let mut finalized = false;
    cfbk_fido::journal::for_each_event(&dev(), &mut env.fs.borrow_mut(), |event| {
        finalized |= event.event == cfbk_fido::journal::EV_BACKUP_FINALIZE;
        true
    });
    assert!(finalized);
    assert_eq!(exports(&env), 0);
}

#[test]
fn backing_out_after_the_correct_pin_keeps_backup_exportable_and_unfinalized() {
    let env = Env::new();
    provision(&env);
    env.set_device_pin(PIN);
    assert!(
        matches!(cfbk_fido::passkeys::spend_and_verify_device_pin(&dev(), &mut env.fs.borrow_mut(), WRONG_PIN), cfbk_fido::passkeys::LocalPin::Wrong { retries_left } if retries_left == cfbk_fido::consts::MAX_PIN_RETRIES - 1)
    );
    assert_eq!(
        cfbk_fido::passkeys::device_pin_retries_left(&mut env.fs.borrow_mut()),
        Some(cfbk_fido::consts::MAX_PIN_RETRIES - 1)
    );
    let mut samples = vec![None; 4];
    for point in pin_entry(PIN) {
        samples.push(Some(point));
        samples.extend([None; 4]);
    }
    samples.extend([None; 4]);
    samples.push(Some(center(cfbk_ui::TITLE_BACK_RECT)));
    samples.extend([None; 4]);
    let mut ui = env.ui(Pad::script(&samples));
    ui.hooks.presence_ms = 3_000;
    env.local(&mut ui).run_seal_backup();
    assert_eq!(
        cfbk_fido::passkeys::device_pin_retries_left(&mut env.fs.borrow_mut()),
        Some(cfbk_fido::consts::MAX_PIN_RETRIES)
    );
    assert!(!ui.panel.pin_pads_painted().is_empty());
    assert!(!cfbk_fido::passkeys::backup_sealed(&mut env.fs.borrow_mut()));
    assert_eq!(exports(&env), 0);
    let mut finalized = false;
    cfbk_fido::journal::for_each_event(&dev(), &mut env.fs.borrow_mut(), |event| {
        finalized |= event.event == cfbk_fido::journal::EV_BACKUP_FINALIZE;
        true
    });
    assert!(!finalized);
    assert_eq!(
        cfbk_fido::passkeys::load_keydev(&dev(), &mut env.fs.borrow_mut())
            .unwrap()
            .expose(),
        &SEED
    );
    assert_eq!(
        env.local(&mut ui).load_backup().can_reveal,
        !cfg!(feature = "fips-profile")
    );
}

#[test]
fn unattended_recovery_steps_return_at_the_real_inactivity_deadline() {
    let _env = Env::new();
    std::thread::scope(|scope| {
        macro_rules! window {
            ($prepare:expr, $run:expr) => {
                scope.spawn(|| {
                    crate::tests::with_isolated_ui(|ui, cells| {
                        cfbk_fido::seed::encrypt_keydev_f1(
                            &dev(),
                            &mut cells.fs.borrow_mut(),
                            &SEED,
                        )
                        .unwrap();
                        $prepare(ui);
                        let generation = cells.fs.borrow().write_gen();
                        let started = Instant::now();
                        let mut local = Local::new(ui, cells);
                        $run(&mut local);
                        assert!(started.elapsed() >= Duration::from_millis(MENU_INACTIVITY_MS));
                        assert!(
                            started.elapsed()
                                < Duration::from_millis(MENU_INACTIVITY_MS + 4 * HOLD_MS)
                                    + Duration::from_secs(10)
                        );
                        assert!(!local.asleep);
                        assert!(!local.hooks.host_request_pending());
                        assert_eq!(local.cells.fs.borrow().write_gen(), generation);
                        assert!(!local.panel.oob);
                        assert_eq!(
                            cfbk_fido::passkeys::load_keydev(
                                &dev(),
                                &mut local.cells.fs.borrow_mut()
                            )
                            .unwrap()
                            .expose(),
                            &SEED
                        );
                    });
                });
            };
        }
        window!(
            |_: &mut crate::tests::TestUi<'_>| {},
            |local: &mut Local<'_, '_, _, _, _, _, _>| local.run_backup()
        );
        window!(
            |_: &mut crate::tests::TestUi<'_>| {},
            |local: &mut Local<'_, '_, _, _, _, _, _>| local.run_reveal_recovery()
        );
        window!(
            |_: &mut crate::tests::TestUi<'_>| {},
            |local: &mut Local<'_, '_, _, _, _, _, _>| local.reveal_shares()
        );
        window!(
            |_: &mut crate::tests::TestUi<'_>| {},
            |local: &mut Local<'_, '_, _, _, _, _, _>| local.show_shares(
                &[[0; cfbk_slip39::WORDS_PER_SHARE]; cfbk_slip39::MAX_SHARES],
                2,
            )
        );
        window!(
            |ui: &mut crate::tests::TestUi<'_>| {
                ui.touch = held_then_taps(&[], &[]);
            },
            |local: &mut Local<'_, '_, _, _, _, _, _>| local.reveal_phrase()
        );
    });
}

#[cfg(not(feature = "fips-profile"))]
#[test]
fn a_tap_outside_backup_actions_with_a_revealable_seed_changes_nothing() {
    let env = Env::new();
    provision(&env);
    env.set_device_pin(PIN);
    let generation = env.fs.borrow().write_gen();
    let mut ui = env.ui(Pad::taps(&[nowhere(), center(cfbk_ui::TITLE_BACK_RECT)]));
    assert!(env.local(&mut ui).load_backup().can_reveal);
    env.local(&mut ui).run_backup();
    assert_eq!(env.fs.borrow().write_gen(), generation);
    assert_eq!(exports(&env), 0);
}

#[test]
fn direct_recovery_modal_yields_to_power_and_host_events_in_every_profile() {
    for event in [PanelSignal::Wake, PanelSignal::HostRequest] {
        let env = Env::new();
        provision(&env);
        env.set_device_pin(PIN);
        let Ui {
            panel,
            mut hooks,
            info,
            ..
        } = env.ui(Pad::idle());
        hooks.presence_ms = 3000;
        let mut points = pin_entry(PIN);
        points.push(center(cfbk_ui::FMT_PHRASE_RECT));
        let mut samples = VecDeque::from([None; 4]);
        for point in points {
            samples.extend([Some(point), None, None, None, None]);
        }
        samples.extend(vec![
            Some(center(cfbk_ui::DEL_HOLD_RECT));
            3 * (HOLD_MS / TOUCH_POLL_MS) as usize
        ]);
        samples.extend([None; 4]);
        let touch = SignalAfterTouches {
            samples,
            signal: Rc::clone(&hooks.signal),
            event,
            sent: false,
        };
        let mut ui = Ui::new(panel, touch, hooks, info, env.cells());
        let original = cfbk_fido::passkeys::load_keydev(&dev(), &mut env.fs.borrow_mut()).unwrap();
        let started = Instant::now();
        Local::new(&mut ui, env.cells()).run_reveal_recovery();
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(exports(&env), 1);
        assert_eq!(ui.asleep, event == PanelSignal::Wake);
        assert!(!ui.panel.oob);
        if ui.asleep {
            assert!(
                ui.panel
                    .area_pixels(cfbk_ui::Rect::new(0, 0, cfbk_ui::PANEL_W, cfbk_ui::PANEL_H))
                    .iter()
                    .all(|&pixel| pixel == Rgb565::BLACK)
            );
        }
        assert_eq!(
            cfbk_fido::passkeys::load_keydev(&dev(), &mut env.fs.borrow_mut())
                .unwrap()
                .expose(),
            original.expose()
        );
        use crate::TouchPad;
        assert_eq!(ui.touch.read(), None);
        assert_eq!(ui.touch.read(), None);
        assert!(ui.touch.sent);
    }
}
