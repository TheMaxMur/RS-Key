// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use crate::tests::{Env, PIN, Pad, center, nowhere, pin_entry, pin_key};

#[test]
fn unattended_local_windows_return_at_their_real_inactivity_deadlines() {
    let _env = Env::new();
    std::thread::scope(|scope| {
        macro_rules! window {
            ($limit:expr, $run:expr) => {
                scope.spawn(|| {
                    crate::tests::with_isolated_ui(|ui, cells| {
                        cfbk_piv::files::scan_files(
                            &crate::tests::dev(),
                            &mut cells.fs.borrow_mut(),
                            &mut *cells.rng.borrow_mut(),
                        )
                        .unwrap();
                        let generation = cells.fs.borrow().write_gen();
                        let started = Instant::now();
                        let mut local = Local::new(ui, cells);
                        $run(&mut local);
                        let elapsed = started.elapsed();
                        assert!(elapsed >= Duration::from_millis($limit));
                        assert!(elapsed < Duration::from_millis($limit) + Duration::from_secs(10));
                        assert!(!local.asleep);
                        assert!(!local.hooks.host_request_pending());
                        assert_eq!(local.cells.fs.borrow().write_gen(), generation);
                        assert!(!local.panel.oob);
                    });
                });
            };
        }
        window!(NOTICE_DWELL_MS, |local: &mut Local<
            '_,
            '_,
            _,
            _,
            _,
            _,
            _,
        >| local.hold_notice());
        window!(MENU_INACTIVITY_MS, |local: &mut Local<
            '_,
            '_,
            _,
            _,
            _,
            _,
            _,
        >| assert_eq!(
            local.run_rename(&Label::default(), &[0; 32]),
            None
        ));
        window!(MENU_INACTIVITY_MS, |local: &mut Local<
            '_,
            '_,
            _,
            _,
            _,
            _,
            _,
        >| assert!(
            !local.hold_to_confirm("Hold to delete", cfbk_ui::theme::DANGER_FILL)
        ));
        window!(MENU_INACTIVITY_MS, |local: &mut Local<
            '_,
            '_,
            _,
            _,
            _,
            _,
            _,
        >| local
            .show_success(SuccessKind::Deleted, None));
        window!(MENU_INACTIVITY_MS, |local: &mut Local<
            '_,
            '_,
            _,
            _,
            _,
            _,
            _,
        >| local.run_piv_pins());
        window!(MENU_INACTIVITY_MS, |local: &mut Local<
            '_,
            '_,
            _,
            _,
            _,
            _,
            _,
        >| assert_eq!(
            local.run_settings(),
            None
        ));
    });
}

#[test]
fn rename_settlement_repaints_the_committed_character_before_cancellation() {
    let env = Env::new();
    let mut samples = vec![None; 4];
    samples.push(Some(center(cfbk_ui::t9_key_rect(0, 1))));
    samples.extend(vec![None; (T9_COMMIT_MS / TOUCH_POLL_MS + 4) as usize]);
    samples.push(Some(center(cfbk_ui::TITLE_BACK_RECT)));
    let mut ui = env.ui(Pad::script(&samples));
    let generation = env.fs.borrow().write_gen();
    assert_eq!(
        env.local(&mut ui).run_rename(&Label::default(), &[0; 32]),
        None
    );
    let mut expected = env.ui(Pad::idle());
    cfbk_ui::render_rename(&mut expected.panel, "2", None, None).unwrap();
    let panel = cfbk_ui::Rect::new(0, 0, cfbk_ui::PANEL_W, cfbk_ui::PANEL_H);
    assert_eq!(
        ui.panel.area_pixels(panel),
        expected.panel.area_pixels(panel)
    );
    assert_eq!(env.fs.borrow().write_gen(), generation);
    assert!(!ui.panel.oob);
}

struct IdleThenOk {
    samples: std::collections::VecDeque<Option<cfbk_ui::Point>>,
    pause: bool,
    ok: bool,
}

impl TouchPad for IdleThenOk {
    fn read(&mut self) -> Option<cfbk_ui::Point> {
        if let Some(sample) = self.samples.pop_front() {
            return sample;
        }
        if !self.pause {
            self.pause = true;
            block_for(Duration::from_millis(REVEAL_MASK_MS + 50));
            None
        } else if !self.ok {
            self.ok = true;
            Some(pin_key(PinKey::Ok))
        } else {
            None
        }
    }
}

#[test]
fn a_revealed_pin_stays_visible_before_the_idle_deadline() {
    let env = Env::new();
    let mut taps = pin_entry(PIN);
    taps.pop();
    taps.extend([
        center(cfbk_ui::PIN_EYE_RECT),
        center(cfbk_ui::PIN_CANCEL_RECT),
    ]);
    let mut ui = env.ui(Pad::taps(&taps));
    ui.hooks.presence_ms = (REVEAL_MASK_MS + 3000) as u32;
    let started = Instant::now();
    assert!(matches!(
        ui.collect_pin(
            "FIDO PIN",
            None,
            PIN.len(),
            PIN.len() as u8,
            &mut [0; 64],
            false
        ),
        cfbk_sdk::PinEntry::Declined
    ));
    assert!(started.elapsed() < Duration::from_millis(REVEAL_MASK_MS));
    let entry = cfbk_ui::Rect::new(0, 40, cfbk_ui::PANEL_W, 40);
    let visible = ui.panel.area_pixels(entry);
    cfbk_ui::render_pin_dots(&mut ui.panel, PIN.len(), PIN.len() as u8, Some(PIN)).unwrap();
    assert!(
        ui.panel.area_pixels(entry) == visible,
        "the PIN was hidden before its reveal deadline"
    );
    cfbk_ui::render_pin_dots(&mut ui.panel, PIN.len(), PIN.len() as u8, None).unwrap();
    assert!(
        ui.panel.area_pixels(entry) != visible,
        "the expected reveal frame must differ from masking"
    );
}

#[test]
fn a_pending_rename_character_highlights_its_active_key_group() {
    let env = Env::new();
    let mut ui = env.ui(Pad::taps(&[
        center(cfbk_ui::t9_key_rect(0, 1)),
        center(cfbk_ui::TITLE_BACK_RECT),
    ]));
    let generation = env.fs.borrow().write_gen();
    let started = Instant::now();
    assert_eq!(
        env.local(&mut ui).run_rename(&Label::default(), &[0; 32]),
        None
    );
    assert!(started.elapsed() < Duration::from_millis(T9_COMMIT_MS));
    let mut expected = env.ui(Pad::idle());
    cfbk_ui::render_rename(&mut expected.panel, "", Some(b'2'), Some(1)).unwrap();
    let panel = cfbk_ui::Rect::new(0, 0, cfbk_ui::PANEL_W, cfbk_ui::PANEL_H);
    assert!(
        ui.panel.area_pixels(panel) == expected.panel.area_pixels(panel),
        "the pending character's key group was not highlighted"
    );
    assert_eq!(env.fs.borrow().write_gen(), generation);
    assert!(!ui.panel.oob);
}

#[test]
fn a_revealed_pin_is_masked_after_idle_without_changing_the_entry() {
    let env = Env::new();
    let mut taps = pin_entry(PIN);
    taps.pop();
    taps.push(center(cfbk_ui::PIN_EYE_RECT));
    let Ui {
        panel, hooks, info, ..
    } = env.ui(Pad::idle());
    let mut samples = std::collections::VecDeque::from([None, None]);
    for tap in taps {
        samples.extend([Some(tap), None, None]);
    }
    let mut ui = Ui::new(
        panel,
        IdleThenOk {
            samples,
            pause: false,
            ok: false,
        },
        hooks,
        info,
        env.cells(),
    );
    ui.hooks.presence_ms = (REVEAL_MASK_MS + 3000) as u32;
    let mut out = [0; 64];
    assert!(
        matches!(ui.collect_pin("FIDO PIN", None, PIN.len(), PIN.len() as u8, &mut out, false), cfbk_sdk::PinEntry::Entered(n) if n == PIN.len())
    );
    assert_eq!(&out[..PIN.len()], PIN);
    let entry = cfbk_ui::Rect::new(0, 40, cfbk_ui::PANEL_W, 40);
    let masked = ui.panel.area_pixels(entry);
    cfbk_ui::render_pin_dots(&mut ui.panel, PIN.len(), PIN.len() as u8, Some(PIN)).unwrap();
    assert_ne!(ui.panel.area_pixels(entry), masked);
    cfbk_ui::render_pin_dots(&mut ui.panel, PIN.len(), PIN.len() as u8, None).unwrap();
    assert_eq!(ui.panel.area_pixels(entry), masked);
}

#[test]
fn a_long_pin_title_scrolls_and_power_cancels_without_an_attempt() {
    let env = Env::new();
    let title = "OpenPGP authentication PIN";
    assert!(cfbk_ui::pin_title_overflows(title));
    let mut ui = env.ui(Pad::idle());
    let writes = ui.panel.writes;
    let mut out = [0; 64];
    assert!(matches!(
        ui.collect_pin(title, None, 6, 6, &mut out, false),
        cfbk_sdk::PinEntry::Timeout
    ));
    assert!(ui.panel.writes > writes);
    assert!(!ui.panel.oob);
    let mut ui = env.ui(Pad::idle());
    ui.hooks.press_wake(1);
    assert!(matches!(
        ui.collect_pin(title, None, 6, 6, &mut out, false),
        cfbk_sdk::PinEntry::Cancelled
    ));
    assert!(ui.asleep);
    assert_eq!(out, [0; 64]);
}

#[test]
fn an_overflowing_pin_title_advances_by_elapsed_pixel_steps() {
    let env = Env::new();
    let title = "PIV signing PIN check";
    const PERIOD: u32 = 223;
    assert_eq!(
        cfbk_ui::font::width(title, cfbk_ui::font::Role::Heading),
        Some(195)
    );
    assert!(cfbk_ui::pin_title_overflows(title));
    let mut ui = env.ui(Pad::idle());
    ui.hooks.presence_ms = 1500;
    let started = Instant::now();
    assert!(matches!(
        ui.collect_pin(title, None, 6, 6, &mut [0; 64], false),
        cfbk_sdk::PinEntry::Timeout
    ));
    assert!(
        started.elapsed()
            < Duration::from_millis(MARQUEE_PAUSE_MS + 2 * MARQUEE_MS_PER_PX * MARQUEE_MS_PER_PX)
    );
    let band = cfbk_ui::PIN_TITLE_BAND;
    let actual = ui.panel.area_pixels(band);
    let mut reference = env.ui(Pad::idle());
    reference.render_marquee_frame(title, 0);
    let origin = reference.panel.area_pixels(band);
    reference.render_marquee_frame(title, PERIOD);
    assert!(
        reference.panel.area_pixels(band) == origin,
        "the fixture period changed"
    );
    let mut expected = Vec::new();
    for offset in MARQUEE_MS_PER_PX as u32 + 1..(2 * MARQUEE_MS_PER_PX) as u32 {
        reference.render_marquee_frame(title, offset);
        expected.push(reference.panel.area_pixels(band));
    }
    assert!(
        expected.contains(&actual),
        "the marquee used the wrong elapsed-time unit"
    );
    for offset in (0..PERIOD)
        .step_by(MARQUEE_MS_PER_PX as usize)
        .chain(0..MARQUEE_MS_PER_PX as u32)
    {
        reference.render_marquee_frame(title, offset);
        let wrong = reference.panel.area_pixels(band);
        assert!(
            !expected.contains(&wrong),
            "the fixture does not separate multiplied or remainder offsets"
        );
    }
    assert!(!ui.panel.oob);
}

#[test]
fn a_failed_wipe_delivers_its_notice_before_handing_back_to_the_host() {
    let env = Env::new();
    let mut ui = env.ui(Pad::idle());
    ui.hooks.host_pending = true;
    let generation = env.cells().fs.borrow().write_gen();
    ui.show_wipe_failed();
    let mut reference = env.ui(Pad::idle());
    cfbk_ui::render_wipe_failed(&mut reference.frame()).unwrap();
    assert_eq!(ui.panel.pixels(), reference.panel.pixels());
    assert_eq!(env.cells().fs.borrow().write_gen(), generation);
    assert!(!ui.asleep);
    assert!(!ui.panel.oob);
}

#[test]
fn an_overflowing_pin_title_is_blitted_as_one_complete_band() {
    let env = Env::new();
    let mut ui = env.ui(Pad::taps(&[center(cfbk_ui::PIN_CANCEL_RECT)]));
    ui.hooks.set_presence_timeout_ms(5000);
    let title = "OpenPGP authentication PIN";
    assert!(cfbk_ui::pin_title_overflows(title));
    let mut out = [0; 64];
    assert!(matches!(
        ui.collect_pin(title, None, 6, 6, &mut out, false),
        cfbk_sdk::PinEntry::Declined
    ));
    let band = cfbk_ui::PIN_TITLE_BAND;
    let area = Rectangle::new(
        embedded_graphics::geometry::Point::new(i32::from(band.x), i32::from(band.y)),
        Size::new(band.w as u32, band.h as u32),
    );
    let blits: Vec<_> = ui
        .panel
        .contiguous_blits
        .iter()
        .filter(|(rect, _)| *rect == area)
        .collect();
    assert!(!blits.is_empty());
    assert!(
        blits
            .iter()
            .all(|(_, pixels)| *pixels == band.w as usize * band.h as usize)
    );
    assert_eq!(out, [0; 64]);
}

#[test]
fn rename_backspace_save_and_cancellation_obey_the_store_result() {
    let env = Env::new();
    let hash = [0xA5; 32];
    let mut ui = env.ui(Pad::taps(&[
        center(cfbk_ui::t9_key_rect(3, 0)),
        nowhere(),
        center(cfbk_ui::t9_key_rect(3, 2)),
    ]));
    assert_eq!(
        env.local(&mut ui).run_rename(&Label::clamp(b"Work"), &hash),
        None
    );
    for exit in 0..3 {
        let mut ui = env.ui(Pad::taps(&[center(cfbk_ui::TITLE_BACK_RECT)]));
        ui.hooks.host_pending = exit == 1;
        if exit == 2 {
            ui.hooks.press_wake(1);
        }
        assert_eq!(
            env.local(&mut ui).run_rename(&Label::default(), &hash),
            None
        );
        assert_eq!(ui.asleep, exit == 2);
    }
}

#[test]
fn firmware_entry_requires_the_device_pin_and_can_be_cancelled_before_reboot() {
    let env = Env::new();
    env.set_device_pin(PIN);
    let mut ui = env.ui(Pad::taps(&[center(cfbk_ui::PIN_CANCEL_RECT)]));
    assert!(!env.local(&mut ui).run_firmware());
    assert_eq!(ui.hooks.reboot, None);
    let mut taps = pin_entry(PIN);
    taps.push(center(cfbk_ui::TITLE_BACK_RECT));
    let mut samples = vec![None, None];
    for tap in taps {
        samples.extend([Some(tap), None, None, None, None]);
    }
    let mut ui = env.ui(Pad::script(&samples));
    ui.hooks.presence_ms = 3000;
    let started = Instant::now();
    assert!(!env.local(&mut ui).run_firmware());
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(ui.hooks.reboot, None);
}

#[test]
fn unread_fused_key_cannot_store_a_new_device_pin_or_enumerate_accounts() {
    let mut env = Env::new();
    env.keys.mkek_source = Some(FusedKey::latched(|_| false));
    let mut taps = pin_entry(PIN);
    taps.extend(pin_entry(PIN));
    let mut ui = env.ui(Pad::taps(&taps));
    env.local(&mut ui).run_set_pin(PinScope::Device);
    assert!(!cfbk_fido::passkeys::device_pin_is_set(
        &mut env.fs.borrow_mut()
    ));
    let mut accts = [AccountRow::default(); cfbk_ui::PK_ROWS_MAX];
    let mut fids = [0; cfbk_ui::PK_ROWS_MAX];
    assert_eq!(
        env.local(&mut ui)
            .load_accts(&[0; 32], &mut accts, &mut fids, 0),
        (0, 0)
    );
    assert!(!cfbk_fido::passkeys::device_pin_is_set(
        &mut env.fs.borrow_mut()
    ));
}

#[test]
fn queued_host_work_abandons_rename_and_a_released_hold_without_writes() {
    let env = Env::new();
    let mut ui = env.ui(Pad::idle());
    ui.hooks.host_pending = true;
    let generation = env.fs.borrow().write_gen();
    assert_eq!(
        env.local(&mut ui).run_rename(&Label::default(), &[0; 32]),
        None
    );
    let started = Instant::now();
    assert!(
        !env.local(&mut ui)
            .hold_to_confirm("Hold to delete", cfbk_ui::theme::DANGER_FILL)
    );
    assert!(started.elapsed() >= Duration::from_millis(UI_YIELD_FLOOR_MS));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(env.fs.borrow().write_gen(), generation);
    assert!(!ui.asleep);
}

#[test]
fn notices_and_both_success_windows_honor_the_sleep_button() {
    let env = Env::new();
    for success in [None, Some(None), Some(Some(1000))] {
        let mut ui = env.ui(Pad::idle());
        ui.hooks.press_wake(1);
        let generation = env.fs.borrow().write_gen();
        let mut local = env.local(&mut ui);
        match success {
            None => local.hold_notice(),
            Some(hold) => local.show_success(SuccessKind::Deleted, hold),
        }
        assert!(local.asleep);
        assert_eq!(local.hooks.backlight, 0);
        assert_eq!(local.cells.fs.borrow().write_gen(), generation);
    }
}

#[test]
fn a_success_window_ignores_missed_done_taps_and_yields_to_host_work() {
    let env = Env::new();
    let generation = env.fs.borrow().write_gen();
    let mut ui = env.ui(Pad::taps(&[nowhere(), center(cfbk_ui::DEL_HOLD_RECT)]));
    env.local(&mut ui).show_success(SuccessKind::Deleted, None);
    assert!(!ui.asleep);
    let mut ui = env.ui(Pad::idle());
    ui.hooks.host_pending = true;
    env.local(&mut ui).show_success(SuccessKind::Deleted, None);
    assert_eq!(env.fs.borrow().write_gen(), generation);
    assert!(!ui.panel.oob);
}

#[test]
fn a_completed_delete_hold_on_an_absent_account_does_not_claim_success() {
    let env = Env::new();
    let mut samples = vec![None; 4];
    samples.extend(core::iter::repeat_n(
        Some(center(cfbk_ui::DEL_HOLD_RECT)),
        (HOLD_MS / TOUCH_POLL_MS + 4) as usize,
    ));
    let mut ui = env.ui(Pad::script(&samples));
    let generation = env.fs.borrow().write_gen();
    env.local(&mut ui).run_delete(
        &Label::clamp(b"example.com"),
        &Label::clamp(b"alice"),
        cfbk_fido::consts::EF_CRED,
    );
    assert_eq!(env.fs.borrow().write_gen(), generation);
    assert!(!ui.asleep);
    let mut expected = env.ui(Pad::idle());
    cfbk_ui::render_success(&mut expected.panel, SuccessKind::Deleted, true).unwrap();
    assert_ne!(
        ui.panel
            .area_pixels(cfbk_ui::Rect::new(0, 0, cfbk_ui::PANEL_W, cfbk_ui::PANEL_H)),
        expected
            .panel
            .area_pixels(cfbk_ui::Rect::new(0, 0, cfbk_ui::PANEL_W, cfbk_ui::PANEL_H))
    );
}

#[test]
fn a_trivial_fido_pin_is_refused_before_confirmation_when_policy_requires_complexity() {
    let env = Env::new();
    env.fs
        .borrow_mut()
        .put(cfbk_fido::consts::EF_MINPINLEN, &[6, 2])
        .unwrap();
    let mut taps = pin_entry(b"111111");
    taps.push(center(cfbk_ui::PIN_CANCEL_RECT));
    let mut ui = env.ui(Pad::taps(&taps));
    let generation = env.fs.borrow().write_gen();
    env.local(&mut ui).run_set_pin(PinScope::Fido);
    assert!(!cfbk_fido::passkeys::pin_is_set(&mut env.fs.borrow_mut()));
    assert_eq!(env.fs.borrow().write_gen(), generation);
    assert!(!ui.asleep);
}

#[test]
fn unequal_confirmation_and_a_refused_fido_pin_store_grant_no_pin_change() {
    {
        let env = Env::new();
        let mut taps = pin_entry(PIN);
        taps.extend(pin_entry(crate::tests::WRONG_PIN));
        taps.push(center(cfbk_ui::PIN_CANCEL_RECT));
        let mut ui = env.ui(Pad::taps(&taps));
        let generation = env.fs.borrow().write_gen();
        env.local(&mut ui).run_set_pin(PinScope::Fido);
        assert!(!cfbk_fido::passkeys::pin_is_set(&mut env.fs.borrow_mut()));
        assert_eq!(env.fs.borrow().write_gen(), generation);
        assert_eq!(ui.hooks.pin_changed, 0);
    }
    let (backend, medium) = cfbk_fs::storage::faults::Cut::new();
    let env = Env::over(backend);
    let mut taps = pin_entry(PIN);
    taps.extend(pin_entry(PIN));
    let mut ui = env.ui(Pad::taps(&taps));
    let generation = env.fs.borrow().write_gen();
    medium.arm(0);
    Local::new(&mut ui, env.cells()).run_set_pin(PinScope::Fido);
    assert!(!cfbk_fido::passkeys::pin_is_set(&mut env.fs.borrow_mut()));
    assert_eq!(env.fs.borrow().write_gen(), generation);
    assert_eq!(ui.hooks.pin_changed, 0);
}

#[test]
fn a_cancelled_device_pin_gate_cannot_start_factory_reset() {
    let env = Env::new();
    env.set_device_pin(PIN);
    let mut ui = env.ui(Pad::taps(&[center(cfbk_ui::PIN_CANCEL_RECT)]));
    let generation = env.fs.borrow().write_gen();
    assert!(!env.local(&mut ui).run_factory_reset());
    assert_eq!(env.fs.borrow().write_gen(), generation);
    assert_eq!(ui.hooks.reboot, None);
}

#[test]
fn an_empty_local_pin_pad_stays_open_past_the_host_yield_floor_without_a_request() {
    let env = Env::new();
    let mut samples = vec![None; (UI_YIELD_FLOOR_MS / TOUCH_POLL_MS + 20) as usize];
    samples.push(Some(center(cfbk_ui::PIN_CANCEL_RECT)));
    samples.push(None);
    let mut ui = env.ui(Pad::script(&samples));
    ui.hooks.presence_ms = UI_YIELD_FLOOR_MS as u32 + 2000;
    let started = Instant::now();
    let mut out = [0; 8];
    assert!(matches!(
        ui.collect_pin("PIN", None, 6, 6, &mut out, true),
        cfbk_sdk::PinEntry::Declined
    ));
    assert!(started.elapsed() >= Duration::from_millis(UI_YIELD_FLOOR_MS));
    assert!(!ui.hooks.host_request_pending());
    assert_eq!(out, [0; 8]);
}

#[test]
fn sliding_off_a_destructive_hold_cancels_its_partial_progress() {
    let env = Env::new();
    let mut ui = env.ui(Pad::script(&[
        Some(center(cfbk_ui::DEL_HOLD_RECT)),
        Some(nowhere()),
        Some(center(cfbk_ui::TITLE_BACK_RECT)),
    ]));
    let generation = env.fs.borrow().write_gen();
    assert!(
        !env.local(&mut ui)
            .hold_to_confirm("Hold to delete", cfbk_ui::theme::DANGER_FILL)
    );
    assert_eq!(env.fs.borrow().write_gen(), generation);
    assert!(!ui.panel.oob);
}

#[test]
fn unequal_pin_lengths_never_store_either_confirmation() {
    for scope in [PinScope::Device, PinScope::Fido] {
        let env = Env::new();
        let mut taps = pin_entry(PIN);
        taps.extend(pin_entry(b"4816297"));
        taps.push(center(cfbk_ui::PIN_CANCEL_RECT));
        let mut ui = env.ui(Pad::taps(&taps));
        let generation = env.fs.borrow().write_gen();
        env.local(&mut ui).run_set_pin(scope);
        assert_eq!(env.fs.borrow().write_gen(), generation);
        assert_eq!(ui.hooks.pin_changed, 0);
    }
}

#[test]
fn cancelling_the_reentered_pin_does_not_set_either_pin_scope() {
    for scope in [PinScope::Device, PinScope::Fido] {
        let env = Env::new();
        let mut taps = pin_entry(PIN);
        taps.push(center(cfbk_ui::PIN_CANCEL_RECT));
        let mut ui = env.ui(Pad::taps(&taps));
        let generation = env.fs.borrow().write_gen();
        env.local(&mut ui).run_set_pin(scope);
        assert_eq!(env.fs.borrow().write_gen(), generation);
        assert!(!cfbk_fido::passkeys::device_pin_is_set(
            &mut env.fs.borrow_mut()
        ));
        assert!(!env.fs.borrow_mut().has_data(cfbk_fido::consts::EF_PIN));
    }
}
