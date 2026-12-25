// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use crate::tests::{Env, PIN, Pad, center, dev, nowhere};
use cfbk_fido::credential::{CredExt, CredInput, credential_create, credential_store};

const SEED: [u8; 32] = [0x5A; 32];

#[test]
fn account_labels_fall_back_to_display_name_then_the_placeholder() {
    let env = Env::new();
    let hash = cfbk_crypto::sha256(b"example.com");
    let cases = [
        ("login", "Display", "login", 0, false),
        ("", "Display", "Display", 1, false),
        ("", "", "(no name)", 2, true),
        ("protected", "Display", "protected", 3, true),
    ];
    {
        let mut fs = env.fs.borrow_mut();
        cfbk_fido::seed::encrypt_keydev_f1(&dev(), &mut fs, &SEED).unwrap();
        for (i, (name, display, _, protection, _)) in cases.iter().enumerate() {
            let user = [i as u8];
            let input = CredInput {
                rp_id: "example.com",
                user_id: &user,
                user_name: name,
                user_display_name: display,
                use_sign_count: false,
                rk: true,
                created_ms: 1,
                alg: cfbk_fido::consts::ALG_ES256,
                curve: i64::from(cfbk_fido::consts::CURVE_P256),
                ext: CredExt {
                    cred_protect: *protection,
                    ..CredExt::default()
                },
            };
            let mut boxed = [0; 512];
            let n = credential_create(&SEED, &dev(), &input, &hash, &[i as u8; 12], &mut boxed)
                .unwrap();
            credential_store(
                &SEED,
                &dev(),
                &mut fs,
                &mut *env.rng.borrow_mut(),
                &boxed[..n],
                &hash,
                "example.com",
                &user,
                &[],
            )
            .unwrap();
        }
    }
    let mut ui = env.ui(Pad::idle());
    let mut rows = [AccountRow::default(); cfbk_ui::PK_ROWS_MAX];
    let mut fids = [0; cfbk_ui::PK_ROWS_MAX];
    let generation = env.fs.borrow().write_gen();
    assert_eq!(
        env.local(&mut ui)
            .load_accts(&hash, &mut rows, &mut fids, 0),
        (4, 4)
    );
    for (i, (_, _, expected, _, protected)) in cases.iter().enumerate() {
        assert_eq!(rows[i].name.as_str(), *expected);
        assert_eq!(rows[i].protected, *protected);
        assert_eq!(fids[i], cfbk_fido::consts::EF_CRED + i as u16);
    }
    assert_eq!(env.fs.borrow().write_gen(), generation);
}

fn nav(tab: NavTab) -> cfbk_ui::Point {
    center(cfbk_ui::nav_tab_rect(
        cfbk_ui::NAV_TABS.iter().position(|t| *t == tab).unwrap() as u16,
    ))
}

fn row(i: u16) -> cfbk_ui::Point {
    center(cfbk_ui::row_rect(cfbk_ui::PK_LIST_TOP, i))
}

fn seed_accounts(env: &Env, rps: usize, accounts: usize) {
    let mut fs = env.fs.borrow_mut();
    cfbk_fido::seed::encrypt_keydev_f1(&dev(), &mut fs, &SEED).unwrap();
    let mut rng = env.rng.borrow_mut();
    for rp in 0..rps {
        let rp_id = std::format!("service{rp}.example.com");
        let hash = cfbk_crypto::sha256(rp_id.as_bytes());
        for account in 0..accounts {
            let id = [rp as u8, account as u8];
            let name = std::format!("user{account}");
            let input = CredInput {
                rp_id: &rp_id,
                user_id: &id,
                user_name: &name,
                user_display_name: &name,
                use_sign_count: false,
                rk: true,
                created_ms: 1,
                alg: cfbk_fido::consts::ALG_ES256,
                curve: i64::from(cfbk_fido::consts::CURVE_P256),
                ext: CredExt::default(),
            };
            let mut boxbuf = [0; 512];
            let n = credential_create(
                &SEED,
                &dev(),
                &input,
                &hash,
                &[account as u8; 12],
                &mut boxbuf,
            )
            .unwrap();
            credential_store(
                &SEED,
                &dev(),
                &mut fs,
                &mut *rng,
                &boxbuf[..n],
                &hash,
                &rp_id,
                &id,
                &[],
            )
            .unwrap();
        }
    }
}

fn service() -> Label {
    Label::clamp(b"service0.example.com")
}

fn hash() -> [u8; 32] {
    cfbk_crypto::sha256(service().as_str().as_bytes())
}

fn delete_script(before: &[cfbk_ui::Point], after: &[cfbk_ui::Point]) -> Pad {
    let mut samples = vec![None; 4];
    for &point in before {
        samples.push(Some(point));
        samples.extend([None; 4]);
    }
    samples.extend(vec![
        Some(center(cfbk_ui::DEL_HOLD_RECT));
        3 * (HOLD_MS / TOUCH_POLL_MS) as usize
    ]);
    samples.extend([None; 4]);
    for &point in after {
        samples.push(Some(point));
        samples.extend([None; 4]);
    }
    Pad::script(&samples)
}

#[test]
fn deleting_the_last_rp_on_the_last_page_clamps_the_passkeys_list() {
    let env = Env::new();
    seed_accounts(&env, 6, 1);
    let mut ui = env.ui(delete_script(
        &[center(cfbk_ui::PAGER_NEXT_RECT), row(0), row(0)],
        &[center(cfbk_ui::DEL_HOLD_RECT), nav(NavTab::Home)],
    ));
    assert_eq!(env.local(&mut ui).run_passkeys(), None);
    assert_eq!(
        cfbk_fido::passkeys::for_each_rp(&dev(), &mut env.fs.borrow_mut(), |_| {}),
        5
    );
    assert!(!ui.panel.oob);
    assert!(ui.panel.frames >= 6);
    let mut reference = env.ui(Pad::idle());
    let mut rows = [RpRow::default(); cfbk_ui::PK_ROWS_MAX];
    let mut hashes = [[0; 32]; cfbk_ui::PK_ROWS_MAX];
    let mut local = env.local(&mut reference);
    assert_eq!(local.load_rps(&mut rows, &mut hashes, 0), (5, 5));
    local.render_list(&rows, 0, 5);
    assert!(
        ui.panel.pixels() == reference.panel.pixels(),
        "the surviving RPs must be visible on page zero"
    );
}

#[test]
fn deleting_the_last_account_on_a_page_clamps_the_service_without_losing_other_accounts() {
    let env = Env::new();
    seed_accounts(&env, 1, 6);
    let mut ui = env.ui(delete_script(
        &[center(cfbk_ui::PAGER_NEXT_RECT), row(0)],
        &[center(cfbk_ui::DEL_HOLD_RECT), nav(NavTab::Apps)],
    ));
    assert!(matches!(
        env.local(&mut ui)
            .run_service(&service(), &Label::default(), &hash()),
        ServiceResult::Leave(Some(NavTab::Apps))
    ));
    let mut names = Vec::new();
    cfbk_fido::passkeys::for_each_cred(&dev(), &mut env.fs.borrow_mut(), &hash(), |account| {
        names.push(account.user_name.to_owned())
    });
    assert_eq!(names, ["user0", "user1", "user2", "user3", "user4"]);
    assert!(!ui.panel.oob);
    let mut reference = env.ui(Pad::idle());
    let mut accounts = [AccountRow::default(); cfbk_ui::PK_ROWS_MAX];
    let mut fids = [0; cfbk_ui::PK_ROWS_MAX];
    assert_eq!(
        env.local(&mut reference)
            .load_accts(&hash(), &mut accounts, &mut fids, 0),
        (5, 5)
    );
    cfbk_ui::render_service(&mut reference.panel, &service(), true, &accounts, 0, 5).unwrap();
    assert!(
        ui.panel.pixels() == reference.panel.pixels(),
        "the surviving accounts must be visible on page zero"
    );
}

#[test]
fn refusing_the_device_pin_changes_neither_a_nickname_nor_an_account() {
    for rename in [false, true] {
        let env = Env::new();
        seed_accounts(&env, 1, 1);
        env.set_device_pin(PIN);
        let mut taps = vec![
            if rename {
                center(cfbk_ui::TITLE_EDIT_RECT)
            } else {
                row(0)
            },
            center(cfbk_ui::PIN_CANCEL_RECT),
        ];
        if !rename {
            taps.push(nav(NavTab::Passkeys));
        }
        let mut ui = env.ui(Pad::taps(&taps));
        assert!(matches!(
            env.local(&mut ui)
                .run_service(&service(), &Label::default(), &hash()),
            ServiceResult::Back
        ));
        assert_eq!(
            cfbk_fido::passkeys::for_each_cred(&dev(), &mut env.fs.borrow_mut(), &hash(), |_| {}),
            1
        );
        cfbk_fido::passkeys::for_each_rp(&dev(), &mut env.fs.borrow_mut(), |rp| {
            assert_eq!(rp.nickname, None)
        });
    }
}

#[test]
fn passkey_pages_drill_into_the_correct_rp_and_return_to_the_list() {
    let env = Env::new();
    seed_accounts(&env, 7, 1);
    let mut ui = env.ui(Pad::taps(&[
        center(cfbk_ui::PAGER_PREV_RECT),
        center(cfbk_ui::PAGER_NEXT_RECT),
        row(1),
        nowhere(),
        center(cfbk_ui::TITLE_BACK_RECT),
        nav(NavTab::Passkeys),
        center(cfbk_ui::PAGER_PREV_RECT),
        nav(NavTab::Home),
    ]));
    let mut rows = [RpRow::default(); cfbk_ui::PK_ROWS_MAX];
    let mut hashes = [[0; 32]; cfbk_ui::PK_ROWS_MAX];
    assert_eq!(
        env.local(&mut ui).load_rps(&mut rows, &mut hashes, 1),
        (2, 7)
    );
    assert_eq!(rows[1].id.as_str(), "service6.example.com");
    assert_eq!(
        hashes[1],
        cfbk_crypto::sha256(rows[1].id.as_str().as_bytes())
    );
    assert_eq!(env.local(&mut ui).run_passkeys(), None);
    assert!(ui.panel.damage_presentations >= 2);
    assert!(!ui.panel.oob);
}

#[test]
fn account_pages_and_navigation_preserve_the_passkeys() {
    for target in cfbk_ui::NAV_TABS {
        let env = Env::new();
        seed_accounts(&env, 1, 7);
        let mut ui = env.ui(Pad::taps(&[
            center(cfbk_ui::PAGER_NEXT_RECT),
            center(cfbk_ui::PAGER_NEXT_RECT),
            center(cfbk_ui::PAGER_PREV_RECT),
            nav(target),
        ]));
        let got = env
            .local(&mut ui)
            .run_service(&service(), &Label::default(), &hash());
        match target {
            NavTab::Passkeys => assert!(matches!(got, ServiceResult::Back)),
            NavTab::Home => assert!(matches!(got, ServiceResult::Leave(None))),
            NavTab::Apps | NavTab::Settings => {
                assert!(matches!(got, ServiceResult::Leave(Some(tab)) if tab == target))
            }
        }
        assert_eq!(
            cfbk_fido::passkeys::for_each_cred(&dev(), &mut env.fs.borrow_mut(), &hash(), |_| {}),
            7
        );
        assert!(ui.panel.damage_presentations >= 2);
    }
}

#[test]
fn each_nav_destination_can_leave_the_passkeys_list_and_service() {
    for detail in [false, true] {
        for target in [NavTab::Home, NavTab::Apps, NavTab::Settings] {
            let env = Env::new();
            seed_accounts(&env, 1, 1);
            let mut taps = vec![nowhere()];
            if detail {
                taps.push(row(0));
            }
            taps.push(nav(target));
            let mut ui = env.ui(Pad::taps(&taps));
            assert_eq!(
                env.local(&mut ui).run_passkeys(),
                if target == NavTab::Home {
                    None
                } else {
                    Some(target)
                }
            );
        }
    }
}

#[test]
fn browsing_passkeys_yields_to_host_requests_and_the_power_button() {
    for detail in [false, true] {
        for power in [false, true] {
            let env = Env::new();
            let mut ui = env.ui(Pad::taps(&[nowhere()]));
            ui.hooks.host_pending = !power;
            if power {
                ui.hooks.press_wake(1);
            }
            let mut local = env.local(&mut ui);
            if detail {
                assert!(matches!(
                    local.run_service(&service(), &Label::default(), &hash()),
                    ServiceResult::Leave(None)
                ));
            } else {
                assert_eq!(local.run_passkeys(), None);
            }
            assert_eq!(ui.asleep, power);
        }
    }
}

#[test]
fn renaming_from_the_service_updates_only_the_nickname() {
    let env = Env::new();
    seed_accounts(&env, 1, 1);
    let mut ui = env.ui(Pad::taps(&[
        center(cfbk_ui::TITLE_EDIT_RECT),
        center(cfbk_ui::t9_key_rect(0, 1)),
        center(cfbk_ui::t9_key_rect(0, 1)),
        center(cfbk_ui::t9_key_rect(3, 2)),
        nav(NavTab::Passkeys),
    ]));
    assert!(matches!(
        env.local(&mut ui)
            .run_service(&service(), &Label::default(), &hash()),
        ServiceResult::Back
    ));
    let mut rows = [RpRow::default(); cfbk_ui::PK_ROWS_MAX];
    let mut hashes = [[0; 32]; cfbk_ui::PK_ROWS_MAX];
    assert_eq!(
        env.local(&mut ui).load_rps(&mut rows, &mut hashes, 0),
        (1, 1)
    );
    assert_eq!(rows[0].nick.as_str(), "a");
    assert_eq!(rows[0].id, service());
    assert_eq!(
        cfbk_fido::passkeys::for_each_cred(&dev(), &mut env.fs.borrow_mut(), &hash(), |_| {}),
        1
    );
    assert!(!ui.panel.oob);
}

#[test]
fn declining_delete_keeps_the_account_on_the_service_page() {
    let env = Env::new();
    seed_accounts(&env, 1, 1);
    let mut ui = env.ui(Pad::taps(&[
        row(0),
        center(cfbk_ui::TITLE_BACK_RECT),
        nav(NavTab::Passkeys),
    ]));
    assert!(matches!(
        env.local(&mut ui)
            .run_service(&service(), &Label::default(), &hash()),
        ServiceResult::Back
    ));
    assert_eq!(
        cfbk_fido::passkeys::for_each_cred(&dev(), &mut env.fs.borrow_mut(), &hash(), |_| {}),
        1
    );
}

#[test]
fn home_refresh_counts_credentials_across_rps_and_forgets_a_cleared_store() {
    let env = Env::new();
    seed_accounts(&env, 3, 2);
    env.set_device_pin(PIN);
    let mut ui = env.ui(Pad::idle());
    env.local(&mut ui).refresh_home_stats();
    assert!(ui.home_pin_set);
    assert_eq!(ui.home_passkeys, 6);
    *env.fs.borrow_mut() = Fs::new(cfbk_fs::storage::ram::RamStorage::new());
    env.local(&mut ui).refresh_home_stats();
    assert!(!ui.home_pin_set);
    assert_eq!(ui.home_passkeys, 0);
}

#[test]
fn sleeping_from_rename_or_delete_unwinds_the_service_without_changing_accounts() {
    use crate::tests::{PanelSignal, SignalAfterTouches};
    for edit in [false, true] {
        let env = Env::new();
        seed_accounts(&env, 1, 1);
        let generation = env.fs.borrow().write_gen();
        let Ui {
            panel, hooks, info, ..
        } = env.ui(Pad::idle());
        let point = if edit {
            center(cfbk_ui::TITLE_EDIT_RECT)
        } else {
            row(0)
        };
        let mut samples = std::collections::VecDeque::from([None; 4]);
        samples.extend([Some(point), None, None, None, None]);
        let touch = SignalAfterTouches {
            samples,
            signal: std::rc::Rc::clone(&hooks.signal),
            event: PanelSignal::Wake,
            sent: false,
        };
        let mut ui = Ui::new(panel, touch, hooks, info, env.cells());
        assert!(matches!(
            Local::new(&mut ui, env.cells()).run_service(&service(), &Label::default(), &hash()),
            ServiceResult::Leave(None)
        ));
        assert!(ui.asleep);
        assert_eq!(env.fs.borrow().write_gen(), generation);
        assert_eq!(
            cfbk_fido::passkeys::for_each_cred(&dev(), &mut env.fs.borrow_mut(), &hash(), |_| {}),
            1
        );
        assert!(!ui.panel.oob);
    }
}
