// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

#[path = "pin_shuffle_tests.rs"]
mod pin_shuffle;

#[test]
fn every_navigation_tab_has_its_public_label() {
    for (tab, label) in [
        (NavTab::Home, "Home"),
        (NavTab::Passkeys, "Passkeys"),
        (NavTab::Apps, "Apps"),
        (NavTab::Settings, "Settings"),
    ] {
        assert_eq!(tab.label(), label, "the {label} tab must keep its caption");
    }
}

#[test]
fn every_status_and_audit_kind_has_its_public_label() {
    for (kind, label) in [
        (StatusKind::Boot, "Starting..."),
        (StatusKind::Idle, "Ready"),
        (StatusKind::Processing, "Working..."),
        (StatusKind::Touch, "Touch to confirm"),
    ] {
        assert_eq!(kind.label(), label);
    }
    for (kind, label) in [
        (AuditKind::Login, "Signed in"),
        (AuditKind::Register, "Passkey added"),
        (AuditKind::Pin, "PIN changed"),
        (AuditKind::Denied, "PIN blocked"),
        (AuditKind::Boot, "Powered on"),
        (AuditKind::Reset, "Factory reset"),
        (AuditKind::Lock, "Lock changed"),
        (AuditKind::Config, "Setting changed"),
        (AuditKind::Backup, "Backup"),
        (AuditKind::Other, "Event"),
    ] {
        assert_eq!(kind.label(), label);
    }
}

#[test]
fn backup_action_geometry_has_an_explicit_outside_region() {
    assert_eq!(hit_backup(Point::new(0, 0)), None);
    assert_eq!(hit_backup(ctr(BACKUP_REVEAL_RECT)), Some(BackupKey::Reveal));
    assert_eq!(hit_backup(ctr(BACKUP_SEAL_RECT)), Some(BackupKey::Seal));
    for (rect, key) in [
        (BACKUP_REVEAL_RECT, BackupKey::Reveal),
        (BACKUP_SEAL_RECT, BackupKey::Seal),
    ] {
        assert_eq!(
            hit_backup(Point::new(PANEL_W / 2, rect.y + rect.h / 2)),
            Some(key),
            "a centered backup action must accept a tap at the panel midline"
        );
    }
    assert_eq!(std::hint::black_box(rsk_slip39_max)(), 16);
}

/// The printed digit order. Every case here is about geometry or dispatch, not about
/// the scrambled layout, so they all read the pad the way a default device draws it.
const ID: PinLayout = PinLayout::identity();

#[test]
fn clamp_passes_printable_ascii() {
    let l = Label::clamp(b"github.com");
    assert_eq!(l.as_str(), "github.com");
    assert!(!l.truncated);
}

#[test]
fn clamp_replaces_control_and_high_bytes() {
    // tab, newline, DEL, a high byte, and a UTF-8 lead byte all become '?'.
    let l = Label::clamp(b"a\tb\nc\x7fd\xffe\xc3\xa9");
    assert_eq!(l.as_str(), "a?b?c?d?e??");
}

#[test]
fn clamp_strips_terminal_escape() {
    // An ANSI escape sequence must not survive to the renderer.
    let l = Label::clamp(b"\x1b[31mevil\x1b[0m");
    assert_eq!(l.as_str(), "?[31mevil?[0m");
}

#[test]
fn clamp_truncates_and_flags() {
    let src = [b'a'; LABEL_MAX + 10];
    let l = Label::clamp(&src);
    assert_eq!(l.as_str().len(), LABEL_MAX);
    assert!(l.truncated);
}

#[test]
fn clamp_empty_is_empty() {
    let l = Label::clamp(b"");
    assert!(l.is_empty());
    assert_eq!(l.as_str(), "");
    assert!(!l.truncated);
}

#[test]
fn clamp_exactly_max_not_truncated() {
    let src = [b'x'; LABEL_MAX];
    let l = Label::clamp(&src);
    assert_eq!(l.as_str().len(), LABEL_MAX);
    assert!(!l.truncated);
}

#[test]
fn clamp_domain_keeps_short_id_whole() {
    let l = Label::clamp_domain(b"github.com");
    assert_eq!(l.as_str(), "github.com");
    assert!(!l.truncated);
}

#[test]
fn clamp_domain_keeps_the_registrable_suffix_not_the_head() {
    // The anti-phishing case: a look-alike pads the head, but the registrable domain
    // is the rightmost part. clamp_domain must keep the tail and flag the cut, so the
    // real domain (`attacker.com`) is never the part dropped.
    const SUF: &[u8] = b".attacker.com";
    let mut src = [b'a'; LABEL_MAX + SUF.len()]; // longer than LABEL_MAX → head is cut
    src[LABEL_MAX..].copy_from_slice(SUF);
    let l = Label::clamp_domain(&src);
    assert!(l.truncated);
    assert_eq!(l.as_str().len(), LABEL_MAX);
    assert!(
        l.as_str().ends_with(".attacker.com"),
        "kept text must end with the registrable domain, got {:?}",
        l.as_str()
    );
}

#[test]
fn clamp_domain_exactly_max_not_truncated() {
    let src = [b'x'; LABEL_MAX];
    let l = Label::clamp_domain(&src);
    assert_eq!(l.as_str().len(), LABEL_MAX);
    assert!(!l.truncated);
}

#[test]
fn clamp_domain_sanitizes_the_kept_tail() {
    // Control/high bytes in the kept tail still become '?'.
    let l = Label::clamp_domain(b"ok\x1b\xff.com");
    assert_eq!(l.as_str(), "ok??.com");
    assert!(!l.truncated);
}

#[test]
fn confirm_prompt_sanitizes_both_fields() {
    let p = ConfirmPrompt::new("Sign in?", b"login.example\x00", b"al\x1bice");
    assert_eq!(p.primary.as_str(), "login.example?");
    assert_eq!(p.secondary.as_str(), "al?ice");
    assert_eq!(p.title, "Sign in?");
}

#[test]
fn hit_centres_of_each_button() {
    let deny_c = Point::new(DENY_RECT.x + DENY_RECT.w / 2, DENY_RECT.y + BTN_H / 2);
    let allow_c = Point::new(ALLOW_RECT.x + ALLOW_RECT.w / 2, ALLOW_RECT.y + BTN_H / 2);
    assert_eq!(hit_confirm(deny_c), Some(Button::Deny));
    assert_eq!(hit_confirm(allow_c), Some(Button::Allow));
}

#[test]
fn hit_onboard_maps_each_stacked_button() {
    let set_c = Point::new(
        ONBOARD_SET_RECT.x + ONBOARD_SET_RECT.w / 2,
        ONBOARD_SET_RECT.y + ONBOARD_SET_RECT.h / 2,
    );
    let skip_c = Point::new(
        ONBOARD_SKIP_RECT.x + ONBOARD_SKIP_RECT.w / 2,
        ONBOARD_SKIP_RECT.y + ONBOARD_SKIP_RECT.h / 2,
    );
    assert_eq!(hit_onboard(set_c), Some(OnboardChoice::SetPin));
    assert_eq!(hit_onboard(skip_c), Some(OnboardChoice::Skip));
    // The gap between the two stacked buttons selects nothing.
    let gap_y = ONBOARD_SET_RECT.y + ONBOARD_SET_RECT.h + 2;
    assert_eq!(hit_onboard(Point::new(PANEL_W / 2, gap_y)), None);
    // Above the prompt's button area, too.
    assert_eq!(hit_onboard(Point::new(PANEL_W / 2, 0)), None);
}

#[test]
fn taps_off_the_floating_buttons_select_nothing() {
    let mid_h = BTN_BAND_TOP + BTN_H / 2;
    // Above the button row (the prompt area).
    assert_eq!(hit_confirm(Point::new(PANEL_W / 2, BTN_BAND_TOP - 1)), None);
    assert_eq!(hit_confirm(Point::new(0, 0)), None);
    // The gap between Deny and the (wider) Hold-to-approve button.
    let gap_x = DENY_RECT.x + DENY_RECT.w + 2;
    assert_eq!(hit_confirm(Point::new(gap_x, mid_h)), None);
    // The left and right side margins, at button height.
    assert_eq!(hit_confirm(Point::new(2, mid_h)), None);
    assert_eq!(hit_confirm(Point::new(PANEL_W - 2, mid_h)), None);
    // Below the floating buttons (the bottom margin).
    assert_eq!(hit_confirm(Point::new(PANEL_W / 2, PANEL_H - 1)), None);
}

#[test]
fn rect_contains_edges() {
    let r = Rect::new(10, 20, 30, 40);
    assert!(r.contains(Point::new(10, 20))); // top-left inclusive
    assert!(!r.contains(Point::new(40, 20))); // right exclusive (10+30)
    assert!(!r.contains(Point::new(10, 60))); // bottom exclusive (20+40)
    assert!(r.contains(Point::new(39, 59)));
}

#[test]
fn pin_key_centers_hit_their_keys() {
    // Every grid key's center hits exactly that key.
    for row in 0..PIN_ROWS {
        for col in 0..PIN_COLS {
            let r = pin_key_rect(col, row);
            let c = Point::new(r.x + PIN_KEY_W / 2, r.y + PIN_KEY_H / 2);
            assert_eq!(hit_pin(c, &ID), Some(pin_grid_key(col, row, &ID)));
        }
    }
    // Layout: rows 0–2 are digits 1–9 in reading order; the bottom row is Del/0/OK.
    assert_eq!(pin_grid_key(0, 0, &ID), PinKey::Digit(1));
    assert_eq!(pin_grid_key(2, 2, &ID), PinKey::Digit(9));
    assert_eq!(pin_grid_key(0, 3, &ID), PinKey::Del);
    assert_eq!(pin_grid_key(1, 3, &ID), PinKey::Digit(0));
    assert_eq!(pin_grid_key(2, 3, &ID), PinKey::Ok);
}

#[test]
fn pin_cancel_hits_and_gaps_select_nothing() {
    let c = PIN_CANCEL_RECT;
    assert_eq!(
        hit_pin(Point::new(c.x + c.w / 2, c.y + c.h / 2), &ID),
        Some(PinKey::Cancel)
    );
    // The gap between column 0 and column 1 selects nothing.
    let k = pin_key_rect(0, 0);
    assert_eq!(hit_pin(Point::new(k.x + PIN_KEY_W + 1, k.y + 2), &ID), None);
    // Below the grid (bottom-left margin) selects nothing.
    assert_eq!(hit_pin(Point::new(0, PANEL_H - 1), &ID), None);
    // The eye toggle, between the header and the grid, maps to Reveal.
    let e = PIN_EYE_RECT;
    assert_eq!(
        hit_pin(Point::new(e.x + e.w / 2, e.y + e.h / 2), &ID),
        Some(PinKey::Reveal)
    );
}

#[test]
fn pin_grid_is_horizontally_centred() {
    // The pad's left and right margins are equal, so the 3×4 grid sits centred on the
    // panel at the design's 7px gap. Guards PIN_GRID_X0 / PIN_GAP_X / PIN_KEY_W from
    // drifting out of balance (e.g. tightening the gap without re-deriving the origin).
    let left = pin_key_rect(0, 0);
    let right = pin_key_rect(PIN_COLS - 1, 0);
    assert_eq!(left.x, PANEL_W - (right.x + right.w));
}

#[test]
fn settings_root_rows_map_in_order() {
    let want = [RootEntry::Display, RootEntry::Security, RootEntry::Firmware];
    assert_eq!(want.len() as u16, SETTINGS_ROWS);
    for (i, &e) in want.iter().enumerate() {
        let r = settings_row_rect(i as u16);
        let c = Point::new(r.x + r.w / 2, r.y + r.h / 2);
        assert_eq!(hit_settings_root(c), Some(e));
        assert_eq!(settings_row_entry(i as u16), e);
    }
    // The gap between two rows selects nothing.
    let r0 = settings_row_rect(0);
    assert_eq!(
        hit_settings_root(Point::new(r0.x + r0.w / 2, r0.y + r0.h + 1)),
        None
    );
    // Above the list (header area) selects nothing.
    assert_eq!(hit_settings_root(Point::new(PANEL_W / 2, 10)), None);
    assert_eq!(
        hit_settings_root(ctr(settings_row_rect(SETTINGS_ROWS))),
        None,
        "an unpainted root row must select nothing"
    );
}

#[test]
fn display_rows_map_in_order() {
    let want = [
        DisplayEntry::Brightness,
        DisplayEntry::Sleep,
        DisplayEntry::Timeout,
        DisplayEntry::Theme,
    ];
    assert_eq!(want.len() as u16, DISPLAY_ROWS);
    for (i, &e) in want.iter().enumerate() {
        let r = settings_row_rect(i as u16);
        let c = Point::new(r.x + r.w / 2, r.y + r.h / 2);
        assert_eq!(hit_display(c), Some(e));
        assert_eq!(display_row_entry(i as u16), e);
    }
    // The gap between two rows selects nothing.
    let r0 = settings_row_rect(0);
    assert_eq!(
        hit_display(Point::new(r0.x + r0.w / 2, r0.y + r0.h + 1)),
        None
    );
    assert_eq!(
        hit_display(ctr(settings_row_rect(DISPLAY_ROWS))),
        None,
        "an unpainted display row must select nothing"
    );
}

#[test]
fn security_rows_map_in_order() {
    let want = [
        SecurityEntry::DevicePin,
        SecurityEntry::FidoPin,
        SecurityEntry::PivPin,
        SecurityEntry::ScramblePin,
        SecurityEntry::AuditLog,
        SecurityEntry::Backup,
        SecurityEntry::FactoryReset,
    ];
    for (i, &e) in want.iter().enumerate() {
        let r = settings_row_rect(i as u16);
        let c = Point::new(r.x + r.w / 2, r.y + r.h / 2);
        assert_eq!(hit_security(c), Some(e));
        assert_eq!(security_row_entry(i as u16), e);
    }
    // A tap past the Security rows (a later Root slot) selects no Security entry.
    let beyond = settings_row_rect(SECURITY_ROWS);
    assert_eq!(
        hit_security(Point::new(beyond.x + beyond.w / 2, beyond.y + beyond.h / 2)),
        None
    );
}

fn ctr(r: Rect) -> Point {
    Point::new(r.x + r.w / 2, r.y + r.h / 2)
}

#[test]
fn backup_format_cards_map() {
    assert_eq!(
        hit_backup_format(ctr(FMT_PHRASE_RECT)),
        Some(BackupFormat::Phrase)
    );
    assert_eq!(
        hit_backup_format(ctr(FMT_SHARES_RECT)),
        Some(BackupFormat::Shares)
    );
    for (rect, format) in [
        (FMT_PHRASE_RECT, BackupFormat::Phrase),
        (FMT_SHARES_RECT, BackupFormat::Shares),
    ] {
        assert_eq!(
            hit_backup_format(Point::new(PANEL_W / 2, rect.y + rect.h / 2)),
            Some(format),
            "a centered recovery card must accept a tap at the panel midline"
        );
    }
    // The gap between the two cards selects neither.
    let gap = Point::new(FMT_PHRASE_RECT.x, FMT_PHRASE_RECT.y + FMT_PHRASE_RECT.h + 1);
    assert_eq!(hit_backup_format(gap), None);
}

#[test]
fn share_picker_controls_map_to_their_rects() {
    for (r, k) in [
        (PICK_T_MINUS_RECT, ShareAdjust::TMinus),
        (PICK_T_PLUS_RECT, ShareAdjust::TPlus),
        (PICK_N_MINUS_RECT, ShareAdjust::NMinus),
        (PICK_N_PLUS_RECT, ShareAdjust::NPlus),
        (PICK_CONTINUE_RECT, ShareAdjust::Continue),
    ] {
        assert_eq!(hit_share_picker(ctr(r)), Some(k));
    }
    // The centre of the panel (between the two steppers) hits no control.
    assert_eq!(hit_share_picker(Point::new(PANEL_W / 2, 130)), None);
}

#[test]
fn step_share_params_keeps_a_valid_split() {
    // Default 2-of-3 is reachable and a valid split.
    let (t, n) = (2u8, 3u8);
    assert!(SHARE_MIN <= t && t <= n && n <= SHARE_MAX);

    // Raising T past N drags N up with it; never exceeds SHARE_MAX.
    let mut p = (3u8, 3u8);
    p = step_share_params(p.0, p.1, ShareAdjust::TPlus);
    assert_eq!(p, (4, 4));
    // Lowering N below T drags T down with it.
    let mut q = (3u8, 4u8);
    q = step_share_params(q.0, q.1, ShareAdjust::NMinus);
    assert_eq!(q, (3, 3));

    // Clamps: T floors at SHARE_MIN, N ceils at SHARE_MAX.
    assert_eq!(
        step_share_params(SHARE_MIN, 3, ShareAdjust::TMinus),
        (SHARE_MIN, 3)
    );
    assert_eq!(
        step_share_params(2, SHARE_MAX, ShareAdjust::NPlus),
        (2, SHARE_MAX)
    );

    // Exhaustive: every step from every valid (T,N) yields a valid (T,N).
    for t in SHARE_MIN..=SHARE_MAX {
        for n in t..=SHARE_MAX {
            for k in [
                ShareAdjust::TMinus,
                ShareAdjust::TPlus,
                ShareAdjust::NMinus,
                ShareAdjust::NPlus,
                ShareAdjust::Continue,
            ] {
                let (rt, rn) = step_share_params(t, n, k);
                assert!(
                    SHARE_MIN <= rt && rt <= rn && rn <= SHARE_MAX,
                    "step {k:?} from ({t},{n}) -> ({rt},{rn}) is not a valid split"
                );
            }
        }
    }
}

#[test]
fn adjust_controls_hit_their_keys() {
    let centers = [
        (ADJ_MINUS_RECT, AdjustKey::Minus),
        (ADJ_PLUS_RECT, AdjustKey::Plus),
        (TITLE_BACK_RECT, AdjustKey::Back),
    ];
    for (r, key) in centers {
        assert_eq!(
            hit_adjust(Point::new(r.x + r.w / 2, r.y + r.h / 2)),
            Some(key)
        );
    }
    // The gap between − and + selects nothing.
    let gap_x = ADJ_MINUS_RECT.x + ADJ_MINUS_RECT.w + 1;
    assert_eq!(hit_adjust(Point::new(gap_x, ADJ_Y + ADJ_H / 2)), None);
}

#[test]
fn hex_helpers_are_lowercase_ascii() {
    assert_eq!(core::str::from_utf8(&hex_u16(0x078A)).unwrap(), "078a");
    assert_eq!(core::str::from_utf8(&hex_u16(0)).unwrap(), "0000");
    assert_eq!(core::str::from_utf8(&hex_u16(0xFFFF)).unwrap(), "ffff");
    assert_eq!(
        core::str::from_utf8(&hex_u64(0x0123_4567_89ab_cdef)).unwrap(),
        "0123456789abcdef"
    );
}

#[test]
fn timeout_choices_are_sorted_and_nonzero() {
    // The timeout page steps through these; a non-monotone or zero entry would
    // make −/+ misbehave.
    assert!(TIMEOUT_CHOICES.windows(2).all(|w| w[0] < w[1]));
    assert!(TIMEOUT_CHOICES.iter().all(|&s| s > 0));
    // BRIGHTNESS_LEVELS >= 1 is a compile-time invariant (the const block above),
    // so it needs no runtime assert here.
}

#[test]
fn step_brightness_clamps_at_both_ends() {
    assert_eq!(step_brightness(1, -1), 1);
    assert_eq!(step_brightness(BRIGHTNESS_LEVELS, 1), BRIGHTNESS_LEVELS);
    assert_eq!(step_brightness(3, 1), 4);
    assert_eq!(step_brightness(3, -1), 2);
}

#[test]
fn step_timeout_steps_clamps_and_snaps() {
    // An exact-listed value steps to its neighbour.
    assert_eq!(step_timeout(30, 1), 60);
    assert_eq!(step_timeout(30, -1), 20);
    // Clamps at both ends of the choice list.
    let last = TIMEOUT_CHOICES[TIMEOUT_CHOICES.len() - 1];
    assert_eq!(step_timeout(TIMEOUT_CHOICES[0], -1), TIMEOUT_CHOICES[0]);
    assert_eq!(step_timeout(last, 1), last);
    // A non-listed current value (e.g. a 5 s phy override) snaps to nearest (10)
    // before stepping.
    assert_eq!(step_timeout(5, -1), 10);
    assert_eq!(step_timeout(5, 1), 20);
    assert_eq!(
        step_timeout(15, 1),
        20,
        "equidistant timeout choices must snap to the lower choice before stepping"
    );
}

#[test]
fn step_sleep_walks_durations_and_off() {
    // Steps between adjacent durations.
    assert_eq!(step_sleep(30, 1), 60);
    assert_eq!(step_sleep(60, -1), 30);
    // The longest real duration (300) steps up to Off (0), and Off steps back down.
    assert_eq!(step_sleep(300, 1), 0);
    assert_eq!(step_sleep(0, -1), 300);
    // Clamps at both ends.
    assert_eq!(step_sleep(15, -1), 15);
    assert_eq!(step_sleep(0, 1), 0);
    // A non-listed value snaps to the nearest real duration before stepping (and
    // never mis-snaps to the Off sentinel).
    assert_eq!(step_sleep(20, 1), 30);
    assert_eq!(step_sleep(20, -1), 15);
    assert_eq!(
        step_sleep(1, 1),
        30,
        "a positive sleep override must snap to a duration instead of Off"
    );
    assert_eq!(step_sleep(1, -1), 15);
    assert_eq!(
        step_sleep(45, 1),
        60,
        "equidistant sleep choices must snap to the lower choice before stepping"
    );
    assert_eq!(step_sleep(45, -1), 15);
}

#[test]
fn nav_tabs_map_left_to_right() {
    for (i, &tab) in NAV_TABS.iter().enumerate() {
        let r = nav_tab_rect(i as u16);
        let c = Point::new(r.x + r.w / 2, r.y + r.h / 2);
        assert_eq!(hit_nav(c), Some(tab));
    }
    // A tap above the nav bar selects no tab.
    assert_eq!(hit_nav(Point::new(PANEL_W / 2, NAV_TOP - 1)), None);
    // The far corners still resolve to the edge tabs (no dead gap).
    assert_eq!(hit_nav(Point::new(0, NAV_TOP)), Some(NavTab::Home));
    assert_eq!(
        hit_nav(Point::new(PANEL_W - 1, PANEL_H - 1)),
        Some(NavTab::Settings)
    );
}

#[test]
fn apps_chooser_rows_select_the_named_applet_and_refuse_an_unpainted_row() {
    for (row, entry) in [
        (0, AppEntry::OpenPgp),
        (1, AppEntry::Piv),
        (2, AppEntry::Oath),
    ] {
        assert_eq!(
            hit_apps(ctr(row_rect(PK_LIST_TOP, row))),
            Some(entry),
            "an apps row must select its named applet"
        );
    }
    assert_eq!(hit_apps(ctr(row_rect(PK_LIST_TOP, APP_ROWS))), None);
}

#[test]
fn piv_algorithm_picker_does_not_treat_the_title_bar_as_a_row() {
    assert_eq!(
        hit_list(
            Point::new(PANEL_W / 2, CONTENT_TOP - 1),
            PIV_KEYGEN_PICK_TOP,
            PIV_KEYGEN_PICK_ROWS,
        ),
        None,
        "a title-bar tap must not select a PIV algorithm"
    );
}

#[test]
fn list_rows_hit_in_order_and_gaps_miss() {
    let y0 = 40;
    for i in 0..5u16 {
        let r = row_rect(y0, i);
        assert_eq!(hit_list(Point::new(r.x + 2, r.y + r.h / 2), y0, 5), Some(i));
    }
    // The gap between rows 0 and 1 selects nothing.
    let r0 = row_rect(y0, 0);
    assert_eq!(hit_list(Point::new(r0.x + 2, r0.y + r0.h + 1), y0, 5), None);
    // A row index beyond `n` isn't matched.
    assert_eq!(
        hit_list(Point::new(r0.x + 2, row_rect(y0, 6).y + 2), y0, 5),
        None
    );
    for n in [0, 5] {
        assert_eq!(
            hit_list(ctr(row_rect(y0, n)), y0, n),
            None,
            "the first unpainted list row must select nothing"
        );
    }
}

#[test]
fn service_back_chevron_accepts_its_center_and_refuses_other_targets() {
    assert!(
        hit_pk_back(ctr(PK_BACK_RECT)),
        "the service back chevron must accept its center"
    );
    for point in [
        Point::new(PK_BACK_RECT.x + PK_BACK_RECT.w, PK_BACK_RECT.y),
        Point::new(PK_BACK_RECT.x, PK_BACK_RECT.y + PK_BACK_RECT.h),
        Point::new(0, 0),
        ctr(row_rect(PK_LIST_TOP, 0)),
        Point::new(PANEL_W / 2, NAV_TOP),
    ] {
        assert!(!hit_pk_back(point), "a non-chevron target must not go back");
    }
}

#[test]
fn pager_hits_and_page_count() {
    let center = |r: Rect| Point::new(r.x + r.w / 2, r.y + r.h / 2);
    assert_eq!(hit_pager(center(PAGER_PREV_RECT)), Some(PagerKey::Prev));
    assert_eq!(hit_pager(center(PAGER_NEXT_RECT)), Some(PagerKey::Next));
    // The indicator gap between the two arrows selects nothing.
    assert_eq!(
        hit_pager(Point::new(
            PANEL_W / 2,
            PAGER_PREV_RECT.y + PAGER_PREV_RECT.h / 2
        )),
        None
    );
    // ceil(total / PK_ROWS_MAX), never zero.
    assert_eq!(page_count(0), 1);
    assert_eq!(page_count(1), 1);
    assert_eq!(page_count(PK_ROWS_MAX as u16), 1);
    assert_eq!(page_count(PK_ROWS_MAX as u16 + 1), 2);
    assert_eq!(page_count(62), 13);
}

#[test]
fn rp_row_shows_nickname_over_rpid() {
    let mut r = RpRow {
        id: Label::clamp(b"github.com"),
        nick: Label::default(),
        accounts: 2,
    };
    assert_eq!(r.shown(), "github.com");
    r.nick = Label::clamp(b"Work GitHub");
    assert_eq!(r.shown(), "Work GitHub");
}

#[test]
fn rename_key_centres_hit_their_keys() {
    let c = |r: Rect| Point::new(r.x + r.w / 2, r.y + r.h / 2);
    // T9 char keys (0,0)=1, (0,1)=2, (2,2)=9, (3,1)=0
    assert_eq!(hit_rename(c(t9_key_rect(0, 0))), Some(RenameKey::Char(0)));
    assert_eq!(hit_rename(c(t9_key_rect(0, 1))), Some(RenameKey::Char(1)));
    assert_eq!(hit_rename(c(t9_key_rect(2, 2))), Some(RenameKey::Char(8)));
    assert_eq!(hit_rename(c(t9_key_rect(3, 1))), Some(RenameKey::Char(9)));
    // Backspace (3, 0) and Save (3, 2)
    assert_eq!(hit_rename(c(t9_key_rect(3, 0))), Some(RenameKey::Backspace));
    assert_eq!(hit_rename(c(t9_key_rect(3, 2))), Some(RenameKey::Save));
    // The field area (above the keypad) is not a key.
    assert_eq!(hit_rename(c(RN_FIELD_RECT)), None);
}

#[test]
fn title_edit_and_back_are_disjoint() {
    let c = |r: Rect| Point::new(r.x + r.w / 2, r.y + r.h / 2);
    assert!(hit_title_edit(c(TITLE_EDIT_RECT)));
    assert!(!hit_title_back(c(TITLE_EDIT_RECT)));
    assert!(hit_title_back(c(TITLE_BACK_RECT)));
    assert!(!hit_title_edit(c(TITLE_BACK_RECT)));
}

#[test]
fn t9_groups_are_printable_and_have_distinct_chars() {
    // A T9 char must belong to exactly one group — a duplicate across groups
    // would make `active_group` / `cycle_at` ambiguous on the rename screen.
    let mut seen: [bool; 128] = [false; 128];
    for (gi, group) in T9_GROUPS.iter().enumerate() {
        assert!(!group.is_empty(), "T9 group {gi} is empty");
        assert!(
            group.iter().all(|&b| (0x20..=0x7E).contains(&b)),
            "non-printable in group {gi}"
        );
        for &a in group.iter() {
            assert!(
                !seen[a as usize],
                "duplicate {a:?} appears in two T9 groups"
            );
            seen[a as usize] = true;
        }
    }
    // That every label has a glyph is asserted in `font_tests.rs`, where the atlas
    // index is reachable: "is ASCII" was the right question with the wrong rule.
}

/// Every key grid on the panel is `origin + index * (size + gap)`, and thirteen
/// of those operators were held by nothing (the reverse mutation pass, D2): the
/// loop bounds in `hit_pin` and `hit_rename`, both `+` in `t9_key_rect`, the
/// centring arithmetic in `T9_LEFT`, and `hit_del_hold` replaced outright.
///
/// Asserting that a key's own centre hits that key is NOT enough — a rect
/// formula that is wrong consistently stays self-consistent, and the test moves
/// with it. So the properties here are the ones a wrong formula breaks from the
/// outside: every key lies inside the panel, columns advance left to right by
/// exactly one gap, rows likewise, and a tap past the last row hits nothing.
#[test]
fn the_key_grids_stay_inside_the_panel_and_hit_only_their_own_key() {
    let centre = |r: Rect| Point {
        x: r.x + r.w / 2,
        y: r.y + r.h / 2,
    };

    // --- the PIN pad -------------------------------------------------------
    for row in 0..PIN_ROWS {
        for col in 0..PIN_COLS {
            let r = pin_key_rect(col, row);
            assert!(
                r.x + r.w <= PANEL_W,
                "pin key ({row},{col}) runs off the panel"
            );
            assert_eq!(
                hit_pin(centre(r), &ID),
                Some(pin_grid_key(col, row, &ID)),
                "the centre of pin key ({row},{col}) must select it"
            );
            if col > 0 {
                let prev = pin_key_rect(col - 1, row);
                assert_eq!(
                    r.x,
                    prev.x + prev.w + PIN_GAP_X,
                    "pin columns must advance by exactly one gap"
                );
            }
            if row > 0 {
                let prev = pin_key_rect(col, row - 1);
                assert_eq!(
                    r.y,
                    prev.y + prev.h + PIN_GAP_Y,
                    "pin rows must advance by exactly one gap"
                );
            }
        }
    }
    let last = pin_key_rect(PIN_COLS - 1, PIN_ROWS - 1);
    assert_eq!(
        hit_pin(
            Point {
                x: centre(last).x,
                y: last.y + last.h + PIN_GAP_Y + 1,
            },
            &ID
        ),
        None,
        "a tap below the last pin row must select nothing"
    );
    assert_eq!(
        hit_pin(
            Point {
                x: last.x + last.w + PIN_GAP_X + 1,
                y: centre(last).y,
            },
            &ID
        ),
        None,
        "nor one to the right of the last pin column"
    );

    // --- the T9 rename keyboard -------------------------------------------
    assert_eq!(
        T9_LEFT,
        (PANEL_W - (T9_COLS * T9_KEY_W + (T9_COLS - 1) * T9_GAP_X)) / 2,
        "the T9 grid must be centred on the panel"
    );
    for row in 0..T9_ROWS {
        for col in 0..T9_COLS {
            let r = t9_key_rect(row, col);
            assert!(
                r.x + r.w <= PANEL_W,
                "t9 key ({row},{col}) runs off the panel"
            );
            assert!(
                hit_rename(centre(r)).is_some(),
                "the centre of t9 key ({row},{col}) must select a key"
            );
            if col > 0 {
                let prev = t9_key_rect(row, col - 1);
                assert_eq!(r.x, prev.x + prev.w + T9_GAP_X, "t9 columns");
            }
            if row > 0 {
                let prev = t9_key_rect(row - 1, col);
                assert_eq!(r.y, prev.y + prev.h + T9_GAP_Y, "t9 rows");
            }
        }
    }
    let last = t9_key_rect(T9_ROWS - 1, T9_COLS - 1);
    assert_eq!(
        hit_rename(Point {
            x: centre(last).x,
            y: last.y + last.h + T9_GAP_Y + 1,
        }),
        None,
        "a tap below the last t9 row must select nothing"
    );
    assert_eq!(
        hit_rename(Point {
            x: last.x + last.w + T9_GAP_X + 1,
            y: centre(last).y,
        }),
        None,
        "nor one to the right of the last t9 column"
    );

    // --- the hold-to-delete band ------------------------------------------
    assert!(hit_del_hold(centre(DEL_HOLD_RECT)), "its own centre");
    assert!(
        !hit_del_hold(Point {
            x: DEL_HOLD_RECT.x,
            y: DEL_HOLD_RECT.y + DEL_HOLD_RECT.h + 1,
        }),
        "a point below the band is not the band"
    );
}

/// The invariant the scrambled pad rests on: the digit PAINTED in a cell is the digit
/// the hit-test returns for that cell. Paint and dispatch read `pin_grid_key` through
/// the same `PinLayout` value, so this holds for any layout — but only while they keep
/// reading the same one, which is what a second table would quietly stop doing.
#[test]
fn a_tap_types_the_digit_the_cell_shows() {
    for seed in 0u8..24 {
        let entropy = [seed.wrapping_mul(37).wrapping_add(11); PIN_SHUFFLE_ENTROPY];
        for layout in [PinLayout::identity(), PinLayout::shuffled(&entropy)] {
            for row in 0..PIN_ROWS {
                for col in 0..PIN_COLS {
                    let r = pin_key_rect(col, row);
                    let centre = Point::new(r.x + PIN_KEY_W / 2, r.y + PIN_KEY_H / 2);
                    assert_eq!(
                        hit_pin(centre, &layout),
                        Some(pin_grid_key(col, row, &layout)),
                        "cell ({col},{row}) paints one key and taps another"
                    );
                }
            }
        }
    }
}

/// A layout is a permutation, not a resampling: every digit appears exactly once, or a
/// pad would be missing a digit the owner needs and showing another twice.
#[test]
fn a_shuffled_layout_still_carries_every_digit() {
    for seed in 0u8..64 {
        let mut entropy = [0u8; PIN_SHUFFLE_ENTROPY];
        for (i, b) in entropy.iter_mut().enumerate() {
            *b = seed.wrapping_mul(31).wrapping_add(i as u8);
        }
        let layout = PinLayout::shuffled(&entropy);
        let mut seen = [false; 10];
        for row in 0..PIN_ROWS {
            for col in 0..PIN_COLS {
                if let PinKey::Digit(d) = pin_grid_key(col, row, &layout) {
                    assert!(!seen[d as usize], "digit {d} appears twice (seed {seed})");
                    seen[d as usize] = true;
                }
            }
        }
        assert!(seen.iter().all(|&s| s), "a digit is missing (seed {seed})");
    }
}

/// The setting is off by default, so the shipped pad must be exactly the pad that
/// shipped before it: `identity` is the printed order and nothing else.
#[test]
fn the_default_layout_is_the_printed_order() {
    let id = PinLayout::identity();
    assert_eq!(PinLayout::default(), id);
    assert_eq!(PinPad::new(0).layout, id);
    for row in 0..3 {
        for col in 0..PIN_COLS {
            assert_eq!(
                pin_grid_key(col, row, &id),
                PinKey::Digit((row * PIN_COLS + col + 1) as u8)
            );
        }
    }
    assert_eq!(pin_grid_key(1, 3, &id), PinKey::Digit(0));
}

/// Scrambling has to actually scramble: over a spread of entropy the pad must not keep
/// coming back in the printed order, or the setting is a no-op nobody would notice.
#[test]
fn shuffling_moves_the_digits() {
    let moved = (0u8..64)
        .filter(|seed| {
            let mut entropy = [0u8; PIN_SHUFFLE_ENTROPY];
            for (i, b) in entropy.iter_mut().enumerate() {
                *b = seed
                    .wrapping_mul(97)
                    .wrapping_add((i as u8).wrapping_mul(13));
            }
            PinLayout::shuffled(&entropy) != PinLayout::identity()
        })
        .count();
    assert!(
        moved >= 60,
        "only {moved} of 64 layouts differed from the printed order"
    );
}

/// A tap routes to the tab drawn under it and to nothing where no tab is drawn:
/// past the panel's right or bottom edge, a touch controller's stray reading.
#[test]
fn a_tap_off_the_panel_selects_no_nav_tab() {
    let y = NAV_TOP + NAV_H / 2;
    for (x, want) in [
        (0, Some(NavTab::Home)),
        (NAV_CELL_W - 1, Some(NavTab::Home)),
        (NAV_CELL_W, Some(NavTab::Passkeys)),
        (PANEL_W - 1, Some(NavTab::Settings)),
        (PANEL_W, None),
        (PANEL_W + 60, None),
        (u16::MAX, None),
    ] {
        assert_eq!(hit_nav(Point::new(x, y)), want, "x = {x}");
    }
    assert_eq!(
        hit_nav(Point::new(PANEL_W - 1, PANEL_H)),
        None,
        "below the panel"
    );
    assert_eq!(
        hit_nav(Point::new(PANEL_W - 1, NAV_TOP - 1)),
        None,
        "above the bar"
    );
}

#[test]
fn exhausted_rejection_entropy_keeps_the_unshuffled_pin_layout() {
    assert_eq!(
        PinLayout::shuffled(&[0xFF; PIN_SHUFFLE_ENTROPY]),
        PinLayout::identity()
    );
}
