// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! The Passkeys/Apps browse tabs: per-applet lists, details, keygen, audit log.

use super::gates::PinScope;
use super::status::{KEYGEN_SPIN_MS, audit_kind, paged};
use super::*;

/// The cardholder reader must hand the panel one byte MORE than a `Label` keeps,
/// or `Label::clamp` can never set `truncated` and a cut value reads as complete
/// (audit run-34 #39). Only this crate sees both constants, so it holds the rule.
const _: () = assert!(cfbk_openpgp::info::CH_FIELD_MAX == cfbk_ui::LABEL_MAX + 1);

/// Outcome of the per-RP service-detail screen: return to the Passkeys list, or leave
/// the tab to another nav destination (`None` = the idle Home screen).
enum ServiceResult {
    Back,
    Leave(Option<NavTab>),
}

/// What a poll of a list screen came back with.
enum Pick {
    Row(u16),
    /// The title-bar back chevron — what that means is the caller's to decide.
    Back,
    /// The modal is over: the power button, a queued host command, or inactivity.
    Leave,
}

/// One relying party's accounts as the detail screen holds them: the page that is
/// loaded, and the nickname the title tracks live through a rename.
///
/// The six values used to be loose locals, and the six-argument repaint that reads
/// them appeared four times in one function — so every arm had to remember to
/// reload before painting, and painting the previous page was a one-line mistake.
struct ServiceView {
    accts: [AccountRow; cfbk_ui::PK_ROWS_MAX],
    fids: [u16; cfbk_ui::PK_ROWS_MAX],
    page: u16,
    /// Rows loaded for `page`, and the total across every page.
    n: usize,
    total: u16,
    nick: Label,
}

/// The nickname if there is one, else the real relying-party id.
fn service_title(rp_id: &Label, view: &ServiceView) -> Label {
    if view.nick.is_empty() {
        *rp_id
    } else {
        view.nick
    }
}

impl<'a, P, T, H, S, R> Local<'_, 'a, P, T, H, S, R>
where
    P: cfbk_ui::scene::FrameTarget,
    T: TouchPad,
    H: Hooks,
    S: cfbk_fs::Storage,
    R: cfbk_sdk::Rng,
{
    /// The Passkeys tab — list resident relying parties (read-only), with a drill-in to
    /// each RP's accounts. Enumerates from the shared flash store on entry (the worker is
    /// parked while this synchronous loop runs, so the borrow is safe). Returns the next
    /// nav destination so the firmware's `status_task` dispatcher can switch tabs directly:
    /// `Some(tab)` opens that tab, `None` returns to the idle Home screen.
    #[inline(never)]
    pub(super) fn run_passkeys(&mut self) -> Option<NavTab> {
        // Snapshot the RP list and render first (so the switch feels instant), then let
        // the opening finger lift. `hashes` parallels `rows` (the UI model carries no
        // rpIdHash) so a drilled-in RP can enumerate its own credentials.
        let mut rows = [RpRow::default(); cfbk_ui::PK_ROWS_MAX];
        let mut hashes = [[0u8; 32]; cfbk_ui::PK_ROWS_MAX];
        let mut page: u16 = 0;
        let (mut n, mut total) = self.load_rps(&mut rows, &mut hashes, page);
        self.render_list(&rows[..n], page, total);
        self.touch
            .wait_release(Instant::now(), Duration::from_millis(MENU_INACTIVITY_MS));

        let mut last = Instant::now();
        let idle_limit = Duration::from_millis(MENU_INACTIVITY_MS);
        let next = loop {
            // The power button sleeps from the list too, not just on Home.
            if self.sleep_button_pressed() {
                break None;
            }
            if let Some(p) = self.touch.read() {
                last = Instant::now();
                if let Some(k) = cfbk_ui::hit_pager(p) {
                    let next_page = paged(page, total, k);
                    if next_page != page {
                        let previous_rows = rows;
                        let previous_n = n;
                        let previous_page = page;
                        let previous_total = total;
                        page = next_page;
                        let r = self.load_rps(&mut rows, &mut hashes, page);
                        n = r.0;
                        total = r.1;
                        let _ = cfbk_ui::render_passkeys_page(
                            &mut self.damage_frame(),
                            &previous_rows[..previous_n],
                            previous_page,
                            previous_total,
                            &rows[..n],
                            page,
                            total,
                        );
                    }
                    self.touch.wait_release(last, idle_limit);
                    last = Instant::now();
                    continue;
                }
                if let Some(i) = cfbk_ui::hit_list(p, cfbk_ui::PK_LIST_TOP, n as u16) {
                    let row = rows[i as usize];
                    match self.run_service(&row.id, &row.nick, &hashes[i as usize]) {
                        ServiceResult::Back => {
                            // A deleted last-account removes its RP, so the total can shrink —
                            // reload this page and clamp it if it scrolled off the end.
                            let r = self.load_rps(&mut rows, &mut hashes, page);
                            n = r.0;
                            total = r.1;
                            let clamped = page.min(cfbk_ui::page_count(total).saturating_sub(1));
                            if clamped != page {
                                page = clamped;
                                let r = self.load_rps(&mut rows, &mut hashes, page);
                                n = r.0;
                                total = r.1;
                            }
                            self.render_list(&rows[..n], page, total);
                            self.touch.wait_release(Instant::now(), idle_limit);
                            last = Instant::now();
                            continue;
                        }
                        ServiceResult::Leave(target) => break target,
                    }
                } else if let Some(tab) = cfbk_ui::hit_nav(p) {
                    match tab {
                        // Already on this tab — ignore (don't drop to Home).
                        NavTab::Passkeys => {}
                        NavTab::Home => break None,
                        NavTab::Apps => break Some(NavTab::Apps),
                        NavTab::Settings => break Some(NavTab::Settings),
                    }
                }
                self.touch.wait_release(last, idle_limit);
            }
            // Yield to the parked worker the instant a host command arrives, so
            // browsing never starves it — the timeout is only the walked-away backstop.
            if self.hooks.host_request_pending_after(last) || last.elapsed() >= idle_limit {
                break None;
            }
            block_for(Duration::from_millis(TOUCH_POLL_MS));
        };
        self.end_modal();
        next
    }

    /// One RP's detail: show its name (the device-local nickname if set, else the rpId),
    /// list its resident accounts, let a tap on an account start the Confirm-Delete flow
    /// ([`Self::run_delete`]), and the title-bar pencil open the rename flow ([`Self::run_rename`]).
    /// The back chevron (or a tap on the active Passkeys tab) returns to the list; another
    /// nav tab leaves the Passkeys tab; the back chevron only ever returns
    /// [`ServiceResult::Back`]. After a delete the set is reloaded — when the last account
    /// goes, the screen drops back to the list (whose RP row is gone too).
    fn run_service(&mut self, rp_id: &Label, nick0: &Label, hash: &[u8; 32]) -> ServiceResult {
        let idle_limit = Duration::from_millis(MENU_INACTIVITY_MS);
        let mut view = ServiceView {
            accts: [AccountRow::default(); cfbk_ui::PK_ROWS_MAX],
            fids: [0u16; cfbk_ui::PK_ROWS_MAX],
            page: 0,
            n: 0,
            total: 0,
            nick: *nick0,
        };
        self.service_reload(hash, &mut view);
        self.service_paint(rp_id, &view);
        self.touch.wait_release(Instant::now(), idle_limit);

        let mut last = Instant::now();
        loop {
            // The power button sleeps from the detail view too, not just on Home.
            if self.sleep_button_pressed() {
                return ServiceResult::Leave(None);
            }
            if let Some(p) = self.touch.read() {
                last = Instant::now();
                if cfbk_ui::hit_title_back(p) {
                    return ServiceResult::Back;
                }
                if cfbk_ui::hit_title_edit(p) {
                    if let Some(r) = self.service_edit(rp_id, hash, &mut view) {
                        return r;
                    }
                    last = Instant::now();
                    continue;
                }
                if let Some(tab) = cfbk_ui::hit_nav(p) {
                    return match tab {
                        // The active tab drills back out to its own list.
                        NavTab::Passkeys => ServiceResult::Back,
                        NavTab::Home => ServiceResult::Leave(None),
                        NavTab::Apps => ServiceResult::Leave(Some(NavTab::Apps)),
                        NavTab::Settings => ServiceResult::Leave(Some(NavTab::Settings)),
                    };
                }
                if let Some(k) = cfbk_ui::hit_pager(p) {
                    let next_page = paged(view.page, view.total, k);
                    if next_page != view.page {
                        let previous_accounts = view.accts;
                        let previous_n = view.n;
                        let previous_page = view.page;
                        let previous_total = view.total;
                        view.page = next_page;
                        self.service_reload(hash, &mut view);
                        let _ = cfbk_ui::render_service_page(
                            &mut self.damage_frame(),
                            &previous_accounts[..previous_n],
                            previous_page,
                            previous_total,
                            &view.accts[..view.n],
                            view.page,
                            view.total,
                        );
                    }
                    self.touch.wait_release(last, idle_limit);
                    last = Instant::now();
                    continue;
                }
                if let Some(i) = cfbk_ui::hit_list(p, cfbk_ui::PK_LIST_TOP, view.n as u16) {
                    if let Some(r) = self.service_delete(rp_id, hash, &mut view, i as usize) {
                        return r;
                    }
                    last = Instant::now();
                    continue;
                }
                self.touch.wait_release(last, idle_limit);
            }
            // Same yield as the list: a pending host command takes priority over an
            // open read-only detail.
            if self.hooks.host_request_pending_after(last) || last.elapsed() >= idle_limit {
                return ServiceResult::Leave(None);
            }
            block_for(Duration::from_millis(TOUCH_POLL_MS));
        }
    }

    /// The pencil: rename this RP's device-local nickname, then repaint with the
    /// (possibly changed) title. The credential box is untouched. Gated by the
    /// device PIN like every other on-device write — the nickname is what the browse
    /// screens show in place of the rpId, so an unauthenticated relabel would be a
    /// lie told by the trusted display.
    ///
    /// `Some` leaves the detail screen; `None` means handled, keep polling.
    fn service_edit(
        &mut self,
        rp_id: &Label,
        hash: &[u8; 32],
        view: &mut ServiceView,
    ) -> Option<ServiceResult> {
        if !self.local_pin_gate(PinScope::Device) {
            return Some(ServiceResult::Back);
        }
        if let Some(new_nick) = self.run_rename(&view.nick, hash) {
            view.nick = new_nick;
        }
        if self.asleep {
            return Some(ServiceResult::Leave(None)); // slept via the power button
        }
        self.service_paint(rp_id, view);
        self.touch
            .wait_release(Instant::now(), Duration::from_millis(MENU_INACTIVITY_MS));
        None
    }

    /// A row: delete that credential. The destructive card names the real relying
    /// party, never the device-local nickname — a nickname is free text, so
    /// confirming a delete against it would let a relabel aim the owner's own
    /// PIN-gated ceremony at the wrong credential.
    fn service_delete(
        &mut self,
        rp_id: &Label,
        hash: &[u8; 32],
        view: &mut ServiceView,
        i: usize,
    ) -> Option<ServiceResult> {
        self.run_delete(rp_id, &view.accts[i].name, view.fids[i]);
        if self.asleep {
            return Some(ServiceResult::Leave(None)); // slept via the power button
        }
        self.service_reload(hash, view);
        if view.total == 0 {
            return Some(ServiceResult::Back); // last account gone — this RP vanished
        }
        // Clamp the page if the delete scrolled it off the end, then repaint.
        let clamped = view
            .page
            .min(cfbk_ui::page_count(view.total).saturating_sub(1));
        if clamped != view.page {
            view.page = clamped;
            self.service_reload(hash, view);
        }
        self.service_paint(rp_id, view);
        self.touch
            .wait_release(Instant::now(), Duration::from_millis(MENU_INACTIVITY_MS));
        None
    }

    /// Re-read the accounts for `view.page`. Every arm that changes the page or the
    /// credential set goes through here, so `n`/`total` can never describe a page
    /// other than the one loaded.
    fn service_reload(&mut self, hash: &[u8; 32], view: &mut ServiceView) {
        let (n, total) = self.load_accts(hash, &mut view.accts, &mut view.fids, view.page);
        view.n = n;
        view.total = total;
    }

    fn service_paint(&mut self, rp_id: &Label, view: &ServiceView) {
        let _ = cfbk_ui::render_service(
            &mut self.frame(),
            &service_title(rp_id, view),
            view.nick.is_empty(),
            &view.accts[..view.n],
            view.page,
            view.total,
        );
        self.shown = None;
    }

    /// Snapshot the per-applet item counts for the Apps chooser. One borrow covers all
    /// three reads (the device is taken first, so the OATH unseal-walk and the `fs` borrow
    /// don't overlap). Borrow-safe like [`Self::load_rps`] — the worker is parked here.
    fn load_apps(&self) -> cfbk_ui::AppsView {
        let mkek = read_fused(self.cells.keys.mkek_source);
        let dev = self.cells.keys.device(&mkek);
        let mut fs = self.cells.fs.borrow_mut();
        let openpgp_keys = cfbk_openpgp::info::read_info(&mut fs).key_count();
        let piv_slots = cfbk_piv::info::read_info(&mut fs).populated();
        // A fused key that did not read past the latch unseals no credential to count.
        let oath_codes = dev.map_or(0, |dev| {
            cfbk_oath::for_each_cred(&dev, &mut fs, |_| {}).min(u16::MAX as usize) as u16
        });
        cfbk_ui::AppsView {
            openpgp_keys,
            piv_slots,
            oath_codes,
        }
    }

    /// The Apps tab: a chooser for the credential applets. Reuses the tab modal shape — a
    /// drill-in per applet, the bottom nav for direct tab switches, the power button to
    /// sleep, and a break the moment a host command queues so a browse never starves the
    /// worker. Returns the next nav destination (`None` = back to idle Home).
    #[inline(never)]
    pub(super) fn run_apps(&mut self) -> Option<NavTab> {
        let view = self.load_apps();
        self.paint_tab(cfbk_ui::TabView::Apps(&view));
        self.touch
            .wait_release(Instant::now(), Duration::from_millis(MENU_INACTIVITY_MS));
        let idle_limit = Duration::from_millis(MENU_INACTIVITY_MS);
        let mut last = Instant::now();
        let next = loop {
            if self.sleep_button_pressed() {
                break None;
            }
            if let Some(p) = self.touch.read() {
                last = Instant::now();
                if let Some(entry) = cfbk_ui::hit_apps(p) {
                    // Out-of-line applet entry points keep each detail view's
                    // scene off the stack while the chooser itself is drawn.
                    let leave = match entry {
                        AppEntry::OpenPgp => self.run_openpgp(),
                        AppEntry::Piv => self.run_piv(),
                        AppEntry::Oath => self.run_oath(),
                    };
                    if self.asleep {
                        break None;
                    }
                    if leave.is_some() {
                        break leave;
                    }
                    // Back from an applet: re-snapshot (a host op may have run while parked)
                    // and repaint the chooser.
                    let view = self.load_apps();
                    self.paint_tab(cfbk_ui::TabView::Apps(&view));
                    self.touch.wait_release(Instant::now(), idle_limit);
                    last = Instant::now();
                    continue;
                } else if let Some(tab) = cfbk_ui::hit_nav(p) {
                    match tab {
                        NavTab::Apps => {}
                        NavTab::Home => break None,
                        NavTab::Passkeys => break Some(NavTab::Passkeys),
                        NavTab::Settings => break Some(NavTab::Settings),
                    }
                }
                self.touch.wait_release(last, idle_limit);
            }
            if self.hooks.host_request_pending_after(last) || last.elapsed() >= idle_limit {
                break None;
            }
            block_for(Duration::from_millis(TOUCH_POLL_MS));
        };
        self.end_modal();
        next
    }

    /// Build the OpenPGP overview from the applet's plaintext metadata (no PIN / DEK).
    fn load_openpgp(&self) -> cfbk_ui::OpenpgpView {
        let mut fs = self.cells.fs.borrow_mut();
        let info = cfbk_openpgp::info::read_info(&mut fs);
        let mut slots = [cfbk_ui::PgpSlotRow::default(); 3];
        for (i, s) in info.slots.iter().enumerate() {
            slots[i] = cfbk_ui::PgpSlotRow {
                present: s.present,
                algo: if s.present {
                    Label::clamp(s.algo.label().as_bytes())
                } else {
                    Label::default()
                },
                touch: s.touch,
            };
        }
        let cardholder_name = Label::clamp(cfbk_openpgp::info::read_cardholder(&mut fs).name());
        cfbk_ui::OpenpgpView {
            slots,
            cardholder_name,
            sig_count: info.sig_count,
            pw1: info.pw1_retries,
            pw3: info.pw3_retries,
        }
    }

    /// Build the OpenPGP card-holder detail (name / login / URL / language), all plaintext.
    fn load_openpgp_cardholder(&self) -> cfbk_ui::CardholderView {
        let mut fs = self.cells.fs.borrow_mut();
        let ch = cfbk_openpgp::info::read_cardholder(&mut fs);
        cfbk_ui::CardholderView {
            name: Label::clamp(ch.name()),
            login: Label::clamp(ch.login()),
            url: Label::clamp(ch.url()),
            lang: Label::clamp(ch.lang()),
            any: ch.any(),
        }
    }

    /// Build one OpenPGP key's detail (algorithm / touch / fingerprint).
    fn load_openpgp_key(&self, slot: usize) -> cfbk_ui::PgpKeyView {
        let mut fs = self.cells.fs.borrow_mut();
        let s = cfbk_openpgp::info::read_info(&mut fs).slots[slot];
        cfbk_ui::PgpKeyView {
            slot: slot as u8,
            present: s.present,
            algo: Label::clamp(s.algo.label().as_bytes()),
            touch: s.touch,
            created: s.created,
            fingerprint: s.fingerprint.unwrap_or([0u8; 20]),
            has_fp: s.fingerprint.is_some(),
        }
    }

    /// The OpenPGP overview (read-only): the three key slots + a drill-in to each present
    /// slot's detail. Same modal shape as [`Self::run_apps`]; `None` returns to the Apps
    /// chooser, `Some(tab)` leaves the hub to that tab.
    #[inline(never)]
    fn run_openpgp(&mut self) -> Option<NavTab> {
        let view = self.load_openpgp();
        let _ = cfbk_ui::render_openpgp(&mut self.frame(), &view);
        self.shown = None;
        self.touch
            .wait_release(Instant::now(), Duration::from_millis(MENU_INACTIVITY_MS));
        let idle_limit = Duration::from_millis(MENU_INACTIVITY_MS);
        let mut last = Instant::now();
        let next = loop {
            if self.sleep_button_pressed() {
                break None;
            }
            if let Some(p) = self.touch.read() {
                last = Instant::now();
                if cfbk_ui::hit_title_back(p) {
                    break None;
                }
                if let Some(i) = cfbk_ui::hit_list(p, cfbk_ui::PK_LIST_TOP, cfbk_ui::OPENPGP_ROWS) {
                    // Rows 0..2 are the key slots (each drills in — an empty slot's detail
                    // explains its role); row 3 opens the card-holder detail.
                    if (i as usize) < view.slots.len() {
                        self.run_openpgp_key(i as usize);
                    } else {
                        self.run_openpgp_cardholder();
                    }
                    if self.asleep {
                        break None;
                    }
                    let _ = cfbk_ui::render_openpgp(&mut self.frame(), &view);
                    self.shown = None;
                    self.touch.wait_release(Instant::now(), idle_limit);
                    last = Instant::now();
                    continue;
                } else if let Some(tab) = cfbk_ui::hit_nav(p) {
                    match tab {
                        NavTab::Apps => break None,
                        NavTab::Home => break Some(NavTab::Home),
                        NavTab::Passkeys => break Some(NavTab::Passkeys),
                        NavTab::Settings => break Some(NavTab::Settings),
                    }
                }
                self.touch.wait_release(last, idle_limit);
            }
            if self.hooks.host_request_pending_after(last) || last.elapsed() >= idle_limit {
                break None;
            }
            block_for(Duration::from_millis(TOUCH_POLL_MS));
        };
        self.end_modal();
        next
    }

    /// One OpenPGP key's detail screen (back-only, no nav). Read-only; back chevron / power
    /// button / a queued host command / inactivity all return to the overview.
    fn run_openpgp_key(&mut self, slot: usize) {
        let view = self.load_openpgp_key(slot);
        let _ = cfbk_ui::render_openpgp_key(&mut self.frame(), &view);
        self.shown = None;
        self.touch
            .wait_release(Instant::now(), Duration::from_millis(MENU_INACTIVITY_MS));
        let idle_limit = Duration::from_millis(MENU_INACTIVITY_MS);
        let mut last = Instant::now();
        loop {
            if self.sleep_button_pressed() {
                break;
            }
            if let Some(p) = self.touch.read() {
                last = Instant::now();
                if cfbk_ui::hit_title_back(p) {
                    break;
                }
                self.touch.wait_release(last, idle_limit);
            }
            if self.hooks.host_request_pending_after(last) || last.elapsed() >= idle_limit {
                break;
            }
            block_for(Duration::from_millis(TOUCH_POLL_MS));
        }
        self.end_modal();
    }

    /// The OpenPGP card-holder detail screen (back-only, no nav). Read-only; back chevron /
    /// power button / a queued host command / inactivity all return to the overview.
    fn run_openpgp_cardholder(&mut self) {
        let view = self.load_openpgp_cardholder();
        let _ = cfbk_ui::render_openpgp_cardholder(&mut self.frame(), &view);
        self.shown = None;
        self.touch
            .wait_release(Instant::now(), Duration::from_millis(MENU_INACTIVITY_MS));
        let idle_limit = Duration::from_millis(MENU_INACTIVITY_MS);
        let mut last = Instant::now();
        loop {
            if self.sleep_button_pressed() {
                break;
            }
            if let Some(p) = self.touch.read() {
                last = Instant::now();
                if cfbk_ui::hit_title_back(p) {
                    break;
                }
                self.touch.wait_release(last, idle_limit);
            }
            if self.hooks.host_request_pending_after(last) || last.elapsed() >= idle_limit {
                break;
            }
            block_for(Duration::from_millis(TOUCH_POLL_MS));
        }
        self.end_modal();
    }

    /// Build the PIV overview from the applet's slot metadata (no PIN / management key).
    fn load_piv(&self) -> cfbk_ui::PivView {
        let mut fs = self.cells.fs.borrow_mut();
        let info = cfbk_piv::info::read_info(&mut fs);
        let mut slots = [cfbk_ui::PivSlotRow::default(); 4];
        for (i, s) in info.slots.iter().enumerate() {
            slots[i] = cfbk_ui::PivSlotRow {
                slot: s.slot,
                present: s.present,
                cert: s.cert,
                algo: if s.present {
                    Label::clamp(cfbk_piv::info::algo_name(s.algo).as_bytes())
                } else {
                    Label::default()
                },
            };
        }
        let extra = cfbk_piv::info::extra_count(&mut fs);
        cfbk_ui::PivView {
            slots,
            extra,
            pin: info.pin_retries,
            puk: info.puk_retries,
        }
    }

    /// Build one PIV slot's detail (algorithm / policies / origin / cert) by wire slot —
    /// any slot, primary or retired / F9.
    fn load_piv_slot(&self, slot: u8) -> cfbk_ui::PivSlotView {
        let mut fs = self.cells.fs.borrow_mut();
        let s = cfbk_piv::info::read_slot(&mut fs, slot);
        cfbk_ui::PivSlotView {
            slot: s.slot,
            present: s.present,
            cert: s.cert,
            algo: Label::clamp(cfbk_piv::info::algo_name(s.algo).as_bytes()),
            pin_policy: Label::clamp(cfbk_piv::info::pin_policy_name(s.pin_policy).as_bytes()),
            touch_policy: Label::clamp(cfbk_piv::info::touch_policy_name(s.touch_policy).as_bytes()),
            origin: Label::clamp(cfbk_piv::info::origin_name(s.origin).as_bytes()),
        }
    }

    /// The PIV overview (read-only): the four primary slots + a drill-in to each populated
    /// slot's detail. Mirrors [`Self::run_openpgp`].
    #[inline(never)]
    fn run_piv(&mut self) -> Option<NavTab> {
        let view = self.load_piv();
        let _ = cfbk_ui::render_piv(&mut self.frame(), &view);
        self.shown = None;
        self.touch
            .wait_release(Instant::now(), Duration::from_millis(MENU_INACTIVITY_MS));
        let idle_limit = Duration::from_millis(MENU_INACTIVITY_MS);
        let mut last = Instant::now();
        let next = loop {
            if self.sleep_button_pressed() {
                break None;
            }
            if let Some(p) = self.touch.read() {
                last = Instant::now();
                if cfbk_ui::hit_title_back(p) {
                    break None;
                }
                if let Some(i) = cfbk_ui::hit_list(p, cfbk_ui::PK_LIST_TOP, cfbk_ui::PIV_ROWS) {
                    // Rows 0..3 are the primary slots (each drills in — an empty slot's
                    // detail explains its role); row 4 opens the retired / F9 screen.
                    if (i as usize) < view.slots.len() {
                        self.run_piv_slot(view.slots[i as usize].slot);
                    } else {
                        self.run_piv_extra();
                    }
                    if self.asleep {
                        break None;
                    }
                    let view = self.load_piv();
                    let _ = cfbk_ui::render_piv(&mut self.frame(), &view);
                    self.shown = None;
                    self.touch.wait_release(Instant::now(), idle_limit);
                    last = Instant::now();
                    continue;
                } else if let Some(tab) = cfbk_ui::hit_nav(p) {
                    match tab {
                        NavTab::Apps => break None,
                        NavTab::Home => break Some(NavTab::Home),
                        NavTab::Passkeys => break Some(NavTab::Passkeys),
                        NavTab::Settings => break Some(NavTab::Settings),
                    }
                }
                self.touch.wait_release(last, idle_limit);
            }
            if self.hooks.host_request_pending_after(last) || last.elapsed() >= idle_limit {
                break None;
            }
            block_for(Duration::from_millis(TOUCH_POLL_MS));
        };
        self.end_modal();
        next
    }

    /// One PIV slot's detail screen (back-only, no nav). Read-only. `slot` is the wire
    /// reference (primary `0x9A…`, retired `0x82…0x95`, or F9).
    fn run_piv_slot(&mut self, slot: u8) {
        let view = self.load_piv_slot(slot);
        let _ = cfbk_ui::render_piv_slot(&mut self.frame(), &view);
        self.shown = None;
        self.touch
            .wait_release(Instant::now(), Duration::from_millis(MENU_INACTIVITY_MS));
        let idle_limit = Duration::from_millis(MENU_INACTIVITY_MS);
        let mut last = Instant::now();
        loop {
            if self.sleep_button_pressed() {
                break;
            }
            if let Some(p) = self.touch.read() {
                last = Instant::now();
                if cfbk_ui::hit_title_back(p) {
                    break;
                }
                self.touch.wait_release(last, idle_limit);
            }
            if self.hooks.host_request_pending_after(last) || last.elapsed() >= idle_limit {
                break;
            }
            block_for(Duration::from_millis(TOUCH_POLL_MS));
        }
        self.end_modal();
    }

    /// Build one page of the "Retired & F9" list: every populated retired slot + F9, then a
    /// trailing "Generate key" action row when a retired slot is free. Returns the kept count
    /// and the true total (slots + the optional action).
    fn load_piv_extra(&self, rows: &mut [cfbk_ui::PivExtraRow], page: u16) -> (usize, u16) {
        let mut fs = self.cells.fs.borrow_mut();
        let mut slots = [cfbk_piv::info::PivSlot::default(); cfbk_piv::info::MAX_EXTRA_SLOTS];
        let nslots = cfbk_piv::info::read_extra(&mut fs, &mut slots);
        let can_gen = cfbk_piv::info::next_free_retired(&mut fs).is_some();
        let total = nslots + can_gen as usize;
        let offset = page as usize * cfbk_ui::PK_ROWS_MAX;
        let mut n = 0;
        let mut i = offset;
        while i < total && n < rows.len() {
            rows[n] = if i < nslots {
                let s = slots[i];
                cfbk_ui::PivExtraRow {
                    slot: s.slot,
                    present: s.present,
                    cert: s.cert,
                    algo: if s.present {
                        Label::clamp(cfbk_piv::info::algo_name(s.algo).as_bytes())
                    } else {
                        Label::default()
                    },
                    generate: false,
                }
            } else {
                cfbk_ui::PivExtraRow {
                    generate: true,
                    ..Default::default()
                }
            };
            n += 1;
            i += 1;
        }
        (n, total.min(u16::MAX as usize) as u16)
    }

    /// The "Retired & F9" screen (back-only): the populated retired slots + F9, paged, each
    /// drilling into the shared slot-detail, plus a "Generate key" action when a slot is free.
    /// Mirrors [`Self::run_oath`] — pager, sleep, host-yield; no nav (a sub-screen of PIV).
    fn run_piv_extra(&mut self) {
        let mut rows = [cfbk_ui::PivExtraRow::default(); cfbk_ui::PK_ROWS_MAX];
        let mut page: u16 = 0;
        let (mut n, mut total) = self.load_piv_extra(&mut rows, page);
        let _ = cfbk_ui::render_piv_extra(&mut self.frame(), &rows[..n], page, total);
        self.shown = None;
        let idle_limit = Duration::from_millis(MENU_INACTIVITY_MS);
        self.touch.wait_release(Instant::now(), idle_limit);
        let mut last = Instant::now();
        loop {
            if self.sleep_button_pressed() {
                break;
            }
            if let Some(p) = self.touch.read() {
                last = Instant::now();
                if cfbk_ui::hit_title_back(p) {
                    break;
                }
                if let Some(k) = cfbk_ui::hit_pager(p) {
                    let next_page = paged(page, total, k);
                    if next_page != page {
                        page = next_page;
                        let r = self.load_piv_extra(&mut rows, page);
                        n = r.0;
                        total = r.1;
                        let _ = cfbk_ui::render_piv_extra_page(
                            &mut self.damage_frame(),
                            &rows[..n],
                            page,
                            total,
                        );
                    }
                    self.touch.wait_release(last, idle_limit);
                    last = Instant::now();
                    continue;
                }
                if let Some(i) = cfbk_ui::hit_list(p, cfbk_ui::PK_LIST_TOP, n as u16) {
                    let row = rows[i as usize];
                    if row.generate {
                        self.run_piv_generate();
                    } else {
                        self.run_piv_slot(row.slot);
                    }
                    if self.asleep {
                        break;
                    }
                    let r = self.load_piv_extra(&mut rows, page);
                    n = r.0;
                    total = r.1;
                    let _ = cfbk_ui::render_piv_extra(&mut self.frame(), &rows[..n], page, total);
                    self.shown = None;
                    self.touch.wait_release(Instant::now(), idle_limit);
                    last = Instant::now();
                    continue;
                }
                self.touch.wait_release(last, idle_limit);
            }
            if self.hooks.host_request_pending_after(last) || last.elapsed() >= idle_limit {
                break;
            }
            block_for(Duration::from_millis(TOUCH_POLL_MS));
        }
        self.end_modal();
    }

    /// The on-device PIV key-generate flow (from the "Retired & F9" screen's Generate row):
    /// target the next free retired slot, gate on the device PIN (when set), pick an EC curve,
    /// require a deliberate hold, then generate + seal the key. EC only — RSA's prime search
    /// would block the panel. Physical presence here is the authorisation (no management key),
    /// and generation only ever *adds* a key to an empty slot. Returns when done or cancelled.
    fn run_piv_generate(&mut self) {
        let idle_limit = Duration::from_millis(MENU_INACTIVITY_MS);
        self.touch.wait_release(Instant::now(), idle_limit);
        let Some(slot) = cfbk_piv::info::next_free_retired(&mut self.cells.fs.borrow_mut()) else {
            return;
        };
        // PIN gate first (when set) so the chooser doesn't flash behind the pad.
        if !self.local_pin_gate(PinScope::Device) {
            return;
        }
        let Some(algo) = self.piv_pick_algo(slot) else {
            return;
        };
        // A deliberate hold before the write.
        let _ = cfbk_ui::render_piv_keygen_confirm(
            &mut self.frame(),
            slot,
            cfbk_piv::info::algo_name(algo),
        );
        self.shown = None;
        self.touch.wait_release(Instant::now(), idle_limit);
        let fill = self.theme.palette().accent_fill;
        if !self.hold_to_confirm("Hold to generate", fill) {
            return;
        }
        if self.piv_store_generated(algo) {
            self.show_success(SuccessKind::Generated, Some(SUCCESS_POP_MS));
        }
    }

    /// Poll a list screen until a row is tapped, the title-bar back chevron is hit,
    /// or the modal is over (the power button, a queued host command, inactivity).
    /// The two levels of the keygen chooser polled identically and differed only in
    /// what they did with the answer.
    fn pick_row(&mut self, top: u16, rows: u16) -> Pick {
        let idle_limit = Duration::from_millis(MENU_INACTIVITY_MS);
        self.touch.wait_release(Instant::now(), idle_limit);
        let mut last = Instant::now();
        loop {
            if self.sleep_button_pressed() {
                return Pick::Leave;
            }
            if let Some(p) = self.touch.read() {
                last = Instant::now();
                if cfbk_ui::hit_title_back(p) {
                    return Pick::Back;
                }
                if let Some(i) = cfbk_ui::hit_list(p, top, rows) {
                    return Pick::Row(i);
                }
                self.touch.wait_release(last, idle_limit);
            }
            if self.hooks.host_request_pending_after(last) || last.elapsed() >= idle_limit {
                return Pick::Leave;
            }
            block_for(Duration::from_millis(TOUCH_POLL_MS));
        }
    }

    /// The algorithm chooser: the curves are instant, so they are one tap; the RSA
    /// row drills into a size sub-picker whose back chevron returns here. `None`
    /// when the user left without choosing.
    fn piv_pick_algo(&mut self, slot: u8) -> Option<u8> {
        loop {
            let _ = cfbk_ui::render_piv_keygen_pick(&mut self.frame(), slot);
            self.shown = None;
            match self.pick_row(cfbk_ui::PIV_KEYGEN_PICK_TOP, cfbk_ui::PIV_KEYGEN_PICK_ROWS) {
                Pick::Leave | Pick::Back => return None,
                Pick::Row(0) => return Some(cfbk_piv::files::ALGO_ECCP256),
                Pick::Row(1) => return Some(cfbk_piv::files::ALGO_ECCP384),
                Pick::Row(2) => return Some(cfbk_piv::files::ALGO_ED25519),
                Pick::Row(3) => return Some(cfbk_piv::files::ALGO_X25519),
                // The RSA row: fall through to the size sub-picker.
                Pick::Row(_) => {}
            }
            let _ = cfbk_ui::render_piv_keygen_rsa_pick(&mut self.frame(), slot);
            self.shown = None;
            match self.pick_row(cfbk_ui::PIV_KEYGEN_PICK_TOP, cfbk_ui::PIV_RSA_PICK_ROWS) {
                Pick::Leave => return None,
                // Backed out of the sub-picker — re-show the main chooser.
                Pick::Back => continue,
                Pick::Row(0) => return Some(cfbk_piv::files::ALGO_RSA2048),
                Pick::Row(1) => return Some(cfbk_piv::files::ALGO_RSA3072),
                Pick::Row(_) => return Some(cfbk_piv::files::ALGO_RSA4096),
            }
        }
    }

    /// Generate into the next free retired slot and seal it. The free slot is
    /// re-checked under the borrow, in case state moved while the chooser was open.
    ///
    /// The keygen + seal holds the dev/rng/fs borrows across a synchronous, no-await
    /// span, so the worker cannot preempt and the borrows stay safe.
    fn piv_store_generated(&mut self, algo: u8) -> bool {
        let rsa_nbits = match algo {
            cfbk_piv::files::ALGO_RSA2048 => Some(2048usize),
            cfbk_piv::files::ALGO_RSA3072 => Some(3072),
            cfbk_piv::files::ALGO_RSA4096 => Some(4096),
            _ => None,
        };
        let Some(nbits) = rsa_nbits else {
            // EC / Ed25519 / X25519 are instant.
            let mkek = read_fused(self.cells.keys.mkek_source);
            let Some(dev) = self.cells.keys.device(&mkek) else {
                return false;
            };
            let mut rng = self.cells.rng.borrow_mut();
            let mut fs = self.cells.fs.borrow_mut();
            return match cfbk_piv::info::next_free_retired(&mut fs) {
                Some(s) => {
                    cfbk_piv::info::generate_slot_key(&dev, &mut fs, &mut *rng, s, algo).is_ok()
                }
                None => false,
            };
        };
        let Some(key) = self.piv_search_rsa(nbits) else {
            return false;
        };
        let mkek = read_fused(self.cells.keys.mkek_source);
        let Some(dev) = self.cells.keys.device(&mkek) else {
            return false;
        };
        let mut rng = self.cells.rng.borrow_mut();
        let mut fs = self.cells.fs.borrow_mut();
        match cfbk_piv::info::next_free_retired(&mut fs) {
            Some(s) => cfbk_piv::info::store_retired_rsa(&dev, &mut fs, &mut *rng, s, &key).is_ok(),
            None => false,
        }
    }

    /// RSA's prime search is slow (seconds for 2048, up to minutes for 4096): paint
    /// a "generating" screen, then run it dual-core. The search is a blocking
    /// busy-loop (no await), so the panel cannot repaint on its own — instead the
    /// search's per-candidate hook spins the indicator arc (throttled to
    /// [`KEYGEN_SPIN_MS`]) so it reads as actively working, not hung. USB + CCID
    /// keepalives stay interrupt-driven.
    fn piv_search_rsa(
        &mut self,
        nbits: usize,
    ) -> Option<alloc::boxed::Box<cfbk_openpgp::keys::RsaKey>> {
        let _ = cfbk_ui::render_piv_keygen_working(&mut self.frame());
        self.shown = None;
        let mut rng = self.cells.rng.borrow_mut();
        let Ui {
            panel,
            hooks,
            theme,
            ..
        } = &mut *self.ui;
        let mut spin = cfbk_ui::STATUS_ARC_START;
        let mut last_paint = Instant::now();
        let mut tick = || {
            if last_paint.elapsed() >= Duration::from_millis(KEYGEN_SPIN_MS) {
                spin = spin.wrapping_add(SPIN_STEP_DEG);
                assert!(
                    cfbk_ui::render_status_arc(
                        &mut cfbk_ui::theme::Direct::new(panel, theme.palette()),
                        StatusKind::Processing,
                        spin
                    )
                    .is_ok(),
                    "direct display presentation failed"
                );
                last_paint = Instant::now();
            }
        };
        hooks.rsa_search_progress(nbits, &mut *rng, &mut tick)
    }

    /// Enumerate stored OATH credentials into `rows` (one page), returning the kept count
    /// and the true total. Each credential is device-unsealed inside the enumerator (the
    /// display never holds the secret); borrow-safe like [`Self::load_rps`].
    fn load_oath(&self, rows: &mut [cfbk_ui::OathRow], page: u16) -> (usize, u16) {
        let mkek = read_fused(self.cells.keys.mkek_source);
        let Some(dev) = self.cells.keys.device(&mkek) else {
            return (0, 0);
        };
        let offset = page as usize * cfbk_ui::PK_ROWS_MAX;
        let mut fs = self.cells.fs.borrow_mut();
        let mut idx = 0usize;
        let mut n = 0usize;
        let total = cfbk_oath::for_each_cred(&dev, &mut fs, |c| {
            if idx >= offset && n < rows.len() {
                rows[n] = cfbk_ui::OathRow {
                    name: Label::clamp(c.name),
                    hotp: c.hotp,
                    touch: c.touch,
                };
                n += 1;
            }
            idx += 1;
        });
        (n, total.min(u16::MAX as usize) as u16)
    }

    /// The OATH list (read-only): one row per stored credential, paged. No code is shown
    /// (the device has no clock for TOTP); the footer points at the host app. Mirrors
    /// [`Self::run_passkeys`] — pager, nav, sleep, host-yield.
    #[inline(never)]
    fn run_oath(&mut self) -> Option<NavTab> {
        let mut rows = [cfbk_ui::OathRow::default(); cfbk_ui::PK_ROWS_MAX];
        let mut page: u16 = 0;
        let (mut n, mut total) = self.load_oath(&mut rows, page);
        let _ = cfbk_ui::render_oath(&mut self.frame(), &rows[..n], page, total);
        self.shown = None;
        self.touch
            .wait_release(Instant::now(), Duration::from_millis(MENU_INACTIVITY_MS));
        let idle_limit = Duration::from_millis(MENU_INACTIVITY_MS);
        let mut last = Instant::now();
        let next = loop {
            if self.sleep_button_pressed() {
                break None;
            }
            if let Some(p) = self.touch.read() {
                last = Instant::now();
                if cfbk_ui::hit_title_back(p) {
                    break None;
                }
                if let Some(k) = cfbk_ui::hit_pager(p) {
                    let next_page = paged(page, total, k);
                    if next_page != page {
                        page = next_page;
                        let r = self.load_oath(&mut rows, page);
                        n = r.0;
                        total = r.1;
                        let _ = cfbk_ui::render_oath_page(
                            &mut self.damage_frame(),
                            &rows[..n],
                            page,
                            total,
                        );
                    }
                    self.touch.wait_release(last, idle_limit);
                    last = Instant::now();
                    continue;
                }
                if let Some(i) = cfbk_ui::hit_list(p, cfbk_ui::PK_LIST_TOP, n as u16) {
                    // Drill into the credential's detail (paged index → global position).
                    self.run_oath_cred(page as usize * cfbk_ui::PK_ROWS_MAX + i as usize);
                    if self.asleep {
                        break None;
                    }
                    let r = self.load_oath(&mut rows, page);
                    n = r.0;
                    total = r.1;
                    let _ = cfbk_ui::render_oath(&mut self.frame(), &rows[..n], page, total);
                    self.shown = None;
                    self.touch.wait_release(Instant::now(), idle_limit);
                    last = Instant::now();
                    continue;
                }
                if let Some(tab) = cfbk_ui::hit_nav(p) {
                    match tab {
                        NavTab::Apps => break None,
                        NavTab::Home => break Some(NavTab::Home),
                        NavTab::Passkeys => break Some(NavTab::Passkeys),
                        NavTab::Settings => break Some(NavTab::Settings),
                    }
                }
                self.touch.wait_release(last, idle_limit);
            }
            if self.hooks.host_request_pending_after(last) || last.elapsed() >= idle_limit {
                break None;
            }
            block_for(Duration::from_millis(TOUCH_POLL_MS));
        };
        self.end_modal();
        next
    }

    /// Build one OATH credential's detail by its global list position. Re-enumerates (the
    /// display holds no secret), clamps the picked credential's metadata for display.
    fn load_oath_cred(&self, idx: usize) -> cfbk_ui::OathDetailView {
        let mkek = read_fused(self.cells.keys.mkek_source);
        let Some(dev) = self.cells.keys.device(&mkek) else {
            return cfbk_ui::OathDetailView::default();
        };
        let mut fs = self.cells.fs.borrow_mut();
        let mut view = cfbk_ui::OathDetailView::default();
        let mut i = 0usize;
        cfbk_oath::for_each_cred(&dev, &mut fs, |c| {
            if i == idx {
                view = cfbk_ui::OathDetailView {
                    name: Label::clamp(c.name),
                    hotp: c.hotp,
                    algo: Label::clamp(cfbk_oath::algo_name(c.algo).as_bytes()),
                    digits: c.digits,
                    period: c.period,
                    touch: c.touch,
                };
            }
            i += 1;
        });
        view
    }

    /// One OATH credential's detail screen (back-only, no nav). Read-only; back chevron /
    /// power button / a queued host command / inactivity all return to the list.
    fn run_oath_cred(&mut self, idx: usize) {
        let view = self.load_oath_cred(idx);
        let _ = cfbk_ui::render_oath_cred(&mut self.frame(), &view);
        self.shown = None;
        self.touch
            .wait_release(Instant::now(), Duration::from_millis(MENU_INACTIVITY_MS));
        let idle_limit = Duration::from_millis(MENU_INACTIVITY_MS);
        let mut last = Instant::now();
        loop {
            if self.sleep_button_pressed() {
                break;
            }
            if let Some(p) = self.touch.read() {
                last = Instant::now();
                if cfbk_ui::hit_title_back(p) {
                    break;
                }
                self.touch.wait_release(last, idle_limit);
            }
            if self.hooks.host_request_pending_after(last) || last.elapsed() >= idle_limit {
                break;
            }
            block_for(Duration::from_millis(TOUCH_POLL_MS));
        }
        self.end_modal();
    }

    /// Repaint the current page and leave the ambient refresh to tab exit.
    fn render_list(&mut self, rows: &[RpRow], page: u16, total: u16) {
        self.paint_tab(cfbk_ui::TabView::Passkeys { rows, page, total });
    }

    /// Enumerate resident RPs into `rows` (+ their rpIdHashes into `hashes`), returning
    /// the kept count and the true total. Reads + decrypts from the shared store; the
    /// seed is loaded and zeroized inside the enumerator (the display never holds it).
    fn load_rps(&self, rows: &mut [RpRow], hashes: &mut [[u8; 32]], page: u16) -> (usize, u16) {
        let mkek = read_fused(self.cells.keys.mkek_source);
        let Some(dev) = self.cells.keys.device(&mkek) else {
            return (0, 0);
        };
        let offset = page as usize * cfbk_ui::PK_ROWS_MAX;
        let mut store = self.cells.fs.borrow_mut();
        let mut idx = 0usize;
        let mut n = 0usize;
        let total = cfbk_fido::passkeys::for_each_rp(&dev, &mut *store, |rp| {
            if idx >= offset && n < rows.len() {
                rows[n] = RpRow {
                    // Domain: keep the registrable-domain suffix, not the head, so a
                    // padded look-alike rpId can't impersonate a service on the list,
                    // service-detail title and Confirm-Delete card (matches the ceremony).
                    id: Label::clamp_domain(rp.rp_id.as_bytes()),
                    nick: rp
                        .nickname
                        .map(|s| Label::clamp(s.as_bytes()))
                        .unwrap_or_default(),
                    accounts: rp.count,
                };
                hashes[n] = rp.rp_id_hash;
                n += 1;
            }
            idx += 1;
        });
        (n, total.min(u16::MAX as usize) as u16)
    }

    /// Snapshot the most recent journal events for the audit log, newest first. Each
    /// `EV_*` code maps to its display [`cfbk_ui::AuditKind`], and an entry from the
    /// **current** power cycle also carries how long ago it happened — the journal
    /// stamps [`Hooks::attach_elapsed_ms`], which resets each boot, so a boot
    /// entry marks the session boundary and older rows show no time (no wall clock).
    /// Borrow-safe like [`Self::load_rps`] (the worker is parked while this modal runs).
    fn load_events(&self, rows: &mut [AuditRow], page: u16) -> (usize, u16) {
        let mkek = read_fused(self.cells.keys.mkek_source);
        let Some(dev) = self.cells.keys.device(&mkek) else {
            return (0, 0);
        };
        // Cap the live clock at the journal's own resolution: `build_entry` saturates the
        // stored `uptime_ms` to `u32::MAX`, so after ~49.7 days of continuous uptime both
        // sides saturate together and a just-logged event still reads "now" rather than a
        // delta measured from the saturation point.
        let now_ms = self.hooks.attach_elapsed_ms().min(u32::MAX as u64);
        let offset = page as usize * cfbk_ui::PK_ROWS_MAX;
        let mut store = self.cells.fs.borrow_mut();
        let mut idx = 0usize;
        let mut n = 0usize;
        let mut current_session = true;
        let total = cfbk_fido::journal::for_each_event(&dev, &mut *store, |e| {
            if idx >= offset && n < rows.len() {
                let secs_ago = if current_session && (e.uptime_ms as u64) <= now_ms {
                    Some(((now_ms - e.uptime_ms as u64) / 1000) as u32)
                } else {
                    None
                };
                rows[n] = AuditRow {
                    kind: audit_kind(e.event),
                    secs_ago,
                };
                n += 1;
            }
            // Track the boot boundary for EVERY visited entry (including newer ones skipped
            // before the page window), so the current-session flag is correct by the time we
            // reach the page.
            if e.event == cfbk_fido::journal::EV_BOOT {
                current_session = false; // everything older is a prior power cycle
            }
            idx += 1;
            n < rows.len() // stop once the page is full (older entries needn't be visited)
        });
        (n, total.min(u16::MAX as u32) as u16)
    }

    /// The read-only on-device audit log (Settings → Security → Audit log): snapshot the
    /// current page of journal events and show them until the back chevron, the power
    /// button (sleeps + locks), a queued host command, or the inactivity timeout. The
    /// pager arrows page through a longer log. Synchronous like the other browse modals
    /// (the worker is parked); read-only, so no tap mutates anything. After a power-button
    /// sleep the caller ([`Self::run_settings`]) sees `asleep` and unwinds without
    /// repainting over the blanked panel.
    pub(super) fn run_auditlog(&mut self) {
        let mut rows = [AuditRow::default(); cfbk_ui::PK_ROWS_MAX];
        let mut page: u16 = 0;
        // Journalling is opt-in and an empty page looks identical either way, so read the
        // marker `journal::is_enabled` keys off and let the screen tell an idle journal
        // from one that was never running. Fixed here: only the host can toggle it.
        let logging = self
            .cells
            .fs
            .borrow_mut()
            .has_data(cfbk_fido::consts::EF_AUDIT_ENABLED);
        let (mut n, mut total) = self.load_events(&mut rows, page);
        let _ = cfbk_ui::render_audit_log(&mut self.frame(), &rows[..n], page, total, logging);
        self.shown = None;
        let idle_limit = Duration::from_millis(MENU_INACTIVITY_MS);
        self.touch.wait_release(Instant::now(), idle_limit);
        let mut last = Instant::now();
        loop {
            if self.sleep_button_pressed() {
                return;
            }
            if let Some(p) = self.touch.read() {
                last = Instant::now();
                if cfbk_ui::hit_title_back(p) {
                    return;
                }
                if let Some(k) = cfbk_ui::hit_pager(p) {
                    let next_page = paged(page, total, k);
                    if next_page != page {
                        page = next_page;
                        let r = self.load_events(&mut rows, page);
                        n = r.0;
                        total = r.1;
                        let _ = cfbk_ui::render_audit_page(
                            &mut self.damage_frame(),
                            &rows[..n],
                            page,
                            total,
                            logging,
                        );
                    }
                    self.touch.wait_release(last, idle_limit);
                    last = Instant::now();
                    continue;
                }
                self.touch.wait_release(last, idle_limit);
            }
            if self.hooks.host_request_pending_after(last) || last.elapsed() >= idle_limit {
                return;
            }
            block_for(Duration::from_millis(TOUCH_POLL_MS));
        }
    }
}

#[cfg(test)]
#[path = "applets_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "applets_browse_tests.rs"]
mod browse_tests;

#[cfg(test)]
#[path = "applets_keygen_tests.rs"]
mod keygen_tests;

#[cfg(test)]
#[path = "applets_passkeys_tests.rs"]
mod passkeys_tests;

#[cfg(test)]
#[path = "applets_audit_tests.rs"]
mod audit_tests;
