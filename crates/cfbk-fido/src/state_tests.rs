// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use crate::consts::{CM_ENUMERATE_RPS_NEXT, PIN_MISMATCH_LIMIT};
use crate::credmgmt::cred_mgmt;
use crate::error::{CtapError, CtapResult};
use crate::{AState, AlwaysConfirm, Ctx};
use cfbk_crypto::Device;
use cfbk_fs::Fs;
use cfbk_fs::storage::ram::RamStorage;

struct SeqRng(u64);
impl Rng for SeqRng {
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (self.0 >> 33) as u8;
        }
    }
}

fn dev() -> Device<'static> {
    Device {
        serial_hash: &[0xAB; 32],
        serial_id: &[1, 2, 3, 4, 5, 6, 7, 8],
        otp_key: None,
        latched: false,
    }
}

#[test]
fn credential_walk_requires_its_owner_and_an_unspent_cursor() {
    let mut state = FidoState::new();
    state.cm.channel = 7;
    state.cm.cred_total = 2;
    state.cm.cred_counter = 2;
    assert!(state.cm.may_walk_creds(7));
    assert!(!state.cm.may_walk_creds(8));
    assert!(state.cm.walking());
    state.cm.cred_counter = 3;
    assert!(!state.cm.may_walk_creds(7));
    assert!(!state.cm.walking());
    state.cm.rp_total = 1;
    assert!(state.cm.walking());
}

#[test]
fn token_presence_flag_requires_a_live_token() {
    let mut state = FidoState::new();
    for (live, present, expected) in [
        (false, true, false),
        (true, false, false),
        (true, true, true),
    ] {
        state.paut.in_use = live;
        state.paut.user_present = present;
        assert_eq!(state.user_present(), expected);
    }
    state.stop_using_token();
    assert!(!state.user_present());
}

#[test]
fn ephemeral_generation_retries_invalid_scalars_and_caches_the_accepted_point() {
    struct RejectFirst(usize);
    impl Rng for RejectFirst {
        fn fill(&mut self, out: &mut [u8]) {
            out.fill(match self.0 {
                0 => 0,
                1 => 0xff,
                _ => 1,
            });
            self.0 += 1;
            assert!(self.0 <= 3);
        }
    }
    let mut state = FidoState::new();
    let mut rng = RejectFirst(0);
    state.regenerate(&mut rng);
    assert_eq!(rng.0, 3);
    assert_eq!(state.ephemeral_scalar(), &[1; 32]);
    assert_eq!(state.ephemeral_public(), public_xy(&[1; 32]));
}

#[test]
fn abstract_token_exposes_only_the_security_projection() {
    let mut state = FidoState::new();
    state.paut.in_use = true;
    state.paut.permissions = PERM_MC | PERM_ACFG | PERM_LBW;
    state.paut.has_rp_id = true;

    assert_eq!(
        state.abstract_token(TokenPersistentView {
            pin_set: true,
            persistent_grant: false,
        }),
        AState {
            live: true,
            permission_mc: true,
            permission_ga: false,
            permission_cm: false,
            permission_acfg: true,
            rp_bound: true,
            pin_set: true,
            persistent_grant: false,
        }
    );
}

#[test]
fn generated_token_relation_is_exact_over_the_full_product() {
    crate::generated_token_edges::exhaustive_table_self_test();
}

fn live_mc_state() -> AState {
    AState {
        live: true,
        permission_mc: true,
        permission_ga: true,
        pin_set: true,
        ..AState::default()
    }
}

#[test]
fn r3b_refuses_stop_using_token_mutant() {
    let pre = live_mc_state();
    let post = AState { live: false, ..pre };
    assert!(!crate::generated_token_edges::allowed_event(
        pre,
        crate::AbstractOp::RevokeToken,
        crate::AbstractOutcome::Silent,
        post,
    ));
}

#[test]
fn r3b_refuses_authorized_dead_token_stutter() {
    let dead = AState::default();
    assert!(!crate::generated_token_edges::allowed_event(
        dead,
        crate::AbstractOp::UseAcfg,
        crate::AbstractOutcome::Authorized,
        dead,
    ));
}

#[test]
fn exact_table_refuses_an_extra_generated_edge() {
    let dead = AState::default();
    assert!(!crate::generated_token_edges::allowed_event(
        dead,
        crate::AbstractOp::IssueToken,
        crate::AbstractOutcome::Rejected,
        dead,
    ));
}

const LOCKED: PinLock = PinLock {
    engaged: true,
    mismatches: PIN_MISMATCH_LIMIT,
};

#[test]
fn pin_lock_round_trips_and_boot_leaves_it_alone() {
    // The firmware's boot order: `new()`, then `restore_pin_lock` from the
    // watchdog-scratch canary (firmware/src/handler.rs), then the clientPIN
    // pre-generation. A fresh state starts clear, so the canary is the only source.
    let mut st = FidoState::new();
    assert_eq!(st.pin_lock(), PinLock::default());

    st.restore_pin_lock(LOCKED);
    assert_eq!(st.pin_lock(), LOCKED);

    // Everything the rest of boot runs must leave the restored pair untouched —
    // both halves, or a host stops at two mismatches and reboots to start over.
    let mut rng = SeqRng(1);
    st.ensure_initialized(&mut rng);
    st.regenerate(&mut rng);
    st.reset_pin_uv_auth_token(&mut rng);
    assert_eq!(st.pin_lock(), LOCKED);

    // A partial restore is exactly what the pair exists to prevent.
    st.restore_pin_lock(PinLock {
        engaged: false,
        mismatches: 2,
    });
    assert_eq!(st.pin_lock().mismatches, 2);
    assert!(!st.pin_lock().engaged);
}

#[test]
fn warm_boot_survives_reset_but_session_state_does_not() {
    let mut st = FidoState::new();
    // Power-cycle facts.
    st.warm_boot = true;
    st.audit_boot_logged = true;
    st.devk_source = Some(cfbk_crypto::FusedKey::open(|out: &mut [u8; 32]| {
        *out = [0x7C; 32];
        true
    }));
    // Session state.
    st.paut.permissions = PERM_ACFG;
    st.begin_using_token(true, 0);
    st.establish_mse_for_test([0x11; 32], [0x04; 65]);
    assert!(st.mse_live());
    assert_eq!(st.mse_key_for_test(), Some([0x11; 32]));
    st.cm.rp_total = 4;
    st.gna.active = true;
    st.restore_pin_lock(LOCKED);

    st.reset();

    assert!(
        st.warm_boot,
        "the reset window keys on how the cycle started"
    );
    assert!(st.audit_boot_logged);
    let devk = cfbk_crypto::read_fused(st.devk_source);
    assert_eq!(devk.key(), Some(&[0x7C; 32]), "the source survives");
    assert!(!st.paut.in_use);
    assert_eq!(st.paut.permissions, 0);
    assert!(!st.user_verified());
    assert!(!st.mse_live());
    assert_eq!(st.cm.rp_total, 0);
    assert!(!st.gna.active);
    // An authenticatorReset wipes EF_PIN, so the soft lock has nothing left to hold.
    assert_eq!(st.pin_lock(), PinLock::default());
}

/// A `credentialManagement` state mid-walk: a *Begin* counted two RPs / two
/// credentials and handed the first of each back.
fn mid_walk() -> FidoState {
    let mut st = FidoState::new();
    st.paut.token = [0x99; 32];
    st.paut.permissions = PERM_CM;
    st.begin_using_token(false, 0);
    st.cm.rp_total = 2;
    st.cm.rp_counter = 2;
    st.cm.cred_total = 2;
    st.cm.cred_counter = 2;
    st.cm.rp_id_hash = [0x5A; 32];
    st
}

/// Drive a bare `{1: getNextRP}` — a *Next* carries no pinUvAuthParam of its own,
/// so the cursor is the whole authorization. The store is empty, which separates
/// the two outcomes: `NotAllowed` means the cursor refused, `NoCredentials` means
/// it let the walk run.
fn next_rp(state: &mut FidoState) -> CtapResult {
    let mut fs = Fs::new(RamStorage::new());
    let mut rng = SeqRng(3);
    let mut presence = AlwaysConfirm;
    let mut out = [0u8; 256];
    let mut ctx = Ctx {
        presence: &mut presence,
        dev: dev(),
        fs: &mut fs,
        rng: &mut rng,
        state,
        now_ms: 0,
    };
    cred_mgmt(
        &mut ctx,
        &[0xA1, 0x01, CM_ENUMERATE_RPS_NEXT as u8],
        &mut out,
    )
}

#[test]
fn a_live_cursor_still_walks() {
    // The baseline the two invalidation tests are measured against: an untouched
    // mid-walk cursor is not refused, it runs (and finds nothing here).
    assert_eq!(next_rp(&mut mid_walk()), Err(CtapError::NoCredentials));
}

#[test]
fn stop_using_token_strands_the_credmgmt_walk() {
    let mut st = mid_walk();
    st.stop_using_token();
    assert!(st.cm.rp_counter > st.cm.rp_total);
    assert!(st.cm.cred_counter > st.cm.cred_total);
    assert_eq!(st.cm.rp_id_hash, [0; 32]);
    assert_eq!(next_rp(&mut st), Err(CtapError::NotAllowed));
}

#[test]
fn reset_pin_uv_auth_token_strands_the_credmgmt_walk() {
    let mut st = mid_walk();
    st.reset_pin_uv_auth_token(&mut SeqRng(5));
    assert!(st.cm.rp_counter > st.cm.rp_total);
    assert!(st.cm.cred_counter > st.cm.cred_total);
    assert_eq!(next_rp(&mut st), Err(CtapError::NotAllowed));
}

#[test]
fn expiring_token_strands_the_credmgmt_walk() {
    // `expire_stale_token` runs before every CBOR command, so a walk left idle past
    // the usage window loses its cursor with the token that granted it.
    let mut st = mid_walk();
    st.expire_stale_token(PUAT_INITIAL_USAGE_LIMIT_MS);
    assert_eq!(next_rp(&mut st), Err(CtapError::NotAllowed));
}

#[test]
fn an_idle_cursor_expires_on_its_own_timer() {
    // Driven alone, as `process_cbor` calls it beside `expire_stale_token`, so what
    // retires the cursor here is its own window and not the token's — the case a
    // walk opened under the timer-less persistent `pcmr` token is really in.
    let mut st = mid_walk();
    st.cm.last_leg_ms = 1_000;

    st.expire_stale_sequences(1_000 + STATEFUL_WALK_IDLE_MS - 1);
    assert_eq!(
        next_rp(&mut st),
        Err(CtapError::NoCredentials),
        "the last millisecond of the window still belongs to the walk"
    );

    st.expire_stale_sequences(1_000 + STATEFUL_WALK_IDLE_MS);
    assert_eq!(next_rp(&mut st), Err(CtapError::NotAllowed));
}

#[test]
fn a_direct_large_blob_transfer_expires_in_every_compiled_profile() {
    let mut state = FidoState::new();
    state.lba.expected_length = 32;
    state.lba.expected_next_offset = 16;
    state.lba.last_fragment_ms = 1_000;
    state.lba.temp.fill(0xA5);
    state.expire_stale_sequences(1_000 + STATEFUL_WALK_IDLE_MS - 1);
    assert_eq!(state.lba.expected_length, 32);
    assert_eq!(state.lba.expected_next_offset, 16);
    state.expire_stale_sequences(1_000 + STATEFUL_WALK_IDLE_MS);
    assert_eq!(state.lba.expected_length, 0);
    assert_eq!(state.lba.expected_next_offset, 0);
    assert!(state.lba.temp.iter().all(|&byte| byte == 0xA5));
}

#[test]
fn the_generated_relation_refuses_an_out_of_domain_pre_state() {
    let pre = AState {
        permission_mc: true,
        ..AState::default()
    };
    assert!(!crate::generated_token_edges::allowed_event(
        pre,
        crate::AbstractOp::RevokeToken,
        crate::AbstractOutcome::Silent,
        AState::default(),
    ));
}

std::thread_local! {
    static DROP_WIPED: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

pub(super) fn observe_drop(ephemeral: &[u8; 32], token: &[u8; 32]) {
    DROP_WIPED.with(|observed| {
        if observed.get().is_some() {
            observed.set(Some(*ephemeral == [0; 32] && *token == [0; 32]));
        }
    });
}

#[test]
fn dropping_fido_state_wipes_both_session_secrets_before_their_lifetimes_end() {
    let mut state = FidoState::new();
    state.ephemeral.fill(0x5a);
    state.paut.token.fill(0xa5);
    DROP_WIPED.with(|observed| observed.set(Some(false)));
    drop(state);
    DROP_WIPED.with(|observed| {
        assert_eq!(
            observed.replace(None),
            Some(true),
            "session secrets survived Drop"
        );
    });
}

#[path = "state_projection_tests.rs"]
mod projection;
