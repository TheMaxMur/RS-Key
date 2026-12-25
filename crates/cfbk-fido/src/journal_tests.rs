// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use crate::{AlwaysConfirm, FidoState};
use cfbk_fs::storage::ram::RamStorage;

#[path = "journal_decisions_tests.rs"]
mod decisions;

#[test]
fn attestation_key_retries_a_reproducible_out_of_range_hkdf_scalar() {
    let mut seed = [1; 32];
    seed[..8].copy_from_slice(&1_341_577_486u64.to_le_bytes());
    let mut info = [0; 25];
    info[..24].copy_from_slice(b"\x52\x53\x4b audit attestation v1");
    let mut scalar = [0; 32];
    hkdf_sha256(&[0xab; 32], &seed, &info, &mut scalar).unwrap();
    assert_eq!(
        scalar,
        [
            0xff, 0xff, 0xff, 0xff, 0x8e, 0x3c, 0x9e, 0xb7, 0xe9, 0x5f, 0x61, 0xd4, 0x43, 0x01,
            0x29, 0x3a, 0x3a, 0x1b, 0x30, 0x0e, 0x0e, 0xa9, 0x6d, 0x0c, 0xe9, 0x3a, 0x21, 0x8f,
            0x15, 0xa5, 0xcb, 0xd5,
        ]
    );
    assert!(P256Key::from_scalar(&scalar).is_none());
    info[24] = 1;
    hkdf_sha256(&[0xab; 32], &seed, &info, &mut scalar).unwrap();
    let expected = P256Key::from_scalar(&scalar).unwrap();
    let actual = attestation_key(&seed, &[0xab; 32]).unwrap();
    assert_eq!(actual.public_xy(), expected.public_xy());
    assert_eq!(
        attestation_key(&seed, &[0xab; 32]).unwrap().public_xy(),
        actual.public_xy()
    );
}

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
fn the_empty_journal_has_the_serial_bound_genesis_hash() {
    // Python hashlib SHA-256("\x52\x53\x4b-AUDIT-GENESIS-v1" || 0xab * 32).
    assert_eq!(
        genesis(&dev()),
        [
            0xfa, 0xb1, 0x57, 0x4d, 0xf4, 0xcb, 0x5f, 0xa5, 0x32, 0x8b, 0x2e, 0xfa, 0xdc, 0x93,
            0xa4, 0x39, 0xc7, 0x14, 0xae, 0x71, 0x2c, 0x20, 0xa8, 0x46, 0xb8, 0x4b, 0x2c, 0x6f,
            0x27, 0x5a, 0x8d, 0x11,
        ]
    );
}

#[test]
fn an_opted_in_local_action_is_exported_without_a_host_boot_event() {
    let mut fs = Fs::new(RamStorage::new());
    set_enabled(&mut fs, true).unwrap();
    append_local(&dev(), &mut fs, 1234, EV_PIN_SET, 7);
    let mut events = Vec::new();
    assert_eq!(
        for_each_event(&dev(), &mut fs, |event| {
            events.push((event.event, event.uptime_ms));
            true
        }),
        1
    );
    assert_eq!(events, [(EV_PIN_SET, 1234)]);
}

fn run_ctx<S: Storage, T>(
    fs: &mut Fs<S>,
    state: &mut FidoState,
    f: impl FnOnce(&mut Ctx<S, SeqRng>) -> T,
) -> T {
    // The journal is opt-in (OFF by default); these tests drive the ring machinery
    // with logging ON. The default-OFF gate is covered by `append_is_noop_when_off`.
    let _ = set_enabled(fs, true);
    let mut rng = SeqRng(1);
    let mut presence = AlwaysConfirm;
    let mut ctx = Ctx {
        dev: dev(),
        fs,
        rng: &mut rng,
        state,
        now_ms: 12345,
        presence: &mut presence,
    };
    f(&mut ctx)
}

/// Host-side reference fold: genesis/epoch + every entry ever appended.
fn reference_head(entries: &[[u8; ENTRY_LEN]]) -> [u8; 32] {
    let mut h = genesis(&dev());
    for e in entries {
        h = chain(&h, e);
    }
    h
}

#[test]
fn append_wrap_folds_and_head_matches_reference() {
    let mut fs = Fs::new(RamStorage::new());
    let mut state = FidoState::new();
    state.audit_boot_logged = true; // keep the reference list exact

    // 200 appends on a 128-slot ring: 72 evictions fold into the epoch.
    let mut reference = std::vec::Vec::new();
    run_ctx(&mut fs, &mut state, |ctx| {
        for i in 0..200u32 {
            let detail = i.to_le_bytes();
            raw_append(&ctx.dev, ctx.fs, ctx.now_ms, EV_GET_ASSERT, 0, &detail).unwrap();
            reference.push(build_entry(i, ctx.now_ms, EV_GET_ASSERT, 0, &detail));
        }
    });

    let (head, m) = chain_head(&dev(), &mut fs).unwrap();
    assert_eq!(m.seq_next, 200);
    assert_eq!(m.start, 200 - AUDIT_RING_SLOTS);
    assert_eq!(head, reference_head(&reference));
}

#[test]
fn boot_entry_logged_once_per_cycle() {
    let mut fs = Fs::new(RamStorage::new());
    let mut state = FidoState::new();
    run_ctx(&mut fs, &mut state, |ctx| {
        append(ctx, EV_MAKE_CRED, 0, &[0xAA; 8]);
        append(ctx, EV_GET_ASSERT, 0, &[0xBB; 8]);
    });
    let (_, m) = chain_head(&dev(), &mut fs).unwrap();
    assert_eq!(m.seq_next, 3); // BOOT + the two events
    let mut e = [0u8; ENTRY_LEN];
    read_slot(&mut fs, 0, &mut e).unwrap();
    assert_eq!(e[8], EV_BOOT);
}

#[test]
fn rebooted_silent_events_preserve_sensitive_history() {
    let mut fs = Fs::new(RamStorage::new());
    run_ctx(&mut fs, &mut FidoState::new(), |ctx| {
        append(ctx, EV_BACKUP_EXPORT, 0, &[]);
    });
    for _ in 0..AUDIT_RING_SLOTS + 2 {
        fs = Fs::new(fs.into_storage());
        fs.scan();
        run_ctx(&mut fs, &mut FidoState::new(), |ctx| {
            append_config_write(ctx, T_LED);
            append_run(ctx, EV_GET_ASSERT, 0, &[1; 8]);
            append_run(ctx, EV_U2F_AUTH, 0, &[2; 8]);
        });
    }
    let (_, meta) = chain_head(&dev(), &mut fs).unwrap();
    assert_eq!(
        meta.start, 0,
        "warm reboots must not evict earlier evidence"
    );
    let mut entry = [0; ENTRY_LEN];
    assert_eq!(read_slot(&mut fs, 1, &mut entry), Ok(true));
    assert_eq!(entry[8], EV_BACKUP_EXPORT);
}

#[test]
fn fold_and_scrub_keeps_chain_and_deletes_details() {
    let mut fs = Fs::new(RamStorage::new());
    let mut state = FidoState::new();
    state.audit_boot_logged = true;

    let mut reference = std::vec::Vec::new();
    run_ctx(&mut fs, &mut state, |ctx| {
        for i in 0..5u32 {
            raw_append(
                &ctx.dev,
                ctx.fs,
                ctx.now_ms,
                EV_GET_ASSERT,
                0,
                &i.to_le_bytes(),
            )
            .unwrap();
            reference.push(build_entry(
                i,
                ctx.now_ms,
                EV_GET_ASSERT,
                0,
                &i.to_le_bytes(),
            ));
        }
        fold_and_scrub(ctx);
    });

    // Window empty, slots gone, epoch carries the whole history.
    let (head, m) = chain_head(&dev(), &mut fs).unwrap();
    assert_eq!(m.start, m.seq_next);
    assert!(!fs.has_data(EF_AUDIT_RING));
    assert_eq!(head, reference_head(&reference));

    // The chain continues seamlessly after the scrub.
    run_ctx(&mut fs, &mut state, |ctx| {
        raw_append(&ctx.dev, ctx.fs, ctx.now_ms, EV_RESET, 0, &[]).unwrap();
        reference.push(build_entry(5, ctx.now_ms, EV_RESET, 0, &[]));
    });
    let (head, _) = chain_head(&dev(), &mut fs).unwrap();
    assert_eq!(head, reference_head(&reference));
}

/// The `CONFIG_TARGET_*` ids the coalescing tests drive (`crate::consts`).
const T_PHY: u8 = 1;
const T_LED: u8 = 2;

#[test]
fn config_write_run_costs_one_slot_and_evicts_nothing() {
    // The audit finding: an ungated host drives EV_CONFIG_WRITE on demand, and 128
    // appends flush the ring. Alternating targets must not split the run either.
    let mut fs = Fs::new(RamStorage::new());
    let mut state = FidoState::new();
    run_ctx(&mut fs, &mut state, |ctx| {
        append(ctx, EV_PIN_SET, 0, &[]); // the evidence a flood must not evict
        for i in 0..300 {
            append_config_write(ctx, if i % 2 == 0 { T_LED } else { T_PHY });
        }
    });

    let (_, m) = chain_head(&dev(), &mut fs).unwrap();
    assert_eq!(m.start, 0, "nothing evicted");
    assert_eq!(m.seq_next, 3, "BOOT + PIN_SET + one coalesced config write");
    let mut e = [0u8; ENTRY_LEN];
    read_slot(&mut fs, 2, &mut e).unwrap();
    assert_eq!(e[8], EV_CONFIG_WRITE);
    assert_eq!(e[9], T_LED, "aux keeps the target that opened the run");
    assert_eq!(
        u16::from_le_bytes([e[CW_REPEATS_AT], e[CW_REPEATS_AT + 1]]),
        299,
        "the 299 further writes are still counted"
    );
    assert_eq!(e[CW_TARGETS_AT], 0b110, "both targets recorded (PHY | LED)");

    // Other events keep their own slots while the summary remains reusable.
    run_ctx(&mut fs, &mut state, |ctx| {
        append(ctx, EV_PIN_CHANGE, 0, &[]);
        append_config_write(ctx, T_LED);
    });
    let (_, m) = chain_head(&dev(), &mut fs).unwrap();
    assert_eq!(m.seq_next, 4);
    read_slot(&mut fs, 2, &mut e).unwrap();
    assert_eq!(
        u16::from_le_bytes([e[CW_REPEATS_AT], e[CW_REPEATS_AT + 1]]),
        300,
        "interleaving a PIN event must not split a silent summary"
    );
}

#[test]
fn config_write_coalesces_across_a_power_cycle_without_opening_it() {
    let mut fs = Fs::new(RamStorage::new());
    let mut state = FidoState::new();
    run_ctx(&mut fs, &mut state, |ctx| append_config_write(ctx, T_LED));
    state.audit_boot_logged = false; // power cycle
    run_ctx(&mut fs, &mut state, |ctx| append_config_write(ctx, T_LED));

    let (_, m) = chain_head(&dev(), &mut fs).unwrap();
    assert_eq!(m.seq_next, 2);
    assert!(!state.audit_boot_logged);
    run_ctx(&mut fs, &mut state, |ctx| {
        append(ctx, EV_PIN_CHANGE, 0, &[])
    });
    let mut e = [0u8; ENTRY_LEN];
    read_slot(&mut fs, 2, &mut e).unwrap();
    assert_eq!(
        e[8], EV_BOOT,
        "the first new event still opens its own cycle"
    );
    read_slot(&mut fs, 3, &mut e).unwrap();
    assert_eq!(e[8], EV_PIN_CHANGE);
}

#[test]
fn config_write_coalesce_is_noop_when_off() {
    // Journalling off must write no flash at all — including no repeat bump on the
    // entry a still-live ring kept from when it was on.
    let mut fs = Fs::new(RamStorage::new());
    let mut state = FidoState::new();
    run_ctx(&mut fs, &mut state, |ctx| append_config_write(ctx, T_LED));
    set_enabled(&mut fs, false).unwrap();
    {
        let mut rng = SeqRng(1);
        let mut presence = AlwaysConfirm;
        let mut ctx = Ctx {
            dev: dev(),
            fs: &mut fs,
            rng: &mut rng,
            state: &mut state,
            now_ms: 12345,
            presence: &mut presence,
        };
        append_config_write(&mut ctx, T_LED);
    }

    let mut e = [0u8; ENTRY_LEN];
    read_slot(&mut fs, 1, &mut e).unwrap();
    assert_eq!(
        u16::from_le_bytes([e[CW_REPEATS_AT], e[CW_REPEATS_AT + 1]]),
        0
    );
}

/// The class rule, not the site rule: a silent `up:false` assertion is as ungated as a
/// config write, so a run of them must cost one slot too. Alternating two rpIds is the
/// case a fold that only inspects the newest entry gets wrong — it appends 128 times and
/// the marker is gone (audit run-37).
#[test]
fn silent_run_costs_one_slot_when_details_alternate() {
    let mut fs = Fs::new(RamStorage::new());
    let mut state = FidoState::new();
    run_ctx(&mut fs, &mut state, |ctx| {
        append(ctx, EV_BACKUP_EXPORT, 0, &[]); // the evidence a flood must not evict
        for i in 0..300 {
            let rp = if i % 2 == 0 { [0xAA; 8] } else { [0xBB; 8] };
            append_run(ctx, EV_GET_ASSERT, 0, &rp);
        }
    });

    let (_, m) = chain_head(&dev(), &mut fs).unwrap();
    assert_eq!(m.start, 0, "nothing evicted");
    assert_eq!(m.seq_next, 3, "BOOT + BACKUP_EXPORT + one coalesced run");
    let mut e = [0u8; ENTRY_LEN];
    read_slot(&mut fs, 1, &mut e).unwrap();
    assert_eq!(e[8], EV_BACKUP_EXPORT, "the marker keeps its slot");
    read_slot(&mut fs, 2, &mut e).unwrap();
    assert_eq!(e[8], EV_GET_ASSERT);
    assert_eq!(
        e[DETAIL_AT..DETAIL_AT + 8],
        [0xAA; 8],
        "the entry names the rp that opened the run"
    );
    assert_eq!(
        u16::from_le_bytes([e[RUN_REPEATS_AT], e[RUN_REPEATS_AT + 1]]),
        299
    );
}

/// The two ungated classes interleaved: each folds into its own entry, so neither can
/// be used to break the other's run and flush the window between them.
#[test]
fn interleaved_ungated_events_do_not_flush_the_ring() {
    let mut fs = Fs::new(RamStorage::new());
    let mut state = FidoState::new();
    run_ctx(&mut fs, &mut state, |ctx| {
        append(ctx, EV_PIN_LOCKOUT, 0, &[]);
        for _ in 0..200 {
            append_run(ctx, EV_GET_ASSERT, 0, &[1; 8]);
            append_config_write(ctx, T_LED);
            append_run(ctx, EV_U2F_AUTH, 0, &[2; 8]);
        }
    });

    let (_, m) = chain_head(&dev(), &mut fs).unwrap();
    assert_eq!(m.start, 0, "nothing evicted");
    // BOOT + PIN_LOCKOUT + one slot per ungated class.
    assert_eq!(m.seq_next, 5);
    let mut e = [0u8; ENTRY_LEN];
    read_slot(&mut fs, 1, &mut e).unwrap();
    assert_eq!(e[8], EV_PIN_LOCKOUT, "the marker survives the flood");
}

#[test]
fn append_run_coalesces_across_a_power_cycle_without_opening_it() {
    let mut fs = Fs::new(RamStorage::new());
    let mut state = FidoState::new();
    run_ctx(&mut fs, &mut state, |ctx| {
        append_run(ctx, EV_GET_ASSERT, 0, &[7; 8])
    });
    state.audit_boot_logged = false; // power cycle
    run_ctx(&mut fs, &mut state, |ctx| {
        append_run(ctx, EV_GET_ASSERT, 0, &[7; 8])
    });

    let (_, m) = chain_head(&dev(), &mut fs).unwrap();
    assert_eq!(m.seq_next, 2);
    assert!(!state.audit_boot_logged);
    run_ctx(&mut fs, &mut state, |ctx| {
        append(ctx, EV_BACKUP_EXPORT, 0, &[])
    });
    let mut e = [0u8; ENTRY_LEN];
    read_slot(&mut fs, 2, &mut e).unwrap();
    assert_eq!(e[8], EV_BOOT);
    read_slot(&mut fs, 3, &mut e).unwrap();
    assert_eq!(e[8], EV_BACKUP_EXPORT);
}

#[test]
fn append_is_noop_when_off() {
    // Opt-in: with EF_AUDIT_ENABLED absent (the shipped default), append writes
    // nothing to flash — no boot entry, no meta, chain stays at genesis.
    let mut fs = Fs::new(RamStorage::new());
    let mut state = FidoState::new();
    {
        let mut rng = SeqRng(1);
        let mut presence = AlwaysConfirm;
        let mut ctx = Ctx {
            dev: dev(),
            fs: &mut fs,
            rng: &mut rng,
            state: &mut state,
            now_ms: 12345,
            presence: &mut presence,
        };
        assert!(!is_enabled(ctx.fs));
        append(&mut ctx, EV_MAKE_CRED, 0, &[0xAA; 8]);
        append(&mut ctx, EV_GET_ASSERT, 0, &[0xBB; 8]);
        append_run(&mut ctx, EV_GET_ASSERT, 0, &[0xBB; 8]);
    }

    let (head, m) = chain_head(&dev(), &mut fs).unwrap();
    assert_eq!(m.seq_next, 0, "off: nothing appended");
    assert!(!fs.has_data(EF_AUDIT_META));
    assert!(!fs.has_data(EF_AUDIT_RING));
    assert_eq!(head, genesis(&dev()));
}

#[test]
fn set_enabled_round_trips() {
    let mut fs = Fs::new(RamStorage::new());
    assert!(!is_enabled(&mut fs)); // default OFF
    set_enabled(&mut fs, true).unwrap();
    assert!(is_enabled(&mut fs));
    set_enabled(&mut fs, false).unwrap();
    assert!(!is_enabled(&mut fs));
}

#[test]
fn attestation_key_is_deterministic_and_devk_bound() {
    let k1 = attestation_key(&[7; 32], &[0xAB; 32]).unwrap();
    let k2 = attestation_key(&[7; 32], &[0xAB; 32]).unwrap();
    let k3 = attestation_key(&[8; 32], &[0xAB; 32]).unwrap();
    assert_eq!(k1.public_xy(), k2.public_xy());
    assert_ne!(k1.public_xy(), k3.public_xy());
}

#[test]
fn checkpoint_requires_devk_and_signature_verifies() {
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};

    let mut fs = Fs::new(RamStorage::new());
    let mut state = FidoState::new();
    let mut out = [0u8; 512];

    // Without a DEVK the checkpoint is refused.
    let err = run_ctx(&mut fs, &mut state, |ctx| {
        vendor_checkpoint(ctx, &[0x55; 16], &mut out)
    });
    assert_eq!(err, Err(CtapError::NotAllowed));

    state.devk_source = Some(cfbk_crypto::FusedKey::open(|out: &mut [u8; 32]| {
        *out = [7; 32];
        true
    }));
    run_ctx(&mut fs, &mut state, |ctx| {
        append(ctx, EV_MAKE_CRED, 0, &[1; 8]);
    });
    let n = run_ctx(&mut fs, &mut state, |ctx| {
        vendor_checkpoint(ctx, &[0x55; 16], &mut out)
    })
    .unwrap();

    // {1: head, 2: seq_next, 3: sig, 4: pubkey}
    let mut d = minicbor::Decoder::new(&out[..n]);
    assert_eq!(d.map().unwrap().unwrap(), 4);
    assert_eq!(d.u8().unwrap(), 1);
    let head: [u8; 32] = d.bytes().unwrap().try_into().unwrap();
    assert_eq!(d.u8().unwrap(), 2);
    let seq_next = d.u32().unwrap();
    assert_eq!(d.u8().unwrap(), 3);
    let sig = d.bytes().unwrap().to_vec();
    assert_eq!(d.u8().unwrap(), 4);
    let pubkey = d.bytes().unwrap().to_vec();

    // The signed head matches the device state *before* the EV_CHECKPOINT
    // entry the call itself appends.
    let (now_head, m) = chain_head(&dev(), &mut fs).unwrap();
    assert_eq!(m.seq_next, seq_next + 1);
    assert_ne!(head, now_head);

    let mut msg = std::vec::Vec::new();
    msg.extend_from_slice(CKPT_TAG);
    msg.extend_from_slice(&head);
    msg.extend_from_slice(&seq_next.to_le_bytes());
    msg.extend_from_slice(&[0x55; 16]);
    let vk = VerifyingKey::from_sec1_bytes(&pubkey).unwrap();
    let sig = Signature::from_der(&sig).unwrap();
    vk.verify(&msg, &sig).unwrap();
}

#[test]
fn read_exports_window_that_folds_to_head() {
    let mut fs = Fs::new(RamStorage::new());
    let mut state = FidoState::new();
    let mut out = [0u8; 4096];
    let n = run_ctx(&mut fs, &mut state, |ctx| {
        append(ctx, EV_MAKE_CRED, 1, &[2; 8]);
        for _ in 0..10 {
            append(ctx, EV_PIN_SET, 0, &[]);
        }
        vendor_read(ctx, &mut out)
    })
    .unwrap();

    let mut d = minicbor::Decoder::new(&out[..n]);
    assert_eq!(d.map().unwrap().unwrap(), 4);
    assert_eq!(d.u8().unwrap(), 1);
    let start = d.u32().unwrap();
    assert_eq!(d.u8().unwrap(), 2);
    let seq_next = d.u32().unwrap();
    assert_eq!(d.u8().unwrap(), 3);
    let mut epoch: [u8; 32] = d.bytes().unwrap().try_into().unwrap();
    assert_eq!(d.u8().unwrap(), 4);
    let entries = d.bytes().unwrap();

    assert_eq!(start, 0);
    assert_eq!(seq_next, 12); // BOOT + eleven events
    assert_eq!(entries.len(), 12 * ENTRY_LEN);
    for e in entries.as_chunks::<ENTRY_LEN>().0.iter() {
        epoch = chain(&epoch, e);
    }
    let (head, _) = chain_head(&dev(), &mut fs).unwrap();
    assert_eq!(epoch, head);
}

#[test]
fn for_each_event_visits_newest_first_and_counts() {
    let mut fs = Fs::new(RamStorage::new());
    let mut state = FidoState::new();
    run_ctx(&mut fs, &mut state, |ctx| {
        // EV_BOOT is auto-logged first, then these three.
        append(ctx, EV_MAKE_CRED, 0, &[]);
        append(ctx, EV_GET_ASSERT, 0, &[]);
        append(ctx, EV_PIN_SET, 0, &[]);
    });

    let mut seen = std::vec::Vec::new();
    let total = for_each_event(&dev(), &mut fs, |e| {
        seen.push(e.event);
        true
    });
    assert_eq!(total, 4);
    assert_eq!(
        seen,
        std::vec![EV_PIN_SET, EV_GET_ASSERT, EV_MAKE_CRED, EV_BOOT]
    );

    // A visitor that keeps only the first two still reports the true total.
    let mut kept = 0u32;
    let total2 = for_each_event(&dev(), &mut fs, |_| {
        kept += 1;
        kept < 2
    });
    assert_eq!(total2, 4);
    assert_eq!(kept, 2);
}

/// The DEVK is read for each checkpoint rather than kept in `FidoState`. That
/// indirection exists only to keep an unrotatable, fused signing key out of RAM
/// between the rare commands that want it, so caching it would undo the change
/// while every other assertion here still passed.
#[test]
fn the_checkpoint_reads_the_devk_per_call() {
    use core::sync::atomic::{AtomicUsize, Ordering};

    static READS: AtomicUsize = AtomicUsize::new(0);
    fn source(out: &mut [u8; 32]) -> bool {
        READS.fetch_add(1, Ordering::Relaxed);
        *out = [7; 32];
        true
    }

    let mut fs = Fs::new(RamStorage::new());
    let mut state = FidoState::new();
    state.devk_source = Some(cfbk_crypto::FusedKey::open(source));
    let mut out = [0u8; 512];

    run_ctx(&mut fs, &mut state, |ctx| {
        append(ctx, EV_MAKE_CRED, 0, &[1; 8]);
    });
    for expected in 1..=3 {
        run_ctx(&mut fs, &mut state, |ctx| {
            vendor_checkpoint(ctx, &[0x55; 16], &mut out)
        })
        .unwrap();
        assert_eq!(READS.load(Ordering::Relaxed), expected);
    }
}

/// R3: `load_meta` reads `EF_AUDIT_META` with the collapsing `Fs::read`, and its
/// absent arm is *genesis* — the state of a journal that has never been written. One
/// faulted probe therefore rewound the ring to slot 0 and `put_meta` PERSISTED that,
/// dropping the live window out of the chain and leaving the log looking freshly
/// initialised.
#[test]
fn a_faulted_audit_meta_probe_does_not_reset_the_chain() {
    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    fs.scan();
    let _ = set_enabled(&mut fs, true);
    for i in 0..10u32 {
        raw_append(&dev(), &mut fs, 12345, EV_GET_ASSERT, 0, &i.to_le_bytes()).unwrap();
    }
    let (head, m) = chain_head(&dev(), &mut fs).unwrap();
    assert_eq!(m.seq_next, 10, "control: ten entries are in the window");

    medium.stick_once(EF_AUDIT_META);
    let _ = raw_append(&dev(), &mut fs, 12346, EV_GET_ASSERT, 0, &[0xFF]);

    let (head2, m2) = chain_head(&dev(), &mut fs).unwrap();
    assert_eq!(
        m2.seq_next, 10,
        "a faulted EF_AUDIT_META probe rewound the ring to slot 0"
    );
    assert_eq!(m2.start, 0);
    assert_eq!(m2.epoch, m.epoch);
    assert_eq!(
        head, head2,
        "so the chain head no longer covered the window"
    );
    assert_eq!(
        for_each_event(&dev(), &mut fs, |_| true),
        10,
        "and the log the display renders read back as freshly initialised"
    );
}

/// R3, second half: `raw_append` folds the evicted entry into the epoch only when its
/// slot read answered. A faulted slot read at eviction therefore dropped an entry from
/// the chain *without* folding it — and the head still verified over the shortened
/// history, which is the property the chain exists to deny.
#[test]
fn a_faulted_slot_read_does_not_evict_an_unfolded_entry() {
    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    fs.scan();
    let _ = set_enabled(&mut fs, true);
    let mut reference = std::vec::Vec::new();
    for i in 0..AUDIT_RING_SLOTS {
        let detail = i.to_le_bytes();
        raw_append(&dev(), &mut fs, 12345, EV_GET_ASSERT, 0, &detail).unwrap();
        reference.push(build_entry(i, 12345, EV_GET_ASSERT, 0, &detail));
    }

    // The ring is full: the next append evicts slot `start` and must fold it first.
    medium.stick_once(EF_AUDIT_RING);
    let r = raw_append(&dev(), &mut fs, 12346, EV_GET_ASSERT, 0, &[0xEE]);
    assert!(
        r.is_err(),
        "an append that could not read the entry it is about to evict must refuse"
    );
    let (head, m) = chain_head(&dev(), &mut fs).unwrap();
    assert_eq!(
        m.start, 0,
        "the window must not have moved past an unfolded entry"
    );
    assert_eq!(m.seq_next, AUDIT_RING_SLOTS);
    assert_eq!(head, reference_head(&reference));
}

/// A journal with `n` entries on a medium whose reads of one chosen record can be
/// made to fault, plus the host-side reference entries.
fn stuck_journal(
    n: u32,
) -> (
    Fs<cfbk_fs::storage::faults::ProbeStuck>,
    cfbk_fs::storage::faults::ProbeMedium,
    std::vec::Vec<[u8; ENTRY_LEN]>,
) {
    let (backend, medium) = cfbk_fs::storage::faults::ProbeStuck::new();
    let mut fs = Fs::new(backend);
    fs.scan();
    let _ = set_enabled(&mut fs, true);
    let mut reference = std::vec::Vec::new();
    for i in 0..n {
        let detail = i.to_le_bytes();
        raw_append(&dev(), &mut fs, 12345, EV_GET_ASSERT, 0, &detail).unwrap();
        reference.push(build_entry(i, 12345, EV_GET_ASSERT, 0, &detail));
    }
    (fs, medium, reference)
}

/// `AUDIT_CHECKPOINT` signs the head, so an entry the medium could not read must
/// not be silently dropped from the fold: the signature would then attest a history
/// the device does not hold, which is the one verdict the chain exists to deny.
#[test]
fn a_faulted_probe_does_not_sign_a_short_chain_head() {
    let (mut fs, medium, reference) = stuck_journal(4);
    assert_eq!(
        chain_head(&dev(), &mut fs).unwrap().0,
        reference_head(&reference),
        "control: the head folds the whole window"
    );
    medium.stick(Some(slot_fid(2)));
    assert!(
        chain_head(&dev(), &mut fs).is_err(),
        "a head folded over a slot the medium refused was handed to the signer"
    );
    medium.stick(Some(EF_AUDIT_META));
    assert!(
        chain_head(&dev(), &mut fs).is_err(),
        "and a faulted EF_AUDIT_META made it the GENESIS head, over an empty window"
    );
}

/// `AUDIT_READ` is the export the host folds and matches against a checkpoint. An
/// entry silently missing from it is a wrong verdict whichever way the host lands.
#[test]
fn a_faulted_probe_does_not_export_a_short_window() {
    let (mut fs, medium, _reference) = stuck_journal(4);
    let mut state = FidoState::new();
    let mut out = [0u8; 1024];
    assert!(run_ctx(&mut fs, &mut state, |ctx| vendor_read(ctx, &mut out)).is_ok());
    medium.stick(Some(slot_fid(1)));
    assert_eq!(
        run_ctx(&mut fs, &mut state, |ctx| vendor_read(ctx, &mut out)),
        Err(CtapError::Other),
        "AUDIT_READ exported a window with an entry silently missing from it"
    );
    medium.stick(Some(EF_AUDIT_META));
    assert_eq!(
        run_ctx(&mut fs, &mut state, |ctx| vendor_read(ctx, &mut out)),
        Err(CtapError::Other),
        "and a faulted EF_AUDIT_META exported an empty window as the whole journal"
    );
}

/// `fold_and_scrub` deletes every slot after committing the fold. A slot it could
/// not read must stop it where a failed `put_meta` already does — folding past an
/// entry and then erasing it is the silent chain break.
#[test]
fn a_faulted_probe_does_not_scrub_a_window_it_could_not_fold() {
    let (mut fs, medium, reference) = stuck_journal(4);
    let mut state = FidoState::new();
    let head = chain_head(&dev(), &mut fs).unwrap().0;
    for (fid, why) in [
        (slot_fid(2), "a slot it could not fold was scrubbed anyway"),
        (
            EF_AUDIT_META,
            "a faulted EF_AUDIT_META scrubbed the window it hid",
        ),
    ] {
        medium.stick(Some(fid));
        run_ctx(&mut fs, &mut state, fold_and_scrub);
        medium.stick(None);
        let (head2, m) = chain_head(&dev(), &mut fs).unwrap();
        assert_eq!(m.start, 0, "{why}");
        assert_eq!(m.seq_next, 4, "{why}");
        assert_eq!(head2, head, "{why}");
        assert_eq!(head2, reference_head(&reference), "{why}");
    }
}
