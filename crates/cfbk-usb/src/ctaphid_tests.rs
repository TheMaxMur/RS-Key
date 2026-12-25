// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! The transport's tests, and the mutation table that says they can fail.
//!
//! `SEC-TRANS-001..003` are checked by TLC and by five Kani harnesses. Neither
//! answers the question the exit criterion asks: does `cargo test -p cfbk-usb` —
//! the row CI actually runs — go red on the same defects, and for the right
//! reason? `formal/comutants.toml` records three that do
//! (`BugContIgnoresChannel`, `BugContIgnoresSeq`, `BugInitLenUnchecked`), and it
//! cannot record the three below: an entry there is closed-world against a
//! `TransMut_*.cfg`, and a new configuration costs a TLC tier pair. So they are
//! measured and kept here instead, with the assertion that fell and the
//! DIRECTION it fell in — a mutant killed by an "it should have succeeded" is a
//! mutant killed for the inverse defect, which this tree has scored twice.
//!
//! Each anchor is an exact find/replace in `crates/cfbk-usb/src/ctaphid.rs`,
//! resolving exactly once; each patch compiled and ran all 62 tests, so none is
//! a build break wearing a kill's colour.
//!
//! | Defect | Anchor, and what it becomes | The assertion that fell, and its direction |
//! |---|---|---|
//! | wrong channel, INIT-type arm | the BUSY return at `crates/cfbk-usb/src/ctaphid.rs::feed[if self.cid != cid…}]`, deleted | `init_other_channel_busy`: `Error(cid, 4)` where `Error(cid, 6)` was owed — `INVALID_SEQ` in place of `CHANNEL_BUSY`. `an_interfering_frame_never_moves_the_owners_transaction`: `owner: None` where `Some(0x1122_3344)` was owed. Both say a stranger's frame was ACTED ON, not that an honest one was refused |
//! | premature completion | `crates/cfbk-usb/src/ctaphid.rs::feed[if self.cur >= self.bcnt]` relaxed to `self.cur + CONT_DATA >= self.bcnt` | NINE tests fall, and the count matters because most are not witnesses. `multi_frame_reassembly` is: `Message(..)` where `None` was owed after the INIT of a two-frame message — a message COMPLETED that had not arrived. `cont_wrong_cid_busy`, `init_other_channel_busy` and `wrong_seq_aborts` say the same at their own INIT. TWO fall the other way round — `max_length_message` and `roundtrip`, `None` where `Message` was owed — the far side of the same defect, which proves nothing alone; `the_declared_length_is_refused_one_byte_past_the_buffer` reads 7550 for 7609, one CONT frame short, on that same reading. And `an_interfering_frame_never_moves_the_owners_transaction:631` fells its own SETUP ("the pre-state is not a live transaction"), so it is a casualty, not evidence |
//! | the copy bound | `crates/cfbk-usb/src/ctaphid.rs::feed[CONT_DATA]` relaxed to `CONT_DATA` | Exactly ONE killer, which is the row's point: `a_partial_last_frame_advances_by_its_remainder_and_no_further` — "the tail advanced by more than it carried", `cur` 116 where 67 was owed, the index walked PAST the declared length. Nothing else in the suite sees it: `CTAP_MAX_MESSAGE - INIT_DATA` divides by `CONT_DATA` exactly, so every other test's last frame is full and the `min` never bites |
//! | CONTROL — no patch | — | 62 passed, exit 0: the row is not red for a reason of its own |

use super::*;

// Build an INIT report: cid | cmd | bcnt_hi | bcnt_lo | data...
fn init_frame(cid: u32, cmd: u8, bcnt: u16, data: &[u8]) -> [u8; HID_RPT_SIZE] {
    let mut f = [0u8; HID_RPT_SIZE];
    f[0..4].copy_from_slice(&cid.to_le_bytes());
    f[4] = cmd;
    f[5] = (bcnt >> 8) as u8;
    f[6] = (bcnt & 0xff) as u8;
    let n = data.len().min(INIT_DATA);
    f[7..7 + n].copy_from_slice(&data[..n]);
    f
}

// Build a CONT report: cid | seq | data...
fn cont_frame(cid: u32, seq: u8, data: &[u8]) -> [u8; HID_RPT_SIZE] {
    let mut f = [0u8; HID_RPT_SIZE];
    f[0..4].copy_from_slice(&cid.to_le_bytes());
    f[4] = seq & !TYPE_INIT;
    let n = data.len().min(CONT_DATA);
    f[5..5 + n].copy_from_slice(&data[..n]);
    f
}

#[test]
fn single_frame_init() {
    let mut asm = Reassembler::new();
    let nonce = [1, 2, 3, 4, 5, 6, 7, 8];
    let out = asm.feed(&init_frame(CID_BROADCAST, CTAPHID_INIT, 8, &nonce));
    assert_eq!(out, Outcome::Message(CID_BROADCAST, CTAPHID_INIT));
    assert_eq!(asm.message(), &nonce);
}

#[test]
fn single_frame_ping() {
    let mut asm = Reassembler::new();
    let payload = [0xAA; 20];
    let out = asm.feed(&init_frame(0x0100_0000, CTAPHID_PING, 20, &payload));
    assert_eq!(out, Outcome::Message(0x0100_0000, CTAPHID_PING));
    assert_eq!(asm.message(), &payload);
}

#[test]
fn multi_frame_reassembly() {
    let mut asm = Reassembler::new();
    let cid = 0x0100_0000;
    // INIT + one whole CONT + a remainder, sized off the frame widths: 126 is three
    // frames only while INIT_DATA is 57 and CONT_DATA 59.
    const TAIL: usize = 10;
    const LEN: usize = INIT_DATA + CONT_DATA + TAIL;
    const _: () = assert!(TAIL < CONT_DATA); // or the last frame is not part-full
    let mut payload = [0u8; LEN];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = i as u8;
    }
    assert_eq!(
        asm.feed(&init_frame(
            cid,
            CTAPHID_PING,
            LEN as u16,
            &payload[..INIT_DATA]
        )),
        Outcome::None
    );
    assert_eq!(
        asm.feed(&cont_frame(
            cid,
            0,
            &payload[INIT_DATA..INIT_DATA + CONT_DATA]
        )),
        Outcome::None
    );
    assert_eq!(
        asm.feed(&cont_frame(cid, 1, &payload[INIT_DATA + CONT_DATA..])),
        Outcome::Message(cid, CTAPHID_PING)
    );
    assert_eq!(asm.message(), &payload);
}

#[test]
fn zero_length_message() {
    let mut asm = Reassembler::new();
    let out = asm.feed(&init_frame(0x0100_0000, CTAPHID_WINK, 0, &[]));
    assert_eq!(out, Outcome::Message(0x0100_0000, CTAPHID_WINK));
    assert_eq!(asm.message(), &[] as &[u8]);
}

#[test]
fn scrub_wipes_message_and_next_message_still_works() {
    let mut asm = Reassembler::new();
    let cid = 0x0100_0000;
    let secret = [0x5A; 32];
    asm.feed(&init_frame(cid, CTAPHID_CBOR, 32, &secret));
    assert_eq!(asm.message(), &secret);
    asm.scrub();
    assert!(asm.message().is_empty());
    // The buffer behind the old message is zeroed, not just hidden.
    assert!(asm.msg[..32].iter().all(|&b| b == 0));
    // A fresh message reassembles normally after a scrub.
    let next = [0xC3; 16];
    let out = asm.feed(&init_frame(cid, CTAPHID_PING, 16, &next));
    assert_eq!(out, Outcome::Message(cid, CTAPHID_PING));
    assert_eq!(asm.message(), &next);
}

#[test]
fn invalid_channel_zero() {
    let mut asm = Reassembler::new();
    let out = asm.feed(&init_frame(0, CTAPHID_PING, 0, &[]));
    assert_eq!(out, Outcome::Error(0, ERR_INVALID_CHANNEL));
}

#[test]
fn broadcast_non_init_rejected() {
    let mut asm = Reassembler::new();
    let out = asm.feed(&init_frame(CID_BROADCAST, CTAPHID_PING, 0, &[]));
    assert_eq!(out, Outcome::Error(CID_BROADCAST, ERR_INVALID_CHANNEL));
}

#[test]
fn a_broadcast_continuation_never_changes_the_owners_transaction() {
    let mut asm = Reassembler::new();
    let bad = cont_frame(CID_BROADCAST, 0, &[0xEE]);
    assert_eq!(
        asm.feed(&bad),
        Outcome::Error(CID_BROADCAST, ERR_INVALID_CHANNEL)
    );
    assert!(!asm.in_progress());

    let cid = 0x1122_3344;
    let data = [0x5A; INIT_DATA + 1];
    assert_eq!(
        asm.feed(&init_frame(cid, CTAPHID_CBOR, data.len() as u16, &data)),
        Outcome::None
    );
    assert_eq!(
        asm.feed(&bad),
        Outcome::Error(CID_BROADCAST, ERR_INVALID_CHANNEL)
    );
    assert!(asm.in_progress());
    assert_eq!(asm.current_cid(), cid);
    assert_eq!(
        asm.feed(&cont_frame(cid, 0, &data[INIT_DATA..])),
        Outcome::Message(cid, CTAPHID_CBOR)
    );
    assert_eq!(asm.message(), &data);
}

#[test]
fn bcnt_too_large() {
    let mut asm = Reassembler::new();
    // Header claims more than CTAP_MAX_MESSAGE (7609 < 0xFFFF).
    let out = asm.feed(&init_frame(0x0100_0000, CTAPHID_PING, 0xFFFF, &[]));
    assert_eq!(out, Outcome::Error(0x0100_0000, ERR_INVALID_LEN));
}

#[test]
fn stray_cont_ignored() {
    let mut asm = Reassembler::new();
    let out = asm.feed(&cont_frame(0x0100_0000, 0, &[1, 2, 3]));
    assert_eq!(out, Outcome::None);
}

#[test]
fn wrong_seq_aborts() {
    let mut asm = Reassembler::new();
    let cid = 0x0100_0000;
    let payload = [7u8; 100];
    assert_eq!(
        asm.feed(&init_frame(cid, CTAPHID_PING, 100, &payload[..INIT_DATA])),
        Outcome::None
    );
    // Expected seq is 0; send 1.
    assert_eq!(
        asm.feed(&cont_frame(cid, 1, &payload[INIT_DATA..])),
        Outcome::Error(cid, ERR_INVALID_SEQ)
    );
    // Transaction aborted: a further CONT is now stray.
    assert_eq!(
        asm.feed(&cont_frame(cid, 1, &payload[INIT_DATA..])),
        Outcome::None
    );
}

#[test]
fn init_frame_mid_transaction_is_invalid_seq() {
    let mut asm = Reassembler::new();
    let cid = 0x0100_0000;
    let payload = [0xABu8; INIT_DATA];
    // Start a 200-byte PING (needs continuations).
    assert_eq!(
        asm.feed(&init_frame(cid, CTAPHID_PING, 200, &payload)),
        Outcome::None
    );
    assert!(asm.in_progress());
    // A non-INIT init-type frame on the same channel where a CONT was expected
    // → INVALID_SEQ, and the transaction is aborted.
    assert_eq!(
        asm.feed(&init_frame(cid, CTAPHID_PING, 200, &payload)),
        Outcome::Error(cid, ERR_INVALID_SEQ)
    );
    assert!(!asm.in_progress());
    // CTAPHID_INIT mid-transaction resyncs instead of erroring.
    assert_eq!(
        asm.feed(&init_frame(cid, CTAPHID_PING, 200, &payload)),
        Outcome::None
    );
    assert_eq!(
        asm.feed(&init_frame(cid, CTAPHID_INIT, 8, &[1u8; 8])),
        Outcome::Message(cid, CTAPHID_INIT)
    );
}

#[test]
fn midtx_init_type_frame_with_oversized_bcnt_is_seq_error() {
    // FIDO conformance HID-1 F-4: the tool corrupts the LAST continuation
    // frame's seq byte to CTAPHID_PING+1 (0x82) — an init-type frame mid-
    // transaction. Its "bcnt" is then random payload bytes; when they exceed
    // CTAP_MAX_MESSAGE (most runs) a length-first order wrongly answered
    // ERR_INVALID_LEN. The out-of-sequence error must win over the bcnt check.
    let mut asm = Reassembler::new();
    let cid = 0x0100_0000;
    let payload = [0xABu8; INIT_DATA];
    assert_eq!(
        asm.feed(&init_frame(cid, CTAPHID_PING, 1024, &payload)),
        Outcome::None
    );
    // 0x82 = CTAPHID_PING + 1 (INIT bit set); bcnt = 0xFFFF, well over the max.
    assert_eq!(
        asm.feed(&init_frame(cid, CTAPHID_PING + 1, 0xFFFF, &[])),
        Outcome::Error(cid, ERR_INVALID_SEQ)
    );
    assert!(!asm.in_progress());
}

#[test]
fn keepalive_status_suppresses_processing_for_u2f_msg() {
    // FIDO conformance U2F-Authenticate P-3 / F-2: a PROCESSING keepalive
    // before a fast U2F MSG response desyncs the host, so MSG stays silent
    // unless a touch is pending. CBOR keeps PROCESSING for slow CTAP2 ops.
    assert_eq!(keepalive_status(false, false), None); // U2F fast op — stay silent
    assert_eq!(keepalive_status(false, true), Some(STATUS_UPNEEDED)); // U2F touch wait
    assert_eq!(keepalive_status(true, false), Some(STATUS_PROCESSING)); // CBOR slow op
    assert_eq!(keepalive_status(true, true), Some(STATUS_UPNEEDED)); // CBOR touch wait
}

#[test]
fn cancel_frame_detected_only_for_active_channel() {
    // FIDO conformance HID-1 P-10/P-15: a CTAPHID_CANCEL on the channel whose
    // request is in flight aborts the worker's touch wait. Anything else read
    // mid-request is ignored.
    let cid = 0x0100_0000;
    let cancel = init_frame(cid, CTAPHID_CANCEL, 0, &[]);
    assert!(is_cancel_frame(&cancel, HID_RPT_SIZE, cid));
    // A CANCEL for a different channel is not ours to act on.
    assert!(!is_cancel_frame(&cancel, HID_RPT_SIZE, 0x0200_0000));
    // A different command on the active channel is not a cancel.
    assert!(!is_cancel_frame(
        &init_frame(cid, CTAPHID_PING, 0, &[]),
        HID_RPT_SIZE,
        cid
    ));
    // A short read (< 5 bytes) carries no command byte → ignored.
    assert!(!is_cancel_frame(&cancel, 4, cid));
}

#[test]
fn cont_wrong_cid_busy() {
    let mut asm = Reassembler::new();
    let payload = [7u8; 100];
    assert_eq!(
        asm.feed(&init_frame(
            0x0100_0000,
            CTAPHID_PING,
            100,
            &payload[..INIT_DATA]
        )),
        Outcome::None
    );
    let out = asm.feed(&cont_frame(0x0200_0000, 0, &payload[INIT_DATA..]));
    assert_eq!(out, Outcome::Error(0x0200_0000, ERR_CHANNEL_BUSY));
}

#[test]
fn init_other_channel_busy() {
    let mut asm = Reassembler::new();
    let payload = [7u8; 100];
    // Start a multi-frame transaction on channel A.
    assert_eq!(
        asm.feed(&init_frame(
            0x0100_0000,
            CTAPHID_PING,
            100,
            &payload[..INIT_DATA]
        )),
        Outcome::None
    );
    // A non-INIT command on channel B while busy → busy.
    assert_eq!(
        asm.feed(&init_frame(0x0200_0000, CTAPHID_PING, 0, &[])),
        Outcome::Error(0x0200_0000, ERR_CHANNEL_BUSY)
    );
    // But INIT itself on channel B is allowed (resyncs).
    let nonce = [9u8; 8];
    assert_eq!(
        asm.feed(&init_frame(0x0200_0000, CTAPHID_INIT, 8, &nonce)),
        Outcome::Message(0x0200_0000, CTAPHID_INIT)
    );
}

#[test]
fn max_length_message() {
    let mut asm = Reassembler::new();
    let cid = 0x0100_0000;
    let payload = [0x5Au8; CTAP_MAX_MESSAGE];
    let mut out = asm.feed(&init_frame(
        cid,
        CTAPHID_PING,
        CTAP_MAX_MESSAGE as u16,
        &payload[..INIT_DATA],
    ));
    assert_eq!(out, Outcome::None);
    let mut off = INIT_DATA;
    let mut seq = 0u8;
    while off < CTAP_MAX_MESSAGE {
        let end = (off + CONT_DATA).min(CTAP_MAX_MESSAGE);
        out = asm.feed(&cont_frame(cid, seq, &payload[off..end]));
        off = end;
        seq = seq.wrapping_add(1);
    }
    assert_eq!(out, Outcome::Message(cid, CTAPHID_PING));
    assert_eq!(asm.message().len(), CTAP_MAX_MESSAGE);
    assert!(asm.message().iter().all(|&b| b == 0x5A));
}

#[test]
fn tx_single_frame() {
    let data = [0xAB; 10];
    let frames: Vec<_> = TxFrames::new(0x0100_0000, CTAPHID_PING, &data).collect();
    assert_eq!(frames.len(), 1);
    let f = &frames[0];
    assert_eq!(u32::from_le_bytes([f[0], f[1], f[2], f[3]]), 0x0100_0000);
    assert_eq!(f[4], CTAPHID_PING);
    assert_eq!(((f[5] as usize) << 8) | f[6] as usize, 10);
    assert_eq!(&f[7..17], &data);
}

#[test]
fn tx_empty_still_emits_init() {
    let frames: Vec<_> = TxFrames::new(0x0100_0000, CTAPHID_WINK, &[]).collect();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0][4], CTAPHID_WINK);
    assert_eq!(frames[0][5], 0);
    assert_eq!(frames[0][6], 0);
}

/// A payload of exactly four frames — INIT, two whole continuations, a remainder.
/// Sized off the frame widths because the two tests below assert the *count*, and
/// 200 bytes is four frames only while INIT_DATA is 57 and CONT_DATA 59.
const FOUR_FRAME_TAIL: usize = 25;
const FOUR_FRAME_LEN: usize = INIT_DATA + 2 * CONT_DATA + FOUR_FRAME_TAIL;
const _: () = assert!(FOUR_FRAME_TAIL > 0 && FOUR_FRAME_TAIL <= CONT_DATA);

#[test]
fn tx_multi_frame_seq_increments() {
    let data = [0xCD; FOUR_FRAME_LEN];
    let frames: Vec<_> = TxFrames::new(0x0100_0000, CTAPHID_MSG, &data).collect();
    assert_eq!(frames.len(), 4);
    assert_eq!(frames[0][4], CTAPHID_MSG);
    assert_eq!(frames[1][4], 0); // seq 0
    assert_eq!(frames[2][4], 1); // seq 1
    assert_eq!(frames[3][4], 2); // seq 2
}

// Drive every payload length through TX framing then RX reassembly.
#[test]
fn roundtrip() {
    // The three around the INIT/CONT split and the one exactly on the first
    // continuation boundary are DERIVED: copied as 56/57/58/116 they straddle
    // nothing at any other `HID_RPT_SIZE`, and a defect that only bites where a
    // message ends on a frame edge walks through. Measured at `HID_RPT_SIZE = 68`
    // with `in_tx = bcnt > CONT_DATA` — an INIT_DATA/CONT_DATA slip — the whole
    // ctaphid suite reported 31 passed, 0 failed.
    for &len in &[
        0usize,
        1,
        INIT_DATA - 1,
        INIT_DATA,
        INIT_DATA + 1,
        INIT_DATA + CONT_DATA,
        200,
        1000,
        CTAP_MAX_MESSAGE,
    ] {
        let cid = 0x0100_0000;
        let cmd = CTAPHID_PING;
        let mut data = [0u8; CTAP_MAX_MESSAGE];
        for (i, b) in data[..len].iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let mut asm = Reassembler::new();
        let mut last = Outcome::None;
        for frame in TxFrames::new(cid, cmd, &data[..len]) {
            last = asm.feed(&frame);
        }
        assert_eq!(last, Outcome::Message(cid, cmd), "len={len}");
        assert_eq!(asm.message(), &data[..len], "len={len}");
    }
}

// ---- TX abandon-on-stall: regression guard for the USB-wedge fix (63cde79) ----

// Bounded manual poll with a no-op waker: returns None if `fut` is still
// pending after `max_polls`, so a TX path that fails to abandon a stalled
// frame surfaces as a failed assertion instead of hanging the test runner.
fn poll_bounded<F: core::future::Future>(fut: F, max_polls: usize) -> Option<F::Output> {
    use core::task::{Context, Poll};
    let mut cx = Context::from_waker(core::task::Waker::noop());
    let mut fut = core::pin::pin!(fut);
    for _ in 0..max_polls {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return Some(v);
        }
    }
    None
}

// A sink whose every frame write never completes — models the host that has
// stopped draining the IN endpoint (the wedge condition).
struct StallSink {
    attempts: usize,
}
impl FrameSink for StallSink {
    async fn write_frame(&mut self, _frame: &[u8; HID_RPT_SIZE]) -> Result<(), EndpointError> {
        self.attempts += 1;
        core::future::pending::<Result<(), EndpointError>>().await
    }
}

// A sink that accepts every frame immediately — models a host that keeps draining.
struct CountingSink {
    written: usize,
}
impl FrameSink for CountingSink {
    async fn write_frame(&mut self, _frame: &[u8; HID_RPT_SIZE]) -> Result<(), EndpointError> {
        self.written += 1;
        Ok(())
    }
}

#[test]
fn write_frames_abandons_when_host_stalls() {
    let mut sink = StallSink { attempts: 0 };
    let data = [0xAB; 200]; // multi-frame: a non-abandoning path would attempt >1 frame
    // Timeout is always ready, so the stalled write must lose the race and the
    // response is abandoned after the very first undeliverable frame.
    let done = poll_bounded(
        write_frames(&mut sink, 0x0100_0000, CTAPHID_PING, &data, || {
            core::future::ready(())
        }),
        10_000,
    );
    assert!(
        done.is_some(),
        "write_frames hung on a stalled host — the IN-endpoint timeout no longer abandons the write (USB-wedge regression)"
    );
    assert_eq!(
        sink.attempts, 1,
        "must abandon after the first stalled frame, not keep retrying"
    );
}

#[test]
fn write_frames_writes_every_frame_when_host_drains() {
    let mut sink = CountingSink { written: 0 };
    let data = [0xCD; FOUR_FRAME_LEN];
    // Timeout never fires, so each write wins its race and all frames go out.
    let done = poll_bounded(
        write_frames(&mut sink, 0x0100_0000, CTAPHID_MSG, &data, || {
            core::future::pending::<()>()
        }),
        10_000,
    );
    assert!(done.is_some(), "write_frames stalled with a draining host");
    assert_eq!(
        sink.written, 4,
        "every frame written when the host keeps draining"
    );
}

/// §11.2.9.1.3: each broadcast INIT allocates a *unique* channel — two applications
/// sharing an id would let either resynchronise the other's transaction. The counter
/// steps over the two reserved values as it wraps.
#[test]
fn cid_allocator_hands_out_unique_ids() {
    let mut a = CidAllocator::new();
    let first = a.allocate();
    let second = a.allocate();
    assert_ne!(first, second);
    assert_eq!(second, first + 1);

    // Wrapping skips 0 and the broadcast id.
    let mut a = CidAllocator(u32::MAX - 1);
    assert_eq!(a.allocate(), u32::MAX - 1);
    assert_eq!(a.allocate(), FIRST_CID, "0xffffffff is the broadcast CID");
    let mut a = CidAllocator(CID_BROADCAST);
    a.allocate();
    assert_eq!(a.allocate(), FIRST_CID, "0 is not a valid CID either");
}

/// §11.2.9.2.2: while a channel holds the lock, other channels are turned away; the
/// lock expires on its own so a crashed application cannot hold the device, and only
/// its owner can hand it back early.
#[test]
fn channel_lock_excludes_other_channels_until_it_expires() {
    let mut lock = ChannelLock::default();
    let (mine, theirs) = (0x0100_0000, 0x0100_0001);
    assert!(!lock.blocks(theirs, 0), "no lock, no exclusion");

    lock.arm(mine, 2, 1_000);
    assert!(lock.blocks(theirs, 1_500));
    assert!(!lock.blocks(mine, 1_500), "the owner is never blocked");
    // Two seconds on: expired.
    assert!(!lock.blocks(theirs, 3_000));

    // A release by a non-owner is not theirs to give.
    lock.arm(mine, 10, 10_000);
    lock.arm(theirs, 0, 10_100);
    assert!(lock.blocks(theirs, 10_200), "only the owner may release");
    lock.arm(mine, 0, 10_300);
    assert!(!lock.blocks(theirs, 10_400));
}

/// The one command the lock lets past is a BROADCAST `CTAPHID_INIT` — a request
/// for a channel id, not traffic on a channel. An INIT aimed at another
/// *allocated* channel is a message like any other (§11.2.9.1.3: it "discards the
/// current transaction, buffers and state"), so it is refused; letting it through
/// handed a second application exactly the command the lock exists to withhold.
#[test]
fn only_a_broadcast_init_survives_someone_elses_lock() {
    let mut lock = ChannelLock::default();
    let (mine, theirs) = (0x0100_0000, 0x0100_0001);
    lock.arm(mine, 5, 1_000);

    assert!(
        !lock.refuses(CID_BROADCAST, CTAPHID_INIT, 1_500),
        "allocation"
    );
    assert!(lock.refuses(theirs, CTAPHID_INIT, 1_500), "channel resync");
    assert!(lock.refuses(theirs, CTAPHID_PING, 1_500));
    assert!(lock.refuses(theirs, CTAPHID_CBOR, 1_500));
    assert!(
        !lock.refuses(mine, CTAPHID_CBOR, 1_500),
        "the owner may work"
    );
    // Nothing is refused once it expires, resync included.
    assert!(!lock.refuses(theirs, CTAPHID_INIT, 6_500));
}

/// §11.2.9.2.1 defines `CAPABILITY_WINK` as "implements CTAPHID_WINK", and the
/// command itself as producing "some visual or audible identification". A build
/// with nothing to flash must therefore leave the bit clear: the host offers wink
/// to tell two identical-looking keys apart, so a silent success points the user
/// at the wrong key. CBOR is unconditional, and NMSG stays clear (U2F is
/// implemented). LOCK is implemented but claims no bit: CTAP defines none, and has
/// the pre-standard `0x02` a YubiKey 5.8.0 leaves clear set to zero like any other.
#[test]
fn wink_is_claimed_only_where_something_can_flash() {
    assert_eq!(init_capabilities(true), CAPFLAG_WINK | CAPFLAG_CBOR);
    assert_eq!(init_capabilities(false), CAPFLAG_CBOR);
    for can_wink in [true, false] {
        assert_eq!(
            init_capabilities(can_wink) & CAPFLAG_LOCK,
            0,
            "a reserved bit"
        );
    }
    assert_eq!(
        init_capabilities(false) & CAPFLAG_WINK,
        0,
        "no invisible wink"
    );
    // 0x08 is CAPABILITY_NMSG ("does NOT implement CTAPHID_MSG") — we do.
    assert_eq!(init_capabilities(true) & 0x08, 0);
}

/// A handler that records whether the transport asked it to flash. `can_wink`
/// false is what a `LED_KIND=none` build (every display build) reports.
struct WinkSpy {
    can_wink: bool,
    winked: bool,
}

impl MsgHandler for WinkSpy {
    async fn handle_msg(&mut self, _cid: u32, _apdu: &[u8], _out: &mut [u8]) -> usize {
        0
    }
    async fn handle_cbor(&mut self, _cid: u32, _data: &[u8], _out: &mut [u8]) -> usize {
        0
    }
    fn can_wink(&self) -> bool {
        self.can_wink
    }
    fn wink(&mut self) {
        self.winked = true;
    }
}

/// The capability byte and the command must agree. A build that leaves
/// `CAPFLAG_WINK` clear used to answer `CTAPHID_WINK` with an empty success frame
/// anyway — the same device saying "I have no indicator" and "yes, I winked", which
/// points a user with two keys attached at whichever one answered first.
#[test]
fn wink_is_refused_where_the_capability_bit_is_clear() {
    let mut headless = WinkSpy {
        can_wink: false,
        winked: false,
    };
    assert_eq!(
        perform_wink(&mut headless),
        (CTAPHID_ERROR, &[ERR_INVALID_CMD] as &[u8])
    );
    assert!(
        !headless.winked,
        "nothing to flash, so nothing was asked to"
    );

    let mut lit = WinkSpy {
        can_wink: true,
        winked: false,
    };
    assert_eq!(perform_wink(&mut lit), (CTAPHID_WINK, &[] as &[u8]));
    assert!(lit.winked, "a build with an indicator still flashes it");
}

/// The transport pilot's three properties at concrete frames, so the PR gate
/// carries what `cargo kani` proves symbolically once a week.
///
/// `cont_wrong_cid_busy` and `init_other_channel_busy` above already check the
/// STATUS a stranger's frame gets back. What they do not check is the owner's
/// transaction, and that is the property: BUSY is only half of
/// `NoCrossChannelSplice` — the other half is that nothing moved. A walk rather
/// than a case, for the same reason the panel's key grids needed one: an
/// interfering frame has several shapes, and a test naming one catches the
/// mutation that shape happens to meet.
#[test]
fn an_interfering_frame_never_moves_the_owners_transaction() {
    use crate::ctaphid::transport_assurance::TxView;

    const OWNER: u32 = 0x1122_3344;
    let payload = [0xABu8; INIT_DATA + CONT_DATA];
    // Two frames' worth declared, one delivered: the transaction is open and
    // exactly one continuation short.
    let mut r = Reassembler::new();
    r.feed(&init_frame(
        OWNER,
        CTAPHID_CBOR,
        payload.len() as u16,
        &payload,
    ));
    let open = r.tx_view();
    assert_eq!(
        open.owner,
        Some(OWNER),
        "the pre-state is not a live transaction"
    );

    for other in [1u32, 0x1122_3345, 0xFFFF_FFFE, OWNER ^ 0x8000_0000] {
        for frame in [
            cont_frame(other, 0, &payload),
            cont_frame(other, 7, &payload),
            init_frame(other, CTAPHID_CBOR, 64, &payload),
            init_frame(other, CTAPHID_PING, 1, &payload),
        ] {
            let mut r2 = r.clone_for_probe();
            let out = r2.feed(&frame);
            assert!(
                matches!(out, Outcome::Error(..)),
                "a frame from {other:#010x} was accepted mid-transaction"
            );
            assert_eq!(
                r2.tx_view(),
                open,
                "a frame from {other:#010x} moved the owner"
            );
        }
    }

    // …and the owner's own out-of-order continuation aborts rather than filling
    // the gap: `got` must not advance, whichever wrong sequence byte arrives.
    for seq in [1u8, 2, 0x7F] {
        let mut r2 = r.clone_for_probe();
        let out = r2.feed(&cont_frame(OWNER, seq, &payload));
        assert!(matches!(out, Outcome::Error(..)), "seq {seq} was accepted");
        let after = r2.tx_view();
        assert_eq!(after.got, open.got, "seq {seq} was appended");
        assert_eq!(after.owner, None, "seq {seq} left the transaction open");
    }

    // The in-order one completes it, so the walk above was not asserting over a
    // transaction nothing could have finished either.
    let mut r2 = r.clone_for_probe();
    assert!(matches!(
        r2.feed(&cont_frame(OWNER, 0, &payload)),
        Outcome::Message(..)
    ));
    assert_eq!(
        r2.tx_view(),
        TxView {
            owner: None,
            seq: 1,
            got: payload.len(),
            need: payload.len()
        }
    );
}

/// `NoBufferOverrun`'s two halves at the edge: a declared length one past the
/// buffer is refused outright, and one exactly at it assembles whole.
#[test]
fn the_declared_length_is_refused_one_byte_past_the_buffer() {
    const CID: u32 = 0x0A0B_0C0D;
    let big = [0x5Au8; INIT_DATA];
    let mut r = Reassembler::new();
    let out = r.feed(&init_frame(
        CID,
        CTAPHID_CBOR,
        (CTAP_MAX_MESSAGE + 1) as u16,
        &big,
    ));
    assert!(matches!(out, Outcome::Error(_, ERR_INVALID_LEN)));
    assert_eq!(r.tx_view().need, 0, "a refused INIT was still stored");

    let mut r = Reassembler::new();
    assert!(matches!(
        r.feed(&init_frame(
            CID,
            CTAPHID_CBOR,
            CTAP_MAX_MESSAGE as u16,
            &big
        )),
        Outcome::None
    ));
    assert_eq!(r.tx_view().need, CTAP_MAX_MESSAGE);
    let mut seq = 0u8;
    while r.tx_view().owner.is_some() {
        r.feed(&cont_frame(CID, seq, &[0x5A; CONT_DATA]));
        seq = seq.wrapping_add(1);
    }
    assert_eq!(
        r.tx_view().got,
        CTAP_MAX_MESSAGE,
        "a maximum message did not assemble whole"
    );
}

/// A message whose LAST frame is partial. The maximum-length case above cannot
/// see this: `CTAP_MAX_MESSAGE - INIT_DATA` divides by `CONT_DATA` exactly, so
/// every continuation of a full-size message is full and the `min` that bounds
/// the copy never bites. Dropping that bound survives every other test here and
/// walks `cur` past `bcnt` — the state `NoBufferOverrun` is about, and at the
/// buffer's end an out-of-bounds write in a `no_std` image.
#[test]
fn a_partial_last_frame_advances_by_its_remainder_and_no_further() {
    const CID: u32 = 0x0203_0405;
    const TAIL: usize = 10;
    // Part-full is the whole point of the fixture, so it is checked, not asserted
    // in prose: at `TAIL == CONT_DATA` the `min` this test drives never bites.
    const _: () = assert!(TAIL < CONT_DATA);
    let payload = [0x77u8; INIT_DATA + TAIL];
    let mut r = Reassembler::new();
    assert!(matches!(
        r.feed(&init_frame(
            CID,
            CTAPHID_CBOR,
            payload.len() as u16,
            &payload
        )),
        Outcome::None
    ));
    assert_eq!(r.tx_view().got, INIT_DATA);

    assert!(matches!(
        r.feed(&cont_frame(CID, 0, &payload[INIT_DATA..])),
        Outcome::Message(..)
    ));
    let done = r.tx_view();
    assert_eq!(
        done.got,
        payload.len(),
        "the tail advanced by more than it carried"
    );
    assert_eq!(done.got, done.need);
    assert_eq!(
        r.message(),
        &payload[..],
        "the assembled message is not what was sent"
    );
}

#[test]
fn default_transport_state_matches_a_fresh_session() {
    let mut cids = CidAllocator::default();
    assert_eq!(cids.allocate(), FIRST_CID);
    let asm = Reassembler::default();
    assert!(!asm.in_progress());
    assert!(asm.message().is_empty());
}

#[test]
fn an_overlarge_outgoing_message_emits_no_frame() {
    let data = vec![0xA5; usize::from(u16::MAX) + 1];
    assert!(TxFrames::new(1, CTAPHID_CBOR, &data).next().is_none());
}

#[test]
fn default_handler_hooks_offer_no_vendor_command_or_indicator() {
    struct Basic;
    impl MsgHandler for Basic {
        async fn handle_msg(&mut self, _: u32, _: &[u8], _: &mut [u8]) -> usize {
            0
        }
        async fn handle_cbor(&mut self, _: u32, _: &[u8], _: &mut [u8]) -> usize {
            0
        }
    }
    let mut handler = Basic;
    let mut out = [0xA5; 16];
    assert_eq!(
        embassy_futures::block_on(handler.handle_vendor(1, 0x40, &[], &mut out)),
        None
    );
    assert_eq!(out, [0xA5; 16]);
    assert!(!handler.can_wink());
    handler.wink();
    handler.reset_app_selection();
}

#[test]
fn the_transport_projection_preserves_the_owners_concrete_state() {
    use super::transport_assurance as probe;
    let cid = 0x1122_3344;
    let need = u16::try_from(INIT_DATA + CONT_DATA).unwrap();
    let mut live = Reassembler::new();
    assert_eq!(
        live.feed(&probe::init_frame(cid, CTAPHID_PING, need)),
        Outcome::None
    );
    let mut posed = Reassembler::mid_transaction(cid, 0, INIT_DATA, usize::from(need));
    posed.cmd = CTAPHID_PING;
    assert_eq!(live.tx_view(), posed.tx_view());
    assert!(posed.within_the_buffer());
    let mut fork = posed.clone_for_probe();
    assert_eq!(
        fork.feed(&probe::cont_frame(cid, 0)),
        Outcome::Message(cid, CTAPHID_PING)
    );
    assert_eq!(fork.message().len(), usize::from(need));
    assert!(fork.within_the_buffer());
    assert_eq!(posed.tx_view().owner, Some(cid));
    assert_eq!(posed.tx_view().got, INIT_DATA);
    assert!(!Reassembler::mid_transaction(cid, 0, 2, 1).within_the_buffer());
    assert!(!Reassembler::mid_transaction(cid, 0, 0, CTAP_MAX_MESSAGE + 1).within_the_buffer());
}

#[test]
fn a_corrupt_probe_cursor_is_refused_before_copying_a_continuation() {
    let cid = 0x1122_3344;
    let mut posed =
        Reassembler::mid_transaction(cid, 0, CTAP_MAX_MESSAGE + 1, CTAP_MAX_MESSAGE + 2);
    assert_eq!(
        posed.feed(&super::transport_assurance::cont_frame(cid, 0)),
        Outcome::Error(cid, ERR_INVALID_LEN)
    );
    assert_eq!(posed.tx_view().owner, None);
}

#[test]
fn write_frames_stops_after_an_endpoint_error() {
    struct Closed {
        attempts: usize,
    }
    impl FrameSink for Closed {
        async fn write_frame(&mut self, _: &[u8; HID_RPT_SIZE]) -> Result<(), EndpointError> {
            self.attempts += 1;
            Err(EndpointError::Disabled)
        }
    }
    let mut sink = Closed { attempts: 0 };
    let data = [0xAB; FOUR_FRAME_LEN];
    assert!(
        poll_bounded(
            write_frames(
                &mut sink,
                1,
                CTAPHID_CBOR,
                &data,
                core::future::pending::<()>
            ),
            1000
        )
        .is_some()
    );
    assert_eq!(
        sink.attempts, 1,
        "an endpoint reset continued the old response"
    );
}

/// The wire vocabulary, pinned to the protocol bytes (CTAP 2.3 §11.2.9.1.3, plus
/// the pre-standard U2FHID commands `tools/emu` names). `TYPE_INIT | n` and
/// `TYPE_INIT ^ n` agree for every command here by construction — the INIT bit is
/// disjoint from every command nibble — so an OR→XOR swap is unobservable. An
/// `&` in that place is not: `TYPE_INIT & 0x11` is 0x00, a command that erases
/// itself, and this is the assertion that notices.
#[test]
fn the_command_bytes_are_the_protocol_constants() {
    assert_eq!(CTAPHID_PING, 0x81);
    assert_eq!(CTAPHID_MSG, 0x83);
    assert_eq!(CTAPHID_LOCK, 0x84);
    assert_eq!(CTAPHID_INIT, 0x86);
    assert_eq!(CTAPHID_WINK, 0x88);
    assert_eq!(CTAPHID_CBOR, 0x90);
    assert_eq!(CTAPHID_CANCEL, 0x91);
    assert_eq!(CTAPHID_KEEPALIVE, 0xBB);
    assert_eq!(CTAPHID_SYNC, 0xBC);
    assert_eq!(CTAPHID_ERROR, 0xBF);
    assert_eq!(CTAPHID_VENDOR_FIRST, 0xC0);
    assert_eq!(CTAPHID_VERSION, 0xE1);
    assert_eq!(CTAPHID_UUID, 0xE2);
}

/// §11.2.9.2.2's lock lasts `seconds` — the field is scaled by 1000, not added to
/// it. A `+` in place of the `*` makes a 3-second lock expire 1.997 s early, so the
/// exclusion has to hold right up to `now + seconds * 1000` and end there.
#[test]
fn a_lock_lasts_its_whole_seconds_field() {
    let mut lock = ChannelLock::default();
    let (mine, theirs) = (0x0100_0000, 0x0100_0001);
    lock.arm(mine, 3, 1_000);
    assert!(
        lock.blocks(theirs, 3_999),
        "still locked just before expiry"
    );
    assert!(!lock.blocks(theirs, 4_000), "expired at now + 3 * 1000 ms");
}

/// A payload one byte past the INIT frame is one INIT plus one 1-byte
/// continuation, and the walk must end there. Driving `next()` a bounded number
/// of times (not collecting) is what makes a continuation whose cursor stops
/// advancing, or stops a frame early, an assertion failure rather than a
/// non-terminating stream or a hang.
#[test]
fn a_continuation_walk_ends_exactly_at_the_declared_length() {
    let cid = 0x0100_0000;
    let data = [0xCD; INIT_DATA + 1];
    let mut frames = TxFrames::new(cid, CTAPHID_MSG, &data);
    let init = frames.next().expect("the INIT frame");
    assert_eq!(
        ((init[5] as usize) << 8) | init[6] as usize,
        data.len(),
        "the INIT frame declares a different length than the payload"
    );
    let cont = frames.next().expect("the one continuation");
    assert_eq!(cont[4], 0, "the continuation's seq");
    assert_eq!(
        &cont[5..6],
        &data[INIT_DATA..],
        "the continuation carries the remainder"
    );
    assert!(
        frames.next().is_none(),
        "the walk did not stop at the declared length"
    );
}

#[cfg(feature = "pqc-long-attestation")]
#[test]
fn extended_replies_preserve_bytes_while_requests_keep_the_standard_limit() {
    assert_eq!(CTAP_MAX_RESPONSE, 10_240);
    for size in [7608, 7609, 7610, CTAP_MAX_RESPONSE, 13725] {
        let data: Vec<_> = (0..size).map(|i| (i / 59 + i % 59) as u8).collect();
        let frames: Vec<_> = TxFrames::new(1, CTAPHID_CBOR, &data).collect();
        let mut reply = frames[0][7..].to_vec();
        assert_eq!(
            usize::from(u16::from_be_bytes([frames[0][5], frames[0][6]])),
            size
        );
        for (i, frame) in frames.iter().skip(1).enumerate() {
            assert_eq!(frame[..4], 1u32.to_le_bytes());
            assert_eq!(frame[4] as usize, i % 128);
            reply.extend_from_slice(&frame[5..]);
        }
        assert_eq!(reply[..size], data);
        assert!(reply[size..].iter().all(|b| *b == 0));
        if size > CTAP_MAX_MESSAGE {
            assert_eq!(
                Reassembler::new().feed(&frames[0]),
                Outcome::Error(1, ERR_INVALID_LEN)
            );
        }
    }
}
