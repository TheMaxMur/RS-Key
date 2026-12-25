// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

const REPLY_LEN: usize = INIT_DATA + CONT_DATA + 1;
const SLOW_WRITE_MS: u64 = crate::TX_TIMEOUT_MS + KEEPALIVE_MS;

#[test]
fn a_delayed_response_keeps_every_fragment_after_the_worker_finishes() {
    for cmd in [CTAPHID_CBOR, CTAPHID_MSG, CTAPHID_VENDOR_FIRST] {
        for delayed in 0..3 {
            with_hid(frames(OWNER, cmd, &[1]), |hid, trace| {
                hid.handler.reply_len = REPLY_LEN;
                hid.handler.vendor_supported = true;
                trace.borrow_mut().writes.extend(
                    (0..delayed)
                        .map(|_| Write::Ready)
                        .chain([Write::Delay(SLOW_WRITE_MS)]),
                );
                let _ = block_on(select(
                    hid.run(),
                    Timer::after_millis(SLOW_WRITE_MS + KEEPALIVE_MS),
                ));
                let mut expected = vec![0x42; REPLY_LEN];
                expected[..2].copy_from_slice(&[0x90, 0]);
                assert_eq!(hid.handler.requests.len(), 1);
                assert_eq!(responses(trace), [(OWNER, cmd, expected)]);
                assert_eq!(
                    trace.borrow().write_attempts,
                    3,
                    "a pending packet was restarted"
                );
                assert!(hid.scratch.iter().all(|byte| *byte == 0));
                assert!(hid.asm.msg.iter().all(|byte| *byte == 0));
            });
        }
    }
}

#[test]
fn a_delayed_native_reply_is_not_lost_either() {
    let body = vec![0x5a; REPLY_LEN];
    with_hid(frames(OWNER, CTAPHID_PING, &body), |hid, trace| {
        trace
            .borrow_mut()
            .writes
            .push_back(Write::Delay(SLOW_WRITE_MS));
        let _ = block_on(select(
            hid.run(),
            Timer::after_millis(SLOW_WRITE_MS + KEEPALIVE_MS),
        ));
        assert_eq!(responses(trace), [(OWNER, CTAPHID_PING, body)]);
        assert!(hid.handler.requests.is_empty());
    });
}

#[test]
fn silence_keeps_the_same_write_pending_across_several_grace_periods() {
    with_hid(frames(OWNER, CTAPHID_CBOR, &[1]), |hid, trace| {
        let delay = 3 * crate::TX_TIMEOUT_MS + KEEPALIVE_MS;
        trace.borrow_mut().writes.push_back(Write::Delay(delay));
        let _ = block_on(select(hid.run(), Timer::after_millis(delay + KEEPALIVE_MS)));
        assert_eq!(responses(trace), [(OWNER, CTAPHID_CBOR, vec![0x90, 0])]);
        assert_eq!(hid.handler.requests.len(), 1);
        assert_eq!(
            trace.borrow().write_attempts,
            1,
            "the delayed write was restarted"
        );
    });
}

#[test]
fn a_foreign_cancel_and_invalid_reports_do_not_discard_the_response() {
    let mut invalid = vec![Read::Packet(vec![0; 3])];
    invalid.extend(frames(OTHER, CTAPHID_CANCEL, &[]));
    invalid.extend(frames(OWNER, CTAPHID_CANCEL, &[1]));
    invalid.extend(frames(OWNER, CTAPHID_CANCEL, &[0x17; 256]));
    invalid.extend(frames(0, CTAPHID_PING, &[1]));
    invalid.extend(frames(CID_BROADCAST, CTAPHID_PING, &[1]));
    let mut oversized = TxFrames::new(OTHER, CTAPHID_PING, &[1]).next().unwrap();
    oversized[5..7].copy_from_slice(&u16::MAX.to_be_bytes());
    invalid.push(Read::Packet(oversized.to_vec()));
    let continuation = TxFrames::new(OTHER, CTAPHID_PING, &[1; INIT_DATA + 1])
        .nth(1)
        .unwrap();
    invalid.push(Read::Packet(continuation.to_vec()));
    invalid.push(Read::Error(EndpointError::Disabled));
    let reads = frames(OWNER, CTAPHID_CBOR, &[1]).into_iter().chain(invalid);
    with_hid(reads, |hid, trace| {
        trace
            .borrow_mut()
            .writes
            .push_back(Write::Delay(SLOW_WRITE_MS));
        let _ = block_on(select(
            hid.run(),
            Timer::after_millis(SLOW_WRITE_MS + KEEPALIVE_MS),
        ));
        assert_eq!(responses(trace), [(OWNER, CTAPHID_CBOR, vec![0x90, 0])]);
        assert_eq!(CANCELS.with(Cell::get), 0);
        assert!(hid.pending_frame.is_none());
        assert!(hid.pending_bytes.expose().iter().all(|byte| *byte == 0));
    });
}

#[test]
fn an_owners_cancel_replaces_a_stalled_response_with_a_terminal_cancellation() {
    let reads =
        frames(OWNER, CTAPHID_CBOR, &[1])
            .into_iter()
            .chain(frames(OWNER, CTAPHID_CANCEL, &[]));
    with_hid(reads, |hid, trace| {
        trace.borrow_mut().writes.push_back(Write::Stall);
        let _ = block_on(select(
            hid.run(),
            Timer::after_millis(crate::TX_TIMEOUT_MS + KEEPALIVE_MS),
        ));
        assert_eq!(
            responses(trace),
            [(OWNER, CTAPHID_CBOR, vec![CTAP_KEEPALIVE_CANCEL])]
        );
        assert!(hid.scratch.iter().all(|byte| *byte == 0));
        assert!(hid.asm.msg.iter().all(|byte| *byte == 0));
        trace
            .borrow_mut()
            .reads
            .extend(frames(OTHER, CTAPHID_PING, &[3]));
        drain_ready(hid.run());
        assert_eq!(
            responses(trace).last(),
            Some(&(OTHER, CTAPHID_PING, vec![3]))
        );
    });
}

#[test]
fn repeated_cancels_cannot_discard_a_pending_cancellation_response() {
    let reads = frames(OWNER, CTAPHID_CBOR, &[1])
        .into_iter()
        .chain(frames(OWNER, CTAPHID_CANCEL, &[]))
        .chain(frames(OWNER, CTAPHID_CANCEL, &[]));
    with_hid(reads, |hid, trace| {
        trace
            .borrow_mut()
            .writes
            .extend([Write::Stall, Write::Delay(SLOW_WRITE_MS)]);
        let _ = block_on(select(
            hid.run(),
            Timer::after_millis(crate::TX_TIMEOUT_MS + SLOW_WRITE_MS + KEEPALIVE_MS),
        ));
        assert_eq!(
            responses(trace),
            [(OWNER, CTAPHID_CBOR, vec![CTAP_KEEPALIVE_CANCEL])]
        );
    });
}

#[test]
fn cancelling_a_partial_response_never_releases_its_remaining_fragments() {
    let reads =
        frames(OWNER, CTAPHID_CBOR, &[1])
            .into_iter()
            .chain(frames(OWNER, CTAPHID_CANCEL, &[]));
    with_hid(reads, |hid, trace| {
        hid.handler.reply_len = REPLY_LEN;
        trace
            .borrow_mut()
            .writes
            .extend([Write::Ready, Write::Stall]);
        let _ = block_on(select(
            hid.run(),
            Timer::after_millis(crate::TX_TIMEOUT_MS + KEEPALIVE_MS),
        ));
        let mut body = vec![0x42; REPLY_LEN];
        body[..2].copy_from_slice(&[0x90, 0]);
        let expected = [
            TxFrames::new(OWNER, CTAPHID_CBOR, &body).next().unwrap(),
            TxFrames::new(OWNER, CTAPHID_CBOR, &[CTAP_KEEPALIVE_CANCEL])
                .next()
                .unwrap(),
        ];
        let packets: Vec<_> = trace
            .borrow()
            .packets
            .iter()
            .map(|(_, p)| p.clone())
            .collect();
        assert_eq!(packets, expected.map(|frame| frame.to_vec()));
        assert!(hid.scratch.iter().all(|byte| *byte == 0));
        assert!(hid.asm.msg.iter().all(|byte| *byte == 0));
    });
}

#[test]
fn a_late_cancel_cannot_discard_a_non_cbor_response() {
    for cmd in [CTAPHID_MSG, CTAPHID_VENDOR_FIRST, CTAPHID_PING] {
        let reads = frames(OWNER, cmd, &[1])
            .into_iter()
            .chain(frames(OWNER, CTAPHID_CANCEL, &[]));
        with_hid(reads, |hid, trace| {
            hid.handler.vendor_supported = true;
            trace
                .borrow_mut()
                .writes
                .push_back(Write::Delay(SLOW_WRITE_MS));
            let _ = block_on(select(
                hid.run(),
                Timer::after_millis(SLOW_WRITE_MS + KEEPALIVE_MS),
            ));
            let expected = if cmd == CTAPHID_PING {
                vec![1]
            } else {
                vec![0x90, 0]
            };
            assert_eq!(responses(trace), [(OWNER, cmd, expected)]);
        });
    }
}

#[test]
fn init_resynchronizes_a_stalled_response_and_keeps_its_nonce() {
    for cid in [OWNER, CID_BROADCAST] {
        let nonce = [0xa5; 8];
        let reads =
            frames(OWNER, CTAPHID_CBOR, &[1])
                .into_iter()
                .chain(frames(cid, CTAPHID_INIT, &nonce));
        with_hid(reads, |hid, trace| {
            trace.borrow_mut().writes.push_back(Write::Stall);
            let _ = block_on(select(
                hid.run(),
                Timer::after_millis(crate::TX_TIMEOUT_MS + KEEPALIVE_MS),
            ));
            let replies = responses(trace);
            assert_eq!(replies.len(), 1);
            assert_eq!((replies[0].0, replies[0].1), (cid, CTAPHID_INIT));
            assert_eq!(&replies[0].2[..8], &nonce);
            assert_eq!(hid.handler.requests.len(), 1);
            assert!(hid.pending_bytes.expose().iter().all(|byte| *byte == 0));
        });
    }
}

#[test]
fn a_replacement_request_keeps_all_its_fragments_after_a_stalled_reply() {
    for len in [REPLY_LEN, CTAP_MAX_MESSAGE] {
        let body = vec![0x17; len];
        let reads =
            frames(OWNER, CTAPHID_CBOR, &[1])
                .into_iter()
                .chain(frames(OTHER, CTAPHID_CBOR, &body));
        with_hid(reads, |hid, trace| {
            trace.borrow_mut().writes.push_back(Write::Stall);
            let _ = block_on(select(
                hid.run(),
                Timer::after_millis(crate::TX_TIMEOUT_MS + KEEPALIVE_MS),
            ));
            assert_eq!(
                hid.handler.requests,
                [(OWNER, CTAPHID_CBOR, vec![1]), (OTHER, CTAPHID_CBOR, body)],
            );
            assert_eq!(responses(trace), [(OTHER, CTAPHID_CBOR, vec![0x90, 0])]);
            assert!(hid.scratch.iter().all(|byte| *byte == 0));
            assert!(hid.pending_bytes.expose().iter().all(|byte| *byte == 0));
        });
    }
}

#[test]
fn a_deferred_request_can_reclaim_a_stalled_reply_after_compute_monitoring() {
    let reads =
        frames(OWNER, CTAPHID_CBOR, &[1])
            .into_iter()
            .chain(frames(OTHER, CTAPHID_CBOR, &[2]));
    with_hid(reads, |hid, trace| {
        COMPUTE_CANCEL.with(|enabled| enabled.set(true));
        hid.handler.reply_delay_ms = Some(KEEPALIVE_MS / 2);
        trace.borrow_mut().writes.push_back(Write::Stall);
        let _ = block_on(select(
            hid.run(),
            Timer::after_millis(crate::TX_TIMEOUT_MS + 2 * KEEPALIVE_MS),
        ));
        assert_eq!(hid.handler.requests.len(), 2);
        assert_eq!(responses(trace), [(OTHER, CTAPHID_CBOR, vec![0x90, 0])]);
        assert!(hid.pending_bytes.expose().iter().all(|byte| *byte == 0));
    });
}

#[test]
fn an_invalid_deferred_frame_cannot_discard_the_completed_response() {
    let invalid = TxFrames::new(OTHER, CTAPHID_PING, &[1; INIT_DATA + 1])
        .nth(1)
        .unwrap();
    let reads = frames(OWNER, CTAPHID_CBOR, &[1])
        .into_iter()
        .chain([Read::Packet(invalid.to_vec())]);
    with_hid(reads, |hid, trace| {
        COMPUTE_CANCEL.with(|enabled| enabled.set(true));
        hid.handler.reply_delay_ms = Some(KEEPALIVE_MS / 2);
        trace
            .borrow_mut()
            .writes
            .push_back(Write::Delay(SLOW_WRITE_MS));
        let _ = block_on(select(
            hid.run(),
            Timer::after_millis(SLOW_WRITE_MS + 2 * KEEPALIVE_MS),
        ));
        assert_eq!(responses(trace), [(OWNER, CTAPHID_CBOR, vec![0x90, 0])]);
        assert!(hid.pending_frame.is_none());
        assert!(hid.pending_bytes.expose().iter().all(|byte| *byte == 0));
    });
}

#[test]
fn a_new_session_never_receives_the_previous_sessions_stalled_reply() {
    with_hid(frames(OWNER, CTAPHID_CBOR, &[1]), |hid, trace| {
        trace.borrow_mut().writes.push_back(Write::Stall);
        let reset = async {
            Timer::after_millis(SLOW_WRITE_MS).await;
            EPOCH.with(|epoch| epoch.set(1));
            trace
                .borrow_mut()
                .reads
                .push_back(Read::Error(EndpointError::Disabled));
            trace
                .borrow_mut()
                .reads
                .extend(frames(OTHER, CTAPHID_CBOR, &[2]));
            Timer::after_millis(KEEPALIVE_MS).await;
        };
        let _ = block_on(select(hid.run(), reset));
        assert_eq!(hid.handler.requests.len(), 2);
        assert_eq!(responses(trace), [(OTHER, CTAPHID_CBOR, vec![0x90, 0])]);
        assert!(hid.scratch.iter().all(|byte| *byte == 0));
        assert!(hid.pending_bytes.expose().iter().all(|byte| *byte == 0));
    });
}

#[test]
fn a_reset_after_reading_does_not_relabel_the_old_frame_as_a_new_request() {
    fn reset_after_read() {
        EPOCH.with(|epoch| epoch.set(1));
    }
    let stale = TxFrames::new(OTHER, CTAPHID_CBOR, &[0x44]).next().unwrap();
    let reads = frames(OWNER, CTAPHID_CBOR, &[1])
        .into_iter()
        .chain([Read::PacketThen(stale.to_vec(), reset_after_read)])
        .chain(frames(OTHER, CTAPHID_CBOR, &[2]));
    with_hid(reads, |hid, trace| {
        trace.borrow_mut().writes.push_back(Write::Stall);
        let _ = block_on(select(
            hid.run(),
            Timer::after_millis(crate::TX_TIMEOUT_MS + KEEPALIVE_MS),
        ));
        assert_eq!(
            hid.handler.requests,
            [
                (OWNER, CTAPHID_CBOR, vec![1]),
                (OTHER, CTAPHID_CBOR, vec![2]),
            ],
            "the old frame was replayed after USB reset"
        );
        assert_eq!(responses(trace), [(OTHER, CTAPHID_CBOR, vec![0x90, 0])]);
        assert_eq!(hid.session_epoch, 1);
        assert!(hid.pending_bytes.expose().iter().all(|byte| *byte == 0));
    });
}

#[test]
fn compute_monitoring_cannot_relabel_a_frame_read_before_usb_reset_either() {
    fn reset_after_read() {
        EPOCH.with(|epoch| epoch.set(1));
    }
    let stale = TxFrames::new(OTHER, CTAPHID_CBOR, &[0x44]).next().unwrap();
    let reads = frames(OWNER, CTAPHID_CBOR, &[1])
        .into_iter()
        .chain([Read::PacketThen(stale.to_vec(), reset_after_read)])
        .chain(frames(OTHER, CTAPHID_CBOR, &[2]));
    with_hid(reads, |hid, trace| {
        COMPUTE_CANCEL.with(|enabled| enabled.set(true));
        hid.handler.reply_delay_ms = Some(KEEPALIVE_MS / 2);
        let _ = block_on(select(hid.run(), Timer::after_millis(3 * KEEPALIVE_MS)));
        assert_eq!(
            hid.handler.requests,
            [
                (OWNER, CTAPHID_CBOR, vec![1]),
                (OTHER, CTAPHID_CBOR, vec![2]),
            ],
            "compute monitoring replayed the old frame after USB reset"
        );
        assert_eq!(responses(trace), [(OTHER, CTAPHID_CBOR, vec![0x90, 0])]);
        assert!(hid.pending_bytes.expose().iter().all(|byte| *byte == 0));
    });
}

#[test]
fn an_epoch_change_releases_a_stalled_response_even_without_another_report() {
    with_hid(frames(OWNER, CTAPHID_CBOR, &[1]), |hid, trace| {
        trace.borrow_mut().writes.push_back(Write::Stall);
        let reset = async {
            Timer::after_millis(SLOW_WRITE_MS).await;
            EPOCH.with(|epoch| epoch.set(1));
            Timer::after_millis(crate::TX_TIMEOUT_MS + KEEPALIVE_MS).await;
        };
        let _ = block_on(select(hid.run(), reset));
        assert!(responses(trace).is_empty());
        assert!(hid.scratch.iter().all(|byte| *byte == 0));
        assert!(hid.asm.msg.iter().all(|byte| *byte == 0));
        assert_eq!(hid.session_epoch, 1);
    });
}

#[test]
fn a_stalled_keepalive_does_not_discard_the_terminal_response() {
    with_hid(frames(OWNER, CTAPHID_CBOR, &[1]), |hid, trace| {
        hid.handler.reply_delay_ms = Some(2 * KEEPALIVE_MS);
        trace.borrow_mut().writes.push_back(Write::Stall);
        let _ = block_on(select(
            hid.run(),
            Timer::after_millis(crate::TX_TIMEOUT_MS + 2 * KEEPALIVE_MS),
        ));
        assert_eq!(responses(trace), [(OWNER, CTAPHID_CBOR, vec![0x90, 0])]);
    });
}
