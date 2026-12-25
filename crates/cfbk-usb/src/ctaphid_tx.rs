// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

use super::*;

pub(super) struct ResponseWriter<'a, 'd, D: Driver<'d>> {
    pub reader: &'a mut HidReader<'d, D, HID_RPT_SIZE>,
    pub writer: &'a mut HidWriter<'d, D, HID_RPT_SIZE>,
    pub pending_frame: &'a mut Option<u32>,
    pub pending_bytes: &'a mut Secret<[u8; HID_RPT_SIZE]>,
}

#[derive(PartialEq, Eq)]
enum SendOutcome {
    Finished,
    Cancelled,
}

impl<'d, D: Driver<'d>> ResponseWriter<'_, 'd, D> {
    pub async fn write<H: MsgHandler>(&mut self, cid: u32, cmd: u8, data: &[u8], epoch: u32) {
        if self.send::<H>(cid, cmd, data, epoch, true).await == SendOutcome::Cancelled {
            self.send::<H>(cid, CTAPHID_CBOR, &[CTAP_KEEPALIVE_CANCEL], epoch, false)
                .await;
        }
    }

    async fn send<H: MsgHandler>(
        &mut self,
        cid: u32,
        cmd: u8,
        data: &[u8],
        epoch: u32,
        cancellable: bool,
    ) -> SendOutcome {
        H::bind_response_epoch(epoch);
        let mut watch = Secret::<[u8; HID_RPT_SIZE]>::zeroed();
        for mut frame in TxFrames::new(cid, cmd, data) {
            let frame = WipeGuard::new(&mut frame);
            if epoch != H::session_epoch() {
                return SendOutcome::Finished;
            }
            // Keep the same write future: restarting it can duplicate an armed packet.
            let mut send = core::pin::pin!(self.writer.write(&frame));
            match select(send.as_mut(), Timer::after_millis(TX_TIMEOUT_MS)).await {
                Either::First(Ok(())) => continue,
                Either::First(Err(_)) => return SendOutcome::Finished,
                Either::Second(_) => {}
            }
            // A timed-out transaction may yield to a new request, but silence
            // alone does not prove that a waiting client abandoned its response.
            if self.pending_frame.is_some() {
                if starts_request(self.pending_bytes.expose()) {
                    return SendOutcome::Finished;
                }
                *self.pending_frame = None;
                self.pending_bytes.wipe();
            }
            loop {
                if epoch != H::session_epoch() {
                    return SendOutcome::Finished;
                }
                match select3(
                    send.as_mut(),
                    self.reader.read(watch.expose_mut()),
                    Timer::after_millis(TX_TIMEOUT_MS),
                )
                .await
                {
                    Either3::First(Ok(())) => break,
                    Either3::First(Err(_)) => return SendOutcome::Finished,
                    Either3::Second(Ok(HID_RPT_SIZE)) => {
                        let frame = watch.expose();
                        let current = H::session_epoch();
                        if current == epoch
                            && cancellable
                            && cmd == CTAPHID_CBOR
                            && is_cancel_frame(frame, HID_RPT_SIZE, cid)
                            && frame[5] == 0
                            && frame[6] == 0
                        {
                            return SendOutcome::Cancelled;
                        }
                        if current != epoch || starts_request(frame) {
                            self.pending_bytes.expose_mut().copy_from_slice(frame);
                            // A reset after the read cannot relabel its old-session bytes.
                            *self.pending_frame = Some(epoch);
                            return SendOutcome::Finished;
                        }
                    }
                    Either3::Second(_) | Either3::Third(_) => {}
                }
            }
        }
        SendOutcome::Finished
    }
}

fn starts_request(frame: &[u8; HID_RPT_SIZE]) -> bool {
    let cid = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]);
    let cmd = frame[4];
    cid != 0
        && (cid != CID_BROADCAST || cmd == CTAPHID_INIT)
        && cmd & TYPE_INIT != 0
        && cmd != CTAPHID_CANCEL
        && usize::from(u16::from_be_bytes([frame[5], frame[6]])) <= CTAP_MAX_MESSAGE
}
