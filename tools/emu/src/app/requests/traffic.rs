// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Join USB completions to submitted reads before decoding a logical reply.
//! Only the redacted event crosses the worker boundary.
use super::*;
use crate::usbip::{Ret, Urb};
use cfbk_otp::hid::{FrameRx, REPORT_SIZE, RxOutcome};
use std::collections::BTreeMap;

const MAX_PENDING: usize = 128;
// The inspected firmware can enable extended replies independently of
// the launcher's own Cargo features.
const MAX_EA_REPLY: usize = 10 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Key {
    Hid([u8; 4]),
    Card(u8, u8),
    Otp,
}

struct Pending {
    id: u64,
    kind: Kind,
    row: Value,
    command: Option<u8>,
    start: Instant,
}

#[derive(Default)]
pub(crate) struct Inspection {
    reads: BTreeMap<u32, u8>,
    outgoing: BTreeMap<u8, Requests>,
    pending: BTreeMap<Key, Pending>,
    hid: BTreeMap<[u8; 4], Option<Hid>>,
    card: Option<(u8, usize, Packet)>,
    chain: Option<response::Chain>,
    otp: FrameRx,
    otp_reply: response::Otp,
    next: u64,
}

impl Inspection {
    pub fn reset(&mut self) {
        self.otp.scrub();
        *self = Self {
            next: self.next,
            ..Self::default()
        };
    }
    pub fn unlink(&mut self, seq: u32) {
        self.reads.remove(&seq);
    }

    pub fn observe(&mut self, urb: &Urb) -> Option<String> {
        if urb.dir_in {
            self.unlink(urb.seqnum);
            if self.reads.len() < MAX_PENDING
                && (urb.ep != 0 || matches!(urb.setup, [0xa1, 1, _, 3, 0, 0, 8, 0]))
            {
                self.reads.insert(urb.seqnum, urb.ep);
            }
            return None;
        }
        if urb.out.is_empty() || urb.out.len() > MAX_CARD {
            return None;
        }
        let (key, kind, mut row) = if urb.ep != 0 {
            self.outgoing
                .entry(urb.ep)
                .or_default()
                .outgoing(&urb.out)?
        } else {
            if !matches!(urb.setup, [0x21, 9, _, 3, 0, 0, 8, 0]) {
                return None;
            }
            let mut payload = cfbk_secret::Secret::zeroed();
            let decoded = self
                .otp
                .feed(urb.out.as_slice().try_into().ok()?, &mut payload);
            payload.wipe();
            let slot = match decoded {
                RxOutcome::Frame { slot } => slot,
                RxOutcome::Reset => {
                    self.otp_reply = Default::default();
                    self.pending.remove(&Key::Otp);
                    return None;
                }
                _ => return None,
            };
            self.otp_reply = Default::default();
            (Key::Otp, Kind::Otp(slot), otp(slot))
        };
        let row_fields = row.as_object_mut()?;
        row_fields.insert("endpoint".into(), json!(urb.ep));
        let command = row_fields
            .get("command")
            .and_then(Value::as_u64)
            .and_then(|n| u8::try_from(n).ok());
        self.next += 1;
        if matches!(key, Key::Card(..)) && !kind.continuation() {
            self.chain = None;
        }
        if command != Some(CTAPHID_CANCEL) {
            if let Key::Hid(channel) = key {
                self.hid.remove(&channel);
            }
            let mut meta = json!({});
            for field in ["protocol", "operation", "applet", "channel"] {
                if let Some(value) = row_fields.get(field) {
                    meta.as_object_mut()?.insert(field.into(), value.clone());
                }
            }
            if self.pending.len() >= MAX_PENDING
                && let Some(oldest) = self
                    .pending
                    .iter()
                    .min_by_key(|(_, p)| p.id)
                    .map(|(k, _)| *k)
            {
                self.pending.remove(&oldest);
                if let Key::Hid(cid) = oldest {
                    self.hid.remove(&cid);
                }
            }
            self.pending.insert(
                key,
                Pending {
                    start: Instant::now(),
                    id: self.next,
                    kind,
                    row: meta,
                    command,
                },
            );
        }
        Some(json!({"usb_event":{"id":self.next,"data":row}}).to_string())
    }

    pub fn complete(&mut self, ret: &Ret) -> Option<String> {
        let Ret::Submit {
            seqnum,
            status,
            data,
            ..
        } = ret
        else {
            return None;
        };
        let ep = self.reads.remove(seqnum)?;
        if *status != 0 || data.is_empty() || data.len() > MAX_CARD + 10 {
            return None;
        }
        if ep == 0 {
            let pending = self.pending.get(&Key::Otp)?;
            let Kind::Otp(slot) = pending.kind else {
                return None;
            };
            let reply = self
                .otp_reply
                .report(slot, data.as_slice().try_into().ok()?)?;
            return self.finish(Key::Otp, ep, reply);
        }
        if let Some((endpoint, size, bytes)) = &mut self.card
            && *endpoint == ep
        {
            let bytes = bytes.expose_mut();
            bytes.extend(data.iter().take(size.saturating_sub(bytes.len())));
            if bytes.len() < *size {
                return None;
            }
            let (_, n, bytes) = self.card.take()?;
            return self.card_in(ep, bytes.expose().get(..n)?);
        }
        // A keyboard interrupt report is never a FIDO or CCID reply.
        if data.len() <= REPORT_SIZE {
            return None;
        }
        if let [0x80..=0x84, lo, hi, 0, 0, slot, seq, _, _, _, ..] = data.as_slice()
            && self.pending.contains_key(&Key::Card(*slot, *seq))
        {
            let size = usize::from(u16::from_le_bytes([*lo, *hi]));
            if size > MAX_CARD {
                return None;
            }
            if data.len() < size + 10 {
                self.card = Some((ep, size + 10, fragment(size + 10, data)));
                return None;
            }
            return self.card_in(ep, data.get(..size + 10)?);
        }
        let mut reports = data.chunks(HID_RPT_SIZE);
        let mut result = None;
        for report in &mut reports {
            if let Some(line) = self.hid_in(ep, report) {
                result = Some(line);
            }
        }
        result
    }

    fn card_in(&mut self, ep: u8, bytes: &[u8]) -> Option<String> {
        let key = Key::Card(*bytes.get(5)?, *bytes.get(6)?);
        let order = self.pending.get(&key)?;
        if bytes.get(7)? & 0xc0 == 0x80 {
            return None;
        }
        let reply = response::card(order.kind, order.id, bytes, &mut self.chain)?;
        self.finish(key, ep, reply)
    }

    fn hid_in(&mut self, ep: u8, report: &[u8]) -> Option<String> {
        let channel = *report.first_chunk()?;
        let key = Key::Hid(channel);
        let order = self.pending.get(&key)?;
        let flag = *report.get(4)?;
        if flag & TYPE_INIT != 0 && flag != CTAPHID_ERROR && Some(flag) != order.command {
            return None;
        }
        let limit = match (order.kind, flag) {
            (Kind::Ctap(Some(cfbk_fido::consts::CTAP_MAKE_CREDENTIAL)), CTAPHID_CBOR) => {
                MAX_EA_REPLY
            }
            _ => CTAP_MAX_MESSAGE,
        };
        let message = assemble(self.hid.entry(channel).or_default(), report, limit)?;
        self.hid.remove(&channel);
        let reply = response::hid(order.kind, &message);
        self.finish(key, ep, reply)
    }

    fn finish(&mut self, key: Key, ep: u8, reply: response::Reply) -> Option<String> {
        let mut pending = self.pending.remove(&key)?;
        let fields = pending.row.as_object_mut()?;
        fields.insert("endpoint".into(), json!(ep));
        fields.insert(
            "elapsed_us".into(),
            json!(pending.start.elapsed().as_micros()),
        );
        let origin = reply.origin;
        reply.export(fields);
        Some(
            json!({"usb_event":{"reply":pending.id,"origin":origin,"data":pending.row}})
                .to_string(),
        )
    }
}
