// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! One CTAPHID channel over the emulated bus, from the host's side.

use rsk_emu_chip::hc::{Completion, Hc, Outcome as Usb, Transfer};
use rsk_usb::ctaphid::{
    CID_BROADCAST, CTAPHID_CANCEL, CTAPHID_CBOR, CTAPHID_ERROR, CTAPHID_INIT, CTAPHID_KEEPALIVE,
    HID_RPT_SIZE, Outcome, Reassembler, STATUS_UPNEEDED, TxFrames,
};

const NONCE: usize = 8;

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// The channel is allocated.
    Ready,
    /// The key is working, and whether it waits for the person.
    Waiting {
        person: bool,
    },
    Reply(Vec<u8>),
    /// The device left the bus.
    Gone,
    /// The key answered outside the protocol, or with a CTAPHID error.
    Broken(String),
}

pub struct Link {
    ep_in: u8,
    ep_out: u8,
    poll: u64,
    nonce: [u8; NONCE],
    channel: Option<u32>,
    rx: Box<Reassembler>,
}

impl Link {
    /// Ask for a channel on the FIDO interface's interrupt endpoints.
    pub fn open(hc: &mut Hc, (ep_in, ep_out): (u8, u8), nonce: [u8; NONCE]) -> Self {
        let mut link = Self {
            ep_in,
            ep_out,
            poll: 0,
            nonce,
            channel: None,
            rx: Box::default(),
        };
        link.listen(hc);
        link.transmit(hc, CID_BROADCAST, CTAPHID_INIT, &nonce);
        link
    }

    pub fn send(&self, hc: &mut Hc, message: &[u8]) {
        if let Some(cid) = self.channel {
            self.transmit(hc, cid, CTAPHID_CBOR, message);
        }
    }

    pub fn cancel(&self, hc: &mut Hc) {
        if let Some(cid) = self.channel {
            self.transmit(hc, cid, CTAPHID_CANCEL, &[]);
        }
    }

    fn transmit(&self, hc: &mut Hc, cid: u32, command: u8, data: &[u8]) {
        for report in TxFrames::new(cid, command, data) {
            hc.submit(Transfer {
                ep: self.ep_out,
                dir_in: false,
                setup: [0; 8],
                out: report.to_vec(),
                want: 0,
            });
        }
    }

    fn listen(&mut self, hc: &mut Hc) {
        self.poll = hc.submit(Transfer {
            ep: self.ep_in,
            dir_in: true,
            setup: [0; 8],
            out: Vec::new(),
            want: HID_RPT_SIZE,
        });
    }

    pub fn completed(&mut self, hc: &mut Hc, done: &Completion) -> Option<Event> {
        if done.id != self.poll {
            return None;
        }
        let Usb::Done(data) = &done.outcome else {
            return Some(Event::Gone);
        };
        self.listen(hc);
        let report = <&[u8; HID_RPT_SIZE]>::try_from(data.as_slice()).ok()?;
        match self.rx.feed(report) {
            Outcome::None => None,
            Outcome::Error(_, code) => {
                Some(Event::Broken(format!("CTAPHID framing error {code:#04x}")))
            }
            Outcome::Message(cid, command) => self.message(cid, command),
        }
    }

    fn message(&mut self, cid: u32, command: u8) -> Option<Event> {
        let body = self.rx.message();
        if self.channel.is_none() {
            let id = body.get(NONCE..NONCE + 4)?;
            if cid != CID_BROADCAST || command != CTAPHID_INIT || !body.starts_with(&self.nonce) {
                return None;
            }
            self.channel = Some(u32::from_le_bytes(id.try_into().ok()?));
            return Some(Event::Ready);
        }
        if self.channel != Some(cid) {
            return None;
        }
        match command {
            CTAPHID_KEEPALIVE => Some(Event::Waiting {
                person: body.first() == Some(&STATUS_UPNEEDED),
            }),
            CTAPHID_CBOR => Some(Event::Reply(body.to_vec())),
            CTAPHID_ERROR => Some(Event::Broken(format!(
                "the key answered CTAPHID error {:#04x}",
                body.first().copied().unwrap_or_default()
            ))),
            _ => None,
        }
    }
}
