// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Derive QEMU's interface and endpoint tables from the attached USB device.

use std::io::{self, Write};
use std::sync::mpsc::Receiver;
use std::time::Duration;

use super::{Ret, Urb, UrbSink, invalid, wire};

const SLOTS: usize = 32;
const FULL_SPEED: u8 = 1;
const CONTROL: u8 = 0;
pub(super) const BULK: u8 = 2;
pub(super) const INTERRUPT: u8 = 3;

#[derive(Clone, Copy)]
struct Endpoint {
    kind: u8,
    interval: u8,
    interface: u8,
    size: u16,
}

pub(super) struct Layout {
    interfaces: Vec<[u8; 4]>,
    endpoints: [Endpoint; SLOTS],
}

fn slot(addr: u8) -> io::Result<usize> {
    if addr & 0x70 != 0 {
        return Err(invalid("invalid endpoint address"));
    }
    Ok(usize::from((addr & 15) | ((addr & 0x80) >> 3)))
}

impl Layout {
    pub fn parse(mut config: &[u8], packet: u8) -> io::Result<Self> {
        let mut endpoints = [Endpoint {
            kind: u8::MAX,
            interval: 0,
            interface: 0,
            size: 0,
        }; SLOTS];
        let mut interfaces = Vec::new();
        for ep in endpoints.iter_mut().step_by(16) {
            ep.kind = CONTROL;
            ep.size = u16::from(packet);
        }
        while let [len, ..] = config {
            let (desc, rest) = config
                .split_at_checked(usize::from(*len))
                .ok_or_else(|| invalid("truncated USB descriptor"))?;
            match desc {
                [_, 4, num, 0, _, class, sub, proto, ..] if interfaces.len() < SLOTS => {
                    interfaces.push([*num, *class, *sub, *proto]);
                }
                [_, 5, addr, attrs, lo, hi, interval, ..] => {
                    let Some([interface, ..]) = interfaces.last() else {
                        return Err(invalid("endpoint before interface"));
                    };
                    let ep = endpoints
                        .get_mut(slot(*addr)?)
                        .ok_or_else(|| invalid("invalid endpoint"))?;
                    let size = u16::from_le_bytes([*lo, *hi]);
                    if ep.kind != u8::MAX || size == 0 || size > 64 {
                        return Err(invalid("duplicate endpoint or invalid packet size"));
                    }
                    *ep = Endpoint {
                        kind: attrs & 3,
                        interval: *interval,
                        interface: *interface,
                        size,
                    };
                }
                [_, 4 | 5, ..] | [] | [_] => return Err(invalid("invalid USB descriptor")),
                _ => {}
            }
            config = rest;
        }
        if interfaces.is_empty() {
            return Err(invalid("missing interfaces"));
        }
        Ok(Self {
            interfaces,
            endpoints,
        })
    }

    pub fn has_interface(&self, number: u8) -> bool {
        self.interfaces.iter().any(|[n, ..]| *n == number)
    }

    pub fn packet_size(&self, addr: u8, kind: u8) -> io::Result<u16> {
        self.endpoints
            .get(slot(addr)?)
            .filter(|ep| ep.kind == kind)
            .map(|ep| ep.size)
            .ok_or_else(|| invalid("incorrect USB endpoint type"))
    }

    fn announce(&self, socket: &mut impl Write, device: &[u8]) -> io::Result<()> {
        let [_, 1, _, _, class, sub, proto, _, vl, vh, pl, ph, dl, dh, ..] = device else {
            return Err(invalid("invalid USB device descriptor"));
        };
        let count =
            u32::try_from(self.interfaces.len()).map_err(|_| invalid("too many interfaces"))?;
        let mut info = count.to_le_bytes().to_vec();
        for column in 0..4 {
            let end = info.len() + SLOTS;
            info.extend(self.interfaces.iter().filter_map(|row| row.get(column)));
            info.resize(end, 0);
        }
        wire::send(socket, wire::INTERFACES, 0, &info)?;
        let mut table = Vec::with_capacity(SLOTS * 5);
        table.extend(self.endpoints.map(|e| e.kind));
        table.extend(self.endpoints.map(|e| e.interval));
        table.extend(self.endpoints.map(|e| e.interface));
        table.extend(self.endpoints.iter().flat_map(|e| e.size.to_le_bytes()));
        wire::send(socket, wire::ENDPOINTS, 0, &table)?;
        wire::send(
            socket,
            wire::CONNECT,
            0,
            &[
                FULL_SPEED, *class, *sub, *proto, *vl, *vh, *pl, *ph, *dl, *dh,
            ],
        )
    }
}

pub(super) fn enumerate(
    port: &mut dyn UrbSink,
    rx: &Receiver<Ret>,
    socket: &mut impl Write,
) -> io::Result<Layout> {
    let mut descriptor = |kind: u8, len: u16| {
        let [lo, hi] = len.to_le_bytes();
        // Sequence zero is reserved for synchronous enumeration before any guest URB.
        port.submit(Urb {
            seqnum: 0,
            ep: 0,
            dir_in: true,
            setup: [0x80, 6, 0, kind, 0, 0, lo, hi],
            out: vec![],
            want: usize::from(len),
        });
        match rx.recv_timeout(Duration::from_secs(30)) {
            Ok(Ret::Submit {
                seqnum: 0,
                status: 0,
                data,
                ..
            }) if data.len() == usize::from(len) => Ok(data),
            _ => Err(invalid("failed to read USB descriptor")),
        }
    };
    let device = descriptor(1, 18)?;
    let header = descriptor(2, 9)?;
    let [_, 2, lo, hi, ..] = header.as_slice() else {
        return Err(invalid("missing configuration"));
    };
    let config = descriptor(2, u16::from_le_bytes([*lo, *hi]))?;
    let packet = *device
        .get(7)
        .ok_or_else(|| invalid("missing control packet size"))?;
    let layout = Layout::parse(&config, packet)?;
    layout.announce(socket, &device)?;
    Ok(layout)
}
