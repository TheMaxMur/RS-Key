// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! QEMU usb-redir framing and the full-speed packet subset from usbredirproto.h.

use std::io::{self, Read, Write};

use super::{Urb, invalid};

const HELLO: u32 = 0;
pub(super) const CONNECT: u32 = 1;
pub(super) const RESET: u32 = 3;
pub(super) const INTERFACES: u32 = 4;
pub(super) const ENDPOINTS: u32 = 5;
pub(super) const SET_CONFIG: u32 = 6;
pub(super) const GET_CONFIG: u32 = 7;
pub(super) const CONFIG_STATUS: u32 = 8;
pub(super) const SET_ALT: u32 = 9;
pub(super) const GET_ALT: u32 = 10;
pub(super) const ALT_STATUS: u32 = 11;
pub(super) const START_INTERRUPT: u32 = 15;
pub(super) const STOP_INTERRUPT: u32 = 16;
pub(super) const INTERRUPT_STATUS: u32 = 17;
pub(super) const CANCEL: u32 = 21;
pub(super) const CONTROL: u32 = 100;
pub(super) const BULK: u32 = 101;
pub(super) const INTERRUPT: u32 = 103;

// Device bcd, max packet size, 64-bit ids and extended bulk lengths.
const CAPS: u32 = (1 << 1) | (1 << 4) | (1 << 5) | (1 << 6);
const VERSION_LEN: usize = 64;
const MAX_HELLO: usize = 4096;
const MAX_BODY: usize = u16::MAX as usize + 10;

fn read<const N: usize>(source: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    source.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn body(source: &mut impl Read, max: usize) -> io::Result<Vec<u8>> {
    let len = u32::from_le_bytes(read(source)?) as usize;
    if len > max {
        return Err(invalid("oversized usbredir packet"));
    }
    Ok(vec![0; len])
}

pub(super) fn hello(socket: &mut (impl Read + Write)) -> io::Result<()> {
    // The hello itself precedes negotiation and always uses a 32-bit id.
    let mut payload = b"cfbk-emu".to_vec();
    payload.resize(VERSION_LEN, 0);
    payload.extend(CAPS.to_le_bytes());
    socket.write_all(&HELLO.to_le_bytes())?;
    let len = u32::try_from(payload.len()).map_err(|_| invalid("oversized hello"))?;
    socket.write_all(&len.to_le_bytes())?;
    socket.write_all(&0u32.to_le_bytes())?;
    socket.write_all(&payload)?;
    if u32::from_le_bytes(read(socket)?) != HELLO {
        return Err(invalid("expected usbredir hello"));
    }
    let mut peer = body(socket, MAX_HELLO)?;
    let _id = read::<4>(socket)?;
    socket.read_exact(&mut peer)?;
    let caps = peer
        .get(VERSION_LEN..)
        .and_then(|b| b.first_chunk())
        .ok_or_else(|| invalid("missing usbredir capabilities"))?;
    if u32::from_le_bytes(*caps) & CAPS != CAPS {
        return Err(invalid("unsupported usbredir capabilities"));
    }
    Ok(())
}

pub(super) struct Packet {
    pub kind: u32,
    pub id: u64,
    pub data: Vec<u8>,
}

impl Packet {
    pub fn read(source: &mut impl Read) -> io::Result<Self> {
        let kind = u32::from_le_bytes(read(source)?);
        let mut data = body(source, MAX_BODY)?;
        let id = u64::from_le_bytes(read(source)?);
        source.read_exact(&mut data)?;
        Ok(Self { kind, id, data })
    }
}

pub(super) fn send(socket: &mut impl Write, kind: u32, id: u64, data: &[u8]) -> io::Result<()> {
    let len = u32::try_from(data.len()).map_err(|_| invalid("oversized reply"))?;
    let mut frame = Vec::with_capacity(16 + data.len());
    frame.extend(kind.to_le_bytes());
    frame.extend(len.to_le_bytes());
    frame.extend(id.to_le_bytes());
    frame.extend(data);
    socket.write_all(&frame)
}

#[derive(Clone, Copy)]
pub(super) enum Transfer {
    Control([u8; 8]),
    Bulk(u8),
    Interrupt(u8),
}

impl Transfer {
    pub fn decode(kind: u32, bytes: &[u8]) -> io::Result<(Self, Urb)> {
        let (transfer, want, out) = match (kind, bytes) {
            (CONTROL, [ep, req, bm, _, vl, vh, il, ih, lo, hi, data @ ..])
                if *ep == (bm & 0x80) =>
            {
                (
                    Self::Control([*bm, *req, *vl, *vh, *il, *ih, *lo, *hi]),
                    u16::from_le_bytes([*lo, *hi]),
                    data,
                )
            }
            (BULK, [ep, _, lo, hi, 0, 0, 0, 0, upper, top, data @ ..]) => {
                // QEMU may post a >64 KiB IN buffer. CCID replies fit in a short transfer.
                let size = u32::from_le_bytes([*lo, *hi, *upper, *top]);
                let want = match u16::try_from(size) {
                    Ok(n) => n,
                    Err(_) if ep & 0x80 != 0 => u16::MAX,
                    Err(_) => return Err(invalid("oversized bulk write")),
                };
                (Self::Bulk(*ep), want, data)
            }
            (INTERRUPT, [ep, _, lo, hi, data @ ..]) if ep & 0x80 == 0 => {
                (Self::Interrupt(*ep), u16::from_le_bytes([*lo, *hi]), data)
            }
            _ => return Err(invalid("invalid usbredir transfer")),
        };
        let addr = transfer.address();
        let dir_in = addr & 0x80 != 0;
        if addr & 0x70 != 0
            || (!matches!(transfer, Self::Control(_)) && addr & 15 == 0)
            || out.len() != if dir_in { 0 } else { usize::from(want) }
        {
            return Err(invalid("invalid USB address or length"));
        }
        let setup = match transfer {
            Self::Control(setup) => setup,
            _ => [0; 8],
        };
        Ok((
            transfer,
            Urb {
                seqnum: 0,
                ep: addr & 15,
                dir_in,
                setup,
                out: out.to_vec(),
                want: usize::from(want),
            },
        ))
    }

    pub fn address(self) -> u8 {
        match self {
            Self::Control([bm, ..]) => bm & 0x80,
            Self::Bulk(ep) | Self::Interrupt(ep) => ep,
        }
    }

    pub fn reply(
        self,
        socket: &mut impl Write,
        id: u64,
        status: u8,
        size: usize,
        data: &[u8],
    ) -> io::Result<()> {
        let [lo, hi] = u16::try_from(size)
            .map_err(|_| invalid("oversized USB reply"))?
            .to_le_bytes();
        let (kind, mut body) = match self {
            Self::Control([bm, req, vl, vh, il, ih, ..]) => (
                CONTROL,
                vec![bm & 0x80, req, bm, status, vl, vh, il, ih, lo, hi],
            ),
            Self::Bulk(ep) => (BULK, vec![ep, status, lo, hi, 0, 0, 0, 0, 0, 0]),
            Self::Interrupt(ep) => (INTERRUPT, vec![ep, status, lo, hi]),
        };
        body.extend_from_slice(data);
        send(socket, kind, id, &body)
    }
}
