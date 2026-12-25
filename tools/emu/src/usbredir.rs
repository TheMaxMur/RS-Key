// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! A single QEMU host owns the device from hello to socket close.
//! Both backends complete URBs asynchronously while HID reads stay outstanding.

#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

mod descriptors;
mod wire;

#[cfg(test)]
#[path = "usbredir/tests.rs"]
mod tests;

use std::collections::HashMap;
use std::io::{self, Write};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use crate::usb_port::UrbSink;
use crate::usbip::{EPIPE, Ret, Urb};
use descriptors::Layout;
use wire::{Packet, Transfer, send};

const MAX_PENDING: usize = 256;
const SUCCESS: u8 = 0;
const INVALID: u8 = 2;
const IO_ERROR: u8 = 3;
const STALL: u8 = 4;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

enum Reply {
    Configure(u64, u8),
    Data(u64, Transfer),
    Stream(u8),
}

struct Session<'a> {
    port: &'a mut dyn UrbSink,
    layout: Layout,
    pending: HashMap<u32, Reply>,
    sequence: u32,
    configuration: u8,
}

impl<'a> Session<'a> {
    fn new(port: &'a mut dyn UrbSink, layout: Layout) -> Self {
        Self {
            port,
            layout,
            pending: HashMap::new(),
            sequence: 0,
            configuration: 0,
        }
    }

    fn submit(&mut self, mut urb: Urb, reply: Reply) -> io::Result<()> {
        if self.pending.len() >= MAX_PENDING {
            return Err(invalid("too many pending transfers"));
        }
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| invalid("USB sequence exhausted"))?;
        urb.seqnum = self.sequence;
        self.pending.insert(urb.seqnum, reply);
        self.port.submit(urb);
        Ok(())
    }

    fn cancel(&mut self, matching: impl Fn(&Reply) -> bool) {
        self.pending.retain(|seq, reply| {
            if !matching(reply) {
                return true;
            }
            // A completion already in the channel must not revive a stopped stream.
            self.port.unlink(*seq);
            false
        });
    }

    fn interrupt(&mut self, addr: u8) -> io::Result<()> {
        if addr & 0x80 == 0 {
            return Err(invalid("expected interrupt IN endpoint"));
        }
        let size = self.layout.packet_size(addr, descriptors::INTERRUPT)?;
        self.submit(
            Urb {
                seqnum: 0,
                ep: addr & 15,
                dir_in: true,
                setup: [0; 8],
                want: usize::from(size),
                out: vec![],
            },
            Reply::Stream(addr),
        )
    }

    fn request(&mut self, socket: &mut impl Write, packet: Packet) -> io::Result<()> {
        let Packet { kind, id, data } = packet;
        match (kind, data.as_slice()) {
            (wire::RESET, []) => {
                self.cancel(|_| true);
                self.port.reset();
                self.configuration = 0;
            }
            (wire::SET_CONFIG, [value]) => {
                self.submit(
                    Urb {
                        seqnum: 0,
                        ep: 0,
                        dir_in: false,
                        setup: [0, 9, *value, 0, 0, 0, 0, 0],
                        out: vec![],
                        want: 0,
                    },
                    Reply::Configure(id, *value),
                )?;
            }
            (wire::GET_CONFIG, []) => send(
                socket,
                wire::CONFIG_STATUS,
                id,
                &[SUCCESS, self.configuration],
            )?,
            (wire::GET_ALT, [interface]) | (wire::SET_ALT, [interface, _]) => {
                let supported = self.layout.has_interface(*interface)
                    && data.get(1).is_none_or(|alt| *alt == 0);
                send(
                    socket,
                    wire::ALT_STATUS,
                    id,
                    &[if supported { SUCCESS } else { INVALID }, *interface, 0],
                )?;
            }
            (wire::START_INTERRUPT | wire::STOP_INTERRUPT, [addr]) => {
                self.cancel(|r| matches!(r, Reply::Stream(ep) if ep == addr));
                if kind == wire::START_INTERRUPT {
                    self.interrupt(*addr)?;
                }
                send(socket, wire::INTERRUPT_STATUS, id, &[SUCCESS, *addr])?;
            }
            (wire::CANCEL, []) => self.cancel(|r| matches!(r, Reply::Data(key, _) if *key == id)),
            (wire::CONTROL | wire::BULK | wire::INTERRUPT, _) => {
                let (transfer, urb) = Transfer::decode(kind, &data)?;
                match transfer {
                    Transfer::Control(_) => {}
                    Transfer::Bulk(addr) => {
                        self.layout.packet_size(addr, descriptors::BULK)?;
                    }
                    Transfer::Interrupt(addr) => {
                        self.layout.packet_size(addr, descriptors::INTERRUPT)?;
                    }
                }
                self.submit(urb, Reply::Data(id, transfer))?;
            }
            _ => return Err(invalid("unsupported or malformed usbredir request")),
        }
        Ok(())
    }

    fn complete(&mut self, socket: &mut impl Write, ret: Ret) -> io::Result<()> {
        let Ret::Submit {
            seqnum,
            status,
            actual_length,
            data,
        } = ret
        else {
            return Err(invalid("unexpected unlink reply"));
        };
        let Some(reply) = self.pending.remove(&seqnum) else {
            return Ok(());
        };
        let status = match status {
            0 => SUCCESS,
            EPIPE => STALL,
            _ => IO_ERROR,
        };
        match reply {
            Reply::Configure(id, value) => {
                if status == SUCCESS {
                    self.configuration = value;
                }
                send(
                    socket,
                    wire::CONFIG_STATUS,
                    id,
                    &[status, self.configuration],
                )
            }
            Reply::Data(id, transfer) => transfer.reply(socket, id, status, actual_length, &data),
            Reply::Stream(addr) => {
                Transfer::Interrupt(addr).reply(socket, 0, status, actual_length, &data)?;
                if status == SUCCESS {
                    self.interrupt(addr)?;
                }
                Ok(())
            }
        }
    }

    fn run(&mut self, mut socket: &UnixStream, rx: Receiver<Ret>) -> io::Result<()> {
        enum Event {
            Request(io::Result<Packet>),
            Complete(Ret),
            Gone,
        }
        std::thread::scope(|scope| {
            let (events, input) = mpsc::sync_channel(16);
            let host = events.clone();
            let mut reader = socket;
            scope.spawn(move || {
                loop {
                    let packet = Packet::read(&mut reader);
                    let closed = packet.is_err();
                    if host.send(Event::Request(packet)).is_err() || closed {
                        break;
                    }
                }
            });
            scope.spawn(move || {
                for ret in rx {
                    if events.send(Event::Complete(ret)).is_err() {
                        return;
                    }
                }
                let _ = events.send(Event::Gone);
            });
            let result = loop {
                let result = match input.recv() {
                    Ok(Event::Request(Ok(packet))) => self.request(&mut socket, packet),
                    Ok(Event::Request(Err(e))) => Err(e),
                    Ok(Event::Complete(ret)) => self.complete(&mut socket, ret),
                    Ok(Event::Gone) | Err(_) => Err(invalid("USB backend stopped")),
                };
                if result.is_err() {
                    break result;
                }
            };
            // Release both producers before joining them, including on a failed write.
            drop(input);
            let _ = socket.shutdown(Shutdown::Both);
            self.port.detach();
            result
        })
    }
}

fn announce(state: &str) {
    if std::env::var_os("CFBK_EMU_EVENTS").is_some() {
        println!("{{\"usbredir\":\"{state}\"}}");
    }
}

pub(crate) fn serve(mut socket: UnixStream, port: &mut dyn UrbSink) -> io::Result<()> {
    let timeout = Some(Duration::from_secs(30));
    socket.set_write_timeout(timeout)?;
    socket.set_read_timeout(timeout)?;
    wire::hello(&mut socket)?;
    socket.set_read_timeout(None)?;
    let (tx, rx) = mpsc::channel();
    port.attach(tx);
    let layout = match descriptors::enumerate(port, &rx, &mut socket) {
        Ok(layout) => layout,
        Err(e) => {
            port.detach();
            return Err(e);
        }
    };
    announce("attached");
    let result = Session::new(port, layout).run(&socket, rx);
    announce("detached");
    result
}

pub(super) fn listen(path: &Path, port: &mut dyn UrbSink) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if parent.metadata()?.permissions().mode() & 0o077 != 0 {
        return Err(invalid("use a private directory (0700) for the USB socket"));
    }
    let listener = UnixListener::bind(path)?;
    eprintln!("emu: usbredir on {}", path.display());
    announce("listening");
    for incoming in listener.incoming() {
        if let Err(e) = incoming.and_then(|socket| serve(socket, port))
            && !matches!(
                e.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
            )
        {
            eprintln!("emu: usbredir client dropped: {e}");
        }
    }
    Ok(())
}
