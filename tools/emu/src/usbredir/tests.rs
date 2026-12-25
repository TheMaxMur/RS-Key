// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use std::io::Read;

#[derive(Default)]
struct Port {
    submitted: Vec<Urb>,
    cancelled: Vec<u32>,
    resets: usize,
}

impl UrbSink for Port {
    fn reset(&mut self) {
        self.resets += 1;
    }
    fn attach(&mut self, _: mpsc::Sender<Ret>) {}
    fn detach(&mut self) {}
    fn submit(&mut self, urb: Urb) {
        self.submitted.push(urb);
    }
    fn unlink(&mut self, seq: u32) -> bool {
        self.cancelled.push(seq);
        true
    }
}

fn session(port: &mut Port) -> io::Result<Session<'_>> {
    let layout = Layout::parse(
        &[
            9, 4, 0, 0, 1, 3, 0, 0, 0, 7, 5, 0x81, 3, 64, 0, 1, 9, 4, 1, 0, 2, 11, 0, 0, 0, 7, 5,
            0x83, 2, 64, 0, 0, 7, 5, 0x03, 2, 64, 0, 0,
        ],
        64,
    )?;
    Ok(Session::new(port, layout))
}

fn packet(kind: u32, id: u64, data: &[u8]) -> Packet {
    Packet {
        kind,
        id,
        data: data.to_vec(),
    }
}

fn completion(seqnum: u32, data: &[u8]) -> Ret {
    Ret::Submit {
        seqnum,
        status: 0,
        actual_length: data.len(),
        data: data.to_vec(),
    }
}

fn check(bytes: &mut &[u8], kind: u32, id: u64, data: &[u8]) -> io::Result<()> {
    let reply = Packet::read(bytes)?;
    assert_eq!(
        (reply.kind, reply.id, reply.data.as_slice()),
        (kind, id, data)
    );
    Ok(())
}

#[test]
fn short_ccid_replies_keep_their_64_bit_ids_across_cancellation() -> io::Result<()> {
    let mut port = Port::default();
    let mut key = session(&mut port)?;
    let mut bytes = vec![];
    let id = 1 << 40;
    for i in 0..3 {
        key.request(
            &mut bytes,
            packet(101, id + i, &[0x83, 0, 0, 0, 0, 0, 0, 0, 1, 0]),
        )?;
    }
    key.request(&mut bytes, packet(21, id + 1, &[]))?;
    key.complete(&mut bytes, completion(2, b"late"))?;
    key.complete(&mut bytes, completion(3, b"ok"))?;
    key.complete(&mut bytes, Ret::stall(1))?;
    let mut frames = bytes.as_slice();
    check(
        &mut frames,
        101,
        id + 2,
        &[0x83, 0, 2, 0, 0, 0, 0, 0, 0, 0, b'o', b'k'],
    )?;
    check(&mut frames, 101, id, &[0x83, 4, 0, 0, 0, 0, 0, 0, 0, 0])?;
    assert!(frames.is_empty() && key.pending.is_empty());
    assert_eq!(port.cancelled, [2]);
    assert!(
        port.submitted
            .iter()
            .all(|u| u.dir_in && u.ep == 3 && u.want == 65535)
    );
    Ok(())
}

#[test]
fn reset_and_stop_discard_late_interrupts() -> io::Result<()> {
    let mut port = Port::default();
    let mut key = session(&mut port)?;
    let mut bytes = vec![];
    key.request(&mut bytes, packet(6, 40, &[1]))?;
    key.complete(&mut bytes, completion(1, &[]))?;
    assert_eq!(key.configuration, 1);
    key.request(&mut bytes, packet(15, 41, &[0x81]))?;
    key.request(&mut bytes, packet(3, 42, &[]))?;
    key.complete(&mut bytes, completion(2, b"late"))?;
    assert_eq!(key.configuration, 0);
    assert!(key.pending.is_empty());
    key.request(&mut bytes, packet(15, 43, &[0x81]))?;
    key.complete(&mut bytes, completion(3, b"hid"))?;
    key.request(&mut bytes, packet(16, 44, &[0x81]))?;
    key.complete(&mut bytes, completion(4, b"late"))?;
    let mut frames = bytes.as_slice();
    check(&mut frames, 8, 40, &[0, 1])?;
    check(&mut frames, 17, 41, &[0, 0x81])?;
    check(&mut frames, 17, 43, &[0, 0x81])?;
    check(&mut frames, 103, 0, &[0x81, 0, 3, 0, b'h', b'i', b'd'])?;
    check(&mut frames, 17, 44, &[0, 0x81])?;
    assert!(frames.is_empty() && key.pending.is_empty());
    assert_eq!(port.resets, 1, "RESET must reach the USB device");
    assert_eq!(port.cancelled, [2, 4]);
    assert_eq!(port.submitted.len(), 4);
    Ok(())
}

#[test]
fn control_setup_and_out_data_survive_translation() -> io::Result<()> {
    let (_, setup) = Transfer::decode(100, &[0x80, 6, 0x81, 0, 0, 0x22, 1, 0, 64, 0])?;
    assert_eq!(setup.setup, [0x81, 6, 0, 0x22, 1, 0, 64, 0]);
    assert!(setup.dir_in && setup.ep == 0 && setup.want == 64);
    let (bulk, urb) = Transfer::decode(101, &[3, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1, 2])?;
    assert!(!urb.dir_in && urb.out == [1, 2]);
    let mut bytes = vec![];
    bulk.reply(&mut bytes, 42, 0, 2, &[])?;
    check(
        &mut bytes.as_slice(),
        101,
        42,
        &[3, 0, 2, 0, 0, 0, 0, 0, 0, 0],
    )
}

#[test]
fn rejects_bad_lengths_and_endpoints_before_submission() -> io::Result<()> {
    let mut port = Port::default();
    let mut key = session(&mut port)?;
    for request in [
        packet(101, 1, &[3, 0, 8, 0, 0, 0, 0, 0, 0, 0]),
        packet(101, 2, &[3, 0, 0, 0, 0, 0, 0, 0, 1, 0]),
        packet(101, 3, &[0x81, 0, 8, 0, 0, 0, 0, 0, 0, 0]),
        packet(100, 4, &[0x80, 6, 0, 0, 0, 0, 0, 0, 0, 0]),
        packet(15, 5, &[0x83]),
        packet(15, 6, &[]),
    ] {
        assert!(key.request(&mut vec![], request).is_err());
    }
    assert!(port.submitted.is_empty());
    assert!(Packet::read(&mut [0xff; 8].as_slice()).is_err());
    for desc in [&[0, 1][..], &[9, 4], &[7, 5, 0x81, 3, 64, 0, 1]] {
        assert!(Layout::parse(desc, 64).is_err());
    }
    Ok(())
}

#[test]
fn hello_requires_the_negotiated_capabilities() -> io::Result<()> {
    for caps in [0x72, 0x52, 0] {
        let (mut client, mut server) = UnixStream::pair()?;
        let mut hello = [0; 80];
        hello[4] = 68;
        hello[76] = caps;
        client.write_all(&hello)?;
        assert_eq!(wire::hello(&mut server).is_ok(), caps == 0x72);
        client.read_exact(&mut hello)?;
        assert_eq!((hello[4], hello[76]), (68, 0x72));
    }
    Ok(())
}
