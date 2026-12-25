// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use crate::usbip::{Ret, Urb};
fn submit(trace: &mut Inspection, ep: u8, body: Vec<u8>) -> Value {
    let line = trace
        .observe(&Urb {
            seqnum: 7,
            ep,
            setup: [0; 8],
            dir_in: false,
            want: body.len(),
            out: body,
        })
        .unwrap();
    serde_json::from_str::<Value>(&line).unwrap()["usb_event"].take()
}
fn read_urb(ep: u8, id: u32) -> Urb {
    Urb {
        seqnum: id,
        ep,
        setup: if ep == 0 {
            [0xa1, 1, 0, 3, 0, 0, 8, 0]
        } else {
            [0; 8]
        },
        dir_in: true,
        want: 4096,
        out: vec![],
    }
}
fn receive(trace: &mut Inspection, ep: u8, bytes: &[u8]) -> Option<Value> {
    trace.observe(&read_urb(ep, 9));
    let line = trace.complete(&Ret::in_data(9, bytes.to_owned()))?;
    Some(serde_json::from_str::<Value>(&line).unwrap()["usb_event"].take())
}
fn frame(cid: u8, cmd: u8, data: &[u8]) -> Vec<u8> {
    let mut packet = vec![0, 0, 0, cid, cmd, 0, u8::try_from(data.len()).unwrap()];
    packet.extend_from_slice(data);
    packet.resize(HID_RPT_SIZE, 0);
    packet
}
fn block(seq: u8, data: &[u8]) -> Vec<u8> {
    let mut packet = ccid(data);
    packet[0] = 0x80;
    packet[6] = seq;
    packet
}

#[test]
fn extended_make_credential_replies_match_the_request_and_keep_the_body_private() {
    let cid = u32::from_le_bytes([0, 0, 0, 1]);
    for len in [7609, 7610, 9298, 10240, 10241] {
        let mut trace = Inspection::default();
        let req = submit(&mut trace, 1, frame(1, CTAPHID_CBOR, &[1, 0xa0]));
        let mut payload = vec![0, 0xa2, 1, 0x66];
        payload.extend_from_slice(b"packed");
        payload.extend_from_slice(&[2, 0x59]);
        payload.extend_from_slice(&u16::try_from(len - 14).unwrap().to_be_bytes());
        payload.resize(len, 0xab);
        let replies: Vec<_> = TxFrames::new(cid, CTAPHID_CBOR, &payload)
            .filter_map(|pkt| receive(&mut trace, 2, &pkt))
            .collect();
        if len > 10240 {
            assert!(replies.is_empty());
            continue;
        }
        assert_eq!(replies.len(), 1, "reply length {len}");
        assert_eq!(replies[0]["reply"], req["id"]);
        let data = &replies[0]["data"];
        assert_eq!(data["length"], len);
        assert_eq!(data["decoded"]["Attestation"], "packed");
        assert_eq!(data["masked"], true);
        assert!(!data.to_string().contains("AB AB"));
    }
}

#[test]
fn only_make_credential_replies_can_wrap_and_the_next_sequence_must_be_zero() {
    let cid = u32::from_le_bytes([0, 0, 0, 1]);
    let payload = vec![0; 7610];
    let mut trace = Inspection::default();
    for command in [2, 4] {
        submit(&mut trace, 1, frame(1, CTAPHID_CBOR, &[command]));
        for pkt in TxFrames::new(cid, CTAPHID_CBOR, &payload) {
            assert!(receive(&mut trace, 2, &pkt).is_none());
        }
    }
    submit(&mut trace, 1, frame(1, CTAPHID_CBOR, &[1, 0xa0]));
    for (i, mut pkt) in TxFrames::new(cid, CTAPHID_CBOR, &payload).enumerate() {
        if i == 129 {
            pkt[4] = 1;
        }
        assert!(receive(&mut trace, 2, &pkt).is_none());
    }
    let mut requests = Requests::default();
    for pkt in TxFrames::new(cid, CTAPHID_CBOR, &payload) {
        assert!(requests.packet(&pkt).is_none());
    }
}

#[test]
fn interleaved_reads_and_keepalives_dont_consume_the_wrong_request() {
    let mut trace = Inspection::default();
    trace.observe(&read_urb(2, 777));
    let one = submit(&mut trace, 1, frame(1, CTAPHID_CBOR, &[2]));
    let two = submit(&mut trace, 1, frame(2, CTAPHID_CBOR, &[6]));
    let card = submit(&mut trace, 2, ccid(&[0, 0x20, 0, 0]));
    let mut wait = block(0, &[]);
    wait[7] = 0x80;
    assert!(receive(&mut trace, 3, &wait).is_none());
    assert!(receive(&mut trace, 3, &block(3, &[0x90, 0])).is_none());
    assert!(receive(&mut trace, 2, &frame(1, CTAPHID_KEEPALIVE, &[2])).is_none());
    submit(&mut trace, 1, frame(1, CTAPHID_CANCEL, &[]));
    let reply = receive(&mut trace, 2, &frame(2, CTAPHID_CBOR, &[0x31])).unwrap();
    assert_eq!(reply["reply"], two["id"]);
    assert_eq!(reply["data"]["result"], "Incorrect PIN");
    let reply = receive(&mut trace, 3, &block(0, &[0x63, 0xc2])).unwrap();
    assert_eq!(reply["reply"], card["id"]);
    assert_eq!(
        reply["data"]["result"],
        "Verification failed, 2 retries left"
    );
    let line = trace
        .complete(&Ret::in_data(777, frame(1, CTAPHID_CBOR, &[0x2d])))
        .unwrap();
    let reply = serde_json::from_str::<Value>(&line).unwrap();
    assert_eq!(reply["usb_event"]["reply"], one["id"]);
    assert_eq!(reply["usb_event"]["data"]["result"], "Cancelled");
    assert!(receive(&mut trace, 2, &frame(1, CTAPHID_CBOR, &[0])).is_none());
}

#[test]
fn fragmented_get_info_keeps_public_fields_and_masks_encrypted_members() {
    let mut trace = Inspection::default();
    submit(&mut trace, 1, frame(7, CTAPHID_CBOR, &[4]));
    let mut data = vec![0, 0xa4, 1, 0x81, 0x68];
    data.extend_from_slice(b"FIDO_2_3");
    data.extend_from_slice(&[4, 0xa1, 0x62, b'r', b'k', 0xf5, 0x18, 0x19, 0x58, 32]);
    data.extend_from_slice(&[0xde; 32]);
    data.extend_from_slice(&[0x18, 0x1e, 0x44, 0xde, 0xad, 0xbe, 0xef]);
    let first = frame(7, CTAPHID_CBOR, &data);
    assert!(receive(&mut trace, 2, &first).is_none());
    let mut tail = vec![0, 0, 0, 7, 0];
    tail.extend_from_slice(&data[57..]);
    tail.resize(64, 0);
    let response = receive(&mut trace, 2, &tail).unwrap();
    let row = &response["data"];
    assert_eq!(row["decoded"]["versions"][0], "FIDO_2_3");
    assert_eq!(row["decoded"]["options"]["rk"], true);
    assert_eq!(row["masked"], true);
    assert!(!row.to_string().contains("DE "));
    assert_eq!(row["raw"].as_str().unwrap().matches("**").count(), 2);
}

#[test]
fn get_response_tracks_each_apdu_and_the_original_get_info() {
    let mut trace = Inspection::default();
    submit(&mut trace, 2, select(cfbk_fido::consts::FIDO_AID));
    receive(&mut trace, 3, &block(0, &[0x90, 0])).unwrap();
    let q = submit(&mut trace, 2, ccid(&[0x80, 0x10, 0, 0, 1, 4]));
    let first = block(0, &[0, 0xa1, 1, 0x81, 0x68, 0x61, 8]);
    assert!(receive(&mut trace, 3, &first[..12]).is_none());
    let piece = receive(&mut trace, 3, &first[12..]).unwrap();
    assert_eq!(piece["reply"], q["id"]);
    assert_eq!(piece["data"]["status_code"], "6108");
    let next = submit(&mut trace, 2, ccid(&[0, 0xc0, 0, 0, 8]));
    let last = receive(&mut trace, 3, &block(0, b"FIDO_2_3\x90\x00")).unwrap();
    assert_eq!(last["reply"], next["id"]);
    assert_eq!(last["origin"], q["id"]);
    assert_eq!(last["data"]["decoded"]["versions"][0], "FIDO_2_3");
    assert_eq!(
        last["data"]["assembled"],
        "00 A1 01 81 68 46 49 44 4F 5F 32 5F 33 "
    );
}

#[test]
fn cancelled_reads_and_reset_cannot_link_a_stale_response() {
    let mut trace = Inspection::default();
    let packet = frame(9, CTAPHID_ERROR, &[ERR_INVALID_CHANNEL]);
    submit(&mut trace, 1, frame(9, CTAPHID_CBOR, &[4]));
    trace.observe(&read_urb(2, 1));
    trace.unlink(1);
    assert!(trace.complete(&Ret::in_data(1, packet.clone())).is_none());
    trace.observe(&read_urb(2, 2));
    trace.reset();
    assert!(trace.complete(&Ret::in_data(2, packet.clone())).is_none());
    assert!(receive(&mut trace, 2, &packet).is_none());
    submit(&mut trace, 1, frame(9, CTAPHID_CBOR, &[4]));
    assert_eq!(
        receive(&mut trace, 2, &packet).unwrap()["data"]["result"],
        "Invalid channel"
    );
}

#[test]
fn private_replies_are_filtered_before_the_worker_emits_json() {
    let mut trace = Inspection::default();
    let secret = [0xde, 0xad, 0xbe, 0xef];
    for cmd in [1, 2, 4, 6, 12, 0x41] {
        submit(&mut trace, 1, frame(1, CTAPHID_CBOR, &[cmd]));
        let packet = frame(1, CTAPHID_CBOR, &[0, 0xa1, 2, 0x44, 0xde, 0xad, 0xbe, 0xef]);
        let response = receive(&mut trace, 2, &packet).unwrap();
        assert!(!response.to_string().contains("DE AD BE EF"));
        assert_eq!(response["data"]["masked"], true);
    }
    for (aid, cmd) in [
        (cfbk_piv::PIV_AID, [0, 0x87, 0x11, 0x9c]),
        (cfbk_openpgp::consts::OPENPGP_AID, [0, 0x2a, 0x80, 0x86]),
        (cfbk_oath::OATH_AID, [0, 0xa2, 0, 0]),
        (cfbk_otp::OTP_AID, [0, 1, 0x30, 0]),
    ] {
        submit(&mut trace, 2, select(aid));
        submit(&mut trace, 2, ccid(&cmd));
        let body = [&[0x76, 5, 6][..], &secret, &[0x90, 0]].concat();
        let reply = receive(&mut trace, 3, &block(0, &body)).unwrap();
        assert_eq!(reply["data"]["masked"], true);
        assert!(reply["data"]["raw"].as_str().unwrap().ends_with("90 00 "));
        assert!(!reply.to_string().contains("DE AD BE EF"));
    }
}

#[test]
fn otp_reports_only_complete_on_the_end_marker_and_omit_the_challenge_result() {
    let mut trace = Inspection::default();
    for report in cfbk_otp::hid::split_frame(&[0; 64], 0x30) {
        trace.observe(&Urb {
            ep: 0,
            seqnum: 2,
            dir_in: false,
            setup: [0x21, 9, 0, 3, 0, 0, 8, 0],
            out: report.to_vec(),
            want: 8,
        });
    }
    assert!(receive(&mut trace, 0, &[0, 0, 0, 0, 0, 0, 0, 0x20]).is_none());
    let mut tx = cfbk_otp::hid::FrameTx::new();
    tx.load(&[0xab; 20]);
    let mut data = [0; 8];
    let mut replies = vec![];
    while tx.next(&mut data) {
        if let Some(row) = receive(&mut trace, 0, &data) {
            replies.push(row);
        }
    }
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0]["data"]["operation"], "HMAC challenge · slot 1");
    assert_eq!(replies[0]["data"]["length"], 20);
    assert!(!replies[0].to_string().contains("AB AB"));
}
