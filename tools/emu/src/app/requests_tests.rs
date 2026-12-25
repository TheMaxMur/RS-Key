// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

#[test]
fn assembled_assertion_explains_the_site_and_flags() {
    let mut packet = vec![0, 0, 0, 1, 0x90, 0, 17, 2, 0xa2, 1, 0x67];
    packet.extend_from_slice(b"example");
    packet.extend_from_slice(&[5, 0xa1, 0x62, b'u', b'v', 0xf5]);
    let mut requests = Requests::default();
    assert!(requests.packet(&packet[..13]).is_none());
    let mut rest = vec![0, 0, 0, 1, 0];
    rest.extend_from_slice(&packet[13..]);
    let event = requests.packet(&rest).unwrap();
    assert_eq!(event["operation"], "GetAssertion");
    assert_eq!(event["rp_id"], "example");
    assert_eq!(event["uv"], true);
    let sample = report::sample(&event, None, 0);
    assert!(!sample.to_string().contains("example"));
    assert!(sample.get("raw").is_none());
}

#[test]
fn hides_pin_bodies() {
    let mut requests = Requests::default();
    let event = requests
        .packet(&[0x6f, 8, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0x20, 0, 0, 1, 2, 3, 4])
        .unwrap();
    assert_eq!(event["operation"], "VERIFY");
    assert_eq!(event["masked"], true);
    assert!(!event.to_string().contains("01 02 03 04"));
    let event = requests
        .packet(&[0, 0, 0, 1, 0x90, 0, 5, 6, 1, 2, 3, 4])
        .unwrap();
    assert_eq!(event["masked"], true);
    assert!(!event.to_string().contains("01 02 03 04"));
}

#[test]
fn credential_identity_is_masked_without_hiding_the_rest_of_the_request() {
    let mut packet = vec![
        0, 0, 0, 1, 0x90, 0, 15, 1, 0xa2, 2, 0xa1, 0x62, b'i', b'd', 0x61, b'x', 3, 0x44, 1, 2, 3,
        4,
    ];
    let row = Requests::default().packet(&packet).unwrap();
    assert_eq!(row["rp_id"], "x");
    assert_eq!(row["masked"], true);
    let raw = row["raw"].as_str().unwrap();
    assert!(raw.contains("61 78 03 **"));
    assert!(!raw.contains("01 02 03 04"));
    packet[8] = 0xff;
    assert_eq!(
        Requests::default().packet(&packet).unwrap()["raw"],
        "90 01 "
    );
}

#[test]
fn shows_the_requested_algorithm_and_extension_without_the_private_blob() {
    let mut packet = vec![0, 0, 0, 1, 0x90, 0, 0, 1, 0xa2, 4, 0x81, 0xa2, 0x63];
    packet.extend_from_slice(b"alg");
    packet.extend_from_slice(&[0x26, 0x64]);
    packet.extend_from_slice(b"type");
    packet.push(0x6a);
    packet.extend_from_slice(b"public-key");
    packet.extend_from_slice(&[6, 0xa1, 0x68]);
    packet.extend_from_slice(b"credBlob");
    packet.extend_from_slice(&[0x44, 0xde, 0xad, 0xbe, 0xef]);
    packet[6] = u8::try_from(packet.len() - 7).unwrap();
    let row = Requests::default().packet(&packet).unwrap();
    assert_eq!(row["algorithms"], json!([-7]));
    assert_eq!(row["extensions"], json!(["credBlob"]));
    assert!(row["raw"].as_str().unwrap().contains("**"));
    assert!(!row["raw"].as_str().unwrap().contains("DE AD BE EF"));
    let sample = report::sample(&row, None, 0);
    assert!(sample.get("extensions").is_none());
    assert!(sample.get("algorithms").is_none());
}

fn ccid(apdu: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x6f];
    packet.extend_from_slice(&u32::try_from(apdu.len()).unwrap().to_le_bytes());
    packet.extend_from_slice(&[0; 5]);
    packet.extend_from_slice(apdu);
    packet
}

fn select(aid: &[u8]) -> Vec<u8> {
    let mut command = vec![0, 0xa4, 4, 0, u8::try_from(aid.len()).unwrap()];
    command.extend_from_slice(aid);
    ccid(&command)
}

#[test]
fn same_ins_depends_on_applet_and_select_parameters() {
    let mut requests = Requests::default();
    requests.packet(&select(cfbk_oath::OATH_AID)).unwrap();
    let calc = ccid(&[0, 0xa4, 0, 1, 4, 0xde, 0xad, 0xbe, 0xef]);
    let row = requests.packet(&calc).unwrap();
    assert_eq!(row["operation"], "CALCULATE ALL");
    assert_eq!(row["applet"], "OATH");
    assert!(!row.to_string().contains("DE AD BE EF"));
    let cmd = ccid(&[0, 1, 1, 0]);
    assert_eq!(requests.packet(&cmd).unwrap()["operation"], "PUT");
    requests.packet(&select(cfbk_otp::OTP_AID)).unwrap();
    assert_eq!(
        requests.packet(&cmd).unwrap()["operation"],
        "Configure slot 1"
    );
}

#[test]
fn card_routes_share_headers_but_not_meanings_or_bodies() {
    let mut requests = Requests::default();
    for (aid, name, ins, p1, p2, operation) in [
        (
            &cfbk_piv::PIV_AID[..9],
            "PIV",
            0x87,
            0x11,
            0x9c,
            "GENERAL AUTHENTICATE",
        ),
        (
            cfbk_openpgp::consts::OPENPGP_AID,
            "OpenPGP",
            0x2a,
            0x9e,
            0x9a,
            "Compute digital signature",
        ),
        (
            cfbk_mgmt::MANAGEMENT_AID,
            "Management",
            0x1c,
            0,
            0,
            "Write configuration",
        ),
        (
            cfbk_rescue::RESCUE_AID,
            "Rescue",
            0x1c,
            1,
            0,
            "Write device configuration",
        ),
        (
            cfbk_vendor::VENDOR_AID,
            "Vendor",
            0x10,
            0,
            0,
            "Write LED settings",
        ),
        (cfbk_oath::OATH_AID, "OATH", 0x01, 0, 0, "PUT"),
        (
            cfbk_otp::OTP_AID,
            "OTP",
            0x01,
            0x38,
            0,
            "HMAC challenge · slot 2",
        ),
        (cfbk_fido::consts::FIDO_AID, "FIDO", 0x10, 0, 0, "ClientPIN"),
    ] {
        let selection = select(aid);
        assert!(requests.packet(&selection[..13]).is_none());
        let chosen = requests.packet(&selection[13..]).unwrap();
        assert_eq!(chosen["applet"], name);
        assert_eq!(chosen["aid"], hex(aid));
        let row = requests
            .packet(&ccid(&[0, ins, p1, p2, 5, 6, 0xde, 0xad, 0xbe, 0xef]))
            .unwrap();
        assert_eq!(row["applet"], name);
        assert_eq!(row["operation"], operation);
        assert_eq!(row["masked"], true);
        assert!(!row.to_string().contains("DE AD BE EF"));
        let saved = report::sample(&row, None, 1);
        assert_eq!(saved["applet"], name);
        assert!(LIVE_FIELDS.iter().all(|field| saved.get(*field).is_none()));
    }
}

#[test]
fn clears_selection_on_power_or_unknown_aid_and_does_not_guess_ambiguous_prefixes() {
    let mut requests = Requests::default();
    for reset in [
        select(&[0xa0]),
        select(&[0xba, 0xdc, 0x0d, 0xe0]),
        vec![0x63, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ] {
        requests.packet(&select(cfbk_piv::PIV_AID)).unwrap();
        let data = requests
            .packet(&ccid(&[0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xc1, 5]))
            .unwrap();
        assert_eq!(data["object"], "5FC105");
        assert_eq!(data["masked"], false);
        let auth = requests.packet(&ccid(&[0, 0x87, 0x11, 0x9c])).unwrap();
        assert_eq!(auth["slot"], "9C · Digital signature");
        assert!(requests.packet(&reset).unwrap().get("applet").is_none());
        assert!(
            requests
                .packet(&ccid(&[0, 0xf7, 0, 0x9c]))
                .unwrap()
                .get("applet")
                .is_none()
        );
    }
}

#[test]
fn msg_and_ccid_keep_distinct_selections_and_init_clears_the_vendor_route() {
    let mut requests = Requests::default();
    let hid = |cmd, data: &[u8]| {
        let mut frame = vec![0, 0, 0, 1, cmd, 0, u8::try_from(data.len()).unwrap()];
        frame.extend_from_slice(data);
        frame
    };
    requests.packet(&select(cfbk_oath::OATH_AID)).unwrap();
    requests
        .packet(&hid(0x83, &select(cfbk_vendor::VENDOR_AID)[10..]))
        .unwrap();
    assert_eq!(
        requests.packet(&hid(0x83, &[0, 2, 0, 0])).unwrap()["operation"],
        "Read counter"
    );
    assert_eq!(
        requests.packet(&ccid(&[0, 2, 0, 0])).unwrap()["operation"],
        "Delete credential"
    );
    requests.packet(&hid(0x86, &[0; 8])).unwrap();
    assert_eq!(
        requests.packet(&hid(0x83, &[0, 2, 0, 0])).unwrap()["operation"],
        "U2F Authenticate"
    );
    let row = requests
        .packet(&hid(0xc3, &[0xde, 0xad, 0xbe, 0xef]))
        .unwrap();
    assert_eq!(row["applet"], "Management");
    assert_eq!(row["raw"], "C3 ");
}

#[test]
fn otp_feature_reports_emit_only_the_verified_command_byte() {
    use crate::{usb_port::Inspection, usbip::Urb};
    let mut inspection = Inspection::default();
    let mut urb = Urb {
        seqnum: 1,
        ep: 0,
        dir_in: false,
        setup: [0x21, 9, 0, 3, 0, 0, 8, 0],
        out: vec![],
        want: 8,
    };
    let reports = cfbk_otp::hid::split_frame(&[0xab; 64], 0x30);
    for report in &reports[..9] {
        urb.out = report.to_vec();
        assert!(inspection.observe(&urb).is_none());
    }
    urb.out = reports[9].to_vec();
    let line = inspection.observe(&urb).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&line).unwrap(),
        json!({"usb_event":{"id":1,"data":otp(0x30)}})
    );
    let event = otp(0x30);
    assert_eq!(event["raw"], "30 ");
    assert_eq!(event["operation"], "HMAC challenge · slot 1");
    assert!(inspection.observe(&urb).is_none());
    for report in &reports[..9] {
        urb.out = report.to_vec();
        assert!(inspection.observe(&urb).is_none());
    }
    inspection.reset();
    urb.out = reports[9].to_vec();
    assert!(inspection.observe(&urb).is_none());
    urb.setup[3] = 2;
    for report in reports {
        urb.out = report.to_vec();
        assert!(inspection.observe(&urb).is_none());
    }
}

#[path = "requests_tests/replies.rs"]
mod replies;
