// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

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
