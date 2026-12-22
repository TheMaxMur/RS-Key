// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]
mod card;
mod info;
pub(super) use info::algorithm;
mod response;
mod traffic;
pub(crate) use traffic::Inspection;

use response::Kind;
use rsk_usb::ctaphid::*;
use traffic::Key;

use super::*;
use minicbor::Decoder;

pub(super) const LIVE_FIELDS: &[&str] = &[
    "raw",
    "decoded",
    "assembled",
    "ctap_command",
    "rp_id",
    "header",
    "channel",
    "command",
    "algorithms",
    "extensions",
    "aid",
    "malformed",
    "slot",
    "object",
    "algorithm",
    "format",
    "nc",
    "ne",
];

const MAX_HID: usize = 57 + 128 * 59;
const MAX_CARD: usize = 16384;
type Packet = rsk_secret::Secret<Vec<u8>>;

fn fragment(size: usize, data: &[u8]) -> Packet {
    let mut buffer = Vec::with_capacity(size);
    buffer.extend(data.iter().take(size));
    Packet::new(buffer)
}

struct Hid {
    channel: [u8; 4],
    command: u8,
    size: usize,
    next: u8,
    data: Packet,
}
#[derive(Default)]
struct Requests {
    hid: Option<Hid>,
    ccid: card::Selection,
    msg: card::Selection,
    card: Option<(usize, Packet)>,
}
impl Requests {
    #[cfg(test)]
    fn packet(&mut self, bytes: &[u8]) -> Option<Value> {
        self.outgoing(bytes).map(|(_, _, row)| row)
    }
    fn outgoing(&mut self, bytes: &[u8]) -> Option<(Key, Kind, Value)> {
        if let Some((size, payload)) = &mut self.card {
            let payload = payload.expose_mut();
            payload.extend(bytes.iter().take(size.saturating_sub(payload.len())));
            if payload.len() < *size {
                return None;
            }
            let (n, data) = self.card.take()?;
            return card(&mut self.ccid, data.expose().get(..n)?);
        }
        if let [
            0x62 | 0x63 | 0x65 | 0x6f | 0x69 | 0x6b | 0x6c | 0x61 | 0x72,
            lo,
            hi,
            0,
            0,
            0,
            _,
            _,
            _,
            _,
            body @ ..,
        ] = bytes
            && (!matches!(bytes.first(), Some(0x6f)) || bytes.get(7) == Some(&0))
        {
            let size = usize::from(u16::from_le_bytes([*lo, *hi]));
            if size > MAX_CARD {
                return None;
            }
            if body.len() < size {
                self.card = Some((size + 10, fragment(size + 10, bytes)));
                return None;
            }
            return card(&mut self.ccid, bytes.get(..10 + size)?);
        }
        let req = assemble(&mut self.hid, bytes)?;
        let row = decode(&req, &mut self.msg);
        let kind = match req.command {
            CTAPHID_CBOR => Kind::Ctap(req.data.expose().first().copied()),
            CTAPHID_MSG => Kind::apdu(req.data.expose(), self.msg.0.or(Some(card::Applet::Fido))),
            _ => Kind::Hid(req.command),
        };
        Some((Key::Hid(req.channel), kind, row))
    }
}
fn assemble(partial: &mut Option<Hid>, bytes: &[u8]) -> Option<Hid> {
    let channel = bytes.get(..4)?.try_into().ok()?;
    let flag = *bytes.get(4)?;
    if flag & 128 != 0 {
        let size = usize::from(u16::from_be_bytes(bytes.get(5..7)?.try_into().ok()?));
        *partial = None;
        if size > MAX_HID {
            return None;
        }
        *partial = Some(Hid {
            channel,
            command: flag,
            size,
            next: 0,
            data: fragment(size, bytes.get(7..)?),
        });
    } else {
        let req = partial.as_mut()?;
        if req.channel != channel || req.next != flag {
            *partial = None;
            return None;
        }
        req.next = req.next.checked_add(1)?;
        let payload = req.data.expose_mut();
        payload.extend(
            bytes
                .get(5..)?
                .iter()
                .take(req.size.saturating_sub(payload.len())),
        );
    }
    let req = partial.as_ref()?;
    if req.data.expose().len() < req.size {
        return None;
    }
    partial.take()
}
fn hex(input: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for b in input {
        let _ = write!(out, "{b:02X} ");
    }
    out
}
#[expect(
    clippy::indexing_slicing,
    reason = "Only local JSON objects are indexed by field name."
)]
fn card(selected: &mut card::Selection, data: &[u8]) -> Option<(Key, Kind, Value)> {
    let cmd = *data.first()?;
    let body = data.get(10..)?;
    let op = match cmd {
        0x62 => "Power on",
        0x63 => "Power off",
        0x65 => "Slot status",
        0x6f => "APDU",
        0x69 => "Secure PIN",
        _ => "Card command",
    };
    let mut row = json!({"protocol":"CCID","operation":op,"length":body.len()});
    if matches!(cmd, 0x62 | 0x63) {
        *selected = card::Selection::default();
    }
    let visible = if cmd == 0x6f {
        selected.describe(body, false, &mut row).unwrap_or_default()
    } else {
        0
    };
    row["raw"] = json!(hex(data.get(..10 + visible)?));
    row["masked"] = json!(body.len() > visible);
    let kind = if cmd == 0x6f {
        Kind::apdu(body, selected.0)
    } else {
        Kind::Reader(cmd)
    };
    Some((Key::Card(*data.get(5)?, *data.get(6)?), kind, row))
}
#[expect(
    clippy::indexing_slicing,
    reason = "Only local JSON objects are indexed by field name."
)]
fn decode(req: &Hid, selected: &mut card::Selection) -> Value {
    let bytes = req.data.expose();
    let op = match req.command {
        0x81 => "Ping",
        0x83 => "U2F message",
        0x86 => "Init",
        CTAPHID_LOCK => "Lock",
        0x88 => "Wink",
        CTAPHID_VERSION => "Read version",
        CTAPHID_UUID => "Read device identifier",
        0x91 => "Cancel",
        0x90 => cbor_operation(bytes.first().copied()),
        0xc2 => "Read configuration",
        0xc3 => "Write configuration",
        _ => "HID command",
    };
    let mut row = json!({"protocol":"CTAPHID","operation":op,"length":bytes.len(),"channel":hex(&req.channel),"command":req.command});
    let mut hidden = Vec::new();
    let visible = match req.command {
        0x90 => {
            row["applet"] = json!("FIDO");
            if let Some(code) = bytes.first() {
                row["ctap_command"] = json!(code);
            }
            describe_cbor(bytes, &mut row, &mut hidden)
        }
        0x86 => {
            *selected = card::Selection::default();
            bytes.len().min(8)
        }
        0x83 => selected.describe(bytes, true, &mut row).unwrap_or_default(),
        0xc2 | 0xc3 => {
            row["applet"] = json!("Management");
            0
        }
        _ => 0,
    };
    let limit = visible.min(4096);
    let mut raw = format!("{:02X} ", req.command);
    use std::fmt::Write;
    for (index, byte) in bytes.iter().take(limit).enumerate() {
        if hidden.iter().any(|range| range.contains(&index)) {
            raw.push_str("** ");
        } else {
            let _ = write!(raw, "{byte:02X} ");
        }
    }
    row["raw"] = json!(raw);
    row["masked"] = json!(!hidden.is_empty() || limit < bytes.len());
    row
}
fn cbor_operation(code: Option<u8>) -> &'static str {
    match code {
        Some(1) => "MakeCredential",
        Some(2) => "GetAssertion",
        Some(4) => "GetInfo",
        Some(6) => "ClientPIN",
        Some(7) => "Reset",
        Some(8) => "GetNextAssertion",
        Some(9) => "BioEnrollment",
        Some(10) => "CredentialManagement",
        Some(11) => "Selection",
        Some(12) => "LargeBlobs",
        Some(13) => "Config",
        _ => "CBOR",
    }
}

fn describe_cbor(bytes: &[u8], row: &mut Value, hidden: &mut Vec<std::ops::Range<usize>>) -> usize {
    if let Some((&code @ (1 | 2), payload)) = bytes.split_first()
        && let Ok(true) = fields(&mut Decoder::new(payload), code, row, hidden)
    {
        bytes.len()
    } else {
        bytes.len().min(1)
    }
}

pub(super) fn otp(slot: u8) -> Value {
    // The feature-report payload, CRC and padding never enter the event stream.
    json!({"protocol":"OTP HID","applet":"OTP","endpoint":0,
        "operation":card::otp_command(slot),"length":rsk_otp::hid::PAYLOAD_SIZE,
        "slot":format!("{slot:02X}"),"raw":hex(&[slot]),"masked":true})
}

fn fields(
    d: &mut Decoder<'_>,
    cmd: u8,
    row: &mut Value,
    hidden: &mut Vec<std::ops::Range<usize>>,
) -> std::result::Result<bool, minicbor::decode::Error> {
    let Some(entries) = d.map()?.filter(|count| *count <= 32) else {
        return Ok(false);
    };
    for _ in 0..entries {
        let key = d.u8()?;
        let start = d.position() + 1;
        match (cmd, key) {
            (1, 2) => {
                let Some(count) = d.map()?.filter(|n| *n <= 16) else {
                    return Ok(false);
                };
                for _ in 0..count {
                    if d.str()? == "id" {
                        row["rp_id"] = json!(d.str()?.chars().take(253).collect::<String>())
                    } else {
                        let offset = d.position() + 1;
                        d.skip()?;
                        hidden.push(offset..d.position() + 1);
                    }
                }
            }
            (2, 1) => row["rp_id"] = json!(d.str()?.chars().take(253).collect::<String>()),
            (1, 7) | (2, 5) => {
                let Some(count) = d.map()?.filter(|n| *n <= 16) else {
                    return Ok(false);
                };
                for _ in 0..count {
                    let name = d.str()?;
                    if matches!(name, "rk" | "uv" | "up") {
                        row[name] = json!(d.bool()?)
                    } else {
                        let offset = d.position() + 1;
                        d.skip()?;
                        hidden.push(offset..d.position() + 1);
                    }
                }
            }
            (1, 5) | (2, 3) => {
                let mut a = d.clone();
                row["credential_count"] = json!(a.array()?);
                d.skip()?;
                hidden.push(start..d.position() + 1);
            }
            (1, 4) => {
                let Some(count) = d.array()?.filter(|n| *n <= 64) else {
                    return Ok(false);
                };
                let mut algs = Vec::new();
                for _ in 0..count {
                    let Some(fields) = d.map()?.filter(|n| *n <= 8) else {
                        return Ok(false);
                    };
                    for _ in 0..fields {
                        match d.str()? {
                            "alg" => algs.push(d.i32()?),
                            "type" if d.str()? == "public-key" => (),
                            _ => return Ok(false),
                        }
                    }
                }
                row["algorithms"] = json!(algs);
            }
            (1, 6) | (2, 4) => {
                let Some(count) = d.map()?.filter(|n| *n <= 32) else {
                    return Ok(false);
                };
                let mut names = Vec::new();
                for _ in 0..count {
                    let name = d.str()?;
                    names.push(match name {
                        "credProtect" | "hmac-secret" | "credBlob" | "largeBlobKey"
                        | "minPinLength" | "thirdPartyPayment" | "uvm" | "hmac-secret-mc"
                        | "largeBlob" | "prf" | "appid" | "appidExclude" => name,
                        _ => "unknown",
                    });
                    d.skip()?;
                }
                row["extensions"] = json!(names);
                hidden.push(start..d.position() + 1);
            }
            (1, 1) | (2, 2) => {
                if d.bytes()?.len() != 32 {
                    return Ok(false);
                }
            }
            _ => {
                d.skip()?;
                hidden.push(start..d.position() + 1);
            }
        }
    }
    Ok(d.position() == d.input().len())
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "Known test packet lengths and decoded fields."
)]
#[path = "requests_tests.rs"]
mod tests;
