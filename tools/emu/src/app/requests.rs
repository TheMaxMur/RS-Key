// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]
use super::*;
use minicbor::Decoder;

const MAX_HID: usize = 57 + 128 * 59;
const MAX_CARD: usize = 16384;
struct Hid {
    channel: [u8; 4],
    command: u8,
    size: usize,
    next: u8,
    data: Vec<u8>,
}
#[derive(Default)]
pub(super) struct Requests {
    hid: Option<Hid>,
    card: Option<(usize, Vec<u8>)>,
}
impl Requests {
    pub fn packet(&mut self, bytes: &[u8]) -> Option<Value> {
        if let Some((size, payload)) = &mut self.card {
            payload.extend_from_slice(bytes);
            if payload.len() < *size {
                return None;
            }
            let (n, data) = self.card.take()?;
            return card(data.get(..n)?);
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
                self.card = Some((size + 10, bytes.to_owned()));
                return None;
            }
            return card(bytes.get(..10 + size)?);
        }
        let channel = bytes.get(..4)?.try_into().ok()?;
        let flag = *bytes.get(4)?;
        if flag & 128 != 0 {
            let size = usize::from(u16::from_be_bytes(bytes.get(5..7)?.try_into().ok()?));
            self.hid = None;
            if size > MAX_HID {
                return None;
            }
            self.hid = Some(Hid {
                channel,
                command: flag,
                size,
                next: 0,
                data: bytes.get(7..)?.to_owned(),
            });
        } else {
            let req = self.hid.as_mut()?;
            if req.channel != channel || req.next != flag {
                self.hid = None;
                return None;
            }
            req.next += 1;
            req.data.extend_from_slice(bytes.get(5..)?);
        }
        let req = self.hid.as_ref()?;
        if req.data.len() < req.size {
            return None;
        }
        let mut req = self.hid.take()?;
        req.data.truncate(req.size);
        Some(decode(&req))
    }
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
fn card(data: &[u8]) -> Option<Value> {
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
    let mut row =
        json!({"protocol":"CCID","operation":op,"length":body.len(),"raw":hex(data.get(..10)?)});
    if cmd == 0x6f
        && let Some(h) = body.get(..4)
    {
        let ins = *h.get(1)?;
        row["operation"] = json!(match ins {
            0xa4 => "SELECT",
            0x20 => "VERIFY",
            0x24 => "CHANGE REFERENCE DATA",
            0x2c => "RESET RETRY COUNTER",
            0x47 => "GENERATE KEY",
            0x87 => "GENERAL AUTHENTICATE",
            0x2a => "SECURITY OPERATION",
            0xca | 0xcb => "GET DATA",
            0xda | 0xdb => "PUT DATA",
            0xc0 => "GET RESPONSE",
            _ => "APDU",
        });
        row["header"] = json!(hex(h));
        let visible = if matches!(ins, 0xa4 | 0xca | 0xcb | 0xc0) {
            data.len().min(512)
        } else {
            14
        };
        row["raw"] = json!(hex(data.get(..visible)?));
        row["masked"] = json!(data.len() > visible);
    } else {
        row["masked"] = json!(!body.is_empty())
    }
    Some(row)
}
#[expect(
    clippy::indexing_slicing,
    reason = "Only local JSON objects are indexed by field name."
)]
fn decode(req: &Hid) -> Value {
    let bytes = &req.data;
    let op = match req.command {
        0x81 => "Ping",
        0x83 => "U2F message",
        0x86 => "Init",
        0x88 => "Wink",
        0x91 => "Cancel",
        0x90 => match bytes.first() {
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
        },
        _ => "HID command",
    };
    let mut row = json!({"protocol":"CTAPHID","operation":op,"length":bytes.len(),"channel":hex(&req.channel),"command":req.command});
    let mut hidden = Vec::new();
    let visible = match (req.command, bytes.first()) {
        (0x90, Some(code @ (1 | 2))) => {
            let mut d = Decoder::new(bytes.get(1..).unwrap_or_default());
            if let Ok(true) = fields(&mut d, *code, &mut row, &mut hidden) {
                bytes.len()
            } else {
                1
            }
        }
        (0x86, _) => bytes.len().min(8),
        (0x90, Some(_)) => 1,
        (0x83, _) => bytes.len().min(4),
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
