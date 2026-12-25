// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;
use card::Applet;
use cfbk_fido::consts::{CTAP_CBOR, CTAP_GET_INFO};
use cfbk_sdk::{
    Sw,
    apdu::{Apdu, INS_GET_RESPONSE},
};
use serde_json::Map;
use std::fmt::Write;

mod data;

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Reader(u8),
    Hid(u8),
    Ctap(Option<u8>),
    Otp(u8),
    Card(Option<Applet>, u8, u8, u8),
    Unknown,
}
impl Kind {
    pub fn apdu(body: &[u8], app: Option<Applet>) -> Self {
        let Ok(a) = Apdu::parse(body) else {
            return Self::Unknown;
        };
        if app == Some(Applet::Fido) && a.ins == CTAP_CBOR {
            Self::Ctap(a.data.first().copied())
        } else {
            Self::Card(app, a.ins, a.p1, a.p2)
        }
    }
    pub fn continuation(self) -> bool {
        matches!(self, Self::Card(_, INS_GET_RESPONSE, _, _))
    }
}

#[derive(Default)]
pub(super) struct Reply {
    pub origin: Option<u64>,
    status: String,
    result: String,
    fields: Map<String, Value>,
    length: usize,
    raw: String,
    masked: bool,
    assembled: Option<String>,
}
impl Reply {
    pub fn export(self, row: &mut Map<String, Value>) {
        row.insert("length".into(), json!(self.length));
        row.insert("status_code".into(), json!(self.status));
        row.insert("result".into(), json!(self.result));
        row.insert("decoded".into(), Value::Object(self.fields));
        row.insert("raw".into(), Value::String(self.raw));
        row.insert("masked".into(), json!(self.masked));
        if let Some(full) = self.assembled {
            row.insert("assembled".into(), Value::String(full));
        }
    }
    fn field(&mut self, label: &str, value: impl Into<Value>) {
        self.fields.insert(label.to_owned(), value.into());
    }
    fn bytes(&mut self, data: &[u8]) {
        self.raw.push_str(&hex(data));
    }
    fn hide(&mut self, size: usize) {
        if size != 0 {
            self.masked = true;
            self.raw.push_str("** ");
        }
    }
    fn ctap(&mut self, code: Option<u8>, bytes: &[u8]) {
        let Some((&status, body)) = bytes.split_first() else {
            self.result = "Missing CTAP status".into();
            return;
        };
        if self.status.is_empty() {
            self.status = format!("{status:02X}");
        } else {
            let _ = write!(self.status, " / CTAP {status:02X}");
        }
        self.result = ctap_status(status).into();
        self.bytes(&[status]);
        if status == 0
            && let Some(code) = code
        {
            let mut fields = Map::new();
            if code == CTAP_GET_INFO {
                let mut hidden = Vec::new();
                if info::get_info(body, &mut fields, &mut hidden).is_ok() {
                    self.fields.extend(fields);
                    let mut start = 0;
                    for range in hidden {
                        self.bytes(body.get(start..range.start).unwrap_or_default());
                        self.hide(range.len());
                        start = range.end;
                    }
                    self.bytes(body.get(start..).unwrap_or_default());
                    return;
                }
                self.result = "Success, malformed GetInfo data".into();
            } else if !body.is_empty() && info::ctap(code, body, &mut fields).is_ok() {
                self.fields.extend(fields);
            }
        }
        self.hide(body.len());
    }
}

pub(super) struct Chain {
    origin: u64,
    info: Option<Vec<u8>>,
    size: usize,
}

fn apdu(kind: Kind, id: u64, bytes: &[u8], chain: &mut Option<Chain>, out: &mut Reply) {
    let [body @ .., hi, lo] = bytes else {
        out.result = "Missing APDU status".into();
        out.hide(bytes.len());
        *chain = None;
        return;
    };
    let sw = Sw::new(*hi, *lo);
    out.status = format!("{:04X}", sw.0);
    out.result = card_status(sw);
    let mut previous = chain.take().filter(|_| kind.continuation());
    if let Some(parts) = &mut previous {
        out.origin = Some(parts.origin);
        parts.size = parts.size.saturating_add(body.len());
        if parts.size > MAX_CARD {
            parts.info = None;
        }
        if let Some(info) = &mut parts.info {
            info.extend_from_slice(body);
        }
    }
    if *hi == 0x61 {
        *chain = Some(previous.unwrap_or_else(|| Chain {
            origin: id,
            info: matches!(kind, Kind::Ctap(Some(CTAP_GET_INFO))).then(|| body.to_vec()),
            size: body.len(),
        }));
        out.hide(body.len());
    } else if sw.is_ok() {
        if let Some(parts) = previous {
            out.field("Assembled bytes", parts.size);
            if let Some(info) = parts.info {
                let mut joined = Reply {
                    status: out.status.clone(),
                    ..Default::default()
                };
                joined.ctap(Some(CTAP_GET_INFO), &info);
                out.result = joined.result;
                out.status = joined.status;
                out.fields.extend(joined.fields);
                out.assembled = Some(joined.raw);
                if joined.masked {
                    out.hide(body.len());
                } else {
                    out.bytes(body);
                }
            } else {
                out.hide(body.len());
            }
        } else if let Kind::Ctap(code) = kind {
            out.ctap(code, body);
        } else {
            data::describe(kind, body, out);
        }
    } else {
        out.hide(body.len());
    }
    out.bytes(&sw.to_bytes());
}

pub(super) fn card(kind: Kind, id: u64, bytes: &[u8], chain: &mut Option<Chain>) -> Option<Reply> {
    let header = bytes.first_chunk::<10>()?;
    let body = bytes.get(10..)?;
    let mut out = Reply {
        length: body.len(),
        ..Default::default()
    };
    out.bytes(header);
    if bytes.get(7)? & 0xc0 != 0 {
        *chain = None;
        let error = *bytes.get(8)?;
        out.status = format!("CCID {error:02X}");
        out.result = match error {
            0xfe => "Card absent or unresponsive",
            0xef => "PIN entry cancelled",
            0xf0 => "PIN entry timed out",
            _ => "Reader command failed",
        }
        .into();
        out.hide(body.len());
    } else if let Kind::Reader(cmd) = kind {
        out.status = "CCID 00".into();
        out.result = match bytes.get(7)? & 3 {
            0 => "Card active",
            1 => "Card inactive",
            _ => "Card absent",
        }
        .into();
        if cmd == 0x62 && body.len() <= 33 {
            out.field("ATR", hex(body));
            out.bytes(body);
        } else {
            out.hide(body.len());
        }
    } else {
        apdu(kind, id, body, chain, &mut out);
    }
    Some(out)
}

pub(super) fn hid(kind: Kind, msg: &Hid) -> Reply {
    let mut out = Reply {
        length: msg.data.expose().len(),
        ..Default::default()
    };
    out.bytes(&[msg.command]);
    let bytes = msg.data.expose().as_slice();
    match (msg.command, kind) {
        (CTAPHID_ERROR, _) => {
            if let [e] = bytes {
                out.status = format!("HID {e:02X}");
                out.result = match *e {
                    ERR_INVALID_CMD => "Invalid command",
                    ERR_INVALID_PAR => "Invalid parameter",
                    ERR_INVALID_LEN => "Invalid length",
                    ERR_INVALID_SEQ => "Invalid sequence",
                    ERR_MSG_TIMEOUT => "Message timeout",
                    ERR_CHANNEL_BUSY => "Channel busy",
                    ERR_INVALID_CHANNEL => "Invalid channel",
                    _ => "HID error",
                }
                .into();
                out.bytes(bytes);
            } else {
                out.result = "Malformed HID error".into();
                out.hide(bytes.len());
            }
        }
        (CTAPHID_CBOR, Kind::Ctap(code)) => out.ctap(code, bytes),
        (CTAPHID_MSG, _) => apdu(kind, 0, bytes, &mut None, &mut out),
        _ => {
            out.status = format!("HID {:02X}", msg.command);
            out.result = "Reply received".into();
            data::describe(kind, bytes, &mut out);
        }
    }
    out
}

fn card_status(sw: Sw) -> String {
    match sw {
        Sw::OK => "Success",
        Sw::SECURITY_STATUS_NOT_SATISFIED => "Security status not satisfied",
        Sw::PIN_BLOCKED => "PIN blocked",
        Sw::DATA_INVALID => "Invalid data",
        Sw::CONDITIONS_NOT_SATISFIED => "Conditions not satisfied",
        Sw::COMMAND_NOT_ALLOWED => "Command not allowed",
        Sw::WRONG_DATA => "Wrong data",
        Sw::INCORRECT_P1P2 => "Incorrect P1 or P2",
        Sw::INS_NOT_SUPPORTED => "Instruction not supported",
        Sw::CLA_NOT_SUPPORTED => "Class not supported",
        Sw::FILE_NOT_FOUND => "File or application not found",
        Sw::REFERENCE_NOT_FOUND => "Reference data not found",
        Sw::WRONG_LENGTH => "Wrong length",
        Sw::MEMORY_FAILURE => "Memory failure",
        Sw::FUNC_NOT_SUPPORTED => "Function not supported",
        Sw::EXEC_ERROR => "Execution error",
        _ if sw.sw1() == 0x61 => "More data available",
        _ if sw.sw1() == 0x6c => "Wrong response length",
        _ if sw.0 & 0xfff0 == 0x63c0 => {
            return format!("Verification failed, {} retries left", sw.sw2() & 15);
        }
        _ => "Card status",
    }
    .into()
}

fn ctap_status(code: u8) -> &'static str {
    use cfbk_fido::CtapError::*;
    if code == cfbk_fido::CTAP2_OK {
        return "Success";
    }
    [
        (InvalidCommand, "Invalid command"),
        (InvalidParameter, "Invalid parameter"),
        (InvalidLength, "Invalid length"),
        (InvalidSeq, "Invalid sequence"),
        (CborUnexpectedType, "Unexpected CBOR type"),
        (InvalidCbor, "Invalid CBOR"),
        (MissingParameter, "Missing parameter"),
        (LimitExceeded, "Limit exceeded"),
        (LargeBlobStorageFull, "Large blob storage full"),
        (CredentialExcluded, "Credential excluded"),
        (InvalidCredential, "Invalid credential"),
        (UnsupportedAlgorithm, "Unsupported algorithm"),
        (OperationDenied, "Operation denied"),
        (KeyStoreFull, "Key store full"),
        (Processing, "Processing"),
        (UnsupportedOption, "Unsupported option"),
        (InvalidOption, "Invalid option"),
        (KeepAliveCancel, "Cancelled"),
        (NoCredentials, "No matching credentials"),
        (UserActionTimeout, "User action timed out"),
        (NotAllowed, "Not allowed"),
        (PinInvalid, "Incorrect PIN"),
        (PinBlocked, "PIN blocked"),
        (PinAuthInvalid, "Invalid PIN authentication"),
        (PinAuthBlocked, "PIN authentication blocked"),
        (PinNotSet, "PIN not set"),
        (PuatRequired, "PIN or UV token required"),
        (PinPolicyViolation, "PIN policy violation"),
        (RequestTooLarge, "Request too large"),
        (UpRequired, "User presence required"),
        (UvBlocked, "User verification blocked"),
        (IntegrityFailure, "Integrity failure"),
        (InvalidSubcommand, "Invalid subcommand"),
        (UvInvalid, "User verification failed"),
        (UnauthorizedPermission, "Unauthorized permission"),
    ]
    .into_iter()
    .find(|(e, _)| e.as_u8() == code)
    .map_or("CTAP error", |(_, s)| s)
}

#[derive(Default)]
pub(super) struct Otp {
    next: u8,
    config: Vec<u8>,
}
impl Otp {
    pub fn report(&mut self, slot: u8, report: &[u8; 8]) -> Option<Reply> {
        let [body @ .., flag] = report.as_slice() else {
            return None;
        };
        if matches!(*flag, 0x10 | 0x20) {
            return None;
        }
        let mut out = Reply::default();
        if *flag == 0x40 && self.next != 0 && body.iter().all(|b| *b == 0) {
            out.status = "OTP 40".into();
            out.result = "Response complete".into();
            out.length = self.config.len();
            if slot == 0x13
                && let Some(n) = self.config.first().map(|b| usize::from(*b) + 1)
                && let Some(config) = self.config.get(..n)
            {
                out.length = n;
                data::describe(Kind::Otp(slot), config, &mut out);
            } else {
                out.length = match slot {
                    0x10 => 4,
                    0x20 | 0x28 => 16,
                    0x30 | 0x38 => 20,
                    _ => usize::from(self.next) * cfbk_otp::hid::REPORT_DATA,
                };
                out.hide(out.length);
                out.bytes(&[*flag]);
            }
        } else if *flag & 0xe0 == 0x40 {
            if *flag & 0x1f != self.next || self.next >= 10 {
                *self = Self::default();
                out.result = "Incomplete OTP response".into();
                out.status = "OTP".into();
                out.hide(body.len());
            } else {
                if slot == 0x13 {
                    self.config.extend_from_slice(body);
                }
                self.next += 1;
                return None;
            }
        } else if *flag == 0 {
            out.length = report.len();
            out.result = "Device status".into();
            out.status = "OTP 00".into();
            data::otp_status(body.get(1..)?, &mut out)?;
            out.bytes(report);
        } else {
            return None;
        }
        *self = Self::default();
        Some(out)
    }
}
