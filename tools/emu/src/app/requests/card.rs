// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Labels describe the application targeted by a command, even when it fails.
use super::*;
use cfbk_sdk::apdu::{Apdu, INS_GET_RESPONSE};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Applet {
    Vendor,
    OpenPgp,
    Management,
    Oath,
    Otp,
    Piv,
    Rescue,
    Fido,
}

use Applet::*;

impl Applet {
    fn label(self) -> &'static str {
        match self {
            Vendor => "Vendor",
            OpenPgp => "OpenPGP",
            Management => "Management",
            Oath => "OATH",
            Otp => "OTP",
            Piv => "PIV",
            Rescue => "Rescue",
            Fido => "FIDO",
        }
    }

    fn from_aid(aid: &[u8], hid: bool) -> Option<Self> {
        if aid.is_empty() {
            return None;
        }
        let mut matches = [
            (Vendor, cfbk_vendor::VENDOR_AID),
            (OpenPgp, cfbk_openpgp::consts::OPENPGP_AID),
            (Management, cfbk_mgmt::MANAGEMENT_AID),
            (Oath, cfbk_oath::OATH_AID),
            (Otp, cfbk_otp::OTP_AID),
            (Piv, cfbk_piv::PIV_AID),
            (Rescue, cfbk_rescue::RESCUE_AID),
            (Fido, cfbk_fido::consts::FIDO_AID),
        ]
        .into_iter()
        .filter(|(app, id)| (!hid || *app == Vendor) && id.starts_with(aid));
        let (first, _) = matches.next()?;
        // Enabled applications can change. A short ambiguous prefix is inconclusive.
        matches.next().is_none().then_some(first)
    }

    fn operation(self, a: &Apdu<'_>) -> &'static str {
        match self {
            Piv => match a.ins {
                0x20 => "VERIFY",
                0x24 => "Change reference data",
                0x2c => "Reset PIN retry counter",
                cfbk_piv::INS_ASYM_KEYGEN => "Generate key pair",
                0x87 => "GENERAL AUTHENTICATE",
                0xcb => "GET DATA",
                0xdb => "PUT DATA",
                0xf6 => "Move or delete key",
                0xf7 => "Read key metadata",
                0xf8 => "Read serial number",
                0xf9 => "Attest key",
                0xfa => "Set PIN retries",
                0xfb => "Reset PIV",
                0xfd => "Read version",
                0xfe => "Import private key",
                0xff => "Set management key",
                _ => "APDU",
            },
            OpenPgp => openpgp(a),
            Oath => match a.ins {
                0x01 => "PUT",
                0x02 => "Delete credential",
                0x03 => "Set access code",
                0x04 => "Reset OATH",
                0x05 => "Rename credential",
                0xa1 => "List credentials",
                0xa2 => "CALCULATE",
                0xa3 => "Validate access code",
                0xa4 if a.p1 == 0 => "CALCULATE ALL",
                0xa5 => "Send remaining data",
                0xb1 => "Verify code",
                0xb2 => "Verify OTP PIN",
                0xb3 => "Change OTP PIN",
                0xb4 => "Set OTP PIN",
                0xb5 => "Read credential",
                _ => "APDU",
            },
            Otp => match a.ins {
                0x01 => otp_command(a.p1),
                0x03 => "Read OTP status",
                _ => "APDU",
            },
            Management => match a.ins {
                0x1c => "Write configuration",
                0x1d => "Read configuration",
                0x1e => "Acknowledge",
                _ => "APDU",
            },
            Vendor => match a.ins {
                0x01 => "Increment counter",
                0x02 => "Read counter",
                0x10 => "Write LED settings",
                0x11 => "Read LED settings",
                0x12 => "Read core 1 statistics",
                0x13 => "Benchmark key generation",
                0x14 => "Benchmark latency",
                0x15 => "Check stack residue",
                0x1f => "Reboot",
                _ => "APDU",
            },
            Rescue => match (a.ins, a.p1) {
                (0x10, _) => "Device signing",
                (0x1b, _) => "OTP lock request",
                (0x1c, 1) => "Write device configuration",
                (0x1c, 2) => "Set clock",
                (0x1e, 1) => "Read device configuration",
                (0x1e, 2) => "Read storage usage",
                (0x1e, 3) => "Read secure boot status",
                (0x1e, 4) => "Read clock",
                (0x1e, 6) => "Read rollback status",
                (0x1e, 7) => "Read provisioning status",
                (0x1e, 8) => "Read readiness",
                (0x1e, 9) => "Read seal status",
                (0x1f, 1) => "Reboot to BOOTSEL",
                (0x1f, _) => "Reboot",
                (0x20, _) => "Storage operation",
                _ => "APDU",
            },
            Fido => match a.ins {
                cfbk_fido::consts::CTAP_REGISTER => "U2F Register",
                cfbk_fido::consts::CTAP_AUTHENTICATE => "U2F Authenticate",
                cfbk_fido::consts::CTAP_VERSION => "U2F Version",
                0x10 => cbor_operation(a.data.first().copied()),
                0x11 => "CTAP GetResponse",
                0x12 => "CTAP Control",
                _ => "APDU",
            },
        }
    }
}

fn openpgp(a: &Apdu<'_>) -> &'static str {
    use cfbk_openpgp::consts::*;
    match a.ins {
        INS_SELECT_DATA => "Select data object",
        INS_GET_DATA => "GET DATA",
        INS_GET_NEXT_DATA => "Get next data object",
        INS_VERIFY => "VERIFY",
        INS_CHANGE_PIN => "Change PIN",
        INS_RESET_RETRY => "Reset PIN retry counter",
        INS_KEYPAIR_GEN if a.p1 == 0x81 => "Read public key",
        INS_KEYPAIR_GEN => "Generate key pair",
        INS_PSO => match (a.p1, a.p2) {
            (0x9e, 0x9a) => "Compute digital signature",
            (0x80, 0x86) => "Decipher",
            (0x86, 0x80) => "Encipher",
            _ => "Security operation",
        },
        INS_INTERNAL_AUT => "Internal authenticate",
        INS_CHALLENGE => "Get challenge",
        INS_TERMINATE_DF => "Terminate application",
        INS_ACTIVATE_FILE => "Activate application",
        INS_PUT_DATA => "PUT DATA",
        INS_PUT_DATA_ODD => "Import private key",
        INS_MSE => "Manage security environment",
        INS_VERSION => "Read version",
        INS_SET_RETRIES => "Set PIN retries",
        INS_ATTEST => "Attest key",
        _ => "APDU",
    }
}

pub(super) fn otp_command(slot: u8) -> &'static str {
    match slot {
        0x01 => "Configure slot 1",
        0x03 => "Configure slot 2",
        0x04 => "Update slot 1",
        0x05 => "Update slot 2",
        0x06 => "Swap slots",
        0x08 => "Configure NDEF 1",
        0x09 => "Configure NDEF 2",
        0x10 => "Read serial number",
        0x11 => "Set device mode",
        0x12 => "Set keyboard map",
        0x13 => "Read configuration",
        0x15 => "Write configuration",
        0x20 => "OTP challenge · slot 1",
        0x28 => "OTP challenge · slot 2",
        0x30 => "HMAC challenge · slot 1",
        0x38 => "HMAC challenge · slot 2",
        _ => "OTP command",
    }
}

#[derive(Default)]
pub(super) struct Selection(pub(super) Option<Applet>);

impl Selection {
    pub fn describe(&mut self, body: &[u8], hid: bool, row: &mut Value) -> Option<usize> {
        let header = body.first_chunk::<4>()?;
        row["header"] = json!(hex(header));
        let selecting = matches!(header, [_, 0xa4, 4, 0 | 4]);
        if selecting {
            self.0 = None;
        }
        let [_, ins, _, _] = *header;
        row["operation"] = json!(match ins {
            0x20 => "VERIFY",
            0x24 => "CHANGE REFERENCE DATA",
            0x2c => "RESET RETRY COUNTER",
            0x47 => "GENERATE KEY",
            0x87 => "GENERAL AUTHENTICATE",
            0x2a => "SECURITY OPERATION",
            0xca | 0xcb => "GET DATA",
            0xda | 0xdb => "PUT DATA",
            INS_GET_RESPONSE => "GET RESPONSE",
            _ => "APDU",
        });
        let Ok(a) = Apdu::parse(body) else {
            row["malformed"] = json!(true);
            return Some(4);
        };
        row["nc"] = json!(a.nc);
        row["ne"] = json!(a.ne);
        if selecting {
            self.0 = Applet::from_aid(a.data, hid);
            row["operation"] = json!("SELECT");
            if let Some(app) = self.0 {
                row["applet"] = json!(app.label());
                row["aid"] = json!(hex(a.data));
                return Some(body.len());
            }
            return Some(4);
        }
        let app = self.0.or(hid.then_some(Fido));
        if let Some(app) = app {
            row["applet"] = json!(app.label());
            row["operation"] = json!(app.operation(&a));
            detail(app, &a, row);
        }
        if a.ins == INS_GET_RESPONSE {
            row["operation"] = json!("GET RESPONSE");
        }
        if app == Some(Fido)
            && a.ins == cfbk_fido::consts::CTAP_CBOR
            && a.data == [cfbk_fido::consts::CTAP_GET_INFO]
        {
            return Some(body.len());
        }
        // Only a well-formed PIV object selector contains public metadata alone.
        let public = app == Some(Piv) && a.ins == 0xcb && matches!(a.data, [0x5c, 3, _, _, _]);
        Some(if a.nc == 0 || public { body.len() } else { 4 })
    }
}

fn detail(app: Applet, a: &Apdu<'_>, row: &mut Value) {
    match (app, a.ins) {
        (Piv, 0x87 | 0x47 | 0xf6 | 0xf7 | 0xf9 | 0xfe) => {
            let role = match a.p2 {
                0x9a => "Authentication",
                0x9b => "Management",
                0x9c => "Digital signature",
                0x9d => "Key management",
                0x9e => "Card authentication",
                0x82..=0x95 => "Retired key management",
                0xf9 => "Attestation",
                _ => "Key",
            };
            row["slot"] = json!(format!("{:02X} · {role}", a.p2));
            if a.ins == 0x87 {
                row["algorithm"] = json!(format!("{:02X}", a.p1));
            }
        }
        (Piv, 0xcb | 0xdb) => {
            if let [0x5c, 3, x, y, z, ..] = a.data {
                row["object"] = json!(format!("{x:02X}{y:02X}{z:02X}"));
            }
        }
        (OpenPgp, 0xca | 0xcc | 0xda) => row["object"] = json!(format!("{:02X}{:02X}", a.p1, a.p2)),
        (Oath, 0xa2 | 0xa4) => row["format"] = json!(if a.p2 == 1 { "Truncated" } else { "Full" }),
        (Otp, 0x01) => row["slot"] = json!(format!("{:02X}", a.p1)),
        (Fido, 0x10) => {
            if let Some(code) = a.data.first() {
                row["ctap_command"] = json!(code);
            }
            describe_cbor(a.data, row, &mut Vec::new());
        }
        _ => (),
    }
}
