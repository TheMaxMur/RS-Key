// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Expose only the public fields of a recognized read operation. In particular,
//! never dump generic GET DATA, OTP codes, challenges or private key operations.
use super::*;
use Applet::*;

fn version(out: &mut Reply, major: u8, minor: u8, patch: u8) {
    out.field("Firmware version", format!("{major}.{minor}.{patch}"));
}
pub(super) fn otp_status(body: &[u8], out: &mut Reply) -> Option<()> {
    let [a, b, c, seq, flags, 0] = body else {
        return None;
    };
    version(out, *a, *b, *c);
    out.field("Program sequence", *seq);
    for (name, mask) in [("Slot 1", 1), ("Slot 2", 2)] {
        out.field(
            name,
            if flags & mask == 0 {
                "Empty"
            } else if flags & (mask << 2) != 0 {
                "Touch required"
            } else {
                "Configured"
            },
        );
    }
    Some(())
}

fn tlv<'a>(input: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let [tag, len, rest @ ..] = *input else {
        return None;
    };
    let (value, next) = rest.split_at_checked(usize::from(*len))?;
    *input = next;
    Some((*tag, value))
}

fn config(body: &[u8], out: &mut Reply) -> Option<()> {
    let (&size, mut data) = body.split_first()?;
    if data.len() != usize::from(size) {
        return None;
    }
    out.bytes(&[size]);
    while !data.is_empty() {
        let (tag, value) = tlv(&mut data)?;
        out.bytes(&[tag, u8::try_from(value.len()).ok()?]);
        match (tag, value) {
            (1 | 3, [a, b]) => {
                out.field(
                    if tag == 1 {
                        "Supported USB applications"
                    } else {
                        "Enabled USB applications"
                    },
                    format!("0x{:04X}", u16::from_be_bytes([*a, *b])),
                );
            }
            (4, [n]) => out.field("Form factor", *n),
            (5, [a, b, c]) => version(out, *a, *b, *c),
            (6, [a, b]) => out.field("Auto eject timeout", u16::from_be_bytes([*a, *b])),
            (7, [n]) => out.field("Challenge timeout", *n),
            (8, [n]) => out.field("Device flags", format!("0x{n:02X}")),
            (10, [locked @ 0..=1]) => out.field("Configuration locked", *locked == 1),
            _ => {
                out.hide(value.len());
                continue;
            }
        }
        out.bytes(value);
    }
    Some(())
}

fn oath(ins: u8, p1: u8, mut data: &[u8], out: &mut Reply) -> Option<()> {
    let mut names = 0;
    let mut codes = 0;
    while !data.is_empty() {
        let (tag, v) = tlv(&mut data)?;
        out.bytes(&[tag, u8::try_from(v.len()).ok()?]);
        match (ins, tag, v) {
            (0xa4, 0x79, [a, b, c]) if p1 == 4 => {
                version(out, *a, *b, *c);
                out.bytes(v);
                continue;
            }
            (_, 0x71 | 0x72, _) => names += 1,
            (_, 0x75 | 0x76, [digits, ..]) => {
                codes += 1;
                if ins == 0xa2 {
                    out.field("Digits", *digits);
                }
            }
            _ => (),
        }
        out.hide(v.len());
    }
    if p1 == 4 {
        return Some(());
    }
    if ins == 0xa1 || names > 0 {
        out.field("Credentials", names);
    }
    if matches!(ins, 0xa2 | 0xa4) {
        out.field("Codes returned", codes);
    }
    Some(())
}

fn rescue(selector: u8, body: &[u8], out: &mut Reply) -> Option<()> {
    match (selector, body) {
        (1, _) => {
            let phy = cfbk_phy::PhyData::parse(body);
            out.field("Options", format!("0x{:04X}", phy.opts));
            if let Some((vid, pid)) = phy.vid_pid {
                out.field("USB VID/PID", format!("{vid:04X}:{pid:04X}"));
            }
            if let Some(n) = phy.presence_timeout {
                out.field("Presence timeout (s)", n);
            }
            if let Some(n) = phy.led_brightness {
                out.field("LED brightness", n);
            }
            if let Some(n) = phy.enabled_usb_itf {
                out.field("USB interfaces", format!("0x{n:02X}"));
            }
            let mut rest = body;
            while !rest.is_empty() {
                let (tag, val) = tlv(&mut rest)?;
                out.bytes(&[tag, u8::try_from(val.len()).ok()?]);
                if matches!(tag,1|4..=6|8|10..=14) {
                    out.bytes(val);
                } else {
                    out.hide(val.len());
                }
            }
            return Some(());
        }
        (2, _) if body.len() == 20 => {
            for (field, part) in [
                "Free bytes",
                "Used bytes",
                "Capacity",
                "Files",
                "Flash bytes",
            ]
            .into_iter()
            .zip(body.as_chunks::<4>().0)
            {
                out.field(field, u32::from_be_bytes(*part));
            }
        }
        (3, [enabled, locked, key, ..]) if matches!(body.len(), 3 | 6) => {
            out.field("Secure boot", *enabled != 0);
            out.field("Locked", *locked != 0);
            out.field("Boot key", *key);
        }
        (6, [required, version, capacity]) => {
            out.field("Rollback protection", *required != 0);
            out.field("Version", *version);
            out.field("Capacity", *capacity);
        }
        (8, [2, ready]) => out.field("Ready", *ready != 0),
        _ => return None,
    }
    out.bytes(body);
    Some(())
}

pub(super) fn describe(kind: Kind, body: &[u8], out: &mut Reply) {
    let before = out.raw.len();
    if public(kind, body, out).is_none() {
        out.raw.truncate(before);
        out.fields.clear();
        out.hide(body.len());
        if !body.is_empty() {
            out.field("Data bytes", body.len());
        }
    }
}
fn public(kind: Kind, body: &[u8], out: &mut Reply) -> Option<()> {
    use Kind::{Card, Hid};
    match (kind, body) {
        (Hid(CTAPHID_INIT), [_, _, _, _, _, _, _, _, a, b, c, d, protocol, x, y, z, caps]) => {
            out.field("Assigned channel", hex(&[*a, *b, *c, *d]));
            out.field("Protocol version", *protocol);
            version(out, *x, *y, *z);
            out.field("Capabilities", format!("0x{caps:02X}"));
        }
        (Hid(CTAPHID_VERSION), [x, y, z, 0])
        | (
            Card(Some(Piv), 0xfd, _, _)
            | Card(Some(OpenPgp), cfbk_openpgp::consts::INS_VERSION, _, _),
            [x, y, z],
        ) => version(out, *x, *y, *z),
        (Card(Some(Fido), 0x03 | 0xa4, _, _), b"U2F_V2") => out.field("Protocol", "U2F_V2"),
        (
            Card(Some(OpenPgp), 0xca, 0, 0x4f),
            [0xd2, 0x76, 0, 1, 0x24, 1, major, minor, rest @ ..],
        ) => {
            out.field("OpenPGP version", format!("{major:02X}.{minor:02X}"));
            out.bytes(body.get(..8)?);
            out.hide(rest.len());
            return Some(());
        }
        (Card(Some(Rescue), 0xa4, 4, _), [mcu, product, major, minor, serial @ ..]) => {
            out.field("MCU", *mcu);
            out.field("Product", *product);
            out.field("SDK version", format!("{major}.{minor}"));
            out.bytes(&[*mcu, *product, *major, *minor]);
            out.hide(serial.len());
            return Some(());
        }
        (Card(Some(Management), 0xa4, 4, _), _) => {
            let value = std::str::from_utf8(body)
                .ok()?
                .strip_prefix("Virtual mgr - FW version ")?;
            if value.len() > 11 || !value.bytes().all(|n| n.is_ascii_digit() || n == b'.') {
                return None;
            }
            out.field("Firmware version", value);
        }
        (
            Card(Some(Piv), 0xa4, 4, _),
            [
                0x61,
                0x11,
                0x4f,
                6,
                0,
                0,
                0x10,
                0,
                1,
                0,
                0x79,
                7,
                0x4f,
                5,
                0xa0,
                0,
                0,
                3,
                8,
            ],
        ) => {
            out.field("Application", "NIST PIV");
            out.field("PIX", "00 00 10 00 01 00");
        }
        (Card(Some(Piv), 0xf7, _, _), _) => {
            let mut rest = body;
            while !rest.is_empty() {
                let (tag, v) = tlv(&mut rest)?;
                match (tag, v) {
                    (1, [a]) => out.field("Algorithm", format!("0x{a:02X}")),
                    (2, [pin, touch]) => {
                        out.field("PIN policy", *pin);
                        out.field("Touch policy", *touch);
                    }
                    (3, [origin]) => out.field("Key origin", *origin),
                    (6, [total, left]) => {
                        out.field("Retry limit", *total);
                        out.field("Retries left", *left);
                    }
                    _ => (),
                }
                out.bytes(&[tag, u8::try_from(v.len()).ok()?]);
                if matches!(tag, 1..=3) && v.len() <= 2 {
                    out.bytes(v);
                } else {
                    out.hide(v.len());
                }
            }
            return Some(());
        }
        (
            Card(Some(Management), 0x1d, _, _)
            | Card(Some(Otp), 1, 0x13, _)
            | Kind::Otp(0x13)
            | Hid(0xc2),
            _,
        ) => return config(body, out),
        (Card(Some(Otp), 3 | 0xa4, _, _), _) => otp_status(body, out)?,
        (Card(Some(Oath), ins @ (0xa1 | 0xa2 | 0xa4 | 0xa5), p1, _), _) => {
            return oath(ins, p1, body, out);
        }
        (Card(Some(Vendor), 1 | 2, _, _), [a, b, c, d]) => {
            out.field("Counter", u32::from_be_bytes([*a, *b, *c, *d]))
        }
        (Card(Some(Vendor), 0x11, _, _), [steady, settings @ ..])
            if body.len() == cfbk_led::CONF_LEN =>
        {
            out.field("Steady", *steady != 0);
            for (label, v) in ["Idle", "Processing", "Touch", "Boot"]
                .into_iter()
                .zip(settings.as_chunks::<4>().0)
            {
                let [effect, color, brightness, speed] = v;
                out.field(
                    label,
                    format!(
                        "Effect {effect}, color {color}, brightness {brightness}, speed {speed}"
                    ),
                );
            }
        }
        (Card(Some(Rescue), 0x1e, selector, _), _) => return rescue(selector, body, out),
        _ => return None,
    }
    out.bytes(body);
    Some(())
}
