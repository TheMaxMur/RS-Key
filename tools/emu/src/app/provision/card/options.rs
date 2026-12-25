// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

const TAG_USB_ENABLED: u8 = 3;
const READ_CONFIG: u8 = 0x1d;
const WRITE_CONFIG: u8 = 0x1c;
const LED_GET: u8 = 0x11;
const LED_SET: u8 = 0x10;
const OTP_CONFIG: u8 = 1;
const OTP_STATUS: u8 = 3;

// Yubico slot record, followed by six blank access-code bytes. HOTP splits
// its key across the AES and UID fields. The counter starts at zero.
fn hotp(seed: &str) -> Result<Secret<[u8; 58]>> {
    let mut slot = Secret::<[u8; 58]>::zeroed();
    let data = slot.expose_mut();
    ensure!(seed.len() == 40 && seed.is_ascii(), "invalid HOTP seed");
    for (offset, pair) in (22..38)
        .chain(16..20)
        .zip(seed.as_bytes().as_chunks::<2>().0)
    {
        data[offset] = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
    }
    const TKT_OATH_HOTP: u8 = 0x40;
    data[46] = TKT_OATH_HOTP;
    let mut crc = 0xffffu16;
    for byte in &data[..50] {
        crc ^= u16::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 == 1 { 0x8408 } else { 0 };
        }
    }
    data[50..52].copy_from_slice(&(!crc).to_le_bytes());
    Ok(slot)
}

pub(super) fn configure(card: &mut Card, settings: &Value, verify: bool) -> Result<()> {
    if let Some(level) = settings["led"]["brightness"].as_u64() {
        let level = u8::try_from(level)?;
        card.send(0xa4, 4, 0, cfbk_vendor::VENDOR_AID)?;
        let current = card.send(LED_GET, 0, 0, &[])?;
        let [steady, _, color, brightness, ..] = current.as_slice() else {
            bail!("invalid LED settings")
        };
        if !verify {
            let mode = (color & 7) | (u8::from(*steady != 0) << 3);
            card.send(LED_SET, level, mode, &[])?;
        } else {
            ensure!(*brightness == level, "idle LED brightness did not persist");
        }
    }
    if let Some(otp) = settings.get("otp") {
        card.send(0xa4, 4, 0, cfbk_otp::OTP_AID)?;
        for (field, slot) in [("slot1", 0), ("slot2", 1)] {
            if let Some(seed) = otp[field].as_str() {
                if verify {
                    let status = card.send(OTP_STATUS, 0, 0, &[])?;
                    ensure!(
                        status.get(4).is_some_and(|s| s & (1 << slot) != 0),
                        "missing HOTP {field}"
                    );
                } else {
                    card.send(OTP_CONFIG, 1, slot, hotp(seed)?.expose())?;
                }
            }
        }
    }
    if let Some(apps) = settings["management"]["enabled"].as_array() {
        let mask = profile::APPLICATIONS
            .into_iter()
            .filter(|(app, _)| apps.iter().any(|a| a == app))
            .fold(0, |mask, (_, cap)| mask | cap);
        card.send(0xa4, 4, 0, cfbk_mgmt::MANAGEMENT_AID)?;
        if verify {
            let info = card.send(READ_CONFIG, 0, 0, &[])?;
            let enabled = field(
                info.get(1..).context("invalid DeviceInfo")?,
                TAG_USB_ENABLED,
            )?;
            ensure!(
                enabled == mask.to_be_bytes(),
                "enabled applications did not persist"
            );
        } else {
            let [hi, lo] = mask.to_be_bytes();
            card.send(WRITE_CONFIG, 0, 0, &[4, TAG_USB_ENABLED, 2, hi, lo])?;
        }
    }
    Ok(())
}
