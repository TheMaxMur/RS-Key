// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use anyhow::{Result, ensure};
use serde::Deserialize;
#[derive(Default, Deserialize, serde::Serialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Usb {
    pub vidpid: Option<String>,
    pub vid: Option<u16>,
    pub pid: Option<u16>,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub serial: Option<String>,
    pub interfaces: Option<Vec<String>>,
}
impl Usb {
    pub fn ids(&self) -> (u16, u16) {
        if self.vidpid.as_deref() == Some("Yubikey5") {
            (0x1050, 0x0407)
        } else {
            (self.vid.unwrap_or(0x1209), self.pid.unwrap_or(0xf1d2))
        }
    }
    pub fn has(&self, s: &str) -> bool {
        self.interfaces
            .as_ref()
            .is_none_or(|v| v.iter().any(|a| a == s))
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            matches!(self.vidpid.as_deref(), None | Some("CfbKey" | "Yubikey5")),
            "unknown usb.vidpid"
        );
        ensure!(
            self.vid.is_some() == self.pid.is_some()
                && !(self.vid.is_some() && self.vidpid.is_some()),
            "use usb.vidpid or both usb.vid and usb.pid"
        );
        ensure!(
            self.ids().0 != 0 && self.ids().1 != 0,
            "invalid USB identity"
        );
        for text in [&self.serial, &self.product, &self.manufacturer]
            .into_iter()
            .flatten()
        {
            ensure!(
                !text.is_empty()
                    && text.len() <= 31
                    && text.encode_utf16().count() <= cfbk_phy::USB_STR_MAX
                    && !text.chars().any(char::is_control),
                "invalid USB string"
            );
        }
        if let Some(list) = &self.interfaces {
            ensure!(
                (self.has("fido") || self.has("ccid"))
                    && list
                        .iter()
                        .enumerate()
                        .all(|(i, k)| matches!(k.as_str(), "fido" | "ccid" | "otp")
                            && !list[..i].contains(k)),
                "invalid USB interfaces"
            );
        }
        Ok(())
    }
}
