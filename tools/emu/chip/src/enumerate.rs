// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! A host configuring the device over EP0, one request at a time: descriptors,
//! each HID interface's report descriptor, then SET_CONFIGURATION.

#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

use super::desc::{self, Device};
use super::hc::{Hc, Transfer};

const GET_DESCRIPTOR: u8 = 0x06;
const SET_CONFIGURATION: u8 = 0x09;
const DESC_DEVICE: u8 = 0x01;
const DESC_CONFIG: u8 = 0x02;
const DESC_REPORT: u8 = 0x22;
const CONFIG_HEADER_LEN: u16 = 9;
const DEVICE_DESC_LEN: u16 = 18;
/// bmRequestType for a standard IN request to an interface.
const TO_INTERFACE_IN: u8 = 0x81;

pub enum Configure {
    Idle,
    Device(u64),
    Config9 {
        id: u64,
        device: Vec<u8>,
    },
    Config {
        id: u64,
        device: Vec<u8>,
    },
    Report {
        id: u64,
        dev: Device,
        /// The HID interface being read, then the ones after it.
        iface: u8,
        rest: Vec<u8>,
    },
    SetConfig {
        id: u64,
        dev: Device,
    },
    AwaitingHost,
    Done,
    Failed,
}

/// What a completed request leads to.
pub enum Next {
    Waiting(Configure),
    /// Every descriptor is read; [`Configure::set`] is what remains.
    Described(Device),
    Configured(Device),
}

impl Configure {
    pub fn start(hc: &mut Hc) -> Self {
        Self::Device(hc.submit(get_descriptor(DESC_DEVICE, 0, DEVICE_DESC_LEN)))
    }

    pub fn waits_on(&self, done: u64) -> bool {
        match self {
            Self::Device(id)
            | Self::Config9 { id, .. }
            | Self::Config { id, .. }
            | Self::Report { id, .. }
            | Self::SetConfig { id, .. } => *id == done,
            Self::Idle | Self::AwaitingHost | Self::Done | Self::Failed => false,
        }
    }

    /// Take the answer to the request this state waits on.
    pub fn advance(self, data: Vec<u8>, hc: &mut Hc) -> Result<Next, String> {
        match self {
            Self::Device(_) => {
                let id = hc.submit(get_descriptor(DESC_CONFIG, 0, CONFIG_HEADER_LEN));
                Ok(Next::Waiting(Self::Config9 { id, device: data }))
            }
            Self::Config9 { device, .. } => {
                let &[_, _, low, high, ..] = data.as_slice() else {
                    return Err("short configuration descriptor".into());
                };
                let total = u16::from_le_bytes([low, high]);
                let id = hc.submit(get_descriptor(DESC_CONFIG, 0, total));
                Ok(Next::Waiting(Self::Config { id, device }))
            }
            Self::Config { device, .. } => {
                let dev = Device::new(device, data)?;
                hc.set_endpoints(dev.endpoints());
                let hid = dev
                    .interfaces
                    .iter()
                    .filter(|i| i.report_len.is_some())
                    .map(|i| i.number)
                    .collect();
                Ok(next_report(dev, hid, hc))
            }
            Self::Report {
                mut dev,
                iface,
                rest,
                ..
            } => {
                if desc::is_fido_report(&data)
                    && let Some(found) = dev.interfaces.iter().find(|x| x.number == iface)
                {
                    dev.fido = found.interrupt_pair();
                }
                Ok(next_report(dev, rest, hc))
            }
            Self::SetConfig { dev, .. } => Ok(Next::Configured(dev)),
            Self::Idle | Self::AwaitingHost | Self::Done | Self::Failed => {
                Err("no configuration request was in flight".into())
            }
        }
    }

    pub fn set(dev: Device, hc: &mut Hc) -> Self {
        let value = u16::from(dev.configuration_value());
        let id = hc.submit(Transfer {
            ep: 0,
            dir_in: false,
            setup: setup(0x00, SET_CONFIGURATION, value, 0, 0),
            out: Vec::new(),
            want: 0,
        });
        Self::SetConfig { id, dev }
    }
}

fn next_report(dev: Device, mut hid: Vec<u8>, hc: &mut Hc) -> Next {
    if hid.is_empty() {
        return Next::Described(dev);
    }
    let iface = hid.remove(0);
    let len = dev
        .interfaces
        .iter()
        .find(|x| x.number == iface)
        .and_then(|x| x.report_len)
        .unwrap_or(0);
    let mut t = get_descriptor(DESC_REPORT, 0, len);
    t.setup = setup(
        TO_INTERFACE_IN,
        GET_DESCRIPTOR,
        u16::from(DESC_REPORT) << 8,
        u16::from(iface),
        len,
    );
    let id = hc.submit(t);
    Next::Waiting(Configure::Report {
        id,
        dev,
        iface,
        rest: hid,
    })
}

fn setup(bm: u8, request: u8, value: u16, index: u16, len: u16) -> [u8; 8] {
    let (v, i, l) = (value.to_le_bytes(), index.to_le_bytes(), len.to_le_bytes());
    [bm, request, v[0], v[1], i[0], i[1], l[0], l[1]]
}

fn get_descriptor(kind: u8, index: u8, len: u16) -> Transfer {
    let value = u16::from(kind) << 8 | u16::from(index);
    Transfer {
        ep: 0,
        dir_in: true,
        setup: setup(0x80, GET_DESCRIPTOR, value, 0, len),
        out: Vec::new(),
        want: usize::from(len),
    }
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation,
    reason = "a test's fixture is its own bound, and a panic is its failure report"
)]
#[path = "enumerate_tests.rs"]
mod tests;
