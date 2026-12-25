// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! Only the owner writes these lines. Button and display replies share the
//! inherited pipes. Each attach has its own generation for late completions.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]
use crate::usbip::{Ret, Urb, UsbDeviceInfo};
use crate::usbip_server::Backend;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, Read};
use std::sync::{Mutex, OnceLock, mpsc};

pub const LIMIT: u64 = 1 << 20;
#[derive(Serialize, Deserialize)]
pub enum Request {
    Attach(u64),
    Submit(Urb),
    Unlink(u32),
    Reset,
    Detach,
}
#[derive(Serialize, Deserialize)]
pub enum Reply {
    Ready(Description),
    Complete(u64, Ret),
    Unlinked(u32, bool),
}

#[derive(Serialize, Deserialize)]
pub struct Description {
    pub device: UsbDeviceInfo,
    pub interfaces: Vec<[u8; 3]>,
}
static DEVICE: OnceLock<Mutex<Box<dyn Backend + Send>>> = OnceLock::new();
fn send(reply: Reply) {
    match serde_json::to_string(&reply) {
        Ok(line) if line.len() as u64 + 2 <= LIMIT => println!("@{line}"),
        _ => crate::die("invalid device reply"),
    }
}

pub fn install(port: impl Backend + Send + 'static) {
    let (device, interfaces) = port.description();
    if DEVICE.set(Mutex::new(Box::new(port))).is_err() {
        crate::die("duplicate USB device")
    }
    send(Reply::Ready(Description { device, interfaces }));
}
fn dispatch(body: &str) -> Option<()> {
    let mut port = DEVICE.get()?.lock().ok()?;
    match serde_json::from_str(body).ok()? {
        Request::Attach(id) => {
            let (tx, rx) = mpsc::channel();
            port.attach(tx);
            std::thread::spawn(move || {
                for ret in rx {
                    send(Reply::Complete(id, ret))
                }
            });
        }
        Request::Submit(urb) => port.submit(urb),
        Request::Unlink(id) => send(Reply::Unlinked(id, port.unlink(id))),
        Request::Reset => port.reset(),
        Request::Detach => port.detach(),
    }
    Some(())
}

pub fn read(input: &mut impl BufRead) -> Option<String> {
    loop {
        let mut line = String::new();
        input.take(LIMIT).read_line(&mut line).ok()?;
        if !line.ends_with('\n') {
            return None;
        }
        if let Some(body) = line.strip_prefix('@')
            && DEVICE.get().is_some()
        {
            dispatch(body)?;
        } else {
            return Some(line);
        }
    }
}
