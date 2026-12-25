// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

#![cfg_attr(not(test), no_std)]

//! USB transport layer: CTAPHID (FIDO HID) and the CCID smart-card class.

pub mod bulk_retry;
pub mod ccid;
pub mod ctaphid;
pub mod identity;
pub mod kbd;
pub mod secure_pin;
pub mod usb_abi;
pub mod worker_abi;

/// IN backpressure interval: CCID and keepalives expire; a terminal FIDO
/// response instead starts listening for cancellation or a replacement request.
pub(crate) const TX_TIMEOUT_MS: u64 = 500;

#[cfg(test)]
#[path = "driver_tests.rs"]
mod test_driver;
