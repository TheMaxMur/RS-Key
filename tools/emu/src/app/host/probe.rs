// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

//! An explicit connection check uses a disposable worker without publishing
//! a control endpoint or discovering any of the user's saved keys.
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Copy, Debug)]
pub(super) enum Issue {
    Card,
    #[cfg(target_os = "linux")]
    Fido,
    #[cfg(target_os = "linux")]
    Otp,
}

impl std::fmt::Display for Issue {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::Card => {
                "No ready PC/SC reader. Check the service and CCID support for this VID/PID"
            }
            #[cfg(target_os = "linux")]
            Self::Fido => "FIDO hidraw access denied. Check the virtual device ACL",
            #[cfg(target_os = "linux")]
            Self::Otp => "OTP hidraw access denied. Check the virtual device ACL",
        })
    }
}
impl std::error::Error for Issue {}

pub(in crate::app) fn check(key: &NewKey, cancel: &AtomicBool) -> Value {
    let mut row = doctor();
    // An exported diagnostic must not identify an account or another device.
    if let Some(fields) = row.as_object_mut() {
        fields.remove("client_path");
        fields.remove("diagnosis");
    }
    let started = Instant::now();
    let mut phase = "client";
    let mut data =
        json!({"backend":key.backend.name(),"imported":false,"fido":false,"otp":false,"pcsc":null});
    let until = started + Duration::from_secs(key.timeout_seconds());
    let mut run = || -> Result<()> {
        os::available()?;
        ensure!(!cancel.load(Ordering::Acquire), "cancelled");
        phase = "export";
        let dir = store::temporary().tempdir()?;
        let build = profile::resolve(key)?;
        let mut engine = engine::Engine::spawn(key, &build, dir.path())?;
        engine.ready(until, &build.usb)?;
        phase = "import";
        let mut host = Host::connect_cancellable(key, &build.usb, engine.port, until, cancel)?;
        data["imported"] = json!(true);
        data["fido"] = json!(host.ports.hid.is_some());
        data["otp"] = json!(host.ports.otp.is_some());
        if key.wait_pcsc {
            data["pcsc"] = json!(host.ports.reader.is_some());
        }
        phase = "detach";
        host.close()?;
        phase = "complete";
        Ok(())
    };
    let result = run();
    let phase = if phase != "detach" && cancel.load(Ordering::Acquire) {
        "cancelled"
    } else if phase != "detach" && Instant::now() >= until {
        "timeout"
    } else {
        phase
    };
    let ok = result.is_ok() && phase == "complete";
    let reason = match phase {
        "client" => "Check the USB/IP client and driver",
        "export" => "Check the bundled device image and local USB/IP exporter",
        "import" if key.wait_pcsc => "Check USB import, HID access and PC/SC reader support",
        "import" => "Check USB import and write access to FIDO and OTP HID",
        "detach" => "Could not confirm removal of the temporary USB device",
        "timeout" => "USB check timed out",
        "cancelled" => "USB check cancelled",
        _ => "Temporary key connected and removed",
    };
    data["phase"] = json!(phase);
    data["ok"] = json!(ok);
    let detail = result
        .as_ref()
        .err()
        .and_then(|e| e.downcast_ref::<Issue>())
        .map(ToString::to_string);
    data["detail"] = json!(detail.as_deref().unwrap_or(reason));
    data["elapsed_ms"] = json!(started.elapsed().as_millis());
    row["connection"] = data;
    row["ok"] = json!(ok);
    row
}
