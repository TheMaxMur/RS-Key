// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

#[test]
fn factory_and_runtime_use_the_image_identity_instead_of_native_flags() {
    let cli = Cli::try_parse_from(["rsk-emu", "start", "--export-only"]).unwrap();
    let Some(Cmd::Start(key)) = cli.cmd else {
        unreachable!()
    };
    let mut device = profile::resolve(&key).unwrap();
    device.usb.vidpid = Some("Yubikey5".into());
    device.identity = Some("0123456789abcdef".into());
    let args = |device: &profile::Build| {
        device
            .command()
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        args(&device),
        ["raw", "--serial", "0123456789abcdef", "--yubico"]
    );
    device.image = Some("test image.elf".into());
    assert_eq!(
        args(&device),
        [
            "raw",
            "--serial",
            "0123456789abcdef",
            "--image",
            "test image.elf"
        ]
    );
}

#[test]
fn firmware_provisioning_allows_a_cold_boot_but_obeys_an_explicit_deadline() {
    let parse = |args: &[&str]| {
        let Some(Cmd::Start(key)) = Cli::try_parse_from(args).unwrap().cmd else {
            panic!("start")
        };
        key.timeout_seconds()
    };
    assert_eq!(parse(&["rsk-emu", "start"]), 90);
    assert_eq!(parse(&["rsk-emu", "start", "--backend", "picoem"]), 420);
    assert_eq!(
        parse(&["rsk-emu", "start", "--backend", "picoem", "--timeout", "3"]),
        3
    );
}
