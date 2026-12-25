// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

#[test]
fn factory_and_runtime_use_the_image_identity_instead_of_native_flags() {
    let cli = Cli::try_parse_from(["cfbk-emu", "start", "--export-only"]).unwrap();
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
    assert_eq!(parse(&["cfbk-emu", "start"]), 90);
    assert_eq!(parse(&["cfbk-emu", "start", "--backend", "picoem"]), 420);
    assert_eq!(
        parse(&["cfbk-emu", "start", "--backend", "picoem", "--timeout", "3"]),
        3
    );
}

#[test]
fn keyboard_opt_in_only_reaches_a_free_button_on_an_exported_otp_interface() {
    let Some(Cmd::Start(mut key)) = Cli::try_parse_from(["cfbk-emu", "start", "--free-button"])
        .unwrap()
        .cmd
    else {
        panic!("start")
    };
    let check = |key: &NewKey, usb: &profile::Usb, requested, expected| {
        let mut cmd = Command::new("worker");
        cmd.env(crate::otp_kbd::KEYBOARD_ENV, "isolated");
        assert_eq!(configure_keyboard(&mut cmd, key, usb, requested), expected);
        assert_eq!(
            cmd.get_envs()
                .any(|(name, val)| name == crate::otp_kbd::KEYBOARD_ENV && val.is_some()),
            expected
        );
    };
    let mut usb = profile::Usb::default();
    check(&key, &usb, true, false);
    key.export_only = true;
    check(&key, &usb, false, false);
    check(&key, &usb, true, true);
    key.export_only = false;
    key.usbredir = Some("test.sock".into());
    check(&key, &usb, true, true);
    usb.interfaces = Some(vec!["ccid".into()]);
    check(&key, &usb, true, false);
    key.free_button = false;
    check(&key, &profile::Usb::default(), true, false);
}
