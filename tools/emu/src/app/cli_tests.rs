// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

use super::*;

#[test]
fn public_workflows_parse_without_starting_a_device() {
    for command in [
        "doctor --json",
        "doctor --build --source . --backend picoem",
        "build --backend both --features strong-pin --offline",
        "prepare ready --profile key.toml --secrets values.toml",
        "profile validate key.toml",
        "profile import key.toml test",
        "create one --profile @test",
        "start --device one",
        "start --name temp --restore ready",
        "serve --name guest --usbredir key.sock",
        "serve --backend picoem --image firmware.elf --export-only",
        "start --backend native --wait-pcsc",
        "start --name capture --record reports",
        "start --name trial --snapshot login",
        "status one",
        "capabilities --control key.sock",
        "prompt --control key.sock",
        "select skip --request id --control key.sock",
        "approve --request id --control key.sock",
        "enter-pin --pin-file input --request id --control key.sock",
        "touch --request id --control key.sock",
        "connect one",
        "disconnect one",
        "stop one",
        "snapshot create one login",
        "export login --snapshot --output login.cfbk",
        "import login.cfbk restored",
        "restore one --snapshot login --yes",
        "show-trace reports",
    ] {
        Cli::try_parse_from(std::iter::once("cfbk-emu").chain(command.split_whitespace()))
            .unwrap_or_else(|e| panic!("{command}: {e}"));
    }
}

#[test]
fn conflicting_host_or_storage_settings_are_rejected() {
    for options in [
        "--sudo-usbip --export-only",
        "--wait-pcsc --usbredir usb.sock",
        "--control key.sock --name one",
        "--device one --snapshot login",
        "--auto --free-button",
        "--auto-touch-ms 20",
        "--profile key.toml --restore ready",
        "--image key.elf --revision develop",
        "--timeout 0",
        "--secrets values.toml",
    ] {
        let args = ["cfbk-emu", "start"]
            .into_iter()
            .chain(options.split_whitespace());
        assert!(Cli::try_parse_from(args).is_err(), "{options}");
    }
}
