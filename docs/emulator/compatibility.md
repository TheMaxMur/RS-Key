<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Tested combinations

Local documentation checks on 23 December 2026 used the interfaces at
`bdbe2e06`, emulator `0.1.0` and Control API v1. The checks include
previously built platform executables. The version string alone cannot
identify a particular device build. Results below apply to the stated
clients and boards. The Mac used MacUSBIP 0.1.58 and Chrome
159.0.8154.113. SDK checks used the installed Python 3.0.0rc2 wheel
and Node 3.0.0-rc.2 tarball. The examples on [saved state](sdk/operations.md)
and [launch options](sdk/fields.md) ran with those packages installed in
a separate consumer project.

| OS and architecture | Engine and board | Transport and client | Observed result |
| --- | --- | --- | --- |
| macOS 27.3 ARM64 | Native and Picoem, button | MacUSBIP, python-fido2, local RP | Registered and signed in. Explicit denial and retry on Native |
| macOS 27.3 ARM64 | Native, button | MacUSBIP, pyscard | PIV SELECT returned `9000` |
| macOS 27.3 ARM64 | Native, button and touchscreen | MacUSBIP, Chrome headless and Playwright | Local registration, refusal, cancellation and verified retry. Required UV on touchscreen |
| macOS 27.3 ARM64 | Both engines, both boards | Export-only SDK checks | Python sync, asyncio and Node library, control and snapshot scenarios passed. No host browser in this row |
| Linux ARM64 VM | Native and Picoem, button | Extracted ARM64 archive, guest VHCI, python-fido2, pyscard and hidraw | Export, GetInfo, PIV SELECT and OTP firmware report passed. Reconnect advanced attachment to 2. HID and VHCI attachment disappeared after stop |
| Linux ARM64 guest | Both engines, button | Linux QEMU with usbredir, virtual xHCI | HID and PC/SC smoke tests passed. The local macOS QEMU lacked the usb-redir model |
| macOS 27.3 ARM64 | Both engines, button | Isolated USB/IP client, custom attestation profile | 11 registrations and verified assertions per engine |
| Windows 11 x64 | Native and Picoem, button | usbip-win2, python-fido2, WinSCard | [GetInfo and PIV SELECT](#windows-11-x64) before and after reconnect. Both keys stopped |
| Linux x86-64, Intel macOS | Other combinations | Physical host | No fresh host acceptance in this pass |
| Windows ARM64 | Cross-build checks only | Signed driver and runtime | Unverified |
| Ubuntu 24.04.2 on WSL2 x86-64 | Both engines, button | Extracted x86-64 archive, export only | After providing `libpcsclite.so.1` both listeners accepted a step and stopped. No Linux USB import in this run |
| Linux ARM64 VM | Picoem, combined no-touch build | VHCI, picotool and virtual mass storage | [PICOBOOT and MSC](firmware-tests.md#verify-the-fixture-before-writing) passed after changing the test image. Both suites read back the retained OATH state |
| Linux ARM64 | No device attached | Chrome for Testing 161.0.8219.4, Xvfb | Captured the [external key prompt](first-key.md) before import |
| Linux ARM64 VM | Native, button | Same Chrome version, VHCI, local RP and Node SDK | Registration, verified login, explicit denial, signed-out check and verified retry passed |
| Linux ARM64 VM | Picoem, button | Same browser and kernel | The local archive completed registration without a gesture. A [separate button ELF](backends.md#check-a-button-build-before-testing-refusal) waited for input and completed verified login. A direct denial returned `unsupported`. Client cancellation cleared the request and a retry verified the signature |
| macOS ARM64 | Both engines, button | pytest with two xdist workers | [Setup, test and teardown](sdk/pytest.md#keep-one-trace-per-failed-attempt) each retained one trace per engine. Successful cases retained none under the failure-only policy |

The first Windows check copied an x64 executable to a fresh folder
on a host with a signed driver. The Linux VM has its own kernel and
its test environment supplies system libraries. Neither check covers a
clean desktop install. Linux guests can also consume
[usbredir](external-usb.md). Windows host USB/IP, Linux VHCI and
MacUSBIP are separate paths.

For a new result record OS and architecture, executable version,
`status.build`, board, transport, selected interface and client version.
Record failures and retries separately. Read [limitations](limits.md)
before generalizing a passing test.

## Windows 11 x64

We built the emulator from `57f7b007` with the x64 MSVC target and a
local Cargo dependency cache. A plain release build ran Native. A second
build included previously prepared firmware images and a boot ROM.
With usbip-win2 0.9.8.1 already installed, an administrator session over
SSH on build 26200 saw FIDO and OTP HID on both backends. GetInfo worked
before and after reconnect. With `--wait-pcsc`, both backends also
returned `9000` for PIV SELECT on both attachments. The matching
Plug and Play entries disappeared after each stop.

In a separate desktop session without administrator rights we used a
fresh temporary directory after an access error with the existing one.
Native timed out at the default 90 seconds and again with 165 seconds.
With [a 360-second limit](install/windows.md#slow-usb-discovery) the
CLI started a key in about 189 seconds. We opened it with `rsk-emu attach`
and saw the connected workspace. The stop command reported `key did not
stop` after 30 seconds. A later check found no running key, no imported
port and no matching Plug and Play entries.

A separate GUI build saved the egui framebuffer for the screenshots.
We did not verify a mouse-only launch from start to finish. Edge loaded
the local site in a temporary profile. The driver installer and a browser
sign-in through Windows Security remain untested in this pass.

## WSL2 export

Ubuntu 24.04.2 on WSL2 used kernel `6.6.87.2-microsoft-standard-WSL2`.
On that installation, `usbip` was missing from PATH and no VHCI
controller was active. The Linux x86-64 archive first failed to load
`libpcsclite.so.1`. After supplying the library we ran the following
in the distribution, then repeated it with `--backend picoem`.

```sh
./rsk-emu start --backend native --name trial --export-only
./rsk-emu status trial
./rsk-emu step trial
./rsk-emu stop trial
```

Both backends reported `listening=true`, `host=false`, `usb=false` and
`ready=false`. A successful step confirmed the control connection.
Neither OS imported these exports. For a Windows application, follow
[Install on Windows](install/windows.md).
