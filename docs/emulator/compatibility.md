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
| Windows 11 x64 | Native and Picoem, button | usbip-win2, PnP and WinSCard discovery | HID and reader present before and after reconnect. Both owners stopped |
| Linux x86-64, Intel macOS | Other combinations | Physical host | No fresh host acceptance in this pass |
| Windows ARM64 | Cross-build checks only | Signed driver and runtime | Unverified |
| Ubuntu 24.04.2 on WSL2 x86-64 | Both engines, button | Extracted x86-64 archive, export only | After providing `libpcsclite.so.1` both listeners accepted a step and stopped. No Linux USB import in this run |
| Linux ARM64 VM | Picoem, combined no-touch build | VHCI, picotool and virtual mass storage | [PICOBOOT and MSC](firmware-tests.md#verify-the-fixture-before-writing) passed after changing the test image. Both suites read back the retained OATH state |
| Linux ARM64 | No device attached | Chrome for Testing 161.0.8219.4, Xvfb | Captured the [external key prompt](first-key.md) before import |
| Linux ARM64 VM | Native, button | Same Chrome version, VHCI, local RP and Node SDK | Registration, verified login, explicit denial, signed-out check and verified retry passed |
| Linux ARM64 VM | Picoem, button | Same browser and kernel | The local archive completed registration without a gesture. A [separate button ELF](backends.md#check-a-button-build-before-testing-refusal) waited for input and completed verified login. A direct denial returned `unsupported`. Client cancellation cleared the request and a retry verified the signature |
| macOS ARM64 | Both engines, button | pytest with two xdist workers | [Setup, test and teardown](sdk/pytest.md#keep-one-trace-per-failed-attempt) each retained one trace per engine. Successful cases retained none under the failure-only policy |

The Windows check copied an x64 executable into a fresh folder over
SSH on Windows 11 build 26200. The signed driver was already installed. The check
covered neither the graphical driver installer nor Windows Hello. The Linux VM
has its own kernel. Its test environment supplies system libraries.
Neither row certifies a clean desktop install. Linux guests can also
consume [usbredir](external-usb.md). Windows host USB/IP, Linux VHCI
and MacUSBIP are separate paths.

For a new result record OS and architecture, executable version,
`status.build`, board, transport, selected interface and client version.
Record failures and retries separately. Read [limitations](limits.md)
before generalizing a passing test.
