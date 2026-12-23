<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Tested combinations

For a local USB application, start with the row for the OS that runs
the application. If a VM imports the key, check the guest's interfaces.
A working [control connection](control.md) alone tells you nothing about
the browser or smart card service.

## Local USB on three systems

On 23 December 2026 we ran the same disconnect and recovery test on
**Native and Picoem** with a button board. Each row covers a separate
temporary key launched with `--wait-pcsc`. The probes opened the FIDO HID
path and PC/SC reader reported by that owner. They sent `GetInfo` and
selected PIV before and after the disconnect.

| OS and importer | Backend | First attachment | After reconnect | OTP HID |
| --- | --- | --- | --- | --- |
| [Linux ARM64 VM](#linux-arm64-vm) · VHCI | Native | FIDO 2.1, `9000` | FIDO 2.1, `9000` | Firmware `5.8.0` |
| Linux ARM64 VM · VHCI | Picoem | FIDO 2.1, `9000` | FIDO 2.1, `9000` | Firmware `5.8.0` |
| [macOS 27.3 ARM64](#macos-273-arm64) · MacUSBIP | Native | FIDO 2.1, `9000` | FIDO 2.1, `9000` | Path found |
| macOS 27.3 ARM64 · MacUSBIP | Picoem | FIDO 2.1, `9000` | FIDO 2.1, `9000` | Path found |
| [Windows 11 x64](#windows-11-x64) · usbip-win2 | Native | FIDO 2.1, `9000` | FIDO 2.1, `9000` | Path found |
| Windows 11 x64 · usbip-win2 | Picoem | FIDO 2.1, `9000` | FIDO 2.1, `9000` | Path found |

**FIDO 2.1** means the version list included `FIDO_2_1`. **`9000`** is
the PIV SELECT status word. The Linux test also read an OTP feature
report after reconnect. No row tested typing into another application.

All six sessions kept the same owner. During the disconnect the control
connection answered, and the two probes refused to open a missing
interface. On reconnect `attachment` advanced from 1 to 2. Both probes
succeeded on the new handles. Each owner stopped and disappeared from
its test library. The Linux and Windows port lists returned to their
initial state.

### Repeat the check

Save [key_status.py](troubleshooting.md#key-status-py), [get_info.py](integrations.md#get-info-py)
and [select_piv.py](integrations.md#select-piv-py). Use a [Python environment](integrations.md#prepare-python)
with `fido2` and `pyscard`. On Windows see [direct HID permissions](install/windows.md#use-the-key-with-windows-applications).
Choose a free name on an isolated USB host. Run the blocks one at a time.

```sh
rsk-emu start --name alice --backend native --wait-pcsc
python key_status.py alice
python get_info.py alice
python select_piv.py alice
```

Keep the session ID from `rsk-emu status alice` locally. Now unplug the
virtual key. The last two commands below **should fail**.

```sh
rsk-emu disconnect alice
python key_status.py alice
python get_info.py alice
python select_piv.py alice
```

Expect `usb=no ready=no`. If a client succeeds, check which device it
opened. Reconnect and verify that both commands work again.

```sh
rsk-emu connect alice
rsk-emu status alice
python key_status.py alice
python get_info.py alice
python select_piv.py alice
rsk-emu stop alice
```

Repeat with `--backend picoem`. On Linux include
[`--sudo-usbip`](install/linux.md#start-a-key-in-a-terminal) on the launch
if required. On Windows we allowed `--timeout 360` at startup.
[Compare the observed output](troubleshooting.md#the-same-key-worked-a-minute-ago)
if you get stuck.

## Test environments

These checks used emulator `0.1.0` and Control API v1. The documentation
checkout was `2dbe54b6`. The emulator sources match `bdbe2e06`.
We reused local binaries, including earlier builds. The SHA-256 prefixes
below identify those test files. For your own comparison keep the full
hash of the file you ran, `status.build` and the [device code identity](backends.md#identify-the-code-you-tested).
Two launchers can report the same version and contain different images.

### Linux ARM64 VM

The guest ran its own Linux 6.18.59 kernel, `vhci_hcd`, usbip-utils 2.0,
python-fido2 2.2.1 and pyscard 2.3.1. We extracted the ARM64 archive
(`485e75ca938b`) and supplied system libraries in the guest. The
test ran as root. A desktop account still needs
[permission to open hidraw](install/linux.md#fix-hid-access).

In separate tests the archive failed to load without `libpcsclite.so.1`,
and `doctor` failed to find `usbip` with a restricted PATH. Both recovered
after we restored the missing input. The [FIDO-only profile](troubleshooting.md#linux)
kept GetInfo working while the OTP check failed.

### macOS 27.3 ARM64

The Mac used an executable with both backends (`cda2f7f367ac`),
MacUSBIP 0.1.58, python-fido2 2.2.1 and pyscard 2.3.1. We supplied the
[MacUSBIP executable path](troubleshooting.md#macos) in the launch
environment. The PC/SC check used one virtual reader at a time.

## Windows 11 x64

The reconnect test used build 26200, an administrator session over
SSH, usbip-win2 0.9.8.1 and an x64 executable (`886a6e9f28d0`) whose
`bundled_revision` read `unknown`. The first Python interpreter lacked
`fido2`. The other lacked `smartcard`. We ran GetInfo with python-fido2
2.3.0 and PIV SELECT with pyscard 2.3.1 in their [respective environments](troubleshooting.md#windows).
After cleanup the USB/IP port list was empty and Plug and Play had no
matching device.

### Earlier Windows checks

We also built the emulator from `57f7b007` with the x64 MSVC target and a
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

## Application and SDK coverage

These are separate exercises from the six reconnect tests. Each result
applies to the client, transport and board shown.

| Host and device | Client and connection | What happened |
| --- | --- | --- |
| macOS ARM64 · both button backends | python-fido2 via MacUSBIP | The local RP registered a credential and verified login. A [repeated denial](reproduction.md) matched on Native. A pair of approvals matched on Picoem. |
| macOS ARM64 · Native button and touchscreen | Headless Chrome 159.0.8154.113 and Playwright via MacUSBIP | Registration, refusal, cancellation and verified retry. The touchscreen exercise required UV. |
| macOS ARM64 · both button backends | Isolated USB/IP client, [attestation profile](firmware-tests.md#attestation-profiles) | 11 registrations and verified assertions per build. No host browser. |
| Linux ARM64 VM · Native button | Chrome for Testing 161.0.8219.4 under Xvfb, VHCI and Node SDK | Captured the [chooser](first-key.md#recognize-the-browser-prompt) before import. With the key attached, registration, login, signed-out check after denial and verified retry passed. |
| Linux ARM64 VM · Picoem button | Same Chrome and VHCI | The bundled image completed registration without a gesture. A [separate ELF](backends.md#check-a-button-build-before-testing-refusal) waited for input. Cancelling in the client cleared the prompt. Login succeeded on retry. |
| Linux ARM64 guest · both button backends | Linux QEMU, [usbredir](external-usb.md#qemu-and-usbredir) and xHCI | HID and PC/SC probes passed. The QEMU build on the Mac lacked the USB redirection device model. |
| Linux ARM64 VM · Picoem | VHCI, picotool and virtual mass storage | [PICOBOOT and MSC](firmware-tests.md#verify-the-fixture-before-writing) passed after switching to a partitioned no-touch ELF. OATH state survived the reload. |
| macOS ARM64 · both engines and boards | Export-only Python sync, asyncio and Node SDK | Library, control and snapshot checks passed in a separate consumer project. |
| macOS ARM64 · both button backends | pytest with two xdist workers | [Setup, test and teardown](sdk/pytest.md#keep-one-trace-per-failed-attempt) each retained a trace per engine. Successful cases kept none under the failure-only policy. |
| macOS ARM64 and Windows x64 · both button backends | CLI, no USB importer | The [one-marker replay](reproduction.md#repeat-the-marker-without-usb) matched. Each attempt kept its own report. |

The SDK consumer used the installed Python `3.0.0rc2` wheel and Node
`3.0.0-rc.2` tarball for [saved state](sdk/operations.md) and
[launch options](sdk/fields.md).

## Where coverage stops

| Status | Scope |
| --- | --- |
| Limited | WSL2 x86-64 ran the export exercise. The Windows desktop trial needed a longer timeout. The Linux guest used prearranged system libraries. |
| Compile checks only | Windows ARM64. The signed USB driver and the executable still need a runtime test together. |
| Untested here | Native Linux x86-64 host, Intel Mac, clean OS installs, Windows browser sign-in, simultaneous virtual Mac readers and actual OTP keyboard output. |
| Unsupported operation | A manual Picoem button cannot issue a direct `deny`. Use client cancellation or a Native prompt that offers denial. An export-only owner cannot attach locally with `connect`. |

When reporting another combination, include the OS and architecture,
backend, board, importer and client versions, the first failure and the
result after each change. [Check what the evidence establishes](limits.md)
before extending a result to another environment.
