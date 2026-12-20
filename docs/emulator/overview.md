<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# RS-Key Emulator

Plug a virtual security key into your workstation. Open the same application
or run the same tests you use with a physical key. The application talks to
the operating system over USB. Your project stays in its own directory.

| What do you want to do? | What to install |
|---|---|
| Approve requests yourself, test a desktop app or debug the firmware | Emulator with the window or terminal controls |
| Press the button, select prompts and reconnect the device from your test | Emulator and the optional [RS-Key SDK](sdk.md) |
| Run a command with a fresh key, collect results, coordinate clients or isolate a test in a guest | [RS-Key Lab](../lab/quickstart.md) with its bundled emulator |

[![The application uses the workstation's USB stack. The window, CLI and optional SDK share one local controller and one virtual device.](../images/emulator.svg)](../images/emulator.svg)

The workstation and every application on it can see the virtual key.
Use an isolated test account and a test site. Keep real credentials and
unrelated physical keys away from tests that select the first device.
For a dedicated USB bus use a [managed guest](../lab/architecture.md).

## Set up the workstation once

| System | Required for direct attachment |
|---|---|
| [Linux](../lab/linux.md#before-attaching) | `usbip`, `vhci_hcd`, permission to attach and read the virtual HID devices. For cards, configure pcscd and libccid. |
| [macOS](../lab/macos.md#before-the-first-run) | MacUSBIP. Install the signed app in Applications or set `RSK_LAB_MACUSBIP` to its executable in the launching shell. |
| [Windows 11 x64](#windows-folder) | The signed usbip-win2 client and driver, Python with Tk and the local emulator folder. |

The emulator does not install drivers. You can leave Docker stopped.
For a host without a USB/IP client, use [Lab in Docker](../lab/docker.md)
to run your test in Linux or [export to your own VM](control.md#external-usb-consumer).

## Start from a checkout on Linux or macOS

With Nix and flakes enabled, run this from the repository root.

```sh
nix run .#rsk-emu-ui -- gui
```

Choose **native**, leave the board at **default** and click **Connect**.
The window starts a temporary button key. Register it with your test app.
When the key asks for presence, click the large button or press Space with
the window focused. Sign in with the new credential before closing the window.

For another run, `nix run .#rsk-emu-ui -- gui --backend picoem` goes
straight to the firmware emulator. Allow extra time for the board to boot.
Choose **display** for a touchscreen. Complete onboarding on the emulated
screen if it appears before USB enumeration.

The graphical package includes a Linux desktop entry or a macOS application
bundle. To keep the commands in this guide on PATH for the current shell,
use `nix shell .#rsk-emu-ui`. On a headless machine use `nix shell .#rsk-emu`.

## Windows folder

This checkout provides a local folder builder. Use Python 3.11 or newer
and a matching x64 MSVC build. Put `rsk-emu.exe`, `SDL2.dll`, the combined
firmware images `firmware.elf` and `display.elf` and `bootrom-combined.bin`
in `inputs`. From the repository root in PowerShell run

```powershell
python tools/lab/package_windows.py inputs emulator
cd emulator
.\rsk-emu.cmd doctor
.\rsk-emu.cmd gui
```

You can also open **RS-Key Emulator.cmd** in the generated folder. Use
`.\rsk-emu.cmd` in place of `rsk-emu` in the examples. The controller looks
for `USBip\usbip.exe` under Program Files. Keep driver signature enforcement
enabled. `usbipd-win` shares USB devices in the opposite direction.

For the [SDK](sdk.md), put the generated folder on PATH. From inside
that folder, run `$env:Path = "$PWD;$env:Path"` in PowerShell, then
switch to your own project in the same terminal. The SDK locates
`rsk-emu.cmd` and runs the adjacent `emulator.py` directly. You can
also pass the full path to that script as `launcher`.

The [Windows checks](../lab/compatibility.md#windows-host-experiments)
cover headless attachment and Python control. Interactive desktop use,
ARM64 and a clean installation still need testing.

## Work in a terminal

```sh
rsk-emu doctor
rsk-emu start
rsk-emu status
```

`doctor` checks prerequisites. `start` returns the control path and session
ID. On the button board look for `ready` and `hid`. Add `--wait-pcsc` at
startup to wait for the matching card reader. For a display, control is
available early so you can finish setup before the host sees the key.

Run your application normally. While it waits for presence, run
`rsk-emu touch`. Repeat when the next request appears. To unplug the key,
plug it back in and finish the session, use

```sh
rsk-emu disconnect
rsk-emu connect
rsk-emu stop
```

For an unattended button key choose `rsk-emu start --auto` at creation.
For persistent credentials, multiple keys, raw transports and the distinction
between a touch and a button gesture, see [Operating a key](control.md).
