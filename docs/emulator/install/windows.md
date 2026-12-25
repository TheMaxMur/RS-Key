<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Install on Windows

<a id="windows"></a>Install **cfb-Key Emulator** and **usbip-win2** on the
Windows PC that runs your browser or tests. The emulator runs the key.
The usbip-win2 driver connects it to Windows as a USB device.

1. [Get the emulator](#get-the-emulator) or [build it from source](#build-from-source).
2. [Install usbip-win2](#install-usbip-win2) once.
3. Start a temporary key [in the desktop app](#start-a-key-in-the-desktop-app)
   or [in PowerShell](#start-a-key-in-powershell).

[![cfb-Key Emulator serves a key on loopback. The usbip-win2 controller connects it to the Windows USB stack. Applications use WebAuthn, WinSCard or keyboard input.](../../images/emulator/windows-usb.svg)](../../images/emulator/windows-usb.svg)

The emulator starts a USB/IP server on a free local port and runs
`usbip.exe` to connect the key. Traffic stays on your PC. You can use
the key without WSL, Docker or a VM.

We tested [Native and Picoem](../compatibility.md) on Windows 11 x64.
For Windows on ARM64, we have only checked compilation. Running the
emulator with the ARM64 driver still needs testing.

## Get the emulator

Open **Settings → System → About** and check **System type**. For an
x64-based PC, look for a Windows x64 build of `cfbk-emu` under **Assets**
in [cfb-Key releases](https://github.com/cofob/cfb-Key/releases).
[Version 0.5.0](https://github.com/cofob/cfb-Key/releases/tag/v0.5.0)
ships `.uf2` firmware for physical boards. If the Windows executable is
missing, [build from a matching checkout](#build-from-source).

If you have a Windows package, check its SHA-256 against the value
provided with the release or by the person who built it. In PowerShell,
run `Get-FileHash .\cfbk-emu.exe -Algorithm SHA256` for a standalone
executable. If the checksum covers an archive, use the archive's file
name and compare before choosing **Extract All** in File Explorer.

Put the extracted files in a folder you control. This guide uses
`%LOCALAPPDATA%\Programs\cfb-Key Emulator`. You can double-click
`cfbk-emu.exe` there once you [install usbip-win2](#install-usbip-win2).
For the CLI or SDKs, [add the folder to PATH](#use-the-cli-from-any-folder).

## Build from source

Install [Git for Windows](https://gitforwindows.org/), the
[MSVC build tools](https://learn.microsoft.com/en-us/windows/dev-environment/rust/setup)
and [stable Rust](https://rust-lang.org/tools/install/). Select **Desktop
development with C++** in Visual Studio Installer, including the x64
build tools and Windows SDK.

Open Developer PowerShell for Visual Studio. Start in your checkout or
clone the repository.

```powershell
git clone https://github.com/cofob/cfb-Key.git
Set-Location cfb-Key
```

Use the revision that contains this guide. If `tools\emu\src\app` is missing,
your checkout predates the desktop CLI. Build from the repository root.
Keep the whole checkout, including `scripts\build`.

A standard build runs **Native**. To include **Picoem**, set the paths
to the [firmware images and boot ROM](source.md#include-picoem) before
building. Use the x64 MSVC target explicitly. The repository defaults
to the microcontroller.

```powershell
cargo build --release --locked --manifest-path tools/emu/Cargo.toml --target x86_64-pc-windows-msvc
```

After the build succeeds, copy the executable to your application folder.

```powershell
$bin = "$env:LOCALAPPDATA\Programs\cfb-Key Emulator"
New-Item -ItemType Directory -Force -Path $bin | Out-Null
Copy-Item .\tools\emu\target\x86_64-pc-windows-msvc\release\cfbk-emu.exe $bin
```

If you set `CARGO_TARGET_DIR`, look for `x86_64-pc-windows-msvc\release`
under that directory instead.

## Use the CLI from any folder

In PowerShell, add the folder to the current session and check which
executable Windows will run.

```powershell
$env:Path = "$env:LOCALAPPDATA\Programs\cfb-Key Emulator;$env:Path"
Get-Command cfbk-emu
cfbk-emu --version
```

To keep it on PATH, search Start for **Edit environment variables for
your account**. Under **User variables**, choose **Path → Edit → New**,
add the folder containing `cfbk-emu.exe`, then reopen your terminal or IDE.

## Install usbip-win2

1. Download the installer for your PC from [usbip-win2 releases](https://github.com/vadimgrn/usbip-win2/releases).
   We tested [USBip-0.9.8.1-x64.exe](https://github.com/vadimgrn/usbip-win2/releases/tag/v.0.9.8.1).
2. Finish any USB file transfers first. The [installer restarts USB 3.0
   hubs](https://github.com/vadimgrn/usbip-win2#install-usbip), which can
   briefly disconnect your keyboard, storage or other devices.
3. Run the installer with administrator approval. Use the signed driver
   and keep Windows driver signature enforcement enabled. Keep the
   default installation folder. Restart Windows if prompted.

The similarly named [usbipd-win](https://learn.microsoft.com/en-us/windows/wsl/connect-usb)
shares USB devices from Windows with other systems such as WSL. A PC
with only `usbipd-win` still needs the usbip-win2 client for local import.

Open PowerShell and check the client.

```powershell
$usbip = "$env:ProgramFiles\USBip\usbip.exe"
Test-Path $usbip
& $usbip --version
& $usbip port
```

Expect `True`, the installed version and a list of imported devices.
An empty list is fine. The emulator looks in this exact folder even
when another `usbip.exe` is on PATH. If local driver installation is
restricted, you can [export the key](../external-usb.md#usbip) to
another computer with a USB/IP client.

## Start a key in the desktop app

Double-click `cfbk-emu.exe` or run `cfbk-emu` without arguments.

1. Click **Check USB client** at the bottom left. **Available** means
   the app found `usbip.exe`. The next steps test the driver.
2. Click **New key**. Keep the name `default` and select **Native**.
   Leave the checkboxes clear for a temporary button key with manual
   confirmation.

[![New key on Windows 11. Native is selected, the USB client is available and Start key is at the bottom right.](../../images/emulator/windows-start.png)](../../images/emulator/windows-start.png)

Click **Start key**. Wait for **Connected** next to `default` and
**USB/IP attached** under its name. Under **Device summary**, check
that **Interfaces** includes FIDO. If startup times out, check
[USB discovery](#slow-usb-discovery) before starting a second key.

[![The connected Native key on Windows. The workspace shows the USB transport, interfaces and session events.](../../images/emulator/windows-online.png)](../../images/emulator/windows-online.png)

Windows may query the smart card before you open a browser. In this
example, row 16 shows a PIV SELECT request. The `#16` in row 17 ties
the successful `9000` reply to that request. The final **Power off**
event belongs to the card. The USB key is still connected.

[Try a browser registration](../first-key.md#start-the-sample-site)
with the existing key. Choose the external **Security key** in the
Windows prompt and confirm the request in the emulator.

**Disconnect** removes the USB device while the key keeps running.
Use **Connect** to plug it back in. **Actions → Stop** ends the session
and discards this temporary key. Closing the window keeps the key running.

## Start a key in PowerShell

Skip the start command if you already created a key in the window.
Run PowerShell under the same Windows account and substitute your
key's name (`default` above) for `alice`.

```powershell
cfbk-emu doctor | ConvertFrom-Json |
    Select-Object host, diagnosis, native, picoem, display_image, bootrom
```

| Field | What to check |
| --- | --- |
| `host` | `True` means the expected `usbip.exe` exists. A connection still needs a working driver. |
| `diagnosis` | Read this when the USB client is missing. |
| `native` | You can run the applets directly on Windows. |
| `picoem` | The button firmware is included. |
| `display_image` | The touchscreen firmware is included. |
| `bootrom` | The emulator can load the RP2350 boot ROM. |

For a first test, choose an unused name. Run the start command directly
in an interactive shell.

```powershell
cfbk-emu start --name alice
cfbk-emu status alice | ConvertFrom-Json |
    Select-Object ready, usb, attachment, hid, otp_hid, reader
```

Expect `ready` and `usb` to be `True`. The default key reports two
interface paths. `hid` identifies FIDO and `otp_hid` identifies the keyboard.
An empty `reader` is normal here. [Request PC/SC](#use-smart-cards)
if you need the smart card reader name.

Use `cfbk-emu attach alice` to open the running key in a window.
Leave it running for the checks below. When finished, run
`cfbk-emu stop alice`.

## Find the key in Windows

Press **Win+R**, enter `devmgmt.msc` and press **Enter**.
In Device Manager, choose **View → Devices by connection**. Under
the virtual USB controller, look for the **USB Composite Device**
that appeared when you started the key. Open its **Properties**,
then select **Details → Hardware Ids**. Look for `USB\VID_1209&PID_F1D2`.

[![Device Manager shows the default USB composite device with vendor ID 1209 and product ID F1D2.](../../images/emulator/windows-device-manager.png)](../../images/emulator/windows-device-manager.png)

You can also compare the devices present before and after starting the key.

```powershell
Get-PnpDevice -PresentOnly |
    Where-Object InstanceId -Like '*VID_1209&PID_F1D2*' |
    Select-Object Class, Status
```

A single key can appear under several classes. Here Windows enumerated
the USB parent, three HID entries, one keyboard and one smart card reader.
A [custom profile](../profiles.md) can change the USB IDs and interfaces.

To test a reconnect, close the device in your application first.

```powershell
cfbk-emu disconnect alice
cfbk-emu connect alice
cfbk-emu status alice
```

[![Windows finds the Picoem HID and reader twice, then reports zero matching entries after stop.](../../images/emulator/windows-pnp.png)](../../images/emulator/windows-pnp.png)

This example used Picoem with PC/SC enabled. The reader kept its name
while `attachment` advanced from 1 to 2. Read the current paths from
`status` before reopening the device. Run `cfbk-emu stop alice` and repeat
the [Plug and Play query](https://learn.microsoft.com/en-us/powershell/module/pnpdevice/get-pnpdevice).
Allow time for Windows to remove the interfaces. Only the entries for
your key should disappear.

## Use the key with Windows applications

| Application | Windows interface |
| --- | --- |
| Browser or native WebAuthn client | Windows WebAuthn API |
| Direct CTAP client such as `CtapHidDevice` | FIDO HID |
| PIV or OpenPGP client | WinSCard (PC/SC) |
| Text field receiving a one-time password | HID keyboard |

Windows [restricts direct FIDO HID access](https://developers.yubico.com/python-fido2/API_Documentation/autoapi/fido2/client/windows/index.html).
A browser can use the key even when an ordinary PowerShell session
cannot enumerate it with `CtapHidDevice`. For a browser test, use
the [local site](../first-key.md#start-the-sample-site) in your usual
browser session. For a [direct GetInfo check](../integrations.md#read-fido-capabilities),
run only the trusted diagnostic client with administrator rights.
Match the current key's `hid` path before sending a request. The Python
examples use the name `alice`. If you kept `default`, change the name in
the example.

## Use smart cards

For PIV or OpenPGP, start a fresh key with **Wait for PC/SC** checked.
In PowerShell, stop the previous `alice` first, then run these commands.

```powershell
cfbk-emu start --name alice --wait-pcsc
Get-Service SCardSvr
cfbk-emu status alice | ConvertFrom-Json | Select-Object ready, reader
```

Look for a running **Smart Card** service and a reader name.
[Select PIV](../integrations.md#select-piv-with-pcsc) through that
reader. The expected status word is `9000`. Stop the key with
`cfbk-emu stop alice`.

[![Windows 11 x64 with Native. FIDO GetInfo succeeded, the Smart Card service was running and PIV SELECT returned 9000. After stop the filter matched no devices.](../../images/emulator/windows-reader.png)](../../images/emulator/windows-reader.png)

## Choose the side of the WSL boundary

Follow the OS of the process that opens the key, even if you launched
it from a terminal in another OS.

| Client | Where to connect the key |
| --- | --- |
| Windows browser or application | Windows with usbip-win2 |
| Windows `.exe` launched from WSL | Windows with usbip-win2 |
| Linux executable inside WSL2 | [Linux USB client](linux.md#set-up-usbip) in the distribution |

Windows and WSL2 have separate USB stacks. To run the emulator in one
and the application in the other, configure an [external USB connection](../external-usb.md#usbip).
An export alone makes the key listen for a client. It does not import it
into the other OS. See [the WSL2 check](../compatibility.md#wsl2-export).

## If something fails

| Symptom | First check |
| --- | --- |
| PowerShell cannot find `cfbk-emu` | Run `.\cfbk-emu.exe --version` in the installation folder, then [check PATH](#use-the-cli-from-any-folder). |
| **Unavailable** or `host` is false | Check `Test-Path "$env:ProgramFiles\USBip\usbip.exe"`. Install the [Windows client](#install-usbip-win2). |
| `host` is true but the key stays at **Starting** | Run `& "$env:ProgramFiles\USBip\usbip.exe" port`, then check [Device Manager](#find-the-key-in-windows) for a controller error or a missing interface. |
| `device identity already present` | Run `cfbk-emu list`. Check the USB IDs and serial in the active [profile](../profiles.md). Wait for the previous device to disappear before starting its replacement. |
| Windows asks for a local sign-in method | Look for the external security key in the sign-in options. Check that the key is connected and FIDO is enabled. |
| A Python client cannot see the key | Check whether it uses [direct HID or Windows WebAuthn](#use-the-key-with-windows-applications). |
| FIDO works but PIV has no reader | Check that the profile includes CCID. Start with [Wait for PC/SC](#use-smart-cards) and check `SCardSvr`. |
| Native works but Picoem is missing | Check `picoem`, `display_image` and `bootrom` in `doctor`. [Include missing images](source.md#include-picoem) when rebuilding. |
| Startup reports `Access is denied` even with `--export-only` | Check permissions on `$env:TEMP\cfbk-emu` and your library. Keep the emulator and its clients in the same account and session. |
| A custom library fails the privacy check | Inspect `icacls $env:CFBK_EMU_HOME`. Use a fresh private folder accessible only to your account, SYSTEM and administrators. |
| A script hangs on `start` over SSH | Check `cfbk-emu list` in a second session under the same account before retrying. If a pipe stays open, direct the launcher's output to a file. |

### Slow USB discovery

Windows can show the device in Device Manager while the emulator is
still looking up its interfaces. A Native start waits up to 90 seconds
by default. When it times out, check `cfbk-emu list` and the [USB device
list](#find-the-key-in-windows). Wait for the previous key to disappear
from both lists before retrying.

If the USB driver is working and discovery is slow, allow up to six
minutes for this start. On our [Windows 11 test PC](../compatibility.md#windows-11-x64),
the key became ready after about three minutes in a session without
administrator rights. Run the second command only after the first succeeds.

```powershell
cfbk-emu start --name alice --timeout 360
cfbk-emu attach alice
```

Use **Actions → Stop** or `cfbk-emu stop alice` to finish. The startup
limit only affects `start`. If `stop` reports `key did not stop`, the
30-second wait expired. USB cleanup can still be in progress. Check
`& "$env:ProgramFiles\USBip\usbip.exe" port` and the Plug and Play
query again before reusing the key name.

## Update or uninstall

Stop your keys and close the window. To update, replace the application
files or repeat the Cargo build and copy step. To uninstall, delete the
files you installed and remove their folder from your user PATH.

The USB client and driver are separate. If no other applications need
them, remove USBip under **Settings → Apps → Installed apps**.

Your [saved keys and snapshots](../library.md#where-the-files-live)
stay in `%LOCALAPPDATA%\cfbk-emu` or your custom `CFBK_EMU_HOME`.
