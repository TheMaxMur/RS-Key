<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Windows

Use the x64 MSVC build on Windows 11 x64. Keep the executable in a
directory you control. Install the usbip-win2 client and signed driver
with administrator approval. Keep driver signature enforcement enabled.
The owner looks for `USBip\usbip.exe` under Program Files.

Run `start` directly in an interactive console. On an SSH session the
owner may inherit a redirected pipe and keep the caller waiting. If a
script stalls, check `rsk-emu list` in a second shell before starting
another device.

Open PowerShell in the folder containing `rsk-emu.exe`. Adding the folder
here affects this shell and its children. Double-clicking the executable
opens the same desktop as `rsk-emu` without arguments.

```powershell
$env:Path = "$PWD;$env:Path"
Test-Path "$env:ProgramFiles\USBip\usbip.exe"
rsk-emu doctor
rsk-emu start --name probe --wait-pcsc
if ($LASTEXITCODE) { throw "USB attachment failed" }
try {
    rsk-emu status probe
    Get-PnpDevice -PresentOnly | Where-Object InstanceId -Like '*VID_1209&PID_F1D2*'
    Get-Service SCardSvr
    rsk-emu disconnect probe
    rsk-emu connect probe
    rsk-emu status probe
} finally {
    rsk-emu stop probe
}
```

With default IDs the Plug and Play query should find the newly arrived
device. Repeat the query after stop. Allow time for Windows to remove its
interfaces. Use the current `hid` path and WinSCard `reader` after each
connection. An existing device with the same identity can prevent a new
import. In an SSH or service session check the Smart Card service and
the reader's PnP entry independently.

The following excerpts are from the x64 Picoem check. The matching
reader was `RS-Key RS-Key Security Key 0`. After reconnect the
`attachment` number changed from 1 to 2. After stop the filter
returned no matching devices.

```text
Class           Status
-----           ------
SmartCardReader OK
USB             OK
HIDClass        OK
HIDClass        OK
HIDClass        OK
Keyboard        OK
```

[![Windows finds the Picoem HID and reader twice, then reports zero matching entries](../../images/emulator/windows-pnp.png)](../../images/emulator/windows-pnp.png)

The three HID rows belong to one composite device. Counting them as
three keys would make this test fail. Match the interface your application
opens with the current `status` record. A reader name can stay the same
when `attachment` changes. Close handles from the first connection
before opening the reader again.

## Choose the side of the WSL boundary

Start with the process that opens the device. For a Windows executable
launched from a WSL terminal, run the Windows checks above. For a Linux
executable, open the target distribution and inspect its kernel.

```sh
uname -srm
command -v usbip
test -d /sys/devices/platform/vhci_hcd.0 && echo "VHCI present"
```

On the test machine, Windows reported both interfaces. Ubuntu under
WSL2 reported Linux `6.6.87.2-microsoft-standard-WSL2`, no `usbip` on
PATH and no active VHCI controller. That shell could not import a key
as configured. To keep the Windows path, run the test as a Windows
process. Otherwise prepare the [Linux USB client](linux.md) in the
distribution first.

We ran the extracted Linux x86-64 archive in that Ubuntu 24.04 distribution.
The first launch stopped at `libpcsclite.so.1: cannot open shared object file`.
Supplying the missing library let both engines start with `--export-only`.
Both returned `listening=true`, `host=false`, `usb=false` and `ready=false`.
Both accepted a step marker. A Windows browser still had no connection
to either export.

Reproduce the check from a Linux directory containing the extracted
executable. Use a fresh name and leave the Windows owner stopped.

```sh
ldd ./rsk-emu
./rsk-emu start --backend native --name trial --export-only
./rsk-emu status trial
./rsk-emu step trial
./rsk-emu stop trial
```

Repeat with `--backend picoem`. A successful `step` proves you can
control the owner. An application needs a separate USB import.

Windows ARM64 build checks do not establish signed driver support.
WSL2 has a separate Linux USB stack. To test a Windows browser, launch
both client and emulator on Windows. To test inside Linux, check the
[Linux controller](linux.md) in that environment. Automatic forwarding
between them is outside this setup.

If a custom `RSK_EMU_HOME` fails the private directory check, inspect
the inherited permissions with `icacls $env:RSK_EMU_HOME`. Use a new
directory restricted to your account, SYSTEM and administrators, or
return to the default library. Check the [local control pipe](../api.md#read-the-current-session-on-windows)
without importing a USB device.

[Build with MSVC](source.md) or [try your first key](../first-key.md).
