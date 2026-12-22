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

[![The application uses the workstation's USB stack. The window, CLI and optional SDK share one local controller and one virtual device.](../images/emulator.svg)](../images/emulator.svg)

The workstation and every application on it can see the virtual key.
Use an isolated test account and a test site. Keep real credentials and
unrelated physical keys away from tests that select the first device.

## Set up the workstation once

| System | Required for direct attachment |
|---|---|
| Linux | `usbip`, `vhci_hcd`, permission to attach and read the virtual HID devices. For cards, configure pcscd and libccid. |
| macOS | MacUSBIP. Install the signed app in Applications or set `RSK_EMU_MACUSBIP` to its executable in the launching shell. |
| [Windows 11 x64](#windows-folder) | The usbip-win2 client and its signed driver. |

The emulator does not install drivers. You can leave Docker stopped.
If your host lacks a USB/IP client, [export the key to your VM](control.md#external-usb-consumer).

## First connection

Run `rsk-emu doctor` to check the USB client, then run `rsk-emu` to open
the desktop. For a terminal session, run `rsk-emu start`. This creates a
temporary native key with a button. Open your application, request a
registration and run `rsk-emu touch` while the request is pending.
Run `rsk-emu stop` when you finish. To keep the registration for tomorrow,
[start with a saved key](control.md#use-the-library) instead.

If the USB driver is unavailable, you can still
[try the library from a terminal](control.md#try-a-disposable-copy)
or [run the installed SDK examples](sdk.md#work-with-a-library).
Those examples leave the virtual USB endpoint waiting for an importer.

## How the parts fit together

```text
Desktop window ─┐
rsk-emu CLI ────┼── local Control API ──► owner process for one key
SDK client ─────┘                            │             │
                                             │             └─ storage lock
                                             ▼
                                    device worker process
                                native applets OR picoem + ELF
                                             │
                                    virtual USB device
                                             │
Your application ◄──► OS USB stack ◄──► USB/IP client
```

A saved key can be stopped. Starting it creates a session and a worker.
The owner manages that session and the worker runs the device code.
A second terminal or an SDK can attach without starting another worker.
For an external VM, its USB controller consumes the export instead.
See [how persistent state moves](control.md#what-survives-a-restart).

Your program keeps using the OS USB interfaces. GUI, CLI and SDK clients
can observe the same session and hand off input. Each running key has its
own owner. Closing an attached client leaves that owner running. Exiting
an SDK context that started a key stops that instance.

Open **Library** to browse devices even when they are stopped. A profile
describes how to create a device. A saved device keeps changing as you
use it. A named snapshot keeps the exact persistent state you copied.
[Try the same registration twice](control.md#use-the-library).

## Try a key from the desktop

1. Open **RS-Key Emulator** in the application menu or open the macOS
   application bundle. On Windows double-click `rsk-emu.exe`.
2. Select **Check USB client** in the sidebar. If setup is incomplete,
   install the client for your OS and check again.
3. Click **New key** and choose **Native**. Leave the profile, secrets, store and restore fields
   empty. Click **Start key** and wait for **Connected**.
4. Register a security key in your test application. When **User presence
   requested** appears in the emulator, select **Confirm**. Sign in with
   the new registration and confirm again. To test refusal on a native
   button key, start another request and choose **Deny**.
5. Use **Disconnect** to simulate unplugging the device and **Connect**
   to bring it back. **Actions → Stop** ends the key. Closing the window leaves
   the key running. Reopen the emulator and select it in the sidebar.

For a firmware run, create a new key and select **Picoem**. This boots a
combined firmware image on an emulated RP2350. Allow extra startup time.
For either backend, choose **Touchscreen board** to complete setup on the
emulated display. USB can appear after the first setup screen. Click or
hold on the actual firmware screen. While the footer reads **Releasing…**,
wait for the controller to report that the finger has lifted. The next tap
is available when **RGB565** returns. Early clicks are never queued for a
later screen. The **Wake** button wakes a sleeping display.
Choose **Enable physical button gestures** on a button-only board
to send a click or hold outside a pending request.

To compare two keys, keep the first one running and start a second key
with a different name. The sidebar identifies which one needs input.
Select it to see its pending request above the tabs. Each key remembers
its tab and selected event.

| Tab | What to look for |
|---|---|
| Workspace | Operate the key and click an event to see which fields changed. |
| Events | Select a request or response to [inspect both sides](control.md#inspect-requests-and-responses). Search for an applet, GetInfo, a status code or a request number such as `#35`. **Latest** follows the newest match. |
| Device & build | Check the board, interfaces and revision. Click a value to copy it in full. On macOS, the two HID IDs identify separate FIDO and OTP registry entries. |
| Tests & recordings | Save the session or run a [reconnect test](control.md#record-a-device-session). |

Choose **Restart** to power-cycle a key while keeping its stored data.
For a temporary key, **Actions → Restore initial state** discards changes
and returns to the starting state. Both actions interrupt USB.

You can enter paths directly. On Linux, **Browse** uses Zenity or KDialog
when installed. On macOS and Windows it opens a system file or folder picker.

**Saved keys** includes stopped devices. Choose one to open its library
entry without connecting it to USB. Selecting a running key opens its live
workspace. Choose **Library → Related snapshots** to see just that key's
snapshots, then **Show all** to return to the full list. **Temporary keys**
shows disposable sessions separately.

When you close the window with a saved key selected, the emulator remembers
its ID in the local library. Reopening the window shows its library entry
even after a rename. Reusing the name for another key does not select it.

For a saved device, fill in a name and select **Keep in library after
stopping** on the new key form. **Create** prepares the key and selects
it in the library. **Create and start** also connects it using the USB
options on the form. If connection fails after creation, select the saved
device in **Library** and retry **Start**.

Select **Profiles** to validate a file, import a named copy, or choose
**Configure new key** for an existing profile. Pick the backend and supply
the secrets file if needed. To try changes to the original file, choose it
again under **New key** and use a new device name. Existing devices retain
their credentials and PINs.

Under **Device version & build**, select your checkout or revision, then
click **Check prerequisites**. The feature list uses the selected source.
An uncached revision needs an explicit build before its choices can be
listed offline. **Build from source** fills in the exact build ID. The
launcher requires that ID when you select a local checkout.

To try an existing registration, select
the stopped device under **Library → Devices**, enter a snapshot name
and choose **Save snapshot**. Under **Snapshots**, select it and choose
**Start temporary copy**. For a permanent device enter a new name and
choose **Create copy** or **Create and start**. To move private state,
select the device or snapshot, enter a file path and confirm **Export
private copy**. Import requires a path and an unused name.

Use **Create profile** to set test values or **Edit a copy** to import the
profile path in the form. Save the copy under a new filename. The
**Secrets** field is only needed for named references. **Store** keeps
changes after shutdown. **Restore** takes an independent copy of a snapshot.
See [Operating a key](control.md) for the differences.

## Install from a checkout on Linux or macOS

Use Nix with flakes enabled. From the repository root run

```sh
nix profile install .#rsk-emu
```

The package includes the application bundle on macOS and a desktop entry
on Linux. For one launch use `nix run .#rsk-emu`. For a temporary shell
use `nix shell .#rsk-emu`. The same binary handles graphical and terminal
commands. The Nix build includes the two board images and boot ROM.

### Build a Linux archive without Nix

On a Linux host with Rust, the PC/SC development files, binutils and
the usual system build tools, set `RSK_EMU_ELF`, `RSK_EMU_DISPLAY_ELF`
and `RSK_EMU_ROM` to absolute paths for the matching combined firmware
images and boot ROM. Run `bash tools/emu/scripts/package_linux.sh`.
The script checks the dynamic loader and libraries and prints the archive
checksum. Extract the archive and run `./rsk-emu --version` and
`./rsk-emu doctor` on the target machine. Choose the oldest glibc you
intend to support for the build. The target still needs compatible
system libraries, including PC/SC, and an importer for local USB.

## Windows folder

Put the native MSVC build of `rsk-emu.exe` in a folder on PATH. The
USB client lives under `Program Files\USBip\usbip.exe`. Keep driver
signature enforcement enabled. In a PowerShell opened in the emulator
folder run `.\rsk-emu.exe doctor`. Check `host` and `picoem` in the result.
A build without embedded images needs a matching combined ELF for picoem.
The build guide in `tools/emu/README.md` lists the inputs.

On Windows 11 x64 both native and picoem have been exercised through
usbip-win2 with HID and PC/SC, including reconnects. In an SSH session
Windows can report an error for an empty reader list. The emulator checks
Plug and Play before asking WinSCard for names. An unavailable service or
failed device query still stops startup with `--wait-pcsc`. Once connected,
Windows monitors the interfaces in the background so a slow inventory
query does not block button presses or screen input.
Windows ARM64 has only been cross-checked. A clean installation still
needs verification.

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

With picoem the USB controller and firmware USB timer follow the attached
host even during display updates. The screen and touch sensor still advance
with the simulated board. Wait for the next prompt before sending input.
The controller publishes a prompt after its layout and context stay
consistent across two touch reports. A changed prompt invalidates the
old request immediately. The emulator never resubmits input to a new one.

When you start a local picoem display key with the bundled firmware,
the emulator reads the USB descriptors during startup. Your OS resets
the USB port and configures the same running board. A disconnect still
power-cycles the key. For instruction timing measurements, use the raw
image runner with `--clock cycles`.

On Linux, `usbip port` reads the whole controller. If another key is
connecting, the inventory can briefly fail. The emulator waits up to
1.55 seconds between retries in total. It checks the exporter again
before detaching a port. A failed lookup never repeats an attach,
detach or key press.

If Linux requires elevated USB/IP permissions, use `rsk-emu start --sudo-usbip`.
The emulator stays under your account. The USB/IP client needs noninteractive
sudo for `port`, `attach` and `detach`. The same account must read the import
record to verify which port belongs to the key. Startup checks inventory
access before attaching. Your user still needs read and write access to
the virtual HID nodes.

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
