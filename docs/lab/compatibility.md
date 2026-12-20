<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Supported combinations

Choose the operating system where your **client** needs to run. The same
virtual key can serve a command, a test image or an OS you maintain.

## Workstation and launcher

The first two columns below describe the Nix launchers. The last column
covers `docker run` from Linux, macOS or Windows. On Windows choose
[Linux containers in Docker Desktop](docker.md#windows-and-docker-desktop).
The PowerShell workflow still needs a run on Windows.

| Task | Linux launcher | macOS launcher | Direct Docker CLI |
|---|---|---|---|
| Start a managed guest | Built in | Via Docker | Linux runtime image |
| Run a client image | Name or archive | Name or archive | Mount an archive |
| Choose an emulator | Native or picoem | Native or picoem | Native or picoem |
| Select the guest transport | USB/IP or usbredir | USB/IP or usbredir | USB/IP or usbredir |
| Attach to the workstation | `with-key` or `device start` on a configured Linux host | [MacUSBIP](macos.md) with the Nix launcher | Unavailable |
| Export to your own VM | `device export` via a Unix socket | Use the Linux exporter | Use the Linux exporter |
| Open a desktop window | UI package | UI package with Docker | No desktop integration |
| Drive the host SDK or pytest | Launcher on PATH | Launcher on PATH | Requires a launcher executable |

You can start Lab from Windows without a separate Linux machine. That
does not attach a device to Windows itself. The managed guest owns the
virtual USB controller. To test a Windows **client**, supply a compatible
Windows guest in [your own QEMU](external.md#choose-a-guest-os).

The project currently provides no native Windows launcher. The macOS
wrapper handles image export, host paths and interactive control over
`docker exec`. Running the image directly from PowerShell does not provide
that wrapper. See [the two Docker workflows](docker.md).

For archives match the **Linux guest architecture**. A macOS executable
cannot run as a Linux native emulator. The picoem firmware is an embedded
combined ELF on either architecture.

## Which combinations change the test?

| Need | Choose | Constraint |
|---|---|---|
| Same client on both implementations | `--backend both` | Separate keys and reports. Choose one backend for a shell, persistent device or window. |
| Multiple client rounds in one VM | `--repeat N` | USB/IP `run` only. Use separate invocations to repeat usbredir. |
| Wait for a button | `--manual` or `--ui` | Native can deny a button request. Read capabilities before requesting denial on another key. |
| On-device verification | Display profile with `--ui` or `--control` | Semantic keypad actions need a recognized build. |
| Reader readiness | `--wait-pcsc` | Managed guest, Linux host or macOS with one RS-Key reader. The owning OS supplies PC/SC for external VMs. |
| Firmware diagnostics | `--backend picoem` and `--out` | Use a dedicated test without private profiles for panel capture. |

## Moving from 2.1 to 2.2

1. Remove `--classic`. The standard button key uses the default build on
   both emulators. Request any extra [features](builds.md) explicitly.
2. Keep API v1 clients and discover optional actions. Update the launcher
   and SDK together for profiles, panel operations and macOS control.
3. Create a fresh [prepared snapshot](prepare.md) for a changed build.
   Check its recorded hashes before comparing sessions.
4. Save [results](results.md) independently from client files.
   Check backend summaries even when every available round passed.

See [limitations](limits.md) for the differences between emulator tests
and tests with a board.

## SDK release candidate

Build the launcher, runtime image and SDK at the same revision if you
use the new options. Control API v1 remains available. Existing 2.2
observers can query the new owner. A 2.2 owner cannot implement the
startup barrier or record traces. Check the advertised actions and
use simple observation for a mixed pair.

| Consumer | Exercised locally | Still to check |
|---|---|---|
| MacUSBIP 0.1.58 on macOS 27.3 arm64 | Host attachment, libfido2, python-fido2, PIV and OpenPGP SELECT on both backends | System browser dialogs, native OpenSSH, OTP keyboard input and other macOS releases |
| Python 3.0.0rc2 SDK | Host sync, asyncio, pytest, two keys, USB reconnect and snapshots. Independent commands in a shared Linux arm64 guest over both transports | Clean second Mac, parallel PC/SC readers on macOS |
| NixOS under WSL2 on Windows 11 x64 | QEMU guest on x86-64, both backends, USB/IP and usbredir, reader readiness, registration and verified assertion | Bare-metal Linux, Windows USB import and Docker Desktop |
| Node.js package 3.0.0-rc.2 | Host sessions, cancellation and Playwright Test USB fixture on both backends | Native Windows controller |
| OpenSSH 10.6p1 in managed Linux arm64 guest | Signatures, certificates and login with `ecdsa-sk` and `ed25519-sk` on both backends | Host OpenSSH |
| Browser in managed Linux arm64 guest | Headless Firefox 158.0.1 on both backends. Playwright 1.66.1 Firefox 162.0.1 and Chromium 161.0.8219.4 on both backends | Host browsers and system dialogs |

Browser trials used USB/IP and a local test RP. The first runs covered
both backends with UV discouraged. A separate Playwright run on native
used `page` and `securityKey` together in the guest. The fixture reached
the owner through a test-specific control relay. Firefox and Chromium
registered and signed in with UV required. The RP verified the signature,
UP and UV. These runs used the emulator's USB device.

After a denial the RP saw no registration or session. In Firefox a new
navigation and a fresh request succeeded after handling onboarding again.
Chromium initially timed out on the next request after an immediate
unplug and replug. In the test container, opening the old HID name
returned a permission error even though the guest saw the new device.
With the refreshed device directory the same browser completed a new
registration and sign-in after the denial and immediate replug. The
test used a new navigation and verified the signed result at the RP.

## Windows host experiments

A Windows developer can run [the managed guest from PowerShell](docker.md#windows-and-docker-desktop).
Native host attachment has a separate prerequisite. Windows must import
the emulator as a USB device.

On Windows 11 x64, the MSVC debug build passed the emulator and CLI
tests. Both native and picoem listed three USB interfaces on loopback.
Windows also read the device list from an emulator running in WSL2
through localhost forwarding. GetInfo succeeded on the emulator's TCP
test transport. The first picoem run missed the two-second read timeout.
A separate run with a longer timeout succeeded. Both headless panels
answered over dedicated pipes. Wait for `enabled=true` and pixel writes
before using a cold picoem display.

Python 3.13 on Windows read the four guest reports collected under WSL2.
Its socket module lacked `AF_UNIX`. With the SDK and launcher together in
WSL2, a live session kept the guest after client exit 125 and verified
an assertion in the next command.

These checks stop before Windows Plug and Play. Windows WebAuthn, WinSCard,
the OTP keyboard and driver installation remain unverified. The tested
machine had `usbipd-win`, which shares devices in the opposite direction.
ARM64 MSVC has only been checked by cross-compilation and linting.

On an isolated Windows test machine with a suitable signed
[usbip-win2](https://github.com/vadimgrn/usbip-win2) client already
installed, a maintainer can test discovery independently. First run the
emulator on loopback in WSL2. Verify localhost forwarding and the
installed client's help. Only attach if the list identifies the expected
test device. Use a single import and record its assigned port.

```powershell
usbip.exe list -r 127.0.0.1
usbip.exe attach -r 127.0.0.1 -b rsk-emu --once
```

Check the new device in Device Manager, test the HID and smart card
interfaces, then detach only that port according to the installed client's
help. Keep driver signature enforcement enabled. WSL2 provides the server
in this experiment. To test a native Windows process, stop the WSL2
exporter and repeat against the native emulator's loopback address.
Lab does not install or manage Windows drivers.
