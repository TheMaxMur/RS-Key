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
