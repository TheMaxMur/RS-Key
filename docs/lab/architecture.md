<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Lab architecture

## Who owns the key?

[Emulator](../emulator/overview.md) owns the virtual hardware, state
and input for one device. The [RS-Key SDK](../emulator/sdk.md) is a
client of the same Control API as the window. Lab can create devices,
run a command or a whole matrix, then collect results and clean up.
A host command can also [borrow a connected key](../emulator/sdk.md#let-lab-manage-a-command).
Only the original owner stops a borrowed key.

## Integration overview

The two diagrams show guest runs and a separate [direct host path](#local-attachment).
Choose where your application should see the USB key.

**Your checkout stays on your workstation.** Build a Linux image with
your application and tests. Lab imports the image, starts a guest, plugs
in a virtual key and runs the test. You can keep your Dockerfile, test
scripts and CI configuration in your own repository.

[![Your project stays on the workstation. Lab imports the test image, runs the test against a virtual USB key and returns the result.](../images/lab-integration.svg)](../images/lab-integration.svg)

With the [launcher](install.md#nix-launcher) and a local Docker daemon,
run these commands in the directory containing your Dockerfile.

```sh
docker build -t my-tests .
rs-key-lab run my-tests
```

The launcher saves the image for you. With [Docker alone](docker.md)
or [PowerShell on Windows](docker.md#windows-and-docker-desktop), save
the image with `docker save` and mount that archive into the Lab container.
Lab handles the transfer into the guest in both cases. Files included by
your Dockerfile travel with the image. Use `--input` for extra fixtures.

The launcher returns the exit status and forwards client output. Add
`--results` to keep [session and round reports](results.md) and `--out`
to collect files your application writes under `/artifacts`.

## Runtime architecture

The launcher starts the emulator. With `run`, `exec` or `shell` it also
starts QEMU. Only the running application needs access to the guest's
USB interfaces. The key store and controls stay outside the guest.

[![Optional controls connect to the launcher. A guest process uses HID or PC/SC via the virtual USB controller. The emulator supplies the USB device and runs native applets or firmware on picoem.](../images/lab-architecture.svg)](../images/lab-architecture.svg)

**QEMU** runs the guest computer. **picoem** emulates the RP2350 inside
the key. With `native` the Rust applets run directly in the emulator
process. The backend choice is independent of the guest OS.

The window, SDK and a second terminal can all use the same
[Control API](control.md). An automatic button test needs none of them.
The [platform guide](compatibility.md) explains which launcher provides
each control path.

When Lab owns the key, it uses the emulator runtime in the same process.
The guest reports the HID path and optional reader after each import.
With `--repeat` the owner cancels held input before retiring the old
attachment, switches to a new trace and starts a fresh copy of the key.
Only the owner can report guest readiness or start the next round.
These operations are private to the launcher and never appear on the
Control API socket.

## Who starts the VM?

| | Lab starts the VM | You start the VM |
|---|---|---|
| Guest OS | Bundled NixOS | Any compatible OS you supply, for example Linux or Windows |
| USB connection | USB/IP or usbredir | `device export` and QEMU `usb-redir` |
| Device discovery | Lab provides the selected HID path and optional reader | Your program uses the guest's own drivers and APIs |
| Test result | Lab records the client exit and session status | Your test harness collects the result inside the VM |

With [your own VM](external.md), the Linux exporter starts only the key.
QEMU must be able to open its Unix socket. The guest needs drivers for
the virtual USB controller and the interfaces your test uses. `hidraw`,
`pcscd` and `libccid` describe Lab's Linux setup. A Windows guest uses
its own drivers even if the person launching the VM is on Linux.

## Follow one registration

Run `rs-key-lab run my-fido` with the [sample application](project.md).
This example follows the managed VM path.

1. The launcher resolves the board, features and binaries. It takes an
   exclusive lock on the key state and saves the local client image to an
   archive. With `exec` it only needs the guest command.
2. Lab starts `rsk-emu` and the NixOS guest. The emulator supplies the
   device descriptors. The [USB transport](transports.md) connects it
   to a controller visible to Linux.
3. Linux enumerates the key. Lab selects the FIDO HID interface by its
   controller, USB identity and report descriptor. With `--wait-pcsc` it
   also waits for the matching reader. Ambiguous devices stop setup.
4. Lab runs the client. A call to `make_credential` travels through
   hidraw and the Linux USB stack. The emulator dispatches it to the FIDO
   applet. The standard key answers the touch request automatically.
5. The client receives attested credential data and keeps the public
   registration. It can challenge the key and verify the response. The
   client decides whether its assertions passed.
6. Lab collects output, shuts down the guest and exports requested files.
   It records the [session outcome](results.md) separately from each
   completed command. Temporary key state disappears on exit.

## USB traffic and user actions

With a screen, the client can be blocked waiting for the user. A second
process can answer through a Unix socket on the launcher side. See
[how the controller answers](window.md#how-the-controller-answers).

The controller observes the panel and supplies input. The applet checks
the PIN. The following registration or assertion can ask for its own
confirmation. See [the screen sequence](window.md) and
[what the client must verify](verification.md).

## Where a Docker image runs

An outer Docker container is one way of **starting Lab**. A test image is
an independent way of **packaging your application**. A Linux Nix launcher
can run the latter without an outer container.

See [how Lab imports an image](docker.md#how-lab-imports-an-image) for
the path from a local archive to a running test.

The guest has no internet route. Build dependencies into the image.
The runtime gives its configured user access to the selected HID node,
udev data and the guest PC/SC socket. The emulator store and control
socket stay outside. See [mounts and paths](files.md) and
[the trust boundary](limits.md).

## Local attachment

```text
Your checkout → with-key → host application
                              ↕ HID or PC/SC
                       Linux vhci or MacUSBIP
                              ↕ USB/IP on loopback
                       rsk-emu (native or picoem)
```

On [macOS](macos.md) the launcher owns a separate foreground importer
for each virtual key. The control socket stays on the Mac.

For [local Linux](linux.md), the host kernel imports the device and your
command runs in the current directory. For an [external VM](external.md),
its owner supplies QEMU and controls hotplug. Neither mode boots Lab's
guest.

## Time and reset boundaries

The emulator and the client have separate clocks. A slow firmware boot
can consume a client's deadline even while the chip is making progress.
See [timing](performance.md) and [what survives a reset](lifecycle.md).
