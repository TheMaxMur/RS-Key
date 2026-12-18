<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Lab architecture

Lab starts one emulator per session. A Linux client can attach to it
directly. For a guest command, Lab boots a minimal NixOS system with
stock QEMU and software CPU emulation. The host needs neither KVM nor a
USB driver for this path.

| Component | Responsibility |
|---|---|
| Emulator | Run the virtual key and maintain its flash and OTP state |
| Launcher | Own the processes, state lock, timeout and optional control socket |
| Linux guest | Import the USB device, expose hidraw and run pcscd |
| Project | Supply code, client tools, input data, assertions and reports |

## USB

The default guest connects via USB/IP on an isolated virtual network.
With `--transport usbredir`, QEMU's `usb-redir` device connects to a
private Unix socket owned by `rsk-emu`. The guest sees the key on an xHCI
controller. Both emulator backends supply their USB descriptors and
handle control, interrupt and bulk transfers. A pending HID read can
coexist with CCID traffic. This path opens no USB/IP listener and
requires no guest USB/IP driver. Lab waits for the guest to discover
HID and, with `--wait-pcsc`, its smart card reader.

The guest selects the FIDO report descriptor of the virtual 1209:f1d2
device on the selected controller. Ambiguous devices fail startup. The
guest never imports a physical key from the host.

## Image execution

Lab copies the supplied archive and optional input directory to a
read-only share. Inside the VM, skopeo imports the local archive, umoci
unpacks it onto disposable storage, and crun starts the process. Use
trusted images. Lab does not verify signatures. The guest has no route
to the internet. Install packages and fetch test data when building your
image. The image's configured user gets access to the selected HID node,
udev data and the guest PC/SC socket. The emulator's state directory
and control socket stay outside the guest.

Only files written to the output share are candidates for export. The
launcher reads them after VM shutdown and rejects links and special files.
Treat all output as project data, including any secrets your tests print.
Use disposable test credentials. A virtual key cannot establish physical
presence or reproduce board timing, electrical behavior or hardware isolation.
