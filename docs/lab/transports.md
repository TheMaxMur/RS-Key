<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# How USB reaches the client

A backend chooses what runs **inside the key**. A transport chooses how
the **USB host** receives the key. Start with USB/IP in a managed guest.
Use usbredir when testing a virtual xHCI controller or attaching your own
QEMU system.

```mermaid
flowchart TB
    subgraph IP["USB/IP"]
      A["rsk-emu"] <--> B["USB/IP over TCP"]
      B <--> C["Linux vhci_hcd"]
      C <--> D["Linux USB stack"]
    end
    subgraph REDIR["usbredir"]
      E["rsk-emu"] <--> F["Private Unix socket"]
      F <--> G["QEMU usb-redir"]
      G <--> H["Virtual xHCI"]
      H <--> I["Guest USB stack"]
    end
```

## USB/IP

In a managed run the guest imports the exported device over an isolated
virtual network. The guest kernel provides the virtual host controller
driver. The host launching QEMU needs neither `vhci_hcd` nor elevated
USB permissions. For `with-key` the **host** takes that role and needs
the driver and attach permissions.

An outstanding HID read can coexist with CCID transfers. On a disconnect,
close old handles. A new attachment may receive another kernel path.
`device host-reset` requests a reset in Linux. USB/IP has no corresponding
bus reset message for the emulator.

## usbredir

QEMU connects directly to the emulator's socket. The guest discovers a
USB device on xHCI. The emulator handles control, interrupt and bulk
transfers and receives USB reset events. This path needs no USB/IP driver
or TCP listener. A QEMU instance owns the connection, so probing the
socket with a second client can take the intended connection.

## Change one variable

From the [first authentication](first-login.md) directory run

```sh
rs-key-lab --transport usbip exec -- python3 -c "$(cat login.py)"
rs-key-lab --transport usbredir exec -- python3 -c "$(cat login.py)"
```

Both runs should print `Verified assertion`. Each starts with a fresh
native key. Add `--backend picoem` before `exec` to repeat with firmware.
If only one transport fails, keep the same backend and [compare where
enumeration stopped](usb-help.md). For repeated OCI rounds in one guest
use USB/IP. For usbredir start a fresh invocation each time.
