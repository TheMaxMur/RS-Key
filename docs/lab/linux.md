<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Attach to a Linux host

Choose this mode if your test already works on a dedicated Linux machine
and expects an attached USB device. Lab does not launch a guest here.
Keep physical authenticators away from tests that enumerate every key.

## Before attaching

Check the host's USB/IP tools, kernel module and permissions. If you
cannot configure the kernel, use the [managed guest](commands.md).

```sh
command -v usbip
test -d /sys/module/vhci_hcd && echo "Virtual host controller loaded"
usbip port
```

## Run the test

Use a dedicated Linux runner with usbip, the vhci_hcd kernel module
and read/write permission on the virtual HID node. For smart cards,
start pcscd with a CCID driver that recognizes 1209:f1d2.
With `--wait-pcsc`, Lab matches a single reader to the USB parent and
serial, waits for PC/SC to report a present, responsive card and sets
`RSK_LAB_READER`. This status check never opens a card connection or
repeats a client command.
Run the test as your normal user.

```sh
rs-key-lab with-key -- make check
```

The launcher attaches the device, starts `make check` in the current
directory and detaches it when the command ends. If your application is
started separately, keep a device running between commands instead.

```sh
rs-key-lab device start
rs-key-lab device status
```

Start your application and select the reported HID path. When finished,
release the port and lock.

```sh
rs-key-lab device stop
```

If attach and detach require elevation, `--sudo-usbip` uses noninteractive
sudo for those operations only. The caller needs an existing permission
to perform them. Run `device serve` in the foreground for diagnostics.

`device disconnect` detaches the owned VHCI port. `device connect` imports
it again. A new USB/IP attachment starts a fresh device session. Do not rely
on RAM surviving a replug. `device host-reset` asks the kernel to reset the
attached USB device and needs write access to its USB bus node.
`device power-cycle` restarts the emulator and reattaches with the same
flash and OTP. It clears RAM and pending confirmations.

## When discovery fails

Compare `usbip port` with `device status`. Check Linux permissions and
the virtual key's udev record before opening any HID node. If the
reader is missing but HID works, follow [PC/SC diagnostics](card-help.md).
Never remove a store lock while a device process may still own it.
