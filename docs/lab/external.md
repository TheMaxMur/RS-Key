<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Connect your own QEMU VM

Use this route if the client must see a USB key before login or before
the OS switches to its root filesystem. You own the guest, its kernel,
USB controller, network and driver installation.

## Choose a guest OS

The packaged guest is NixOS. With `device export` you can use a
different QEMU guest. For example, a Windows application can use the
Windows USB stack in its own VM while the exporter runs on Linux.
Windows guest compatibility depends on your image and drivers. This
example has been exercised with Linux guests.

- The QEMU build needs `usb-redir` and a virtual USB controller supported
  by the guest. The example uses [QEMU xHCI](https://www.qemu.org/docs/master/system/devices/usb.html#xhci-controller-support).
- The QEMU process must be able to connect to the exporter's Unix socket.
  Running both processes on the same Linux machine is the simplest setup.
- The guest sees a USB device. It needs the relevant HID or CCID drivers.
  USB redirection runs in QEMU and requires no usbredir client in the guest.

Use your guest's own discovery APIs. Lab cannot supply a guest HID path,
reader name or test verdict for an OS it does not manage.

## Attach to your own VM

On Linux, start the foreground export in a private directory.

```sh
mkdir -m 700 sockets
rs-key-lab device export --usbredir "$PWD/sockets/key"
```

Keep that terminal open. From a second terminal in the same directory,
add the following arguments to a QEMU command with USB redirection support.

```sh
-device qemu-xhci,id=labusb \
-chardev socket,id=key,path="$PWD/sockets/key" \
-device usb-redir,bus=labusb.0,chardev=key
```

QEMU connects directly to the emulator. The guest can enumerate the key
during boot. For an external VM, `device status` reports the USB connection.
Check PC/SC inside your VM. Run `rs-key-lab device stop` after the VM exits
to stop the emulator and remove its socket.

For a [standalone controller](../emulator/control.md#external-usb-consumer),
run `rsk-emu start --usbredir "$PWD/sockets/key" --auto` instead of
the Lab exporter. Stop it with `rsk-emu stop`. Let the guest finish
enumeration before opening the card. On a cold picoem boot, opening
a reader as soon as its name appeared returned `0x80100009`. Waiting
for PC/SC to report a present, responsive card before connecting passed
PIV SELECT and FIDO registration and assertion on both backends.

For a low-level Rust process on Unix, start it directly
with `rsk-emu --usbredir "$PWD/sockets/key"`. The same QEMU arguments
work for both backends. Remove the socket after stopping the standalone
emulator before using that path again.

## Who controls the key?

| Lab exporter | VM owner |
|---|---|
| Emulator backend, state, button or display, stop | xHCI controller, attach, reset, hotplug and OS drivers |
| Knows when USB is connected | Knows whether HID and PC/SC work inside the guest |

Use `device capabilities` on the control socket before issuing an action.
A connected export can have a null HID path in Lab. Check inside the
guest for USB identity `1209:f1d2`. A screen on picoem can restart when
the USB host attaches. Wait for a current prompt.

## A boot-time test

On a disposable Linux image, include xHCI, HID and the required client
libraries in the initrd. Attach the redirection device before starting
the CPU. Ask the guest to report which method succeeded before switching
root. Repeat with no key attached and check that the application did
not fall back to another authentication method. Keep real disks and
credentials out of this test.

The [standalone example](https://github.com/TheMaxMur/RS-Key/tree/develop/tools/lab/examples/qemu)
shows how to supply a VM from another project.
