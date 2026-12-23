<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Give USB to another consumer

[![Local and external consumers of a single USB export](../images/emulator/usb.svg)](../images/emulator/usb.svg)

Choose one importer. For a regular desktop application use
[local attachment](first-key.md). For an existing VM, put the application
and its HID or smart card drivers in that VM. Its OS decides which
interfaces it can use.

## USB/IP

```sh
rsk-emu start --name trial --export-only
rsk-emu status trial
```

Use `export_port` on 127.0.0.1 and bus ID `rsk-emu`. A Linux importer
in the same network namespace can use the following commands. Set `PORT`
from status. Record the **local** port assigned by the importer.

```sh
sudo usbip --tcp-port="$PORT" attach -r 127.0.0.1 -b rsk-emu
usbip port
```

After your test run `sudo usbip detach -p "$LOCAL_PORT"` for that port.
Recheck `usbip port` before detaching, since ports can be reused.
The export listens on the host's loopback. A guest has a different
loopback. Keep the port private. Other local processes could import the
key. Stop with `rsk-emu stop trial`.

## QEMU and usbredir

Run in a private directory on a Unix host with a disposable Linux guest
disk called `guest.qcow2`. First check the device model in the specific
QEMU executable that will run this guest.

```sh
qemu-system-x86_64 -device help | grep usb-redir
```

If the list is empty or QEMU reports `'usb-redir' is not a valid device
model name`, select a QEMU build with USB redirection support, or use
USB/IP. The emulator cannot add a missing QEMU device model. Then start
the key before launching the VM.

```sh
mkdir -m 700 sockets
rsk-emu start --name trial --usbredir "$PWD/sockets/key"
qemu-system-x86_64 -m 2048 -snapshot -nic none \
  -drive file=guest.qcow2,format=qcow2,if=virtio \
  -device qemu-xhci,id=rskusb \
  -chardev "socket,id=key,path=$PWD/sockets/key" \
  -device usb-redir,bus=rskusb.0,chardev=key
rsk-emu stop trial
```

This example uses an x86-64 disk. Match the VM architecture to your own
disk. Check `lsusb`, HID and PC/SC in Linux. Remove or reconnect the
redirected device through your VM manager. The guest controller can
issue a USB reset. A host-side detach command cannot pick a device
inside your VM. Other guests need a supported controller and drivers.
See [tested combinations](compatibility.md).
