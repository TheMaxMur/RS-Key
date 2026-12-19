<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Boot your own guest with a key

On Linux use a QEMU build with usb-redir and a disposable bootable x86-64 disk. Run in two terminals.

```sh
mkdir -m 700 sockets
rs-key-lab --control sockets/ctl device export --usbredir sockets/key
```

```sh
bash boot.sh guest.qcow2
```

Run `lsusb -d 1209:f1d2` inside Linux. Power off, confirm `rs-key-lab --control sockets/ctl device status` reports `usb=false`, then repeat the boot. A missing socket stops QEMU. To stop the export use `rs-key-lab --control sockets/ctl device stop`. For early boot include xHCI, hidraw, libfido2 and the unlock service in the initrd. Use a disposable volume.
