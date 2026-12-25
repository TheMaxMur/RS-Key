<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Give USB to another host or VM

<a id="give-usb-to-another-consumer"></a>Run the application where you normally run it. If that is the machine
running the emulator, use [local attachment](connections.md). For an
existing VM or a separate test host, keep the emulator and its controls
on your workstation and move the **USB connection**. Your project stays
in its own checkout.

| Where the application runs | How it gets USB | Who disconnects it |
| --- | --- | --- |
| On the emulator host | `cfbk-emu start` manages a local USB/IP client. | `cfbk-emu disconnect` |
| In an OS with a USB/IP client you manage | `--export-only` leaves the loopback export available to your importer. | The importing OS |
| In an existing QEMU VM on a Unix host | `--usbredir` gives QEMU a Unix socket. The guest sees a USB controller. | QEMU or the VM manager |

Choose one consumer per running key. The two routes below are alternatives
for a VM. The guest needs its own HID or smart card drivers in either case.

[![QEMU can forward a guest TCP destination to a USB/IP export or connect to a usbredir Unix socket and expose xHCI. Only the first route needs a guest USB/IP client.](../images/emulator/usb.svg)](../images/emulator/usb.svg)

## USB/IP

**On the emulator host**, start a temporary key. Keep it running
until the consumer releases the device.

```sh
cfbk-emu start --name trial --export-only
cfbk-emu status trial
```

Find `export_port`. The listener is on `127.0.0.1` and the USB/IP
bus ID is `cfbk-emu`. Before import expect `listening` true and `usb`
false. The control socket or pipe belongs to the owner. Never pass it
to a USB/IP client.

**On the importing system**, choose the address that reaches this
listener. A VM has its own loopback. Connecting to `127.0.0.1` inside
the guest reaches the guest itself unless you set up a forward there.

### Manual import on Linux

This example starts with the importer and emulator in the same Linux
network namespace. Follow [USB/IP setup](install/linux.md#set-up-usbip)
on the importer. Replace `39933` with the current `export_port`.

```sh
sudo usbip --tcp-port=39933 attach -r 127.0.0.1 -b cfbk-emu
sudo usbip port
```

Give the kernel time to enumerate the device. If the first listing
contains only a heading, run `sudo usbip port` again. Here is part of
the output from a Linux ARM64 test.

```text
Port 00: <Port in Use> at Full Speed(12Mbps)
       Generic : unknown product (1209:f1d2)
       1-1 -> usbip://127.0.0.1:39933/cfbk-emu
```

Keep the two numbers separate. **39933** is the TCP port used to
attach. **00** is the local virtual controller port used to detach.
The name `unknown product` comes from the local USB name lookup.
In this run a FIDO client opened `/dev/hidraw1` and read `GetInfo`.

### Forward to another machine

If the importing Linux machine already has SSH access to the emulator
host, a local forward can carry the connection. In a terminal on the
**importer**, substitute the user, host and actual export port. Use a
free local port in place of `3240` if necessary.

```sh
ssh -N -L 127.0.0.1:3240:127.0.0.1:39933 user@emulator-host
```

Leave that terminal open. In a second terminal on the importer, run
the Linux attach command above with `--tcp-port=3240`. Check
`usbip port` on the importer. Detach there before closing SSH.

Keep the export private. Processes that can reach the TCP port can
try to import the key. Use a trusted test machine and keep both ends
of a forward on loopback. Recheck `export_port` after a fresh start.

### Forward to a QEMU guest

For a disposable VM with QEMU user networking you can forward a single
guest destination without opening a listening port on the LAN.
Here the host runs QEMU and the emulator. QEMU must be able to run
`nc`. Use the actual export port in place of `39933`.

On the **host**, replace the test VM's usual network options with
these two arguments. This example restricts the guest's network access.

```text
-device virtio-net-pci,netdev=network \
-netdev "user,id=network,restrict=on,guestfwd=tcp:10.0.2.100:3240-cmd:nc 127.0.0.1 39933"
```

**In the Linux guest**, bring up the virtio network interface on
`10.0.2.0/24`. The test guest used `10.0.2.15`. The address
`10.0.2.100` is the destination QEMU forwards.

```sh
sudo usbip --tcp-port=3240 attach -r 10.0.2.100 -b cfbk-emu
sudo usbip port
```

### Check and release the import

On the emulator host, run `cfbk-emu status trial` again. These fields
came from a macOS host after the first successful Linux guest import.

```json
{
  "host": false,
  "listening": true,
  "usb": true,
  "ready": false,
  "attachment": 1,
  "interfaces": [],
  "hid": null,
  "reader": null
}
```

This is a working connection. The [local example scripts](integrations.md)
look up handles using the owner, so they cannot select a guest handle.
Run your application inside the guest. On the host use
`cfbk-emu prompt trial` to inspect a pending button request and
`cfbk-emu touch trial` to confirm it.

For a quick check, use a Linux guest with Python and `fido2` 2.x already
installed. Wait for enumeration and make sure the virtual key is the
only FIDO device visible to the guest. This reads `GetInfo` directly
through the guest's HID driver.

```sh
python3 - <<'PY'
from fido2.ctap2 import Ctap2
from fido2.hid import CtapHidDevice

key, = CtapHidDevice.list_devices()
with key:
    print(key.descriptor.path)
    print(Ctap2(key).info.versions)
PY
```

In the test VM the path was `/dev/hidraw1` and the list included
`FIDO_2_1`. If Python reports too few or too many values to unpack,
check how many FIDO interfaces the guest account can open.

Close the application handle. On the importer, run `sudo usbip port`
again and match the endpoint and bus ID. Port numbers can be reused.
If **00** is still the port for this key, detach it with the command
below. Otherwise use the current port for your key.

```sh
sudo usbip detach -p 0
```

Expect `usb` to return to false on the host. To reconnect, repeat the
attach command and rediscover the device on the importer. In the
Linux ARM64 guest both Native and Picoem answered `GetInfo` on
attachments 1 and 2. When finished, detach the last import, close
any forward and run `cfbk-emu stop trial` on the emulator host.

## QEMU and usbredir

Use this route if the guest should see an ordinary device on a virtual
USB controller. The guest needs no USB/IP client or network connection.
On a **Unix host**, check the exact QEMU executable you will use.
This example assumes an x86-64 guest.

```sh
qemu-system-x86_64 -device help | grep usb-redir
```

If the output is empty or QEMU reports `'usb-redir' is not a valid
device model name`, use a build with USB redirection support or
[forward USB/IP](#forward-to-a-qemu-guest). The presence of `qemu-xhci`
alone is insufficient.

From a directory you own, create a private socket directory. Use a
short, unused path. Start the key before QEMU.

```sh
mkdir -m 700 sockets
cfbk-emu start --name trial --usbredir "$PWD/sockets/key"
cfbk-emu status trial
```

Look for `transport` set to `usbredir` and `listening` true.
`export_port` is zero here. QEMU connects to the socket path.

For an existing VM, add the last three options to its launch command.
If you already have an xHCI controller, use its bus ID and omit the
extra controller. The complete example below boots a disposable
`guest.qcow2` with a virtio disk and networking disabled.

```sh
qemu-system-x86_64 -m 2048 -snapshot -nic none \
  -drive file=guest.qcow2,format=qcow2,if=virtio \
  -device qemu-xhci,id=cfbkusb \
  -chardev "socket,id=key,path=$PWD/sockets/key" \
  -device usb-redir,bus=cfbkusb.0,chardev=key,id=cfbkkey
```

Check the guest's USB device list and open the expected interface
there. On Linux, `lsusb` can confirm enumeration and a FIDO or PC/SC
client can exercise the key. A guest USB reset reaches the device
through usbredir.

To unplug, release the redirected device and its socket in your VM
manager or shut down the guest. Check that the host reports `usb`
false before reconnecting QEMU to the same socket. Stop the key with
`cfbk-emu stop trial` when done.

Linux QEMU with a Linux ARM64 guest passed HID and PC/SC checks on
both engines. The local macOS QEMU build lacked `usb-redir`, so the
Mac-to-guest check used USB/IP. For other guests verify the controller
and class drivers in that OS. See [tested combinations](compatibility.md).
