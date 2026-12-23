<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Linux

Use a build for your machine. `uname -m` prints `x86_64` on 64-bit Intel and
AMD, or `aarch64` on ARM64. Extract the matching Linux archive into a user
directory, run `./rsk-emu --version` there and add that directory to PATH.
Check `ldd ./rsk-emu` for missing libraries if the executable won't start.

With Nix flakes, run `nix shell .#rsk-emu` from the repository root.
This gives the shell both boards and both backends. For a permanent install
use `nix profile install .#rsk-emu`. See [building an archive](source.md)
for a system without Nix.

To check the archive before configuring USB, open a shell in the
extracted directory. The archive used here contains `rsk-emu` and
`LICENSE`. The following commands need no access to the host USB bus.

```sh
./rsk-emu --version
./rsk-emu start --name trial --export-only
./rsk-emu status trial
./rsk-emu step trial
./rsk-emu stop trial
```

Look for `listening=true` and `ready=false`. The marker should return
a step number. Repeat with `--backend picoem` on the start line.
If even `--version` fails, check `ldd` first. In the
[x86-64 Ubuntu check](windows.md#choose-the-side-of-the-wsl-boundary)
the loader needed `libpcsclite.so.1` before either backend could run,
even with USB import disabled.

## Connect to local applications

Run `usbip port` before starting the key. Keep the output so you can
identify the new port even if another developer has a device attached.
Three different permissions matter here.

| Symptom | Check as the user running the application |
| --- | --- |
| The attach command fails | Check the kernel module and permission to import a device |
| The port appears but FIDO enumeration fails | Check the ACL on the specific `hidraw` path |
| FIDO works but a PIV test cannot open a reader | Check pcscd and the CCID driver in the application's OS |

Giving a service account permission to run the USB/IP importer does
not grant its tests read and write access to HID.

The importing kernel needs the virtual host controller. In a VM run these
commands **inside the VM that runs your application**. Install your
distribution's USB/IP client, matching kernel modules, pcscd and libccid.
On Debian the packages include `usbip`, `pcscd` and `libccid`.

```sh
sudo modprobe vhci_hcd
usbip version
usbip port
rsk-emu doctor
```

Look for `"host":true` in the JSON. That checks prerequisites. The actual
attach also needs permission. With a configured non-interactive sudo rule
for the USB/IP client, run the following as your regular user.

```sh
rsk-emu start --name probe --sudo-usbip --wait-pcsc
rsk-emu status probe
usbip port
```

The owner runs `sudo -n usbip`. It cannot answer a password prompt.
Omit `--sudo-usbip` when the runner already has attach permission.
Avoid starting the desktop as root. If you have no attach permission,
[use a separate consumer](../external-usb.md).

Match bus ID `rsk-emu` and the loopback export port to the new VHCI
port. Read `hid` in status and run `getfacl /dev/hidrawN` with that
node. Check the user or group that actually runs the tests. For the
standard IDs, a local seat can use this example udev rule. Restrict its
scope further on a machine with physical keys sharing these IDs.

```text
SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1209", ATTRS{idProduct}=="f1d2", TAG+="uaccess"
```

Install local rules before the seat ACL rules, reload with
`sudo udevadm control --reload-rules` and reconnect. A service user may
need an administrator-assigned group and a matching group rule instead.
For `reader` check `systemctl status pcscd.socket` on systemd machines and
make sure the CCID driver recognizes your IDs.

```sh
rsk-emu stop probe
usbip port
```

Only the port you identified should disappear. Here is an excerpt
from a Linux ARM64 VM after importing the Native key and running the
[interface checks](../integrations.md).

```text
Port 00: <Port in Use> at Full Speed(12Mbps)
       Generic : unknown product (1209:f1d2)
['U2F_V2', 'FIDO_2_0', 'FIDO_2_1', 'FIDO_2_3']
9000
Firmware 5.8.0
```

[![Port 00 and interface results before stop, followed by an empty port list](../../images/emulator/linux-port.png)](../../images/emulator/linux-port.png)

The check used the name `alice`. The loopback port belongs to that
session. The label `unknown product` comes from the local USB name
database. The application still received a valid GetInfo response,
a PIV status word of `9000` and the OTP firmware version.

The measured FIDO path was `/dev/hidraw1`, OTP was `/dev/hidraw0`
and the reader was `RS-Key (rs-key-emu) 00 00`. Port 00 and the HID
node disappeared after stop. Use the paths reported on your system.
Continue to [first sign-in](../first-key.md). For a port without a usable HID see
[USB diagnostics](../troubleshooting.md).
