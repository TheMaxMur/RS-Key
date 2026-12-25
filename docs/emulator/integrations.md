<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Use HID and PC/SC

<a id="open-the-device-from-an-application"></a>One virtual key can expose
several interfaces. Use FIDO HID to ask what the authenticator supports,
PC/SC to talk to a card applet, or OTP HID to read a keyboard feature
report. Each example below opens only the interface named by the running
key. You can run them independently of the browser demo.

| Check | File | Package |
| --- | --- | --- |
| [FIDO](#read-fido-capabilities) | [get_info.py](#get-info-py) | `fido2` 2.x |
| [PIV](#select-piv-with-pcsc) | [select_piv.py](#select-piv-py) | `pyscard` |
| [OTP on Linux](#read-otp-status-on-linux) | [otp_status.py](#otp-status-py) | None |

Choose a file above and copy its code into a file with that name.
Run the client on the same host and under the same account as the
emulator.

## Connect one key

If a key is already running, keep it and check `cfbk-emu status alice`.
Use the name shown in the sidebar. For example, run
`python get_info.py default` if you started `default` in the desktop app.
The scripts use `alice` when you omit the name.

For a new key, choose **one** start command.

```sh
cfbk-emu start --name alice
```

If you plan to use PC/SC, use this command instead. It also exposes
both HID interfaces on the default profile.

```sh
cfbk-emu start --name alice --wait-pcsc
```

Run `cfbk-emu status alice`. Look for `"ready":true` and the field your
client needs. These values came from one Native key in a Linux VM.

```json
{
  "ready": true,
  "hid": "/dev/hidraw1",
  "otp_hid": "/dev/hidraw0",
  "reader": "cfb-Key (cfb-key-emu) 00 00"
}
```

Here `hidraw0` is the keyboard. Opening the first HID node would send
FIDO traffic to the wrong interface. On macOS, the HID values are
IORegistry entry IDs. Windows returns device paths. Always read the
[latest status](connections.md) after reconnecting.

An export with no local attachment has no local handles. For a key
imported into another OS, [select the device there](external-usb.md).

## Prepare Python

Use an existing Python 3 environment or create one in the directory
where you saved the script. Skip this step if your environment already
has the dependencies you need.

**Linux and macOS**

```sh
python3 -m venv .venv
source .venv/bin/activate
```

**Windows PowerShell**

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, use `.\.venv\Scripts\python.exe` in
place of `python` below. You can also reuse the environment from
[the sample site](first-key.md#start-the-sample-site).

## Read FIDO capabilities

Save this client as `get_info.py`. The request needs no PIN, touch
or registration.

<a id="get-info-py"></a>

**`get_info.py`**

```python
"""Read GetInfo from one locally attached cfb-Key instance."""

import json
import os
import subprocess
import sys

from fido2.ctap2 import Ctap2
from fido2.hid import open_device

name = sys.argv[1] if len(sys.argv) > 1 else "alice"
status = json.loads(subprocess.check_output(["cfbk-emu", "status", name]))
path = status["hid"]
if not status["ready"] or not path:
    sys.exit(f"{name} has no ready local FIDO interface")

with open_device(path.encode() if os.name == "nt" else path) as key:
    info = Ctap2(key).info
    print("Versions:", ", ".join(info.versions))
    print("Client PIN:", info.options.get("clientPin", "unsupported"))
```

```sh
python -m pip install "fido2>=2,<3"
python get_info.py alice
```

On the default key, expect output like this.

```text
Versions: U2F_V2, FIDO_2_0, FIDO_2_1, FIDO_2_3
Client PIN: False
```

`False` means the key supports Client PIN and has none configured.
The script prints `unsupported` if the option is absent. See
[PINs and verification](verification.md) to test a configured key.

[![GetInfo selected in Events with the response decoded into versions, extensions and algorithms](../images/emulator/info.png)](../images/emulator/info.png)

### How the client chooses the FIDO device

`open_device` takes the path from the running instance. On Windows,
`python-fido2` expects bytes. Constructing `Ctap2` already issues
`GetInfo`, so the example reads the cached `info` property.

If opening the path fails, check [Linux hidraw permissions](install/linux.md#fix-hid-access)
or [macOS USB attachment](install/macos.md#trace-a-missing-key).
On Windows an ordinary browser can work while
[direct FIDO HID access](install/windows.md#use-the-key-with-windows-applications)
requires an elevated diagnostic client. Keep your browser in its
normal user session.

## Select PIV with PC/SC

Start with `--wait-pcsc` or check **Wait for PC/SC** in the desktop.
Close other smart card clients before opening the reader. With a
default key started for HID alone, `reader` can be null even when
the OS has found a CCID interface.

Check smart card support on [Linux](install/linux.md#use-smart-cards),
[macOS](install/macos.md#use-smart-cards) or
[Windows](install/windows.md#use-smart-cards). Save this client as
`select_piv.py`.

<a id="select-piv-py"></a>

**`select_piv.py`**

```python
"""Select PIV on the PC/SC reader of one locally attached cfb-Key instance."""

import json
import subprocess
import sys

from smartcard.System import readers

name = sys.argv[1] if len(sys.argv) > 1 else "alice"
status = json.loads(subprocess.check_output(["cfbk-emu", "status", name]))
if not status["ready"] or not status["reader"]:
    sys.exit(f"{name} needs a local reader. Start with --wait-pcsc")

matches = [reader for reader in readers() if str(reader) == status["reader"]]
if len(matches) != 1:
    sys.exit("Expected one matching PC/SC reader. Check the current connection")

card = matches[0].createConnection()
card.connect()
try:
    aid = bytes.fromhex("A000000308000010000100")
    _, sw1, sw2 = card.transmit([0, 0xA4, 4, 0, len(aid), *aid])
    print(f"PIV SELECT: {sw1:02X}{sw2:02X}")
    if (sw1, sw2) != (0x90, 0):
        sys.exit("PIV selection failed")
finally:
    card.disconnect()
```

```sh
python -m pip install pyscard
python select_piv.py alice
```

Expect `PIV SELECT: 9000`. This confirms that the client opened the
reader, connected to the card and selected PIV. The command needs no PIN
and leaves the applet's keys unchanged.

The command starts with `00 A4 04 00`, followed by the length and
application identifier (AID). The last two response bytes form the
status word. If you get a different word, check the selected AID,
[enabled applets](reference/profile.md) and
[the matching CCID exchange](desktop/exchanges.md#ccid-and-card-applications).
If the connection failed before SELECT, check the reader and card
service first.

## Read OTP status on Linux

Save the following as `otp_status.py`. It reads a feature report through
Linux hidraw without generating or typing a one-time password.

<a id="otp-status-py"></a>

**`otp_status.py`**

```python
"""Read the OTP firmware version through Linux hidraw."""

import fcntl
import json
import subprocess
import sys

HIDIOCGFEATURE_9 = 0xC0094807
name = sys.argv[1] if len(sys.argv) > 1 else "alice"
status = json.loads(subprocess.check_output(["cfbk-emu", "status", name]))
path = status["otp_hid"]
if not status["ready"] or not path or path == status["hid"]:
    sys.exit(f"{name} needs a separate local OTP interface")

report = bytearray(9)
with open(path, "rb+", buffering=0) as keyboard:
    count = fcntl.ioctl(keyboard, HIDIOCGFEATURE_9, report)
version = report[2:5]
if count != len(report) or not any(version):
    sys.exit("Missing OTP firmware version")
print("Firmware:", ".".join(map(str, version)))
```

```sh
python otp_status.py alice
```

On the default Linux test key the script printed `Firmware: 5.8.0`.
This is the version reported by the OTP interface. Use
`cfbk-emu --version` for the application version.

The ioctl requests a nine-byte HID feature report, including the
report ID. The three bytes at offsets 2 through 4 give the firmware
version. Check permissions on `otp_hid` even if FIDO already works.

Local attachment suppresses OTP keystrokes. The test-only
`CFBK_EMU_KEYBOARD=isolated` setting requires an external USB consumer,
OTP HID and physical button mode. Keep that keyboard isolated from
interactive desktops.

## Inspect USB descriptors

On Linux, start from the current `hid` value. In the example above it
was `/dev/hidraw1`. Replace `hidraw1` with the last part of your path.

```sh
usbip port
readlink -f /sys/class/hidraw/hidraw1/device
```

In our Linux VM the path contained `/usb1/1-1/1-1:1.1/`. The parent
`1-1` matched the port with an export URL ending in `/cfbk-emu`.
Use your own parent in the following commands.

```sh
cat /sys/bus/usb/devices/1-1/busnum
cat /sys/bus/usb/devices/1-1/devnum
cat /sys/bus/usb/devices/1-1:*/bInterfaceClass
```

The local bus and device numbers were `1` and `2`. With usbutils
installed, that gives `lsusb -s 001:002 -v`. The **remote bus/dev**
line in `usbip port` showed `001/001` for the same key. Use the local
numbers for `lsusb`.

The three classes were `03`, `03` and `0b`. Both FIDO and OTP use HID
(`03`), so the class alone cannot tell you which path to open. The
third interface is the smart card reader (`0b`).

Compare these descriptors with `build.interfaces` in the status record.
A [profile](reference/profile.md) can omit an interface. The top-level
`interfaces` lists the handles the emulator watches for this connection.
For exclusive access, use a [separate USB consumer](external-usb.md)
so your test does not compete with an OS driver.

## Finish or run another check

You can run the examples against the same key in any order. If you
disconnect it, the scripts stop when the requested interface disappears.
Reconnect and run the script again to pick up the current path.

To [run your own tests](existing-tests.md), leave the key running.
When you finish, close client handles and run `cfbk-emu stop alice`.
