<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Open the device from an application

Start `rsk-emu start --name alice --wait-pcsc`. Run these checks as the
same user in the same OS. They select one interface from the running
key. Install python-fido2 2.x and pyscard for the Python examples.
Close other card clients first.

## Read FIDO capabilities

```python
import json, os, subprocess
from fido2.ctap2 import Ctap2
from fido2.hid import CtapHidDevice

s = json.loads(subprocess.check_output(["rsk-emu", "status", "alice"]))
key, = [d for d in CtapHidDevice.list_devices()
        if os.fsdecode(d.descriptor.path) == s["hid"]]
try:
    print(Ctap2(key).get_info().versions)
finally:
    key.close()
```

Expect FIDO versions including `FIDO_2_1` on the default key. A missing
match means you should re-read status and check the HID permissions.
Never fall back to the first device.

## Select PIV with PC/SC

```python
import json, subprocess
from smartcard.System import readers

s = json.loads(subprocess.check_output(["rsk-emu", "status", "alice"]))
reader, = [r for r in readers() if str(r) == s["reader"]]
card = reader.createConnection()
card.connect()
try:
    aid = bytes.fromhex("A000000308000010000100")
    _, sw1, sw2 = card.transmit([0, 0xA4, 4, 0, len(aid), *aid])
    print(f"{sw1:02X}{sw2:02X}")
    assert (sw1, sw2) == (0x90, 0)
finally:
    card.disconnect()
```

Look for `9000`. If a reader appears before the card is ready, check
the [connection state](connections.md). Enable CCID and the PIV applet.

## Read OTP status on Linux

This example uses Linux hidraw. It reads a feature report without typing
a code. Run beside the key owner with permission for the OTP node.

```python
import fcntl, json, subprocess

s = json.loads(subprocess.check_output(["rsk-emu", "status", "alice"]))
assert s["otp_hid"] and s["otp_hid"] != s["hid"]
report = bytearray(9)
with open(s["otp_hid"], "rb+", buffering=0) as keyboard:
    count = fcntl.ioctl(keyboard, 0xC0094807, report)
assert count == 9 and any(report[2:5])
print("Firmware", ".".join(map(str, report[2:5])))
```

Local host attachment suppresses OTP keystrokes. For an isolated consumer
that reads reports directly, the test-only `RSK_EMU_KEYBOARD=isolated`
setting also requires external USB, OTP HID and physical button mode.
Never import that keyboard into an interactive desktop.

## Inspect USB descriptors

On Linux find the exact virtual bus and device with `usbip port` and
`lsusb`. Run `lsusb -s BUS:DEVICE -v` with those two numbers. Compare
the interface descriptors with `status.build.interfaces`. When writing
a direct USB test, avoid claiming a HID or CCID interface already in
use by the OS. Use a separate [USB/IP consumer](external-usb.md) for
exclusive enumeration.

Finish with `rsk-emu stop alice`. The test scripts belong in the
consumer's project. The checkout's `tests/compat/guest/examples`
contains stand-alone clients for comparison.
