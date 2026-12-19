<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Read the OTP keyboard and raw USB device

The FIDO HID path is only one interface on the key. Request additional
interfaces explicitly when your project uses them. These examples use
guest commands. Replace `exec` with your image invocation when testing
your own dependencies.

## OTP HID status

Save this as [status.py](https://github.com/TheMaxMur/RS-Key/blob/develop/tools/lab/examples/otp/status.py). It reads a keyboard feature report with the
Linux HID API. It does not type an OTP into the host desktop.

```python
{{#include ../../tools/lab/examples/otp/status.py}}
```

```sh
rs-key-lab --otp-hid exec -- python3 -c "$(cat status.py)"
```

Look for `OTP status 8 bytes` and a firmware version. The script checks
that the selected node differs from the FIDO path. Without `--otp-hid`,
the keyboard variable is absent. Lab only selects a keyboard with the
same USB parent as the virtual FIDO interface.

## Inspect the USB descriptors

Save this as `interfaces.py` on the host. It opens the address supplied
by Lab and prints each interface's number and class.

```python
import os
from pathlib import Path
import usb.core

path = Path(os.environ["RSK_LAB_USB"])
bus, address = map(int, path.parts[-2:])
key = usb.core.find(bus=bus, address=address)
if key is None:
    raise SystemExit("Virtual device disappeared")
for interface in key.get_active_configuration():
    print(interface.bInterfaceNumber, hex(interface.bInterfaceClass))
```

```sh
rs-key-lab --usb exec -- python3 -c "$(cat interfaces.py)"
```

On the standard composite key, look for HID class `0x3` and smart card
class `0xb`. Descriptor inspection does not prove that the installed
card driver can perform a transaction. Use [the PC/SC test](cards.md)
for that. Run tests that exclusively claim an interface in a separate
session from clients that need its kernel or user-space driver.

After a reconnect, discard handles and inspect the
[available paths](environment.md) again. For a test that requires a
fresh USB address start a new guest.
