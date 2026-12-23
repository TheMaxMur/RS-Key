<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Test verification and retry budgets

Use a fresh disposable key for failures. Start the [local site](first-key.md)
with `python site.py --uv`. This requests UV at registration and sign-in.
The server verifies the assertion before showing **Signature verified**.
Look for both **UP true** and **UV true**.

## Client PIN

Start `rsk-emu start --name trial --auto --profile pin.toml` using the
[test profile](profiles.md). Automatic presence approves the PIN change
below. Use it only on an isolated host. For manual testing omit `--auto`
and confirm the change when the key asks. In a compatible client enter the PIN when
asked. Use **Events → ClientPIN** to distinguish the PIN protocol from
the subsequent MakeCredential or GetAssertion. A browser can cache a
verification token. Force a new client session for a negative test.

For a reproducible check, install python-fido2 2.x and run this in the
same OS. First stop the browser test. The script selects the exact FIDO
path, reads the budget, makes **one** incorrect attempt, changes the PIN
and verifies the replacement. It assumes a freshly created `trial` with
the specified test PIN. Discard the device afterwards.

```python
import json, os, subprocess
from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2, ClientPin
from fido2.hid import CtapHidDevice

s = json.loads(subprocess.check_output(["rsk-emu", "status", "trial"]))
device, = [d for d in CtapHidDevice.list_devices()
           if os.fsdecode(d.descriptor.path) == s["hid"]]
try:
    pin = ClientPin(Ctap2(device))
    before = pin.get_pin_retries()[0]
    if before < 3:
        raise RuntimeError("Use a fresh test key")
    permission = ClientPin.PERMISSION.GET_ASSERTION
    def verify(value):
        pin.get_pin_token(value, permission, "localhost")
    try:
        verify("04829072")
    except CtapError as error:
        if error.code != CtapError.ERR.PIN_INVALID:
            raise
    else:
        raise RuntimeError("Wrong PIN accepted")
    print(before, pin.get_pin_retries()[0])
    verify("04829071")
    pin.change_pin("04829071", "57820164")
    verify("57820164")
finally:
    device.close()
```

On a fresh button key the script printed `8 7` on both backends.
Check the reduced budget before the successful verification.

[![ClientPIN reply 44 reports Incorrect PIN, with no PIN value shown](../images/emulator/invalid-pin.png)](../images/emulator/invalid-pin.png)

In this Native session **#44** returned status `31` for the wrong PIN.
After the correct PIN, change and fresh verification, the final
ClientPIN exchange returned `00`. The inspector hides the private data.

[![Final successful ClientPIN exchange after changing the test PIN](../images/emulator/valid-pin.png)](../images/emulator/valid-pin.png)

On a temporary block, stop sending PINs and power cycle the test device.
On exhaustion discard this copy and [fork a clean snapshot](snapshots.md).
A disconnect alone need not reset persistent counters.
Finish with `rsk-emu stop trial`.

## Verify on the display

Use this profile as `screen.toml`. Leave `--board` off the launch command.

```toml
version = 1

[build]
board = "waveshare-rp2350-touch-lcd-2.8"

[device]
pin = "681902"

[fido]
pin = "481930"
```

Run `rsk-emu start --name trial --profile screen.toml` and
`rsk-emu attach trial`. Unlock the screen with the **device** PIN. During
a FIDO prompt use the **FIDO** PIN. Confirm the requested save or hold.
The device can perform verification internally. Try declining one
prompt, cancelling the browser request and signing in again. For a
timeout test let the prompt expire. In both cases check that Alice stayed
signed out before retrying. [Automate this with Playwright](sdk/playwright.md).

PIV, OpenPGP and OATH each have [separate credentials](reference/profile.md).
An unlocked screen alone does not establish that the RP received UV.
