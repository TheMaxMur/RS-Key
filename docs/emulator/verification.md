<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Test verification and retry budgets

To test a website, require user verification (UV) and check the
signed assertion at the server. To test PIN retries or a PIN change,
use a disposable key and talk to it directly. A browser can reuse a
verification token, so counting browser prompts can give you the
wrong answer.

| Question | Where to check |
| --- | --- |
| Did the key accept the PIN? | The relevant `ClientPIN` reply in **Events** |
| Did the key verify the user for this sign-in? | **User verified** on the final `GetAssertion` reply |
| Did the website accept the sign-in? | The relying party's signature check, UV policy and signed-in state |
| How many guesses remain? | [Read the retry counter](#check-a-wrong-pin-and-change-it) directly |

## Client PIN

Use [pin.toml](profiles.md#give-alice-a-test-pin) from [Create a device profile](profiles.md).
It sets Client PIN `04829071`, minimum length 6 and `always_uv = true`.
The site's UV requirement and the key's policy are independent. In
this exercise both require verification.

1. Follow the [local site setup](first-key.md#start-the-sample-site)
   with Python and `fido2` 2.x. Start the server with `python site.py --uv`.
   If a previous server is running, stop it first. Expect
   `http://localhost:8765 UV required`.
2. In a second terminal, start a temporary button key from the
   directory containing `pin.toml`. Open the window on the same key.

```sh
cfbk-emu start --name trial --profile pin.toml
cfbk-emu attach trial
```

Open [localhost](http://localhost:8765), choose **Register** and
select the security key. Enter the test PIN when the client asks.
Read each prompt and confirm the operation you started. Once the site
says Alice is registered, choose **Sign in**.

### Why did it ask for a second touch?

Filter **Events** by `ClientPIN`, then clear the filter and find
`GetAssertion`. The client can request authorization to use the PIN
and then ask the key to sign. Each operation can ask for its own
confirmation.

[![A refused PIN request leaves the site signed out. On retry the key issues a PIN token and signs an assertion with UP and UV set](../images/emulator/pin-uv.svg)](../images/emulator/pin-uv.svg)

Here the Python FIDO client used the same local relying party with
UV required. On the Native button key we denied the first request
for presence at **#65**. **#66** returned `27` for `ClientPIN`. There
was no assertion to verify and the account stayed signed out.

On retry, **#75** authorized the client. A preliminary check completed
at **#79**. The client then sent **#80** and the key requested presence
again. Approving that prompt produced **#84**.

[![GetAssertion response 84 for localhost shows success, a 71-byte signature, User present true and User verified true](../images/emulator/uv-accepted.png)](../images/emulator/uv-accepted.png)

The Picoem button key needed one confirmation for the successful
sign-in in the same test. Both runs ended with a verified signature,
`UP true` and `UV true`. Use those results as the test condition.
The number of prompts can change with the client, backend and token
state.

In the browser, look for **Signature verified · UP true · UV true**
and **signed in**. For a refusal test, sign out, try again and
[decline the prompt](desktop/input.md#button). Cancel any remaining
browser chooser and check that Alice stayed signed out.

Stop this key with `cfbk-emu stop trial`. Restart the sample server
before registering a different device. It keeps one account in memory.

## Check a wrong PIN and change it

Save `check_pin.py` below and [pin.toml](profiles.md#give-alice-a-test-pin)
in the same directory. Use the Python environment from the site
exercise. You need a working local USB connection. Close the site
and disconnect other test clients before running the script.

<details id="check-pin-py">
<summary><code>check_pin.py</code> — check a rejected PIN, change it and verify the new PIN</summary>

```python
"""Exercise the documented test PIN on a new temporary cfb-Key."""

import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess

from fido2.ctap import CtapError
from fido2.ctap2 import ClientPin, Ctap2
from fido2.hid import open_device


def run(*args):
    return subprocess.check_output(["cfbk-emu", *args])


def check(device):
    ctap = Ctap2(device)
    info = ctap.info
    if not (info.options.get("clientPin") and info.options.get("alwaysUv")
            and info.min_pin_length == 6):
        raise RuntimeError("Expected the PIN policy from pin.toml")

    pin = ClientPin(ctap)

    def verify(value):
        pin.get_pin_token(value, ClientPin.PERMISSION.GET_ASSERTION, "localhost")

    before = pin.get_pin_retries()[0]
    if before < 3:
        raise RuntimeError("Too few attempts left")
    try:
        verify("04829072")
    except CtapError as error:
        if error.code != CtapError.ERR.PIN_INVALID:
            raise
    else:
        raise RuntimeError("Unexpected success with the wrong PIN")

    after = pin.get_pin_retries()[0]
    print(f"PIN_INVALID, retries {before} -> {after}")
    if after != before - 1:
        raise RuntimeError("Expected one fewer retry")

    verify("04829071")
    pin.change_pin("04829071", "57820164")
    verify("57820164")
    print("Original PIN accepted, PIN changed, new PIN accepted")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", choices=["native", "picoem"], nargs="?", default="native")
    args = parser.parse_args()
    name = "pin-" + secrets.token_hex(4)
    profile = Path(__file__).with_name("pin.toml")
    run("start", "--name", name, "--backend", args.backend, "--profile", profile, "--auto")
    try:
        status = json.loads(run("status", name))
        path = status["hid"]
        if not status["ready"] or not path:
            raise RuntimeError("No local FIDO interface for the temporary key")
        with open_device(path.encode() if os.name == "nt" else path) as device:
            check(device)
    finally:
        run("stop", name)


if __name__ == "__main__":
    main()
```

</details>

```sh
python check_pin.py native
python check_pin.py picoem
```

Each command creates a new temporary button key, uses the HID path
reported for that key and stops it on exit. The script enables
automatic presence for the PIN operations. Run it on an isolated
test host with the unmodified example profile. No SDK or browser is
required.

Both backends printed the following on fresh keys.

```text
PIN_INVALID, retries 8 -> 7
Original PIN accepted, PIN changed, new PIN accepted
```

The script checks the PIN policy in GetInfo, tries `04829072` once
and reads the counter **before** trying the right PIN. It then verifies
`04829071`, changes it to `57820164` and obtains a fresh token with the
replacement. The file stays unchanged for the next run.

[![A separate Native session shows a one-byte ClientPIN error 31 Incorrect PIN and masks the private request](../images/emulator/invalid-pin.png)](../images/emulator/invalid-pin.png)

In this manual capture, **#44** returned `31`. Compare the
[successful exchange after the change](../images/emulator/valid-pin.png).
The status in that reply is `00`. Neither exchange exposes the PIN
in the hex panel.

### Recover from a block

| CTAP reply | What happened | What to do |
| --- | --- | --- |
| `27` Operation denied | The user refused the operation | Start a new attempt in the client |
| `31` PIN invalid | The key rejected the PIN | Read the remaining budget before another attempt |
| `34` PIN authentication blocked | The key requires a power cycle | Stop sending PINs. Use **Restart**, reopen the HID path and check the budget |
| `32` PIN blocked | The persistent retry budget is exhausted | Discard the temporary test key and start fresh, or [fork a clean snapshot](snapshots.md) |

A USB disconnect alone does not replenish retries. If a timeout
occurs, check the last prompt, the USB status and the site before
sending anything else. A client timeout can happen before the device
deadline. For a deliberate timeout, leave one prompt unanswered and
check that the site remains signed out.

## Verify on the display

Save the following as `screen.toml`. The device PIN unlocks the screen.
The FIDO PIN verifies the user during a FIDO operation.

```toml
version = 1

[build]
board = "waveshare-rp2350-touch-lcd-2.8"

[device]
pin = "681902"

[fido]
pin = "481930"
```

In the editor choose **Board & USB → Touchscreen**, then set
[**Screen PIN** and **FIDO Client PIN**](../images/emulator/screen-pins.png)
under **PINs & secrets**. In the terminal, the board comes from the
profile.

```sh
cfbk-emu start --name panel --profile screen.toml
cfbk-emu attach panel
```

### Unlock before opening a client

[![The Native display says Locked and Touch to unlock while the desktop reports a PIN request](../images/emulator/unlock-display.png)](../images/emulator/unlock-display.png)

Tap the locked screen and enter **681902**. Wait for the key to
become ready. In the Picoem run, `status` initially showed
`ready=false` and `hid=null`. After unlock, `ready` became true and
the owner reported a HID path. Native already had a path on the
locked screen. Check the screen as well as the connection.

### Recognize a FIDO prompt

Start the local site with `--uv` and register again. These frames
show the Native display during an operation with built-in verification.

[![The key asks Allow host access while the event stream shows ClientPIN traffic](../images/emulator/uv-access.png)](../images/emulator/uv-access.png)

**Allow host access?** Hold to approve only if you just started
the operation. The next screen names the PIN it needs.

[![The firmware keypad is labelled FIDO PIN. The previous host access prompt has closed](../images/emulator/uv-keypad.png)](../images/emulator/uv-keypad.png)

**FIDO PIN.** Enter **481930** on the key and tap the check mark.
For registration, verify the domain on the
[save screen](../images/emulator/uv-register.png) and tap **Save**.
For sign-in, read the domain again before holding to approve.

[![Sign in to localhost with Deny and Hold to approve on the firmware screen](../images/emulator/uv-sign-in.png)](../images/emulator/uv-sign-in.png)

**Test a refusal.** On the next sign-in, deny at the FIDO PIN prompt.
Check that the account stays signed out. Start a new sign-in, answer
the new prompts and check the verified signature and both flags.
This sequence worked with the Python FIDO client on Native and
Picoem. A browser may instead ask for the Client PIN in its own
dialog.

Stop the key with `cfbk-emu stop panel`. To repeat with Picoem, add
`--backend picoem` to the start command. For browser automation see
[Playwright](sdk/playwright.md#require-user-verification).
PIV, OpenPGP and OATH use [their own credentials](reference/profile.md#application-settings).
