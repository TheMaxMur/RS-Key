<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Run existing tests

<a id="use-an-existing-usb-test"></a>If your tests already work with a
physical USB key, start a virtual key and run the same test command
from your project. You can keep your existing test runner, dependencies
and working directory. This path requires no cfb-Key checkout or SDK.

For a quick check, unplug physical keys and use a disposable account.

1. In Terminal A, run `cfbk-emu start --name alice` with an unused name.
2. In Terminal B, run the usual command in your project, such as `cargo test`.
3. When the test requests a touch, run `cfbk-emu touch alice` in A.
4. Check the result in B, then run `cfbk-emu stop alice` in A.

If you already connected a key, skip the start command and use its name.
For a smart card test, [start with PC/SC](#connect-the-key-in-terminal-a).

[![Terminal A starts and controls a virtual key. In Terminal B your test uses the host's FIDO HID, PC/SC or OTP HID interface and returns its own result.](../images/emulator/test-process.svg)](../images/emulator/test-process.svg)

Use the OS where your application runs. For example, a Windows browser
needs a key attached to Windows. A test inside a VM needs a key
[attached to the guest](external-usb.md). Finish
[USB setup](overview.md#start-here) on the receiving side first.

## Connect the key in Terminal A

Run `cfbk-emu list` to see which keys are running. To reuse a key from
[the browser exercise](first-key.md), check its status and keep it
running. For a test that expects a blank key, start a fresh one.

```sh
cfbk-emu start --name alice
cfbk-emu status alice
```

For a smart card test, start with `cfbk-emu start --name alice --wait-pcsc`
instead. The desktop equivalent is **New key → Wait for PC/SC → Start key**.
Leave **Export only** off for a local application.

Wait for `"ready":true` and look for the specific interface your test
uses. If the test opens the first key it finds, disconnect other keys
before running it. If it accepts a device selector, give it the current
value from `status`.

| Your test uses | Select | Quick check |
| --- | --- | --- |
| Browser WebAuthn | External USB security key in the chooser | [Register and sign in](first-key.md) |
| CTAP or libfido2 | `hid` | [GetInfo](integrations.md#read-fido-capabilities) |
| PIV, OATH or OpenPGP through PC/SC | `reader` | [Select PIV](integrations.md#select-piv-with-pcsc) on a default key |
| OTP feature reports | `otp_hid` | [Read the firmware version](integrations.md#read-otp-status-on-linux) on Linux |

## Run your project in Terminal B

Open a second terminal in your own checkout. Run your usual command,
such as `cargo test`, `pytest` or `npm test`. If your runner executes
tests in parallel, start with one test that uses the key. Two tests
sharing a device can compete for the same prompt or change the same
stored credentials.

When a test asks you to touch the key, leave it running. In Terminal A
check the current prompt.

```sh
cfbk-emu prompt alice
```

For a Native button key, look for `"kind":"presence"` and the actions
`touch` and `deny`. Answer **once** with `cfbk-emu touch alice` or click
**Confirm** in the window. To test refusal, use `cfbk-emu deny alice`
or **Deny** on a fresh prompt. If the result is `null`, check
[Events](desktop/events.md) before sending input.

The outcome to check is the assertion or exit code in **Terminal B**.
A successful `touch` only tells you the key accepted the input.
Your application may still reject the response.

## Try a complete test without a project

Save the script below as `check_key.py`. It opens the specified HID path
with `python-fido2`. The script registers a disposable
credential for `example.test`, requests an assertion and verifies the
signature with the registered public key. It uses no browser or server.

<details id="check-key-py">
<summary><code>check_key.py</code> — register and verify a credential over FIDO HID</summary>

```python
"""Register and verify a credential on a disposable FIDO2 button key."""

import argparse
import os
from hashlib import sha256

from fido2.cose import ES256
from fido2.ctap2 import Ctap2
from fido2.hid import open_device
from fido2.webauthn import PublicKeyCredentialType

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("hid", help="HID path of the test key")
path = parser.parse_args().hid
rp = "example.test"
key_type = PublicKeyCredentialType.PUBLIC_KEY

with open_device(path.encode() if os.name == "nt" else path) as key:
    client = Ctap2(key)
    print("Register: confirm on the key", flush=True)
    registration = client.make_credential(
        os.urandom(32), {"id": rp}, {"id": os.urandom(16)},
        [{"type": key_type, "alg": ES256.ALGORITHM}],
    )
    credential = registration.auth_data.credential_data
    if credential is None:
        raise SystemExit("Missing credential")

    print("Sign in: confirm on the key", flush=True)
    client_data_hash = os.urandom(32)
    assertion = client.get_assertion(
        rp, client_data_hash, [{"type": key_type, "id": credential.credential_id}]
    )
    for data in (registration.auth_data, assertion.auth_data):
        if data.rp_id_hash != sha256(rp.encode()).digest() or not data.is_user_present():
            raise SystemExit("Unexpected relying party or missing user presence")
    credential.public_key.verify(assertion.auth_data + client_data_hash, assertion.signature)
    print("Signature verified")
```

</details>

Use a blank button key with the default profile and no PIN. In Terminal B,
[prepare Python](integrations.md#prepare-python) and install the client.

```sh
python -m pip install "fido2>=2,<3"
```

**Linux or macOS.** Read `hid` in Terminal A. Pass that exact value as
the argument. For example, if Linux reports `/dev/hidraw1`, run the
following. On macOS the argument is a numeric IORegistry ID.

```sh
python check_key.py /dev/hidraw1
```

**Windows PowerShell.** Direct FIDO access can require
[administrator rights](install/windows.md#use-the-key-with-windows-applications).
Run the trusted client under the same account. Read the path through
PowerShell to preserve backslashes.

```powershell
$key = cfbk-emu status alice | ConvertFrom-Json
python check_key.py $key.hid
```

| Terminal B | In Terminal A |
| --- | --- |
| `Register: confirm on the key` | Wait for the prompt, then run `cfbk-emu touch alice` |
| `Sign in: confirm on the key` | Wait for the second prompt, then run `cfbk-emu touch alice` |
| `Signature verified` | The client has finished. No more input is needed |

Run the test again and deny the **second** prompt. With Native,
`python-fido2` reports `0x27 - OPERATION_DENIED` and exits with a
nonzero status. The script should never print `Signature verified` for
that attempt. A fresh run creates a new credential.

## Repeat with the right starting state

| What the test expects | What to do |
| --- | --- |
| A blank key every time | Stop the temporary key, then start a new one with `--name alice`. Reusing the name does not restore credentials. |
| The same registration after unplugging | Run `cfbk-emu disconnect alice`, then `cfbk-emu connect alice`. [Refresh interface paths](connections.md#compare-a-local-detach-and-reconnect) before reopening them. |
| The same key after a restart | [Create a saved key](library.md) before registering. Start that library entry with `cfbk-emu start alice`. |
| Independent runs from one prepared state | [Take a snapshot](snapshots.md) and start a disposable copy for each run. Keep the matching account data in your application. |
| The firmware running on the emulated RP2350 | Stop the temporary key and start `cfbk-emu start --name alice --backend picoem`. Repeat the test, including registration. Check [button behavior](backends.md) before testing refusal. |

## Unattended runs

For a test that always expects approval, use a fresh button key on an
isolated test host. Stop your manual key first. Only use automatic
confirmation where you control which applications can reach the key.

```sh
cfbk-emu start --name trial --auto
cfbk-emu status trial
```

Run the test in Terminal B with the new key's selector. Add `--wait-pcsc`
at startup if the test needs a reader. Automatic confirmation answers
button requests. Tests for refusal, timeouts, PIN entry or touchscreen
interaction need [explicit input](sdk/input.md).

On Windows over SSH, a script capturing the output of `start` through
a pipe can keep waiting after the key connects. Check `cfbk-emu list`
in another session under the same account. If the key is already ready,
use it. On the next run, send stdout to a file instead of a pipe.
See [Windows startup checks](install/windows.md#if-something-fails).

## Finish the run

Close application handles and stop the key you started. For the manual
example, run the following. Substitute `trial` for an unattended run.

```sh
cfbk-emu stop alice
cfbk-emu list
```

A temporary key disappears. A saved key remains in the library, stopped.
For CI, [wrap the same test command](ci.md#a-reusable-shell-step) so
cleanup also runs when a test fails or the job receives a signal.
