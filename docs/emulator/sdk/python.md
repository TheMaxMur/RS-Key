<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Python

Use `cfb_key` from a script or a synchronous test. If your application
already runs an event loop, use [asyncio](asyncio.md) from the same
package. Both need Python 3.10 or later and a separate
[`cfbk-emu` executable](../overview.md#start-here).

## Install in your project

Create a virtual environment in the project that will use the key.

**Linux and macOS**

```sh
python3 -m venv .venv
. .venv/bin/activate
```

**Windows PowerShell**

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If you have the cfb-Key checkout, run this from its root with the
environment active. You can now return to your project.

```sh
python -m pip install ./tools/cfb-key-sdk/python
```

To install on another machine, build a wheel at the checkout root
with `python -m pip wheel --no-deps ./tools/cfb-key-sdk/python -w wheels`.
Copy the wheel from `wheels` into your project. Use the filename you
built in place of this revision's name.

```sh
python -m pip install ./cfb_key_sdk-3.0.0rc2-py3-none-any.whl
```

Run `python -m pip show cfb-key-sdk` and `cfbk-emu --version` in the
same terminal. If several launchers are installed, pass
`launcher="/absolute/path/to/cfbk-emu"` to `Emulator`.

## Start a key without a driver

Save as `probe.py` and run `python probe.py`. Leave the USB export
unattached for this check.

```python
from cfb_key import Emulator

with Emulator(export_only=True) as key:
    status = key.wait("listening", timeout=5)
    print(status.capabilities.backend, "ready:", status.ready)

    with key.expect_event("step", timeout=5) as seen:
        marker = key.step()
    if seen.value.seq != marker:
        raise RuntimeError("Unexpected marker")
    print("Observed step", marker)
```

On a fresh run we saw `native ready: False` and `Observed step 2`.
The key is listening for an importer. It has no local HID interface
yet. The event check works because control traffic uses a separate
endpoint.

`with` gives you a live `Device`. The inner `with` starts observing
**before** `step()` writes the marker. On exit, `seen.value` holds
the event and its sequence number should match the returned marker.
The outer `with` stops the key even if the check raises an exception.
Python timeouts are in seconds.

## Register and sign in

Save the driver below as `sdk_login.py`. Put the
[standalone FIDO2 client](../existing-tests.md#check-key-py) beside it as
`check_key.py`. Only the client needs `fido2`.

<details id="sdk-login-py">
<summary><code>sdk_login.py</code> — answer the client's two prompts and record the session</summary>

```python
"""Drive a two-prompt FIDO client with the synchronous SDK."""

import argparse
from pathlib import Path
import subprocess
import sys

from cfb_key import Emulator


def login(backend):
    client = Path(__file__).with_name("check_key.py")
    with Emulator(backend=backend, record="runs") as key:
        status = key.wait("hid", timeout=30)
        print(backend, "attachment", status.attachment, flush=True)
        key.step()
        with subprocess.Popen([sys.executable, client, status.hid]) as app:
            try:
                key.presence().touch(timeout=30)  # Registration
                key.presence().touch(timeout=30)  # Sign-in
                code = app.wait(timeout=30)
            finally:
                if app.poll() is None:
                    app.kill()
            if code:
                raise subprocess.CalledProcessError(code, app.args)
    print("Recording:", status.record)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", choices=["native", "picoem"])
    login(parser.parse_args().backend)
```

</details>

1. Finish [USB setup](../overview.md#start-here). Check `cfbk-emu doctor`
   for `"host":true`. On Linux, if your setup requires the
   [USB/IP helper](../install/linux.md), add `sudo_usbip=True` to
   `Emulator(...)`. On Windows check [direct HID access](../install/windows.md#use-the-key-with-windows-applications).
2. Use a disposable button key. Close other applications that might
   send requests. The script confirms the next two button prompts on
   its key. Leave automatic touch off.
3. From the directory with both files, run the Native example.

```sh
python -m pip install "fido2>=2,<3"
python sdk_login.py native
```

To run the same client against the firmware, run
`python sdk_login.py picoem` with a [Picoem-capable build](../backends.md).
Each invocation starts a new key and performs its own registration.

### Adapt this to your application

- Pass the current `status.hid` to your client. This keeps it on the
  right key even if the host lists several devices. A card client can
  [select a reader](../integrations.md#select-piv-with-pcsc) instead.
- Start the client with `Popen` so Python can answer the button while
  the client waits. A blocking `subprocess.run` here would wait for
  the client to finish before the first touch.
- Match the number of touches to your workflow. For an existing
  registration, a button-only sign-in needs one. A screen or PIN
  prompt needs [its own action](input.md).
- Check the client exit code. The two touches and the final wait each
  have a separate 30-second budget. If the client fails before asking
  for input, a touch can time out first. Read the client's stderr or
  [monitor both tasks concurrently](asyncio.md#register-and-sign-in).

### Read the result

Look for `Signature verified` and the recording directory under `runs`.
Open its `index.html`, choose **usb-response**, filter for `FIDO`
and select **GetAssertion**. In this run the row labelled **← #44**
points back to request 44. The selected reply has `seq` 50,
`request_seq` 44 and `status_code` `00`.

[![The recorded GetAssertion reply points to request 44 on attachment 1](../../images/emulator/sdk-response.png)](../../images/emulator/sdk-response.png)

Sequence numbers vary. Use `request_seq` to pair each response with
its request. If the client exits with an error, the script can exit
before printing the folder. Check the [recording](../recordings.md)
in `runs` alongside the client error.

## Borrow a running key

Start `cfbk-emu start --name alice` with manual confirmation. If you
already have `alice` open, leave it running. Open the
[local site](../first-key.md#start-the-sample-site) in a browser.
Save this as `answer.py`.

```python
from cfb_key import Emulator

with Emulator.attach(name="alice") as key:
    prompt = key.presence().wait(timeout=30)
    key.presence().touch(request=prompt.request, timeout=5)
    print("Answered one button prompt")
```

1. Run `python answer.py`. Within 30 seconds choose **Register** on the
   site and select the security key. The script answers once.
2. Run `python answer.py` again, choose **Sign in** and check the
   [signed-in user](../first-key.md#sign-in). The request token binds
   the touch to the prompt you saw. If that prompt expired, inspect
   the new request before deciding how to answer.
3. Run `cfbk-emu status alice`. The same key is still running. If you
   started this temporary key for the exercise, finish with
   `cfbk-emu stop alice`. Stopping it discards its temporary state.

If the helper times out, check [which key the application opened](../troubleshooting.md).
To retain a registration across launches, [use a saved device](state.md).
