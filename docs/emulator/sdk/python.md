<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Python

Use Python 3.10 or later. Put `rsk-emu` on PATH and check
`rsk-emu --version`. From the repository root, create a virtual environment.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install ./tools/rs-key-sdk/python
```

On Windows activate with `.venv\Scripts\Activate.ps1` in PowerShell.
To move the package to another project, build with
`python -m pip wheel --no-deps ./tools/rs-key-sdk/python -w wheels`.
Copy the wheel there and install with
`python -m pip install ./rs_key_sdk-3.0.0rc2-py3-none-any.whl` for this revision.
Use the actual filename of your build.

## Start a key without a driver

Save as `probe.py` in your project and run `python probe.py`.

```python
from rs_key import Emulator

with Emulator(export_only=True) as key:
    status = key.status()
    assert status.listening
    print(status.capabilities.backend, status.export_port)
```

The key stops even if the assertion fails. For a local application use
`Emulator()`, then `key.wait("hid")` and pass `status.hid` from the
returned status to [your client](../integrations.md). A custom USB/IP
consumer can import the printed port while the context remains active.
Use `launcher="/absolute/path/to/rsk-emu"` to select a specific executable.

## Borrow a running key

Start `rsk-emu start --name alice`. Run this script, then click **Sign in**
in the [local site](../first-key.md) with an existing registration on
that key. For a fresh key start with **Register**.

```python
from rs_key import Emulator

with Emulator.attach(name="alice") as key:
    token = key.wait_for_touch(timeout=30)
    key.touch(token)
```

The application must verify the result. Check `rsk-emu status alice`
after the script exits and stop it separately. If no prompt arrives,
check [the selected interface](../troubleshooting.md).
