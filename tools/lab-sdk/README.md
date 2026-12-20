<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# RS-Key SDK for Python

Use Python 3.10 or later. Run `python -m pip install .` here or
install one `rs-key-sdk` wheel. Add the `pytest` extra for fixtures.

To control a single virtual USB key, put `rsk-emu` on PATH and set up
your OS USB client. Your own tests can use the key without Lab, Docker,
QEMU or pytest.

```python
from rs_key import Emulator, Lab

with Emulator() as key:
    print(key.status().hid)
```

To run commands in a managed guest, put the matching `rs-key-lab`
launcher on PATH. Use the same package and imports.

```python
with Lab().session(backend="both") as session:
    for result in session.exec(["ls", "/dev"]).wait():
        print(result.backend, result.stdout.decode())
        result.check()
```

The [SDK guide](https://github.com/TheMaxMur/RS-Key/blob/develop/docs/emulator/sdk.md)
covers asyncio, attachment, persistence and migration from earlier previews.
