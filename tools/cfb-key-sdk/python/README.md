<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# cfb-Key SDK for Python

Use Python 3.10 or later. Run `python -m pip install .` here or
install one `cfb-key-sdk` wheel. Add the `pytest` extra for fixtures.

To control a single virtual USB key, put `cfbk-emu` on PATH and set up
your OS USB client. Your own tests can use the key without Docker,
QEMU or pytest.

```python
from cfb_key import Emulator

with Emulator() as key:
    print(key.status().hid)
```

See [how to attach to a running key](https://github.com/cofob/cfb-Key/blob/develop/docs/emulator/sdk/python.md).
