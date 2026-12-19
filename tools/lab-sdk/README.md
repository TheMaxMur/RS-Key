<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# RS-Key Lab SDK

Install the wheel and put the matching `rs-key-lab` launcher on PATH.
Build the launcher and this release candidate from the same revision.
On macOS use Docker for the Linux guest or install MacUSBIP separately
for host commands. The host command inherits your working directory.
Python 3.10 or later is required. The base package uses the standard library.
The optional `pytest` extra installs pytest and registers fixtures automatically.

```python
from rs_key_lab import Session

with Session(backend="both") as lab:
    for result in lab.exec(["ls", "/dev"]).wait():
        print(result.backend, result.stdout.decode())
        result.check()
```

See the [SDK guide](https://github.com/TheMaxMur/RS-Key/blob/develop/docs/lab/sdk.md)
for control, attachment, persistence and pytest examples.
