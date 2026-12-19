<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Interrupt a request and reopen the device

On Linux install the SDK wheel with its pytest extra. Build the client, then run the test from the project directory.

```sh
docker build -t touch-test .
pytest -v --rskey-backend=both --rskey-manual --rskey-transport=usbredir
```

The first operation loses its device. The test rejects the old confirmation, reopens the replacement node, signs, verifies and cancels a second job. Running without manual presence fails the test.
