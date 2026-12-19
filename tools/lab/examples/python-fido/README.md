<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Register and verify in Python

Build with Docker. Test data lasts one invocation.

```sh
docker build -t my-fido .
rs-key-lab --backend both run my-fido
docker run --rm --network none my-fido
```

Each Lab run prints `Verified assertion`. The unconnected run must exit with `No virtual HID`.
The optional `reset` argument leaves ten seconds between registration and signing for a controlled bus reset.
