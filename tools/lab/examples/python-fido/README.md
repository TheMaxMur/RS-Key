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

Use `uv` with the supplied display profile to require verification on the
key for both registration and sign-in. Follow the [window guide](../../../../docs/lab/sign-in.md)
or [terminal guide](../../../../docs/lab/sign-in-cli.md). The pytest example
uses Python 3.11 or later and the installed Lab SDK.
