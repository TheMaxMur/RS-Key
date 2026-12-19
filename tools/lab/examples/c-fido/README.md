<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Verify an assertion with libfido2

Use a Linux launcher and Docker. The test makes a registration and checks a signature over a fresh challenge.

```sh
docker build -t c-fido .
rs-key-lab run c-fido
docker run --rm --network none c-fido
```

Look for `Verified assertion` in Lab. The last command must fail with `No virtual HID`.
