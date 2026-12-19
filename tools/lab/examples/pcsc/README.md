<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Select the PIV application

Build and run with Docker and a Linux launcher.

```sh
docker build -t select-card .
rs-key-lab --wait-pcsc run select-card
```

The selected reader must return 9000. Without `--wait-pcsc` the client refuses to guess which reader to open.
