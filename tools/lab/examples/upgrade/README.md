<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Reopen a registration after changing builds

Use two compatible Linux emulator builds and an installed launcher.

```sh
docker build -t verify-key .
rs-key-lab --emulator ./old --store original --out exported run verify-key -- enroll
rs-key-lab --store original snapshot backup
rs-key-lab --emulator ./new --restore backup --input exported/native run verify-key -- verify
```

Expect `Verified assertion`. Omit `--restore backup` to see the assertion fail on a fresh key. For picoem use `--backend picoem --image FILE` and `exported/picoem`. The input contains public registration data. Keep the two stores private.
