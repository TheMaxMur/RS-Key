<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Test a firmware upgrade

Use this exercise to check whether a registration survives a build
change. Start with the [my-fido image](project.md), the Linux launcher
and two compatible native Linux emulator binaries in the working
directory, `old` and `new`. Keep a disposable copy of the old state.

```sh
rs-key-lab --emulator ./old --store original --out exported run my-fido -- enroll
rs-key-lab --store original snapshot backup
rs-key-lab --emulator ./new --restore backup --input exported/native run my-fido -- verify
```

The first command leaves two independent outputs. Lab owns the key
store. The application owns the public registration under
`exported/native`. The last command boots a copy of the old state with
the new executable and checks the signed response.

Require `Verified assertion`. To check the negative case, omit
`--restore backup` from the last command. Expect a client failure on the
new, empty key. A missing input file is a different failure.

For picoem use `--backend picoem --image FILE` with the respective
combined ELF at each step that runs the key. Use
`exported/picoem` for that registration. Keep the device model, board
and storage layout compatible. Record both hashes with `version`.

## Why use an ordinary snapshot?

A [prepared profile](prepare.md) ties the saved device to a particular
build. A changed binary can be rejected before your client starts.
A snapshot of a stopped working store lets the firmware read its older
records. Test rollback separately on a copy if your project requires it.
Never point the new binary at the only copy of a store.
