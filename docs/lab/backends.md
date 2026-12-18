<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Lab backends and commands

| Command | Where the command runs |
|---|---|
| `rs-key-lab shell` | Interactive Linux guest, also the default |
| `rs-key-lab exec -- ls /dev` | Minimal Linux guest |
| `rs-key-lab run my-tests` | Locally saved Docker image inside the guest |
| `rs-key-lab run --oci tests.tar` | OCI image archive inside the guest |
| `rs-key-lab with-key -- make check` | Current directory on a prepared Linux host |
| `rs-key-lab doctor` | Check installed resources on the launcher |
| `rs-key-lab version` | Print build metadata |

## Select an emulator

`native` runs the Rust applets directly. `picoem` boots the combined
firmware ELF on an emulated RP2350. `both` runs the command first on
native, then on picoem. Each gets separate key state. Host commands
share the caller's working directory. Interactive sessions take one key.

```sh
rs-key-lab --emulator ./rsk-emu run my-tests
rs-key-lab --backend picoem run my-tests
rs-key-lab --backend picoem --image combined.elf run my-tests
rs-key-lab --backend both --transport usbredir run my-tests
```

The default transport is `usbip`. The default firmware confirms touches
automatically. Use `--manual` on Linux for [controlled presence](development.md)
or `--touch-delay 500` for a native delay in milliseconds. Use `--classic`
to select the bundled baseline for existing scripts. For reproducible
upgrade tests, pass the two builds explicitly with `--emulator FILE`
(native Linux binary for the launcher's architecture, event format 2)
or `--image FILE` (picoem). Run `version` with the same flags to record
the SHA-256 hashes. The standard manual and automatic images have the
same feature set apart from presence. A custom ELF must implement the selected
device behavior itself. With picoem, `--stack --out results` records
`stack.json` and `--panel --out results` selects a display build and
records the 240 by 320 RGB565 frame in `panel.rgb565`.

## Keep or repeat a session

```sh
rs-key-lab --store key run enroll
rs-key-lab --store key snapshot backup
rs-key-lab --store backup run verify
rs-key-lab --store key --repeat 3 run verify
```

By default, every run starts clean. A store is an exclusive directory.
Snapshot copies the stopped key's flash and OTP into a new store. There
is no CPU or RAM snapshot. Keep these directories private.

`--repeat` reuses one USB/IP guest for several runs of the same image.
Each round gets a fresh writable layer and a newly started key copied
from the same initial state. The original store is left unchanged.
The guest kernel and services stay up. For a completely fresh guest,
invoke Lab again. The timeout covers the whole sequence on each backend.
