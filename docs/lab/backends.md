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

The default transport is `usbip`. Lab ships the standard board build.
The emulator handles button requests automatically. Use `--manual`
for [controlled presence](development.md) or `--touch-delay 500` for
a native delay in milliseconds. Both input modes use the same binary.
[Profiles](profiles.md) can select a display board or additional features.

When migrating from 2.1, remove `--classic`. Replace the Nix outputs
`rs-key-lab-baseline` and `rs-key-lab-baseline-elf` with
`rs-key-lab-device` and `rs-key-lab-elf`. If your tests expected extra
algorithms, request those Cargo features explicitly. For upgrade tests
pass each build explicitly via `--emulator FILE` (native Linux executable,
event format 2) or `--image FILE` (picoem). Run `version` with the same
options to record hashes. Custom display binaries allow manual panel
input. Automated prompt recognition needs a known build.

With picoem, `--stack --out results` records
`stack.json` and `--panel --out results` selects a display build and
records the 240 by 320 RGB565 frame in `panel.rgb565`. The built-in
display image targets the Waveshare RP2350-Touch-LCD-2.8 with 16 MB
flash. Use a matching display ELF and a separate store. Panel capture
cannot be combined with manual touch. Both diagnostics require
`--backend picoem`, a guest command, one round and `--out DIR`.

## Keep or repeat a session

```sh
rs-key-lab --store key run enroll
rs-key-lab --store key snapshot backup
rs-key-lab --restore backup run verify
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


## Choose where the device lives

| Mode | USB owner | Control and limits |
|---|---|---|
| Linux `exec`, `run`, `shell` | Disposable VM | Both transports. Replug, power cycle, manual presence and optional reader readiness. |
| Linux `with-key` or `device start` | Linux host | USB/IP only. Local permission required. `device stop` releases the store even after disconnect. |
| Linux `device export --usbredir PATH` | External VM | USB attachment and touch only. The VM owner controls reset and hotplug. |
| Docker on Linux or macOS | Disposable VM inside Lab | No host USB. Direct Docker users can share a private socket directory on Linux. |
| macOS Nix wrapper | Docker | Guest commands and snapshots. Experimental host control uses a dedicated Docker process. Host USB attachment requires Linux. |

Native and picoem work with both transports. A single-round guest uses
`reset` for usbredir and `host-reset` for USB/IP. The latter is a kernel
request. USB/IP has no corresponding bus reset message to forward.
In repeated runs the launcher owns reattachment. Ask for `device capabilities`
to see the supported actions. For a button, explicit denial requires native. Display prompts use the controls shown on the panel.

## Inputs and outputs

| Option | Contract |
|---|---|
| `--input DIR`, `--out DIR` | Read-only project input at `/input`, writable project output at `/artifacts` in OCI. Output must start empty. |
| `--results DIR` | Separate empty directory for [round metadata and streams](ci.md). |
| `--store DIR`, `--restore DIR` | Reuse exclusive state or seed a fresh store from a stopped one. Without `--store` restored changes disappear on exit. |
| `--oci FILE`, `--docker-archive FILE` | Select one local archive instead of a Docker image name. Arguments after `--` replace the image command and keep its entrypoint. |
| `--otp-hid`, `--usb` | Add the selected virtual keyboard or raw USB node for an OCI client. The guest itself owns the virtual bus. |
| `--control PATH`, `--touch-control PATH` | Local [control sockets](control.md). The second requires `--manual`. |
| `--session ID`, `--after N`, `--request ID` | Cursor for `device events` or confirmation ID for `device touch` and `device deny`. |
| `--timeout SECONDS` | Default 5400 for commands. Long polls are capped at 30 seconds. Interactive shells have no command deadline. |
| `--sudo-usbip` | Local Linux attach and detach with noninteractive sudo. |

The launcher supplies `RSK_LAB_BACKEND` and `RSK_LAB_HID`.
With the corresponding flags, clients get `RSK_LAB_READER`,
`RSK_LAB_USB` and `RSK_LAB_OTP_HID`. In a controlled single-round
OCI run, reopen `RSK_LAB_LIVE_HID` after reconnecting. Old file
descriptors remain disconnected. Re-enumerating clients that require a
new kernel path may need a fresh container.
