<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Command reference

Prefix each invocation with `rsk-emu`. Use `--version` for the installed
version and `COMMAND --help` for the parser's options. The tables group
shared arguments by their actual effect. Commands that return records
print JSON on stdout. Diagnostics go to stderr. Check the exit code
before consuming a result. Success is zero. Usage, startup and operation
failures are nonzero. A failed build can still emit per-backend JSON.
Window commands open a UI. `codegen` produces text.

## Select the target

For an action on a running key, append `NAME`, use `--name NAME` or
pass `--control PATH`. Without a selector exactly one discoverable owner
must exist. A library device ID can stand in for its name. For `button`,
`select` and `record` the positional argument is the gesture, choice or
directory, so use `--name alice`. Private control endpoints need the
original path. Use the same `RSK_EMU_HOME` in every terminal.

| Invocation | Effect |
| --- | --- |
| No arguments, `gui [DEVICE]` | Open the desktop. Select an existing saved device by name |
| `attach NAME` or `attach --control PATH` | Open a running key in the window |
| `start [DEVICE]` | Start a background key. Positional DEVICE is shorthand for `--device` |
| `serve` | Run in the foreground. Use `--device DEVICE` for a saved key |
| `list` | Inventory of visible and saved keys |
| `status`, `capabilities` | Current [status and action names](events.md) |
| `inspect` | Status with recent events |
| `connect`, `disconnect` | Import or unplug. For local USB connections |
| `restart` | Power cycle the worker. Refresh interface paths |
| `stop` | Finalize recording, release the lock and shut down |
| `raw --help` | Separate [protocol and firmware test mode](../protocol-tests.md) |

## Startup options

| Arguments | Scope, defaults and conflicts |
| --- | --- |
| `--name NAME`, `--control PATH` | Temporary instance name (default `default`) or private endpoint, mutually exclusive |
| `--device NAME`, `--snapshot NAME` | Start a saved key or a disposable fork, choose one. Omit for a new key |
| `--backend native\|picoem` | Native by default. `both` for build and doctor only |
| `--board default\|display` | Button or screen. Omit with `--profile` and `--restore` |
| `--profile FILE`, `--secrets FILE` | Fresh [TOML](profile.md) or `@name`. Secrets require a profile. No profile with restore |
| `--store DIR`, `--restore DIR` | Persist a managed key or copy a directory baseline |
| `--features LIST`, `--revision REF` | Comma-separated Cargo features and source version. [Build first](../builds.md) |
| `--build-id ID`, `--cache DIR`, `--offline` | Select a prepared variant, override cache or prevent a network fetch |
| `--image ELF` | Picoem combined ELF with matching board and original USB identity |
| `--auto`, `--auto-touch-ms N` | Manual by default. Delay in milliseconds defaults to zero and requires auto |
| `--free-button` | Enable physical gestures. Incompatible with auto. Display uses neither |
| `--wait-pcsc` | Wait for local reader enumeration. Requires CCID |
| `--sudo-usbip` | Linux non-interactive sudo for import operations |
| `--export-only`, `--usbredir PATH` | [External USB](../external-usb.md). Select one. No local sudo or PC/SC waiting. usbredir needs a Unix socket |
| `--timeout N` | Startup seconds, 1–3600. Native 90, Picoem 420 |
| `--record DIR` | Begin recording under a new subdirectory |

## Library and builds

| Invocation | State change or output |
| --- | --- |
| `create NAME [OPTIONS]` | Provision a stopped device using the startup build and profile options. `--snapshot NAME` creates a permanent copy |
| `clone SOURCE NAME`, `rename DEVICE NAME` | Copy a stopped key or change its name |
| `delete DEVICE --yes` | Remove a stopped device. Independent snapshots survive |
| `export SOURCE --output FILE [--snapshot]` | Write a private unencrypted archive of a device or snapshot |
| `import FILE NAME` | Import compatible state under an unused name |
| `profile validate FILE`, `profile import FILE NAME` | Check the TOML or copy it to the library |
| `profile list`, `profile show NAME`, `profile delete NAME --yes` | List, inspect or remove a template |
| `prepare DESTINATION [OPTIONS]` | Initialize a directory baseline with the selected build and profile |
| `snapshot DEST --store DIR` | Copy a stopped managed store to an unused directory |
| `snapshot create DEVICE NAME` | Save named state. A running source can restart |
| `snapshot list`, `snapshot show NAME` | List or inspect independent snapshots |
| `snapshot describe NAME TEXT` | Set a single-line note up to 512 bytes |
| `snapshot rename FROM TO`, `snapshot delete NAME --yes` | Rename or discard the selected snapshot |
| `restore` | Reset a running disposable key to its initial state |
| `restore DEVICE --snapshot NAME --yes` | Back up the stopped key, then restore the named snapshot |
| `doctor [--build] [--json]` | Bare doctor prints JSON even when prerequisites are missing. With options check exit status. Defaults to both engines |
| `build [--source DIR]` | Resolve a trusted checkout, selected revision or bundled sources. `doctor --build` also takes `--source` |
| `cache list`, `cache info ID`, `cache clean [ID] [--apply]` | Inspect prepared builds. Clean previews by default. All accept `--cache DIR` |

## Input and observation

Where applicable pass `--session ID`, `--request TOKEN` or `--lease TOKEN`
from the same owner. Omitting the prompt token on a semantic answer makes
the CLI look it up. Bind it explicitly in automation.

| Invocation | Effect |
| --- | --- |
| `prompt` | Current recognized prompt or null |
| `claim`, `yield --lease TOKEN` | Reserve or release input |
| `take-control`, `resume` | Revoke competing control or continue a paused scenario |
| `touch`, `deny` | Answer a pending button request. Denial requires Native or a supported screen prompt |
| `button click [--count N] [--interval MS]`, `button hold --duration MS` | Physical pulse. `button down` and `button up` require a lease. See [ranges](actions.md) |
| `panel`, `wake`, `press --x X --y Y --duration MS` | Inspect the display, wake it or press a pixel |
| `approve`, `select CHOICE`, `enter-pin --pin-file FILE` | Respond to the current display prompt. Use a private file. Trailing whitespace is trimmed |
| `events --after SEQ --timeout SECONDS` | One page of later events. Defaults 0 and 0, maximum wait 30 seconds |
| `step` | Insert a numbered marker |
| `cycle --count N --interval MS --timeout SECONDS` | Repeat reconnects. Defaults 1, 0 and 3600 |
| `cancel-cycle` | Interrupt an active series from another client |
| `record DIR`, `stop-recording` | Start and finish a recording without stopping the owner |
| `show-report PATH`, `show-trace PATH` | Read a summary or timeline offline |
| `compare ORIGINAL REPEAT` | Report the first difference and timing changes |
| `codegen PATH --language cli\|python\|type-script` | Print suggested actions. Default CLI |
| `reproduce PATH [--check-only] [OPTIONS]` | Check prerequisites or start a separate disposable key |
| `follow PATH [--timeout N]` | Match observations on a running key. Per step 1–3600 seconds, default 90. Leaves it running |

[Try a recording](../recordings.md) or [troubleshoot a failed command](../troubleshooting.md).
