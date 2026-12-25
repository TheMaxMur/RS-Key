<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Command reference

For a first session, [start a key and answer a request](../control.md).
Here each table entry follows `cfbk-emu`. To check the options your
binary accepts, ask for help at the level you plan to use.

```sh
cfbk-emu --version
cfbk-emu --help
cfbk-emu start --help
cfbk-emu snapshot create --help
```

## Select the target

```sh
cfbk-emu list
cfbk-emu status alice
cfbk-emu status --name alice
```

The two status calls select the same running key. Use a library device
ID if you need to follow a saved key across a rename. Without a selector
the CLI needs exactly one discoverable owner. Use the same user and
`CFBK_EMU_HOME` in every terminal.

| You have | Use | Example |
| --- | --- | --- |
| A saved key | Pass the device first or use `--device` | `cfbk-emu start alice` |
| A temporary key to create | Give this run a name | `cfbk-emu start --name alice` |
| A snapshot to try | Give the copy a different name | `cfbk-emu start --snapshot registered --name trial` |
| A command with its own positional value | Pass the key with `--name` | `cfbk-emu button click --name alice`, `cfbk-emu select skip --name screen`, `cfbk-emu record reports --name alice` |
| A private endpoint | Pass the same `--control PATH` used at launch | `cfbk-emu status --control PATH` |

Use an unused path inside a private directory for `--control`. On
Windows pass the [discovery file](../api.md#read-the-current-session-on-windows).
Keep the path so you can stop that owner.

### Start, attach and stop

| Invocation | Effect |
| --- | --- |
| No arguments, `gui [DEVICE]` | Open the desktop. Select an existing saved device by name |
| `attach NAME` or `attach --control PATH` | Open a running key in the window |
| `start [DEVICE]` | Start a background key. Positional DEVICE is shorthand for `--device` |
| `serve` | Run in the foreground. Use `--device DEVICE` for a saved key |
| `list` | Inventory of visible and saved keys |
| `status`, `capabilities` | Current [status and action names](events.md) |
| `inspect` | Status, up to 32 recent events and prompt, read in sequence |
| `connect`, `disconnect` | Import or unplug. For local USB connections |
| `restart` | API `power-cycle`. Restart the local worker and refresh interface paths |
| `stop` | Finalize recording, release the lock and shut down |
| `raw --help` | Separate [protocol and firmware test mode](../protocol-tests.md) |

`start` returns once the background owner has started. `serve` keeps
the terminal occupied. With a foreground key, issue commands from
another terminal and finish with `cfbk-emu stop demo`.

```sh
cfbk-emu serve --name demo --export-only
```

`attach` opens the desktop for a running key. To give an existing
application access over local USB, launch without `--export-only` or
`--usbredir`. A healthy external export does not offer `connect`,
`disconnect`, `restart` or `cycle`.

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

### Check a profile before launch

Save [screen.toml](../verification.md#verify-on-the-display) locally. Use an unused
name. To run the same profile on Picoem, stop the first session and
add `--backend picoem` to `start`.

```sh
cfbk-emu profile validate screen.toml
cfbk-emu start --profile screen.toml --name panel-test --export-only
cfbk-emu status panel-test
cfbk-emu stop panel-test
```

Check `backend`, `build.board` and `build.interfaces`. The top-level
`interfaces` list is empty on an export. For a build that changes
Cargo features, [prepare the variant](../builds.md) before launching.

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

For a running temporary key, `cfbk-emu restore trial` discards changes
since launch. The longer form with `--snapshot` replaces a stopped
library device. [See the backup and undo procedure](../snapshots.md)
before using `--yes`.

## Input and observation

Where applicable pass `--session ID`, `--request TOKEN` or `--lease TOKEN`
from the same owner. Omitting the prompt token on a semantic answer makes
the CLI look it up. Bind it explicitly in automation.

| Invocation | Effect |
| --- | --- |
| `prompt` | Current recognized prompt or null |
| `claim`, `yield --lease TOKEN` | Reserve for 15 seconds or release. Renew with `claim --lease TOKEN` |
| `take-control`, `resume` | Revoke competing control or continue a paused scenario |
| `touch`, `deny` | Answer a pending button request. Denial requires Native or a supported screen prompt |
| `button click [--count N] [--interval MS]`, `button hold --duration MS` | Physical pulse. `button down` and `button up` require a lease. See [ranges](actions.md) |
| `panel`, `wake`, `press --x X --y Y --duration MS` | Inspect the display, wake it or press a pixel |
| `approve`, `select CHOICE`, `enter-pin --pin-file FILE` | Respond to the current display prompt. Use a private file. Trailing whitespace is trimmed |
| `events --after SEQ --timeout SECONDS` | One page after SEQ. Both default to 0. Wait 0–30 whole seconds |
| `step` | Insert a marker. The returned number is its event sequence, e.g. `{"step":2}` |
| `cycle --count N --interval MS --timeout SECONDS` | Repeat reconnects. Defaults 1, 0 and 3600 |
| `cancel-cycle` | Interrupt an active series from another client |
| `record DIR`, `stop-recording` | Start and finish a recording without stopping the owner |
| `show-report PATH`, `show-trace PATH` | Read a summary or timeline offline |
| `compare ORIGINAL REPEAT` | Report timing changes. Inspect `first_difference` even on exit 0 |
| `codegen PATH --language cli\|python\|type-script` | Print suggested actions. Default CLI |
| `reproduce PATH [--check-only] [OPTIONS]` | Check prerequisites or start a separate disposable key |
| `follow PATH [--timeout N]` | Match observations on a running key. Per step 1–3600 seconds, default 90. Leaves it running |

### Answer a screen prompt

Use a fresh display key with no profile to see onboarding. Wait for
`input_ready` in `panel` and read `prompt` again if it returns `null`
during boot.

```sh
cfbk-emu start --name screen --board display --export-only
cfbk-emu panel screen
cfbk-emu prompt screen
```

When `kind` is `selection`, `purpose` is `onboarding` and `choices`
contains `skip`, choose it once. `{"delivered":true}` acknowledges
delivery. Read the next prompt to see where the device went.

```sh
cfbk-emu select skip --name screen
cfbk-emu prompt screen
cfbk-emu stop screen
```

### Record two reconnects

With an idle, locally connected `alice`, close application handles,
then run the following. `record` creates a subdirectory under `reports`.

```sh
cfbk-emu record reports --name alice
cfbk-emu step alice
cfbk-emu cycle alice --count 2 --interval 500 --timeout 90
cfbk-emu stop-recording alice
```

The interval is in milliseconds. The timeout covers the entire series
in seconds. During the run, check `cfbk-emu status alice` in a second
terminal or interrupt with `cfbk-emu cancel-cycle alice`. Finish the
recording even after cancellation. Pass the returned `record` path to
[`show-report` or `show-trace`](../recordings.md).

## Use the CLI in a script

- Check the exit code before reading stdout. Record commands print
  JSON, `codegen` prints source text and diagnostics go to stderr.
  A failed build can still print results for individual engines.
- A successful command exits 0. Conflicting arguments such as `--auto`
  with `--free-button` exit 2. A rejected operation such as `connect`
  on an export-only key exits 1. Bare `doctor` can report missing
  prerequisites in its JSON on a successful invocation.
- Some actions share an option parser. Use the flags in the rows
  above. For example, `--timeout` sets the wait on `events` and the
  total budget on `cycle`. It cannot impose a deadline on every command.
- For a stable error code, a `pause` breakpoint, a raw `frame` read or
  an explicit screen `release`, use the [Control API](../api.md).
  The CLI looks up the current pause ID for `resume` and the control
  epoch for `take-control`.

[Interpret status and failures](events.md) or
[troubleshoot a failed command](../troubleshooting.md).
