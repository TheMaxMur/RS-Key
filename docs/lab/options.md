<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Launcher options

All paths are relative to the launcher process. For an outer Docker
container these are [paths inside the container](docker.md).
Use [the command reference](cli.md) for positional arguments.

## Device and build

| Flag | Default and scope |
|---|---|
| `--backend NAME` | `native`. Choose `picoem` for firmware or `both` for separate native and picoem sessions in order. |
| `--transport NAME` | `usbip`. Select `usbredir` for a managed guest. External VMs have a separate socket option. |
| `--emulator FILE` | Replace the bundled native Linux executable. |
| `--image FILE` | Replace the bundled picoem combined firmware ELF. |
| `--features LIST` | No extra features. Supply comma-separated [Cargo feature names](builds.md). Omit when using external binaries or prepared restores. |
| `--cache DIR` | Override the private [build cache](environment.md#launcher-environment). |
| `--offline` | Accept bundled or already cached builds. Stage the runtime and client image separately. |
| `--profile FILE` | [TOML device profile](profile-reference.md). Requires a new or empty store. |
| `--secrets FILE` | Private preparation inputs for that profile. Keep outside mounted and exported directories. |
| `--store DIR` | Retain mutable state between commands. Otherwise the key is disposable. |
| `--restore DIR` | Copy a stopped store or prepared snapshot into fresh state. Omit `--profile`. |

## Application and reports

| Flag | Default and scope |
|---|---|
| `--oci FILE`, `--docker-archive FILE` | Alternative sources for `run`. Omit the positional image name. |
| `--input DIR` | Existing directory copied to read-only `/input` for `run` or `/lab/source` for `guest`. |
| `--guest-channel DIR` | Empty, private directory (0700) for [one guest](commands.md#drive-a-guest-from-a-second-terminal). Use a separate directory for each session. |
| `--out DIR` | Export client files. Use a new or empty directory. |
| `--results DIR` | Capture [reports](results.md) for `exec`, `run` or `with-key`. Use a separate new or empty directory. |
| `--trace MODE` | [Trace recording](traces.md) with `--results`. Choose `off`, `on` or `retain-on-failure`. |
| `--require-action NAME` | Require an advertised action before running the client. Repeat for more requirements. |
| `--await-observer` | [Wait for an observer](control.md#subscribe-before-the-first-event) before attachment. |
| `--repeat N` | One round. More than one needs `run` with USB/IP and no stack or panel recording. |
| `--timeout SECONDS` | 5400 by default. Positive whole seconds. See [when the timer starts](performance.md#when-the-timer-starts). Also controls prompt waits. Event polls are capped at 30 seconds. |
| `--wait-pcsc` | Wait for the matching smart card reader in addition to FIDO discovery, on a managed guest or local Linux or macOS attachment. |
| `--otp-hid`, `--usb` | Expose the [OTP or raw USB interface](otp.md) to a guest client. |
| `--host` | Select local artifacts for `build`, `version` or `prepare` on macOS. |
| `--sudo-usbip` | Use noninteractive sudo only for local Linux USB/IP attach and detach. |
| `--stack`, `--panel` | Record picoem stack use or capture a display frame. Require `--out` and one `exec` or `run` round. Keep panel capture separate from UI, manual input, profiles and restore. |

## Interaction and control

| Flag | Default and scope |
|---|---|
| `--manual` | Wait for an explicit button response. The standard key accepts touches automatically. |
| `--touch-delay MS` | Positive automatic touch delay for the native button key. Incompatible with manual input or a window. |
| `--ui` | Show a single key. Button input becomes manual. Requires a graphical session and UI package. |
| `--control PATH` | [Control socket](control.md) for a running key or owner. For a guest command, request this explicitly to enable remote actions from another local process. |
| `--touch-control PATH` | Additional socket restricted to presence with `--manual`. |
| `--usbredir PATH` | USB socket for `device export` only. |
| `--session ID`, `--after N` | Session identifier and last observed event sequence for `device events`. |
| `--kind KIND` | Filter `device wait-for-prompt` by `presence`, `selection`, `confirmation` or `pin`. |
| `--request ID` | Single-use prompt identifier. Use the exact value just observed. |
| `--choice VALUE` | One of the current selection's choices for `device select`. |
| `--pin-file FILE` | Private one-line test input for `device enter-pin` only. Otherwise the terminal prompts you. |

Keep sockets in a private directory. Use one directory each for caches,
inputs, reports, exported files and key state. See [compatibility](compatibility.md)
for valid platform combinations.
