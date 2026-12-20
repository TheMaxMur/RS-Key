<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Operating a key

A running instance owns one device, its USB connection and the writable
state. Choosing `native` runs the Rust applets on your CPU. Choosing
`picoem` boots the combined firmware ELF on the RP2350 model. Both start
with the standard button board, default Cargo features and manual input.

## Keep a key or copy it

Without `--store` each start gets fresh state. To keep a credential,
start with an empty directory and register the key in your application.

```sh
rsk-emu start --store demo
rsk-emu touch
rsk-emu stop
rsk-emu snapshot baseline --store demo
rsk-emu start --restore baseline
```

Sign in with the copied credential, then run `rsk-emu stop`. Open the
original with `rsk-emu start --store demo`. Add `--store trial` to a
restore to keep that copy. Close all writers before taking a snapshot.
Use private directories. A copy contains the virtual key's credentials.

| Operation | What happens |
|---|---|
| `disconnect` then `connect` | Unplug and reattach USB. The key process stays alive. Discover the new HID path and reader. |
| Bus reset | Restart the USB protocol on transports that advertise a reset operation. Flash stays intact. |
| `restart` | Power cycle the emulated board and reconnect. Volatile state is lost, device storage survives. |
| `stop` | Finish the owner process. Only an explicit store survives. |
| `attach` | Open a window on a running key. Closing this window leaves the owner running. |

Use the same backend for a store and its copies. The launcher checks
recorded board, features and artifact hashes before opening the device.
Prepared snapshots also carry hashes of the stored data. Keep a matching
build with each baseline.

## Choose a profile

The [TOML schema](../lab/profile-reference.md) describes the board,
Cargo features and initial state. Choose the backend, connection and
input mode each time you launch it. For a test PIN save `pin.toml`.

```toml
version = 1

[fido]
pin = { secret = "login" }
```

On Linux or macOS create a private TOML file outside the checkout
with the key `login` and a disposable string value. Give the file mode
0600. Keep it outside the store and cache. Prepare once, then start as
many independent copies as needed.

```sh
rsk-emu prepare seed --profile pin.toml --secrets "$HOME/test-key.toml"
rsk-emu start --restore seed
```

Preparation uses the normal client interface, restarts the key and
verifies the settings. Repeat `prepare` with `--backend picoem` and
a different destination for a firmware seed. A one-off run can take
`--profile` and `--secrets` directly. Use a new store with a profile.
FIDO and display setup can run on a configured host. For PIV, OpenPGP
or OATH provisioning use [Lab preparation](../lab/profiles.md) in a
Linux guest. Private file permissions for PIN input require a host
that supports the mode check.

To inspect the bundled build, run `rsk-emu build --backend picoem`.
For a custom feature, run the following from the matching Nix checkout.

```sh
export RSK_LAB_SOURCE="git+file://$PWD"
rsk-emu build --features strong-pin
rsk-emu start --features strong-pin --offline
```

The second command fills the local build cache. The last one requires
an exact match. A profile can specify `build.features` instead of the
CLI flag. A custom native executable (`--emulator`) or combined ELF
(`--backend picoem --image`) must already have the features you need.

## Select the right instance

```sh
rsk-emu start --name blue
rsk-emu start --name green --backend picoem
rsk-emu list
rsk-emu status --name green
rsk-emu stop --name blue
rsk-emu stop --name green
```

Names select running owners. Use `--store` separately for persistence.
With multiple keys, specify a name or the exact `--control` path. For
PC/SC, try one key first. Some OS readers cannot be uniquely matched
when two identical devices are present.

## Answer a request or press the button

`rsk-emu prompt` shows the current request. `touch` answers a waiting
presence request once. Use `--request ID` to target a specific one.
Check `rsk-emu capabilities` before using `deny`. For a firmware button
without denial support, let the client cancel or reach its deadline.

For physical button testing, start a separate key in free input mode.

```sh
rsk-emu start --free-button
rsk-emu button click --count 2
rsk-emu button hold --duration 1500
rsk-emu stop
```

Gestures can arrive with no request pending. The applets or firmware
decide how to interpret them. A completed gesture only acknowledges
delivery. Check the result in your application. Durations and intervals
are in milliseconds. Native uses host time. Picoem measures programmed
pulses on the virtual board clock. The gap between pulses is host time.

The virtual keyboard cannot type OTPs on the workstation. To test keyboard
reports, explicitly enable `--free-button --otp-hid --type-otp` in a
managed Lab guest. Use only disposable test data.

## Use the local API without a library

On Unix, create a private directory and choose the socket yourself.

```sh
mkdir -m 700 control
rsk-emu start --control control/key
```

Save the following as `status.py` and run `python status.py`.

```python
import json
import socket

with socket.socket(socket.AF_UNIX) as connection:
    connection.connect("control/key")
    connection.sendall(b'{"v":1,"id":1,"action":"status"}\n')
    reply = json.loads(connection.makefile("rb").readline())
    print(reply["result"]["actions"])
```

Use one connection per request. On Windows the path identifies a local
named pipe restricted to the owner. The [device clients](sdk.md) handle
framing. Keep the path private. [Control API v1](../lab/control.md)
describes events, leases and prompt IDs. An attached controller can
operate the same key without importing USB twice. Run
`rsk-emu stop --control control/key` when finished.

## External USB consumer

`rsk-emu start --export-only` publishes a loopback USB/IP export.
Use `export_port` from the response. For a Unix socket use
`rsk-emu start --usbredir control/usb --auto` with a private parent directory.
Point [your own QEMU](../lab/external.md) at that socket. The VM owner
manages attachment and guest drivers. A listening export alone says
nothing about guest HID or PC/SC readiness. Use the guest application
to check those interfaces.

For protocol suites that speak directly to the Rust emulator,
`rsk-emu raw --help` lists the low-level flags. Existing flag-only
invocations such as `rsk-emu --touch` still run the Rust executable.
