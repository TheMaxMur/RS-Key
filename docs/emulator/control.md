<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Operating a key

A running instance owns one device, its USB connection and the writable
state. Choosing `native` runs the Rust applets on your CPU. Choosing
`picoem` boots the combined firmware ELF on the RP2350 model. Both start
with the standard button board, default Cargo features and manual input.

Use `rsk-emu --help` to find device, input, configuration and diagnostic
commands. Check `rsk-emu start --help` for USB export options. Only local
imports can use `--sudo-usbip` or `--wait-pcsc`. A profile needs the
corresponding interface enabled for each applet you configure.

Allow extra time for a cold firmware boot. The default startup limit
is 90 seconds for native and 420 seconds for picoem. Override it with
`rsk-emu start --backend picoem --timeout 600` (1–3600 seconds).
This leaves the device's confirmation window unchanged.

On a picoem display board the control endpoint can open while the
firmware is still starting. Complete any first-use prompts, then check
`rsk-emu status` for `ready: true` before using a local USB client.
An exported key reports `listening` instead. Its importer checks USB readiness.

When scripting `start` on Windows, capture stdout and stderr in temporary
files and read them after the launcher exits. The running key can inherit
pipe handles and keep a reader waiting for EOF until the key stops. The
Python and TypeScript SDKs handle this for you.

## Recover an interrupted session

After an unexpected exit, look for **Interrupted** in **Library** or
`"interrupted": true` in `rsk-emu list`. The previous owner did not finish
shutting down. Check its last recording for `complete: false`. Save a
copy before you try another operation on the key.

When the owner dies, the worker and its USB connection shut down. On
macOS a helper stops the MacUSBIP client it started for this key. Other
keys stay attached. On Windows, restarting an interrupted key waits for
the previous device to disappear from Plug and Play within the startup
timeout. If that times out, check for another key with the same USB
identity. The emulator never detaches a device by serial number alone.

```sh
rsk-emu snapshot create personal after-crash
rsk-emu start personal
```

The key keeps its device ID. Reconnect clients with the new session ID.
The new session reports `interrupted` and emits
`previous-session-interrupted`. A clean stop clears the warning. Native
flash updates only the programmed or erased range. If a request lost its
reply, check whether it took effect before repeating it. A snapshot
preserves the current bytes, including any interrupted changes.
Use an earlier known-good snapshot if the state needs repair.
**In use** means a process still holds the device lock without a visible
control endpoint. Wait for startup or use the owner's private control path.

## What survives a restart

```text
profile.toml ── create ──► saved device ── start ──► running session
                                ▲                         │
                                └── writes to its store ──┘
                                │                         │
                         snapshot create                record
                                ▼                         ▼
                         named snapshot              device report
                          │          │              events and timing
                    start a copy   create a copy
                          ▼          ▼
                  temporary key    new saved device
```

| Object | When to use it | What changes |
|---|---|---|
| Profile | Set up a fresh device with a board, build and test credentials | Editing the TOML affects future creations. |
| Store | Keep a key's flash and OTP between boots | Registrations, counters and PIN attempts persist. One owner holds the write lock. |
| Named snapshot | Try the same starting state more than once | Each fork has its own writes. The snapshot survives deletion of the source. |
| Report | Inspect what the device did during a session | Each recording gets a new directory. A report cannot restore credentials. |

A snapshot contains private state. Keep it separate from CI reports.
The application's account database and the browser session live outside
the key. If the application stores a signature counter, restore its test
data to the same point or use a separate account per attempt. A restarted
key has a new session. Open its current USB path and read a new prompt.

## Try a disposable copy

These commands exercise the library without a local USB driver. Start
in an empty working directory. In a POSIX shell, isolate this example
from your personal library with `export RSK_EMU_HOME="$PWD/demo-library"`.
In PowerShell use `$env:RSK_EMU_HOME = Join-Path $PWD 'demo-library'`.
Let the emulator create that directory.

```sh
rsk-emu create example
rsk-emu snapshot create example baseline
rsk-emu delete example --yes
rsk-emu start --snapshot baseline --name trial --export-only
rsk-emu status trial
rsk-emu stop trial
rsk-emu snapshot show baseline
```

Look for `listening` in the status. The copy disappears when stopped.
The last command shows the saved baseline. Run `rsk-emu snapshot delete
baseline --yes` to remove it. Open a new shell to return to the default
library. For a desktop application that needs USB, follow the next example.

## Use the library

To keep a registration, create a named key and start it. The first
command prepares a stopped key. The second attaches it to the OS.

```sh
rsk-emu create personal
rsk-emu start personal
rsk-emu gui personal
```

Register a credential with your application. Confirm on the key and
close the window. In the terminal, stop the key and save its state.

```sh
rsk-emu stop personal
rsk-emu snapshot create personal registered
rsk-emu snapshot show registered
rsk-emu start --snapshot registered --name trial
```

Sign in with the trial key, then run `rsk-emu stop trial`. Starting
another trial gives you the original credential and counters. Changes
made during the trial disappear. Snapshots keep a private copy of flash,
OTP state and build metadata. They remain usable after the original is
renamed or deleted. Keep the matching device build available.

| Goal | Command |
|---|---|
| See saved devices and visible running keys | `rsk-emu list` |
| Copy a stopped key | `rsk-emu clone personal spare` |
| Make a persistent key from a snapshot | `rsk-emu create debugging --snapshot registered` |
| Replace a stopped key and keep its previous state | `rsk-emu restore personal --snapshot registered --yes` |
| Find the automatic backup | `rsk-emu snapshot list` |
| Add a local note | `rsk-emu snapshot describe registered "After enrollment"` |
| Rename the snapshot | `rsk-emu snapshot rename registered baseline` |
| Export the renamed snapshot | `rsk-emu export baseline --snapshot --output baseline.rsk` |
| Import as another named snapshot | `rsk-emu import baseline.rsk imported` |
| Remove the imported copy | `rsk-emu snapshot delete imported --yes` |

Use a name or the stable object ID from `rsk-emu list`. Names are
case-insensitive across all hosts. Use 1–32 ASCII letters, digits,
hyphens or underscores, starting with a letter or digit. Windows device
names such as `NUL` and `COM1` and 32-digit hexadecimal IDs are reserved.

The `state` column in JSON distinguishes a stopped key, an owner still
starting, an active USB connection, a disconnected key, a pending prompt
and a backend fault. An exported key becomes `external` once an external
USB client connects. A private endpoint selected with `--control` stays
outside discovery. A locked saved device without a public endpoint appears
as `reserved`. Use `--control` again to reach it.

Identical copies share the same USB identity and credentials. Use them one at a time on a host.
A snapshot of a running device briefly disconnects USB and restarts the
worker. Finish any input and detach external consumers first. Use a stopped
device if losing a live connection would interfere with your test.

State archives contain private device data in an unencrypted ZIP.
Keep them out of source control and test reports. Verify the source
before importing. The receiving host must have the exact device build.
A Picoem state can travel with the same firmware hash. Native worker
binaries for different operating systems generally have different hashes.
Import never runs an executable from the archive. File checksums only detect changes relative to the
included manifest. To export a stopped device, omit `--snapshot`.

Set `RSK_EMU_HOME` to a private absolute directory to isolate a project
or a CI worker. Use the same setting for every client. The default library
is `$XDG_DATA_HOME/rsk-emu` (fallback `~/.local/share/rsk-emu`) on Linux,
`~/Library/Application Support/rsk-emu` on macOS and
`%LOCALAPPDATA%\rsk-emu` on Windows.

## Keep a key or copy it

An unnamed start without a store or snapshot gets fresh state. To keep a credential,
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
To import a copy into the library, run `rsk-emu create personal --restore baseline`.
Both a prepared snapshot and a stopped store can be used as the source.
The original stays in place. Use private directories. On Windows, new
library roots are restricted to your SID. Existing roots must exclude
other users, apart from SYSTEM and administrators.

If a live snapshot reports `saved` with a restart error, the snapshot
exists. Check `rsk-emu snapshot show baseline` with the name you chose
and inspect the key's status before restarting it.

| Operation | What happens |
|---|---|
| `disconnect` then `connect` | Unplug and reattach USB. The key process stays alive. Discover the new HID path and reader. |
| Bus reset | Restart the USB protocol on transports that advertise a reset operation. Flash stays intact. |
| `restart` | Power cycle the emulated board and reconnect. Volatile state is lost, device storage survives. |
| `stop` | Finish the owner process. Saved devices and explicit stores survive. |
| `attach` | Open a window on a running key. Closing this window leaves the owner running. |

Use the same backend for a store and its copies. The launcher checks
recorded board, features and artifact hashes before opening the device.
Keep a matching build with each baseline.

## Choose a profile

A TOML profile selects the board, Cargo features and initial state.
Choose the backend, connection and input mode each time you launch it.
For a test PIN save `pin.toml`.

```toml
version = 1

[fido]
pin = "04829071"
min_pin_length = 6
always_uv = true
```

Use disposable values. Strings preserve leading zeros. To read a separate
value instead, write `pin = { secret = "login" }` and create a private
file containing `login = "04829071"`. On Unix give that file mode 0600
and supply `--secrets path/to/values.toml`. Both sources use the same
field checks. You can mix them in one profile.

In the window, choose **Create profile** or enter a TOML path and choose
**Edit a copy**. In **Board & USB**, pick a board. Under **USB identity
and interfaces**, choose **Custom** for separate VID and PID fields or keep
the standard IDs and fill in just the USB strings you need. **Firmware** shows the
revision, build options and any automatically selected dependencies.
**Applications & LED** controls the enabled applets and brightness.
Use **PINs & secrets** for initial credentials and HOTP seeds. **Device presence timeout** controls how
long the key waits for confirmation. Set the automatic response delay
separately under **New key → Interaction & USB**. **Save and select** writes a new file.
Use **Preview profile** to check the board, interfaces and configured
applications without revealing any PINs or reading the secrets file.

```sh
rsk-emu prepare seed --profile pin.toml
rsk-emu start --restore seed
```

Preparation talks to the virtual key locally and verifies its settings
after restart. Repeat with `--backend picoem` and a new destination for
the firmware backend. Use `rsk-emu start --profile pin.toml` to prepare a
fresh key directly. An existing store rejects a second profile.

| Table | Initial values |
|---|---|
| `build` | `board` is `"default"` or `"waveshare-rp2350-touch-lcd-2.8"`. `features` lists Cargo features for the selected backend. `revision` selects device source. |
| `identity` | `chip_id` is a string of 16 hexadecimal digits. |
| `usb` | Choose `vidpid = "RSKey"` or `"Yubikey5"`, or a numeric `vid` and `pid` pair. Optional fields include `manufacturer`, `product` and `interfaces`. Only native accepts an explicit `serial` string. |
| `presence` | `timeout` sets the device's confirmation window in seconds (10–255, default 30). |
| `device` | `pin` for the display board. You can also configure `fido.pin` on the same board. |
| `fido` | `pin` for Client PIN, optional `min_pin_length` and `always_uv`. |
| `piv` | `pin` and `puk`. |
| `openpgp` | `user_pin` and `admin_pin`. |
| `oath` | `password`. |
| `led` | `brightness` sets the idle level from 0 to 255. |
| `otp` | `slot1` and `slot2` accept a 20-byte HOTP seed as 40 hexadecimal digits or a secret reference. |
| `management` | `enabled` lists the enabled applications from `fido`, `u2f`, `otp`, `oath`, `openpgp` and `piv`. |

For example, add the following settings to a disposable profile. Keep CCID
enabled for provisioning and OTP HID for the keyboard slot.

```toml
[led]
brightness = 50

[otp]
slot1 = { secret = "demo_hotp" }

[management]
enabled = ["fido", "piv", "otp"]
```

To reuse a project profile, import it once. These commands use the original
`pin.toml` example with its inline test value.

```sh
rsk-emu profile validate pin.toml
rsk-emu profile import pin.toml login
rsk-emu create alice --profile @login
rsk-emu start alice
```

Import copies the TOML, including any inline test values. References still
need `--secrets` when creating a key. Later edits to the file do not change
a saved key. In the profile editor, expand **Cargo features** to see
grouped build options, their dependencies and the default selection.
A custom choice requires a matching build.

## Select a build

The installed application includes a standard key for each backend. Start
one immediately with `rsk-emu start` or `rsk-emu start --backend picoem`.
No compiler or network is needed for either. To try a Cargo feature,
save this profile as `strict.toml`.

```toml
version = 1

[build]
features = ["strict-up"]
```

In the window, open **Device version & build** to choose a revision
or local checkout, check dependencies and build. In a terminal, run

```sh
rsk-emu doctor --build --backend both --profile strict.toml
rsk-emu build --backend both --profile strict.toml
rsk-emu start --backend native --profile strict.toml
```

Stop the key before trying the same profile with `--backend picoem`.
The two builds share one source archive. Native produces a worker for
your computer. Picoem boots a combined TrustZone ELF. Both use the same
installed GUI and CLI. With `both`, a failed backend gives a nonzero exit.
Read both entries in the JSON output. A successful build stays available.

### Build prerequisites

Install Cargo and rustc 1.90 or later for your host architecture. Native
needs the host target and a linker (`cc` or MSVC `link.exe`). Picoem
also needs the Rust target `thumbv8m.main-none-eabihf`, `flip-link`,
`arm-none-eabi-objcopy`, `arm-none-eabi-nm` and `picotool`. Put the
tools on PATH. Cargo dependencies are separate from the bundled sources.
Use `--offline` once they are cached. You can use a regular development
environment without installing Nix or Docker.

On Windows, build from the Visual Studio Developer Command Prompt for
your target architecture. Run `where.exe link` and check that the MSVC
linker comes first. MSYS also ships a program named `link.exe`.

`doctor --backend native --json` checks launch readiness. Add `--build`
for tool versions and source availability. Read `run_ready`,
`artifact_ready`, `build_ready` and `issues` under `backends.native`.
The exit code reflects the requested check. With `--build --offline`, the emulator also resolves the selected Cargo
dependencies in a temporary directory. Inspect `dependencies` for
`resolved`, `unavailable` or `not_checked`. Resolution does not compile
the code or exercise the final link.
Use `--export-only` when another machine will import the USB device.

### Choose the device code

Only build sources you trust. Cargo can run build scripts and a native
worker runs with your permissions. Opening a profile and starting a key
use local builds. Only an explicit build can fetch a revision or compile.

```sh
rsk-emu build --revision develop --backend both
rsk-emu start --revision develop --offline
```

To share a choice, put `revision = "develop"` under `[build]`. Use a
compatible tag or full commit ID for a stable version. A fresh online
build can move a branch. It retrieves source with Git from the official
RS-Key repository. Older revisions may lack the worker manifest or
protocol. Check the actual revision, source hash and `build_id` in the
result before saving a baseline. After building an unmodified branch or
tag, you can select its full commit ID offline even if the branch moves.
For changes in a local checkout use the exact build ID. Modified sources
do not replace the cached reference for a clean commit.

For local changes, point at the root of your checkout. The build uses a
private copy that includes device changes. If you also select a revision
it must resolve to the checkout's HEAD.

```sh
rsk-emu build --source ./RS-Key
rsk-emu cache list
rsk-emu cache info BUILD_ID
rsk-emu start --build-id BUILD_ID
```

Replace `BUILD_ID` with the full identifier from the build. Use the same
backend and `--cache` directory throughout. Cached builds survive a restart.
On Unix, press Ctrl+C in the terminal to interrupt a build. Once the active
tool exits, the emulator discards the temporary checkout and skips any
remaining backend. Completed builds stay in the cache.

`rsk-emu cache clean` previews removal. Add a build ID to narrow the list,
then `--apply` to remove idle builds. Keep the IDs used by saved keys and
snapshots. Active keys hold a lease, stored copies do not.

For an existing firmware file, use
`rsk-emu start --backend picoem --image combined.elf`. Select the board
that matches the image. An external ELF carries no verified feature or
revision metadata. Omit those fields and use its original USB identity.

## Attestation profiles

ML-DSA-44 and ML-DSA-65 already sign ordinary registrations. To try the
same with ML-DSA-87, save `self.toml` with the following content. The
composite feature also makes the ML-DSA-87 + P-384 variant available.

```toml
version = 1

[build]
features = ["advertise-pqc", "pqc-self-attestation", "composite-pqc"]
```

From the checkout containing the features, build both device variants.

```sh
rsk-emu doctor --build --backend both --profile self.toml
rsk-emu build --source . --backend both --profile self.toml
```

Copy the `build_id` under the backend you want. Start one device with
`rsk-emu start --backend native --build-id BUILD_ID`. Use the Picoem ID
with `--backend picoem`. Complete any display onboarding before opening
the HID device. The device build determines which statement is available.
Check `build.enabled` and confirm the actual statement on the RP. No PIN,
issuer or private key belongs in this build profile.

For an issued statement add `"pqc-attestation"` to the features and rebuild.
Use `"pqc-long-attestation"` in its place for the extended test transport.
Both require [enrollment](../guides/attestation.md#enroll-a-post-quantum-enterprise-key)
before the enterprise path is exercised. Leave all three attestation features
out for conventional behavior.

### Exercise the virtual key without a USB driver

Install the [Python SDK](sdk.md) in a development environment with the
repository's test dependencies. From the repository root, use the Native
ID printed by the build. Repeat with `--backend picoem` and its own ID.
Use a default button board for the full scenario. For a fresh display build
add `--display` to the command. That shorter check skips onboarding, approves
the save and sign-in prompts by request ID and verifies one ML-DSA-44 login.

```sh
PYTHONPATH="tools:tests/compat:$PYTHONPATH" python -m scenarios.attestation_run --backend native --build-id BUILD_ID
```

The scenario creates an ephemeral export-only device, imports it over
loopback USB/IP and checks registration and login independently. It uses
a disposable PIN and in-memory test CA when the build supports enrollment.
Its loopback reader selects the FIDO HID usage page and waits 100 ms after
enumeration before the first INIT. This models opening an enumerated device.
It reports a timeout without resending the registration.
It checks both EA levels, a non-listed RP, rotation, rejection of the old CA
and removal. On a standard issued build the oversized case must fail before
storage. Only the extended test reader accepts wrapped continuation numbers.
These results exercise the firmware and USB paths. Test your OS, browser
and RP separately before claiming compatibility.

For a second screen test, use `--display-uv` in place of `--display`.
The runner creates a temporary profile with a random device PIN, unlocks
the display, then sets a separate FIDO PIN. It refuses the first UV request
and checks for `OPERATION_DENIED`. Two new FIDO prompts must authorize the
registration and subsequent login. The RP checks both signed UV flags.

The test RP in `tests/compat/scenarios/attestation.py` keeps one disposable
account. A failed registration consumes its challenge and leaves the RP
without a credential. A failed login leaves the session unauthenticated.
The device may already have written a resident credential when the RP
rejects it. Close this disposable emulator before the next attempt.
If you chose persistent storage, use your credential manager to remove
that test credential or restore the original test snapshot.

### Run the same check in pytest

Save this as `test_packed.py` in the checkout. The fixture starts the selected
build and exports it on loopback. The CTAP client makes both requests.
Only the FIDO HID interface is used.

```python
from scenarios.attestation import roundtrip
from scenarios.emulated_hid import Key


def test_packed(rskey):
    status = rskey.status()
    assert "pqc-self-attestation" in status.build["enabled"]
    with Key(status.export_port) as call:
        result = roundtrip(call, "rp.example", -48, "self")
    assert result["signer"] == -48
    assert result["registered"] and result["authenticated"]
    assert not result["issuer_trusted"]
```

Install the [pytest extra](sdk.md#pytest) and use the same test dependencies
as above. Select a cached build, with automatic presence only on the
disposable key.

```sh
PYTHONPATH=tests/compat pytest test_packed.py --rskey-build-id BUILD_ID \
  --rskey-backend native --rskey-auto --rskey-offline --rskey-export-only
```

Repeat with `--rskey-backend picoem` and its own build ID. An application
that uses the OS HID stack instead needs a local attachment. For a browser
test, use the [Playwright fixture](sdk.md#playwright) on that same machine
and set `keyOptions.buildId`. Ask your RP for the verified statement and
the login result. Record any filtering of the statement by the browser
separately from signature failures.

## Choose which interfaces the OS sees

Save this profile as `fido.toml` to expose only FIDO HID. Add `"ccid"` to enable the card
reader or `"otp"` for the OTP keyboard. Keep at least one of FIDO and
CCID so an application can manage the key. Omitting `interfaces` exposes
all three.

A CCID-only key waits for a PC/SC reader automatically. With FIDO or OTP
enabled, add `--wait-pcsc` if you need the reader before startup returns.
The `interfaces` field in `status` lists the paths the owner can observe
(`hid`, `reader`, `otp_hid`). Exporting the device to another host leaves
that list empty. See `build.interfaces` for the USB functions on the key.

```toml
version = 1

[usb]
interfaces = ["fido"]

[presence]
timeout = 15
```

The emulator writes the hardware settings to a fresh virtual device,
reads them back and reopens it. Picoem runs the firmware's own USB stack.
For example, set `vidpid = "Yubikey5"` in `[usb]` to test that identity with
either backend. The firmware reads the setting when it restarts. The
`raw --yubico` switch applies only to the native backend.
A custom `--image` needs the default USB identity. The bundled firmware uses
`rs-key-0001` as its USB serial. Set `identity.chip_id` when creating
a key to choose the chip ID independently of the USB descriptor.

```sh
rsk-emu start --profile fido.toml --auto --auto-touch-ms 500
```

Here the emulator waits half a second before it answers each new button
request. The key can still time out or receive a cancellation. A timeout
on an SDK wait only stops that observation. Without `--auto`, approve
requests manually. Display boards use the on-screen controls.

## Select the right instance

```sh
rsk-emu start --name blue
rsk-emu start --name green --backend picoem
rsk-emu list
rsk-emu status --name green
rsk-emu stop --name blue
rsk-emu stop --name green
```

`start --name blue` names a temporary instance. `start blue` opens a saved key.
With multiple keys, specify a name or the exact `--control` path. For
PC/SC, try one key first. Some OS readers cannot be uniquely matched
when two identical devices are present.

## Answer a request or press the button

`rsk-emu prompt` shows the current request. `touch` answers a waiting
presence request once. Use `--request ID` to target a specific one.
Check `rsk-emu capabilities` before using `deny`. For a firmware button
without denial support, let the client cancel or reach its deadline.

On a display board, `deny` waits for the prompt to disappear. You can
then start the same operation again and answer it with a new request ID.
If the display stops responding, inspect the device before continuing.
The emulator sends the denial only once.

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

Host attachment disables OTP keystrokes, including when a parent process
has enabled them for a test. You can still read OTP configuration over HID.

For a keyboard test, use an isolated USB consumer that reads reports
directly. Set `RSK_EMU_KEYBOARD=isolated` for that single launch, select
`--export-only` or `--usbredir` and enable `--free-button` on a button
board with OTP HID. Confirm `status.keyboard` before sending a gesture.
The setting allows keystrokes on the exported interface. Keep it away
from any desktop USB importer and use a disposable test seed.

## Use the local API without a library

See [Control API v1](api.md) for all operations, fields and errors.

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
framing. Keep the path private. An attached controller can operate the
same key without importing USB twice. Run
`rsk-emu stop --control control/key` when finished.

For `press` and `button`, pass the observed `session`, `attachment` and
`request` to bind input to the state you saw. A JSON `null` request means
there must be no pending prompt. An omitted request leaves the gesture
independent of a prompt. A changed identity returns `stale`. Read the new
state before deciding what to do. The desktop uses a separate `preview`
buffer for chunked `frame` reads so it can stay open alongside the SDK.

Read `status.actions` for capabilities, `controller` for the current
input holder, `paused` for an interactive breakpoint and `fault` for a
failed worker. Each operation returns a `result` or an `error` with a
code. Use `status.seq` as a cursor for `events` with `session` and
`after`. On `gap`, fetch a fresh status. Only a live client explicitly
requesting `local_details: true` receives the masked packet view.

For exclusive input send `claim`, include the returned `lease` on
actions and renew it with `claim` before its 15-second expiry. End with
`yield`. The desktop's **Actions → Take control** or the CLI's
`take-control` revokes the previous lease. Yield, expiry and takeover
cancel a held button and lift a screen contact. An action the firmware
already accepted cannot be undone. On `stale` or `busy`, recheck
the current owner and prompt before deciding how to continue. Never
resend a button press automatically.

A successful `press` starts a contact. For separate taps, wait until
`status.touch_pending` is false before sending the next one. This includes
the first empty touch report after the hold. A new picture can arrive before
that report, and Picoem measures the hold in device time. Raw clients can
still move or release a contact while it is down.

## Inspect requests and responses

Open **Events** and select either side of an exchange. An arrow pointing
right marks a request. A left arrow points back to its request number.
Search for `#35` to find request 35 and its replies. The detail pane
keeps both sides together even if only one matches your filter.
**No response captured** means the inspector has no matching completion.
A client can cancel a read or unplug the key before it reads the answer.

Try **GetInfo**. The response lists the versions, transports, algorithms,
extensions and options the key actually advertised. Expand **Limits, PIN
policy and other capabilities** for message sizes and PIN limits.
Over CCID, a status starting with `61` means more data is available.
The client sends **GET RESPONSE** to read the next part. Each part keeps
its request number. The final part shows the assembled GetInfo result.

For a login, compare the requested user verification setting with
**User verified** in a successful assertion. An error shows its numeric
code and meaning. For example, CTAP `31` means the PIN was incorrect.
The inspector reports the reply sent by the virtual key. It cannot tell
whether a site accepted that reply.

Open **Events** before you register or sign in. Select **CTAPHID**
for WebAuthn traffic. Search for the site's relying party ID, select
**MakeCredential** to inspect registration or **GetAssertion** to
inspect a login. Look at the requested algorithms, the credential list
size and the presence, verification and discoverability options. An
absent option means the client omitted it. The key sees the protocol
request sent by the host. It cannot identify the browser tab or process.

For smart cards, choose **CCID** and search for the applet, operation,
key reference or data object. Open a row to see the APDU header
(`CLA INS P1 P2`), data length and expected response length.

| Search | Example request |
|---|---|
| `PIV` | GENERAL AUTHENTICATE with the digital signature key in slot `9C` |
| `OpenPGP` | Compute a digital signature or read a data object |
| `OATH` | List credentials or calculate all codes |
| `OTP` | Configure a slot or issue an HMAC challenge |
| `Management` | Read or change the device configuration |
| `Vendor` | Read or write LED settings |
| `Rescue` | Read the secure boot status |
| `FIDO` | GetInfo over CCID or CTAPHID |

The inspector uses the most recent SELECT request on that interface.
It can identify a unique AID prefix. An unknown or ambiguous AID clears
the selection. Check the status word on the SELECT response.
For example, `00 A4 04 00` selects an applet. After selecting OATH,
`00 A4 00 01` asks for all codes in truncated form.

For the keyboard interface, select **OTP HID**. The inspector shows the
command byte after the key receives a complete frame with a valid CRC.
It groups the feature reports returned by the key into one response.
It omits programming data, challenges, OTP values and keyboard output.

Expand **Raw · hex** for the command or **Response · hex** for its reply.
A multipart GetInfo response also offers **Assembled CTAP · hex**.
Use **Copy hex** inside the section you want.
The view masks private fields with `**` and omits sensitive, unsupported
or oversized bodies. For CTAPHID the first byte is the command and
the rest is the reassembled payload. HID packet padding is omitted.
Events also matches extended MakeCredential replies up to 10,240 bytes
to the original request. The attestation body stays masked.
Copying hex or JSON can put site information on your clipboard.

In the Control API, match `usb-response.request_seq` to the `seq` of a
`usb-request` in the same session. A continuation also has `origin_seq`
for the initial command. `status_code` and `result` give the outcome.
`elapsed_us` measures each command through USB completion and includes
time spent waiting for the host to read the reply. A keepalive does
not complete a command.

Regular event queries, recordings and trace archives keep the links,
status, applet and operation. Only live queries with `local_details`
include `decoded`, `raw`, `assembled` and private request details.
Unknown response bodies stay masked. For example, an OpenPGP decipher
response shows its status and byte count without exposing the plaintext.

After a worker failure, inspect `status` and `events`. A failed
recording is marked incomplete. Use `restart` to boot the worker again
and recheck USB readiness before sending new input.

## Record a device session

Start with `rsk-emu start --record reports` or use `rsk-emu record reports`
on an existing key. In **Tests & recordings**, choose a report directory
and click **Start recording**. Click **Finish recording** before opening
the saved trace. To measure reconnects in the same tab, set the cycle
count, interval in milliseconds and time limit in seconds. Click
**Run reconnect test**. **Cancel reconnects** interrupts an active series.
Use `rsk-emu inspect` to see recent events and the pending prompt.
Run your application in the usual way. For a reconnect stress test run

```sh
rsk-emu cycle --count 100 --timeout 900
rsk-emu stop-recording
rsk-emu stop
rsk-emu show-report reports
```

Each reconnect preserves flash. Use `rsk-emu cancel-cycle` from another
terminal to interrupt the series. Timeouts use seconds and `--interval`
uses milliseconds. For independent attempts on a disposable key,
`rsk-emu restore` returns it to its original state. A persistent key
rejects this operation. If copying the snapshot fails, the current key
stays available and the timeline records `restore-failed`. After a
successful restore, reopen HID or PC/SC.

A recording has its own directory. If there are several, pass the one
printed by `stop-recording`. Open `index.html` locally to filter events
by request or iteration and step through the before and after states.
`report.json` includes counts, elapsed milliseconds, median, p95 and
maximum. USB connect and disconnect times measure the host operations.
Reconnect measures a full pair completed before the deadline. Prompt
times include the wait for input. A prompt already open when recording
starts has no measured start. Check `unmatched_ends`, `open_requests`
and `first_failure` in the summary before interpreting the timings.

Choose **Open recording** in the sidebar and enter a report directory,
JSON file or ZIP. The recording opens read-only. Use **Previous**, **Next**
or the slider to inspect a transition. **Copy JSON** copies the selected
event. Select a live key in the sidebar to return to its controls.

The live window keeps 512 recent events per key. A gap means the owner no longer
had every event when the window caught up. Use **Start recording** for a longer
history. The offline HTML also offers event type, iteration and zoom
controls.

`trace.zip` contains both files and a manifest. A truncated
recording covers only the retained events. Check `complete` and `truncated`
before comparing runs. The application or test runner determines success.

## Revisit a failure

Keep profiles, ELF files and private snapshots separately. Copy the
desired archive to `failure.zip`. For a recording that began from the
snapshot `seed` use

```sh
rsk-emu show-trace failure.zip
rsk-emu codegen failure.zip --language python
rsk-emu reproduce failure.zip --restore seed --check-only
rsk-emu reproduce failure.zip --restore seed --record repeat
rsk-emu follow failure.zip
```

Use `--profile pin.toml` for a fresh configuration. This creates new
credentials. A snapshot can preserve the original credentials. Reuse
the recorded input mode, platform, transport and build. The command
starts a separate disposable key and records its source session.
Use `--check-only` to validate the recorded build and see the expected
steps without starting a key. Start `follow` immediately after reproduction
so the first events are still available. Run your application in another
terminal. Mark an application action with `rsk-emu step` if you marked
it in the original run. Respond to prompts yourself. The guide stops
at the first mismatch or after `--timeout` seconds per step. It leaves
the device running for inspection. Use `show-trace` for partial histories.

Stop the key with `rsk-emu stop` and run
`rsk-emu compare failure.zip repeat`. Review the first divergent event,
configuration and timings. Generated examples are suggestions. The
emulator never executes instructions from the archive.

## External USB consumer

To use an existing QEMU VM on the same Unix host, first create a private
socket directory and start the emulator there.

```sh
mkdir -m 700 control
rsk-emu start --usbredir "$PWD/control/key.sock"
```

In the HMP monitor of a VM with a USB controller, substitute the absolute
socket path. The QEMU build needs usbredir support.

```text
chardev-add socket,id=keylink,path=/absolute/path/control/key.sock
device_add usb-redir,chardev=keylink,id=testkey
```

Use the application and USB drivers in the guest. The host can answer a
request with `rsk-emu touch`. Remove the device with `device_del testkey`.
Wait until `info usb` no longer lists `testkey`. Check `info chardev`.
If `keylink` is still present, remove it with `chardev-remove keylink`.
QEMU can remove it automatically when the device goes away. Repeat the
two monitor commands to plug the same key back in, or run `rsk-emu stop`
on the host when finished. The VM keeps running.

Alternatively `rsk-emu start --export-only` listens on loopback. A USB/IP
client in the same network namespace can import `rsk-emu` on the returned
`export_port`. A VM needs its own route to this loopback service, such as a
private forward. Keep the control socket on the emulator host. `listening`
indicates an export and `usb` indicates an attachment. Only the importing
OS can confirm its HID and card interfaces.

## Linux container

On Linux, build a local image containing the same executable and resources.

```sh
nix build .#rsk-emu-image
docker load < result
docker run -d --name testkey --network none rsk-emu:local
docker exec testkey /bin/rsk-emu status
docker stop testkey
docker rm testkey
```

The default process is `serve --export-only`. A client container can
share its loopback interface with `--network container:testkey`. Reading
the USB descriptor works without a USB driver. Kernel import still requires
a suitable controller and permissions in the importing OS. Docker Desktop
runs Linux in a VM. Starting this image does not attach the device to macOS
or Windows.

To keep flash, mount a private directory with `-v "$PWD/data:/data"`
and append `serve --export-only --store /data/key` after the image name.
Reuse that mount, backend and build next time. Use `docker stop` to signal
the foreground owner and allow time for cleanup. The loopback export
ends with the container. For protocol tests, `rsk-emu raw --help` lists
the separate low-level interface.
