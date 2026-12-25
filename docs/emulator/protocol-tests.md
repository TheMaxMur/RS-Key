<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Protocol and firmware tests

If the question is “did my application see the key?”, start with
[a managed USB key](overview.md). To send a CTAP command or a smart
card APDU directly, start a foreground server with `cfbk-emu raw`.
You can run the same client against Native and a firmware image without
installing a USB/IP driver.

[![Applications use the OS USB stack. The repository test wrapper speaks CTAPHID or CCID over TCP. Recording commands use a separate control connection.](../images/emulator/raw-routes.svg)](../images/emulator/raw-routes.svg)

The command `cfbk-emu step` marks a point in a [managed recording](recordings.md).
The raw server has no managed name. Save the client output and server log
for a raw run. To [repeat a sign-in](reproduction.md) with `follow`,
use `start --record` and connect your application to the imported key.

| What you want to test | Where to start |
| --- | --- |
| A single CTAP command or card APDU | [Socket tests](#socket-tests) |
| The OS driver, HID enumeration or PC/SC | [USB tests](#usb-tests) |
| A specific firmware build | [Boot a combined ELF](#boot-a-combined-elf) |
| Stack use, reset behavior or interrupted writes | [Image laboratory](#image-laboratory) |
| A touch, PIN prompt or rendered screen | [Display tests](#display-tests) |
| Firmware updates through the boot ROM | [PICOBOOT through USB/IP](#picoboot-through-usbip) |

## Socket tests

Open two terminals. In the first, start the installed emulator. Leave it
running until all three tests finish.

```sh
cfbk-emu raw
```

Wait for `device ready`. Check the addresses just above it. The defaults
are `127.0.0.1:7799` for FIDO and `127.0.0.1:7800` for cards.

In the second terminal, open the cfb-Key checkout and enter the development
shell for the Python dependencies. **Keep `tests/emu.py` in every command.**
Running a numbered script directly can select a physical device.

```sh
nix develop
python tests/emu.py tests/10_fido_getinfo.py
python tests/emu.py tests/11_fido_makecredential.py
python tests/emu.py tests/34_openpgp_rsa.py
```

[![Selected output from the three Native runs. GetInfo, credential creation and an OpenPGP signature check each finish with PASS.](../images/emulator/raw-checks.png)](../images/emulator/raw-checks.png)

| Test | What a pass tells you |
| --- | --- |
| `10_fido_getinfo` | The FIDO client can read the authenticator's capabilities. |
| `11_fido_makecredential` | Registration worked. In the captured run the client verified the packed statement with the new credential key. |
| `34_openpgp_rsa` | The card client verified a signature. This exercises the other TCP port. |

These three commands passed on Native and on the [partitioned test ELF](#image-laboratory)
under Picoem. To check the boundary, try a suite that reads USB descriptors.

```sh
python tests/emu.py tests/02_usb_interfaces.py
```

Expect `SKIP` and exit code **77** on both. The wrapper only delivers
reports for this interface. Run the [USB suites](#usb-tests) to test
what the OS enumerates. Count a skip separately from a pass in CI.

Press Ctrl+C in the first terminal. By default, Native confirms presence
automatically and discards its in-memory state at exit. Use `--touch` to
answer at the terminal. To keep state between runs, `raw --store PATH`
takes a flash **file**. The managed `start` and `serve` commands take a
private **directory**. Keep the two formats separate.

### If the default ports are busy

Choose two free loopback ports. Start a new server in the first terminal.

```sh
cfbk-emu raw --fido-port 17799 --ccid-port 17800
```

Point the client at the same pair in the second terminal. These assignments
apply only to this command.

```sh
CFBK_EMU=127.0.0.1:17799 CFBK_EMU_CCID=127.0.0.1:17800 \
  python tests/emu.py tests/34_openpgp_rsa.py
```

### Which suites can use sockets?

`tests/emu.py` routes the Python `hid` and `smartcard` modules and the
power-cycle helper to the emulator. It also skips tests that need a
specific board, an image runner or extra arguments. See `UNSUPPORTED`,
`IMAGE_ONLY` and `NEEDS_ARGS` in `tests/emu.py`. Some python-fido2
clients open HID directly. The OTP keyboard tests need USB feature
reports. Use the USB suite for those clients.

Tests 16, 28 and 76 require a PIN already set on the key and a matching
`--pin` argument. Test 30 needs the Yubico identity (`raw --yubico`).
Tests 50 and 52 measure the wait for presence, so use `--touch`.
For a full sweep with separate stores and the required setup, stop the
manual server and run

```sh
nix develop
export HOST_TARGET=$(rustc --print host-tuple)
./scripts/testing/emu-suites.sh
```

### Delayed presence

To exercise keepalives and cancellation with the conformance build, run
these commands inside `nix develop`.

```sh
host=$(rustc --print host-tuple)
cargo run --locked --manifest-path tools/emu/Cargo.toml --target "$host" \
  --features fido-conformance -- raw --auto-touch-ms 250
```

The native key sends `UPNEEDED` while it waits. A CTAPHID CANCEL on the
active channel can end the operation before approval. The automatic
reset window still applies. Use only one of `--auto-touch-ms`, `--touch`
and `--display`. Run `cfbk-emu raw --help` for the complete option list.

### Wire formats

Both listeners default to loopback. Keep them private. Set either port to
zero to disable it. The environment variables configure the test client.

| Interface | Server option | Client variable | Default address |
| --- | --- | --- | --- |
| CTAPHID | `--fido-port` | `CFBK_EMU` | `127.0.0.1:7799` |
| CCID | `--ccid-port` | `CFBK_EMU_CCID` | `127.0.0.1:7800` |

Read and write whole 64-byte CTAPHID reports. A TCP read can return
part of a report. On the card socket, each frame starts with the
following fields. Lengths count payload bytes and use big-endian order.

```text
request   op:u8 | len:u32 BE | payload
response         len:u32 BE | payload
```

Opcode `00` carries a complete CCID `PC_to_RDR` message, including its
header. Read `RDR_to_PC` messages until the final response. A slow
`XfrBlock` can return time extensions (`bStatus = 0x80`) first.
Opcode `03` simulates a power cycle. It clears volatile state, reopens
the CTAP reset window and advances the use counter of each plain
Yubico OTP slot. A card reset and a warm reboot have different effects.

## Raw options for a test harness

Run `cfbk-emu raw --help` for the installed build. Keep raw traffic,
diagnostics and stores private. Use a disposable device and a free port.

| Option | Effect |
| --- | --- |
| `--host ADDR` | Bind the test sockets. Keep the loopback default `127.0.0.1` |
| `--capabilities` | Print the launcher's compatibility record and exit. For a live managed device query [capabilities](reference/actions.md) |
| `--serial HEX` | Supply 16 hex digits for the device serial or emulated chip ID |
| `--power-cut N` | Simulate loss of flash power after N bytes written. Subsequent operations fail. Use a throwaway copy of the store |
| `--screenshots DIR` | Render display examples as PNG and exit |
| `--panel-socket PATH`, `--panel-stdio` | Private display and touch channel for a harness, over a protected socket or inherited streams. For applications use [Control API v1](api.md) |
| `--security-trace FILE` | Internal JSONL security snapshots for formal replay. Keep the file separate from shareable reports |

## USB tests

On Linux, run the USB suites inside a disposable QEMU guest. The
runner builds the emulator and guest, starts private test instances
and uses the guest's `vhci_hcd` to import them. Run on an isolated
test network because the guest must reach the host's USB/IP listeners.

```sh
nix develop
export HOST_TARGET=$(rustc --print host-tuple)
./scripts/testing/usbip-suites.sh
```

This covers USB enumeration, third-party FIDO clients, PC/SC and OTP
keyboard reports. A visible HID device with a missing PC/SC reader
can indicate a missing libccid device entry. See [Linux setup](../linux.md).

### Import a raw key on Linux

On a test host where you control the USB/IP ports, start the server.
`--usbip` leaves the two TCP ports open by default. Set them to zero
to expose only USB.

```sh
cfbk-emu raw --usbip --fido-port 0 --ccid-port 0
```

In a second terminal, compare the port list before and after the import.

```sh
sudo modprobe vhci-hcd
usbip port
usbip list -r 127.0.0.1
sudo usbip attach -r 127.0.0.1 -b cfbk-emu
usbip port
```

Run the USB client, then find the new port for `127.0.0.1` and bus ID
`cfbk-emu`. Replace `PORT` in `sudo usbip detach -p PORT` with that
port number. Verify the original list with `usbip port` before stopping
the server with Ctrl+C.

### QEMU redirection

For a managed key, follow [External USB consumer](external-usb.md).
For a raw test on Unix, run

```sh
mkdir -m 700 sockets
cfbk-emu raw --usbredir "$PWD/sockets/key"
```

From the same directory, add these arguments to a QEMU build with
usbredir support.

```sh
-device qemu-xhci,id=cfbkusb \
-chardev socket,id=key,path="$PWD/sockets/key" \
-device usb-redir,bus=cfbkusb.0,chardev=key
```

One guest owns the connection at a time. Choose either `--usbip` or
`--usbredir`. Redirection disables both TCP listeners unless you set their
ports. A bus reset cancels outstanding transfers and revokes transport
authorization while the device stays powered.

With `--touch`, keep stdin open. `CFBK_EMU_EVENTS=1` sends JSON events to
stdout. Send a newline to approve a pending request. Set `CFBK_EMU_EVENTS=2`
for request IDs, then send `touch ID` or, on native, `deny ID`.
`CFBK_EMU_USB_TIMING=1` logs Picoem transfer lengths, endpoint numbers,
sequence numbers and both clocks on stderr. It omits USB payloads.

## Boot a combined ELF

Inside `nix develop`, build a disposable firmware fixture and run it
through the same socket interfaces. The `no-touch` feature approves
requests automatically. Keep this build for tests.

```sh
host=$(rustc --print host-tuple)
bash scripts/build.sh --features no-touch
cargo run --release --locked --manifest-path tools/emu/Cargo.toml --target "$host" -- \
  raw --image target/trustzone/combined.elf --store target/emu-image.store
```

Once the image reports `device ready`, repeat the [three socket tests](#socket-tests)
from the second terminal. A failure before that message points to the
server, the image or its files. If only OpenPGP fails, check the CCID
address and try again with a fresh store.

The [picoem fork](https://github.com/TheMaxMur/picoem) supplies the RP2350
cores and bus. The model executes the Secure and Non-secure firmware
through the A4 boot ROM. Keep the pinned checkout available for its
`roms/rp2350` directory, or pass `--rom` with an explicit ROM path.
The image controls presence and USB identity. Use `--touch` with a
button image that requires presence. Each input line holds BOOTSEL for
half a second. Build the image with `VIDPID=Yubikey5` for that identity.

### State and time

The image store contains the entire flash. The adjacent `<store>.otp`
file holds emulated OTP rows. Placing the ELF rewrites the sectors it
covers and preserves the KV store. The ELF's `__kvcnt_end` selects the
flash size. The runner rejects a file of the wrong size. Keep both files
together when testing an upgrade. Start with a new path for a clean run.

A socket replug boots through the ROM. A warm reset keeps the watchdog
scratch registers. A HardFault or a panic stops the image until the
next power cycle. `--trace` prints peripheral diagnostics and core
locations. A fixed `--seed` reproduces an entire sequence of boots and
makes generated keys predictable.

Use the default `--clock cycles` for inspection. For an image with
`--usbip` or `--usbredir`, `--clock usb` lets USB deadlines follow the host.
The server rejects this mode with `--inspect-port`. On a
button board both timers catch up. On a display board only TIMER1
catches up. TIMER0, touch holds and display sampling stay on the
emulated clock. Measure physical timing and electrical behavior on a board.

## Image laboratory

The automated runner builds a partitioned no-touch ELF and separate
diagnostic images. It allocates its own ports, flash files and output
directory. To keep the inputs for a single-scenario rerun, choose a
new directory.

```sh
nix develop
./scripts/testing/image-suites.sh target/image-fixture
host=$(rustc --print host-tuple)
python tools/emu/scripts/image_assurance.py \
  --emulator "tools/emu/target/$host/release/cfbk-emu" \
  --image target/image-fixture/firmware-pt.elf --only cuts --work target/image-cuts
```

Use `--only upgrade` with `--release-image` and the partitioned
v0.4.11 no-touch ELF to test persistence across versions. See
[the firmware test matrix](../testing.md#without-a-board--the-emulator)
for diagnostic images, operation groups and CI coverage.

### Inspection socket

`raw --image` accepts `--inspect-port PORT`. This opens a separate
listener on `127.0.0.1` that can read and modify emulated memory.
Enable it only on an isolated test host. Send one line per connection.
The reply starts with `ok` or `error`.

| Request | Result |
|---|---|
| `status` | Current cycle, readiness, fault state, power-up count and last injected cut |
| `begin`, then `end` | Paint unused stacks, step by one cycle and record each core's lowest SP until `end` |
| `transport-begin`, then `transport-end` | Time the next socket CBOR/CCID request at USB completion. Reports elapsed nanoseconds, keepalive count and largest gap, including the first and final gaps |
| `usb-reset` | Reset and re-enumerate the USB bus without restarting either CPU. Returns whether a measured request was in flight |
| `where` | Report the current symbol/PC of both CPU cores for a stalled-operation diagnosis |
| `usb-disconnect`, then `usb-connect` | Remove/reconnect the host link with device RAM retained. Loss of the link raises USB suspend, reconnect drives a new bus reset |
| `usb-control HEX` | Submit an eight-byte SETUP packet with zero data length. Wait for acceptance, STALL or disconnection |
| `scan HEX` | Count and SRAM addresses of an exact 1–256-byte pattern. No secret bytes printed |
| `plant ADDRESS HEX` | Write a synthetic positive-control pattern at a hexadecimal SRAM address |
| `cut-cycles N` | Cut N cycles after the next socket HID report or CCID request is accepted |
| `cut-program N` | Cut after N accepted page-program bytes, counted across programs |
| `cut-program-cycles N` | Cut N cycles after the next page program starts |

Transport timing ends at the first final HID report or complete CCID
message. Later response fragments, GET RESPONSE commands and host
scheduling delays do not extend it.

An injected cut disconnects active transfers, saves flash and cold boots.
With `--store`, a `<store>.cut` copy preserves the torn array before
recovery. A byte cut retains the specified number of accepted program
bytes. A cycle cut during a program or erase keeps a prefix proportional
to elapsed time. Each new fault replaces the previous one. Reboot clears
the armed fault.

### Reading stack results

The runner checks stack bounds from the ELF against `MSPLIM`. For the
Non-secure stack it uses the embedded vector and Secure SAU allocation.
The report separates Secure `core0_*` and `core1_*` from Non-secure
`ns0_*`. Each bank retains its sampled minimum across world switches.

Read `coreN_used` for the distance from the ELF stack top to the lowest
sampled SP. The core1 symbol includes `StaticCell` padding. Treat its
result as a conservative bound. `coreN_painted` counts bytes overwritten
since the paint pass. Clearing dead stack space also overwrites paint,
and a reserved frame can leave paint untouched.

## Display tests

Use a display ELF with manual input. For an automated run, the runner
opens private sockets and saves frames and results in a new directory.

```sh
nix develop
host=$(rustc --print host-tuple)
BOARD=waveshare-touch-lcd LED_KIND=none FLASH_SIZE=16M bash scripts/build.sh --features display
cargo build --manifest-path tools/emu/Cargo.toml --locked --release --target "$host"
python tools/emu/scripts/image_display.py \
  --emulator "tools/emu/target/$host/release/cfbk-emu" \
  --image target/trustzone/combined.elf --work target/display-test --only ceremonies
```

| `--only` | What the test checks |
| --- | --- |
| `ceremonies` | Approve, deny and cancel registration. Test the hold for sign-in and verify the signature. |
| `tabs` | Visit each tab and applet, measure stack use and compare the final Home frame with the original. |
| `stale`, `physical`, `timeout` | Exercise held and sliding contacts, release, cancellation and expiry. |
| `pin`, `fido-pin`, `ccid-pin` | Test device unlock, client PIN and smart card PIN entry. |

The image draws to the ST7789 model and reads contact through the CST328
or CST3530 controller. PIN tests locate digits in the captured pixels.
Treat raw frames and all test inputs as private.

For interactive raw display tests, build with the `raw-sdl` feature and
use `--display`. Space wakes the display. For scripted input, use
`--display --headless` with `--taps FILE` or `--taps-port PORT`.
A contact is one line of `x,y[,hold_ms[,gap_ms]]`. The socket also accepts
`settle`. Durations use the image clock. The ordinary desktop works
without the SDL feature.

## PICOBOOT through USB/IP

On a Linux host, run the [USB suites](#usb-tests). The disposable
NixOS guest uses `picotool` with the emulated A4 ROM. These tests use
virtual flash and OTP. Keep physical devices out of the guest.

- `tools/emu/scripts/image_picoboot.py` checks the virtual USB parent
  before selecting a bus and address. It tests SRAM and flash transfers,
  ELF updates, refusal of writes to the KV region, emulated OTP persistence
  and a cold boot with a previously enrolled OATH credential.
- `tools/emu/scripts/image_msc.py` keeps USB storage active. It checks
  the FAT16 volume, rejects an invalid UF2 sector, writes the test UF2
  through the guest block device and verifies persistence after reboot.

For individual runs, use an isolated Linux guest with `vhci_hcd`,
matching `usbip` tools and no occupied virtual ports. MSC also
needs `usb-storage` and `sd_mod`. Check for `arm-none-eabi-nm` and
`arm-none-eabi-objcopy` in the guest. The runners read the ELF
symbols even when the binary was built on another host.

Inside the isolated Linux guest, prepare the [test image](#image-laboratory)
as an ordinary user in a fresh directory. If you have already run the
suite, reuse its fixture and adjust the paths below.

```sh
nix develop
./scripts/testing/image-suites.sh target/picoboot-fixture
```

The commands below assume an x86-64 guest. For ARM64 substitute
`aarch64-unknown-linux-gnu` in both executable paths. See the [measured
ARM64 run](firmware-tests.md#verify-the-fixture-before-writing).
Run the following checks from the checkout root in a root shell inside
the guest with the test dependencies available. Start with no imports.

```sh
modprobe vhci-hcd
usbip port
python tools/emu/scripts/image_picoboot.py \
  --emulator tools/emu/target/x86_64-unknown-linux-gnu/release/cfbk-emu \
  --image target/picoboot-fixture/firmware-pt.elf \
  --work target/picoboot-run
```

After PICOBOOT finishes, confirm that `usbip port` has returned to
its initial state. For MSC use a separate directory.

```sh
modprobe usb-storage
modprobe sd_mod
python tools/emu/scripts/image_msc.py \
  --emulator tools/emu/target/x86_64-unknown-linux-gnu/release/cfbk-emu \
  --image target/picoboot-fixture/firmware-pt.elf \
  --work target/msc-run
usbip port
```

Each run keeps its logs, hashes
and `report.json` in the work directory. The runner detaches its virtual
port on exit.

## Native worker

The owner handles USB import and export. A native child runs the USB
classes, applets, button and panel. The built-in child uses the installed
executable. The `cfbk-native` Cargo target shares the device sources and
excludes the desktop and RP2350 model.

The worker connection is private to the matching owner. Use the
[Control API](api.md) for integrations.
