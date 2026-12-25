<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# cfb-Key Emulator

`cfbk-emu` connects a virtual USB security key to Linux, macOS or Windows.
Register a passkey in a browser, open a PIV session or run your existing
USB tests from your own project directory. Applications use the same
FIDO HID, PC/SC and OTP HID interfaces they use with a physical key.

You can press the button in the desktop window, answer a request from a
terminal or automate it with the [Python and TypeScript SDK](../cfb-key-sdk/README.md).
All three can control the same running key.

Follow the [first sign-in](../../docs/emulator/first-key.md) or go straight
to the [emulator manual](../../docs/emulator/overview.md),
[SDK guide](../../docs/emulator/sdk.md) or
[protocol tests](../../docs/emulator/protocol-tests.md).

**Use test accounts only.** The key's credentials can be copied with its
state. Other applications can see the key. Disconnect physical keys before
running tests that pick the first device they find.

## Get started

On Linux or macOS with Nix flakes enabled, launch the desktop from the
repository root. The package includes both firmware images and the boot ROM.

```sh
nix run .#cfbk-emu
```

For the terminal examples, run `nix shell .#cfbk-emu` from the repository
root. On Windows, add the folder containing `cfbk-emu.exe` to PATH and run
`cfbk-emu` in PowerShell. You can also [build with Cargo](#building-from-source).

To connect to local applications, set up the USB/IP client once. Run
`cfbk-emu doctor` and look for `"host":true`. If it reports `false`,
check `diagnosis` for the missing prerequisite.

| Host | What you need for a local connection |
| --- | --- |
| Linux | `usbip`, the `vhci_hcd` module and access to the virtual HID devices. Smart cards also need pcscd and libccid. |
| macOS | MacUSBIP in Applications, or `CFBK_EMU_MACUSBIP` set to the absolute path of `USBIPMac`. |
| Windows 11 x64 | The usbip-win2 client and its signed driver. |

<details>
<summary>Try the emulator without a USB driver</summary>

```sh
cfbk-emu start --name demo --export-only
cfbk-emu status demo
cfbk-emu stop demo
```

Look for `"listening":true` in the status output. The key waits for a
USB/IP client on loopback. Your browser cannot see it yet. You can still
try the controls and profiles. For a VM on a Unix host, see the
[QEMU example](../../tests/compat/guest/examples/qemu/boot.sh).

</details>

## Register and sign in

1. Choose **New key → Native → Start key**. Wait for **Connected**.
2. Open **Events**. In your test application, register a security key.
   Choose the USB security key if the browser offers several options.
3. When **User presence requested** appears, click **Confirm**. Sign out,
   then sign in with the same key and confirm again.
4. Select **MakeCredential** for registration or **GetAssertion** for
   sign-in. Each request opens alongside its response. Compare the site ID,
   verification options and result. **Raw · hex** and **Response · hex**
   show the bytes with sensitive fields masked or omitted.
5. Choose **Actions → Stop** when finished. Closing the window leaves
   the key running. Stopping this temporary key discards its credentials.

Search **Events** for **GetInfo** to see which algorithms the key
advertised. For a smart card, filter by **CCID** and select an APDU to
see the command and status word.

### When to use Picoem

**Native** runs the firmware's Rust applets on your CPU. Start here for
application tests. **Picoem** boots the combined firmware ELF on an
emulated RP2350. Use it to investigate startup, USB handling or a change
to the firmware. Both support a button or a touchscreen.

To try the firmware display, select **Picoem** and **Touchscreen board**
under **New key**. Finish any setup prompts on the display before waiting
for USB.

![Applications use the OS USB stack. The desktop, CLI and SDK share a private control channel to the same virtual key.](../../docs/images/emulator.svg)

## Work from a terminal

Run `cfbk-emu start` for a temporary button key. When the application
asks for a touch, run `cfbk-emu touch`. Use `cfbk-emu stop` to finish.
For unattended tests, `cfbk-emu start --auto` approves button requests
automatically. Your test runner still starts the application and checks
the result.

### Repeat a test with the same registration

Create a saved key in the local library. A name lets you target it even
when several keys are running.

```sh
cfbk-emu create alice
cfbk-emu start alice
cfbk-emu status alice
```

Wait for `"ready":true`. To watch the exchange, open `cfbk-emu gui alice`
in another terminal. Start registration in your application and run
`cfbk-emu touch alice` when it asks for a touch. Once registration succeeds,
stop the key and save its state.

```sh
cfbk-emu stop alice
cfbk-emu snapshot create alice enrolled
cfbk-emu start --snapshot enrolled --name trial
```

Sign in with the same test account. Run `cfbk-emu touch trial` to approve,
or `cfbk-emu deny trial` to test refusal on the native button key. Run
`cfbk-emu stop trial` and repeat the last `start` command for a fresh attempt.
The original key and the snapshot stay unchanged. Save the application's
test data separately if you need to reset both sides.

### Automate a touch

Start a fresh `trial` from the snapshot above. Run either snippet, then
initiate sign-in. The SDK approves one button request and leaves the key
running. Finish with `cfbk-emu stop trial`.

[Python](../cfb-key-sdk/python/README.md)

```python
from cfb_key import Emulator

with Emulator.attach(name="trial") as key:
    key.presence().touch()
```

[TypeScript and Node.js](../cfb-key-sdk/node/README.md)

```js
import { Emulator } from "@cfb-key/sdk"

const session = await Emulator.attach({ name: "trial" })
try {
  await session.device.presence().touch()
} finally {
  await session.close()
}
```

The SDK includes optional pytest and Playwright fixtures. For other
languages see the [Control API schema](../cfb-key-sdk/contracts/v1.schema.json)
and a [Unix socket example](../../tests/compat/guest/examples/control/monitor.py).
To investigate a failure, start the key with `--record reports`.

### Start with a PIN

A profile sets the initial state of a new key. Save this test profile as
`pin.toml`.

```toml
version = 1

[fido]
pin = "04829071"
always_uv = true
```

Run `cfbk-emu start --profile pin.toml` and enter the test PIN when
your application requests verification. Stop with `cfbk-emu stop`.
To test the same profile against the firmware, repeat with
`cfbk-emu start --backend picoem --profile pin.toml`. Each start creates
a fresh key. Use a snapshot to reuse an enrolled credential.

## Building from source

Run Cargo from the repository root with an explicit host target.
The workspace defaults to the microcontroller.

<details>
<summary>Linux and macOS</summary>

Use a current Rust toolchain. On Linux install pkg-config and the development
headers for libudev and PC/SC. On macOS install the Xcode command line tools.

```sh
host=$(rustc --print host-tuple)
cargo build --release --locked --manifest-path tools/emu/Cargo.toml --target "$host"
export PATH="$PWD/tools/emu/target/$host/release:$PATH"
cfbk-emu doctor
```

</details>

<details>
<summary>Windows x64</summary>

Use a Developer PowerShell with the MSVC build tools and Rust installed.

```powershell
cargo build --release --locked --manifest-path tools/emu/Cargo.toml --target x86_64-pc-windows-msvc
$env:Path = "$PWD\tools\emu\target\x86_64-pc-windows-msvc\release;$env:Path"
cfbk-emu doctor
```

</details>

Native works with a plain Cargo build. To bundle the same Picoem resources
as Nix, set these variables to absolute paths **before** building.

| Variable | File |
| --- | --- |
| `CFBK_EMU_ELF` | Combined Secure and Non-secure ELF for the button board |
| `CFBK_EMU_DISPLAY_ELF` | Combined ELF for the touchscreen board |
| `CFBK_EMU_ROM` | `roms/rp2350/bootrom-combined.bin` from the picoem revision in [Cargo.toml](Cargo.toml) |

To try another revision or Cargo feature set, run `cfbk-emu build --help`.
Use `cfbk-emu doctor --build --backend both` to check the build tools.

## Protocol and firmware tests

`cfbk-emu raw` serves CTAPHID and CCID over local TCP sockets. With it
running, open a second terminal at the repository root and run
`nix develop -c python tests/emu.py tests/10_fido_getinfo.py`.
See [the test wrapper](../../tests/emu.py) for suite selection and
`cfbk-emu raw --help` for transport options.

### Image laboratory

Run `nix develop -c ./scripts/testing/image-suites.sh` to exercise the
combined ELF. The [image runner](scripts/image_assurance.py) covers stack
measurements and simulated power cuts. The [display runner](scripts/image_display.py)
drives the touchscreen.

### PICOBOOT through USB/IP

The [ROM and USB tests](../../scripts/testing/usbip-suites.sh)
use a disposable Linux guest to exercise the emulated bootloader with
`picotool` and test mass storage.
