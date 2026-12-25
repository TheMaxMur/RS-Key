<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# RS-Key Emulator

RS-Key Emulator gives you a virtual USB security key on Linux, macOS and
Windows. Run your browser, SSH client or test suite just as you would
with a physical key plugged in.

Press the button and inspect requests in the desktop app. For automated
tests, use the [CLI](control.md) or the [Python and TypeScript SDKs](#automation-and-sdks).
Your application needs no SDK or changes to its USB code.

## Start here

<a id="set-up-the-workstation-once"></a>**[Linux](install/linux.md) · [macOS](install/macos.md) · <a id="windows-folder"></a>[Windows](install/windows.md)** · <a id="install-from-a-checkout-on-linux-or-macos"></a><a id="build-a-linux-archive-without-nix"></a>[Build from source](install/source.md)

Install the emulator and the USB/IP client for your OS.
Already set up? [Start your first key](#your-first-virtual-key),
[run an existing test](existing-tests.md) or [set up CI](ci.md).

[![A registration request on alice waits for Deny or Confirm in the desktop workspace](../images/emulator/workspace.png)](../images/emulator/workspace.png)

Here a browser has asked `alice` to create a credential. **Confirm** simulates
a touch. **Deny** lets you check how the site handles a refusal.

To look at the touchscreen key without installing anything,
[run its firmware in a browser tab](web.md).

## What can you test?

- <a id="related-tasks"></a>[Run an existing test](existing-tests.md) from your own checkout.
  Select the virtual key's HID path or smart card reader.
- [Inspect an exchange](desktop/events.md). Match a request to its reply,
  read the decoded fields and expand the masked hex view.
- [Automate input](#automation-and-sdks). Approve one request, reject the
  next or [operate the touchscreen](desktop/input.md).
- [Create a profile](profiles.md) with a test PIN, USB identity and the
  interfaces your application expects.
- [Reproduce a failure](reproduction.md). Start each attempt from the same
  [snapshot](snapshots.md) and compare the two recordings.
- [Run tests in CI](ci.md). Start a key for the job and keep a diagnostic
  trace when a test fails.
- [Test a firmware change](builds.md). Select a revision and Cargo features,
  build a local checkout or supply your own firmware ELF.

## How it works

The operating system connects to the emulator over USB/IP on the same
machine. Your application opens the resulting USB device. The desktop,
CLI and SDKs send input and read events over a separate local connection.

[![Applications use the operating system's USB interfaces. The desktop, CLI and SDKs reach the same key through the Control API.](../images/emulator.svg)](../images/emulator.svg)

For example, the browser sends a registration request over USB. Your
Python test presses the button through the Control API. The browser
receives the key's reply over USB and passes it to the site for verification.

<a id="how-the-parts-fit-together"></a>[Follow a sign-in through the emulator](architecture.md)
or [connect a key to an existing VM](external-usb.md).

## Interfaces and protocols

| Interface or transport | What you can test |
| --- | --- |
| FIDO HID | WebAuthn in a browser, FIDO2 clients using CTAP2, and U2F |
| CCID via PC/SC | PIV, OpenPGP, OATH and device management commands |
| OTP HID | OTP configuration and feature reports |
| USB/IP | Local attachment on Linux, macOS or Windows |
| usbredir | USB attachment to a QEMU guest from a Unix host |

[Try HID and PC/SC commands](integrations.md) or
[check which combinations have been tested](compatibility.md).

## Two emulation backends

| Backend | Runs | Use it for |
| --- | --- | --- |
| Native | Rust applets on your CPU | Fast local tests and CI |
| Picoem | Firmware on an emulated RP2350 | Testing boot, USB and board behavior |

Start with **Native** and the default button. **Picoem** also models the
processor and peripherals, so expect longer runs. On Picoem,
[check how the firmware handles a button press](backends.md#check-a-button-build-before-testing-refusal)
before testing refusal or timeout.

Both engines support a touchscreen, profiles and snapshots.
Keep a separate snapshot for each backend.

## Your first virtual key

Use a disposable account and disconnect physical security keys for this
exercise. Choose **one** way to start a temporary key.

<a id="try-a-key-from-the-desktop"></a>**From the desktop**

1. Run `rsk-emu` and click **Check USB client**.
2. Click **New key**. Leave **Native** selected and the touchscreen,
   automatic confirmation and **Keep in library** options off.
3. Click **Start key** and wait for **Connected**.

[Explore the desktop workspace](desktop/workspace.md) to see where
prompts and replies appear.

<a id="work-in-a-terminal"></a>**From a terminal**

Run `rsk-emu doctor` and look for `"host":true`. If it is false, read
`diagnosis` and finish the USB setup for your OS. Then start a key
with an unused name.

```sh
rsk-emu start --name alice
rsk-emu status alice
```

Look for `"ready":true` and a value for `hid`. If either is missing,
[check the connection](troubleshooting.md). On Linux, follow the
[USB permission instructions](install/linux.md) if attachment requires
`--sudo-usbip`.

<a id="first-connection"></a>**Try a registration**

[Open the local test site](first-key.md#start-the-sample-site) and keep
the key you just started. Click **Register**. Confirm in the window or
run `rsk-emu touch alice` for the terminal key. Click **Sign in** and
confirm again. Look for **Signature verified** on the site.

To try the SDK examples, **sign out** on the site and leave the terminal
key running. Otherwise click **Stop** or run `rsk-emu stop alice`.
Stopping a temporary key deletes its credentials.

## Automation and SDKs

Install the [Python SDK](sdk/python.md) or [TypeScript SDK](sdk/node.md).
Use the terminal key `alice` in an isolated test session. Each example
approves the first presence prompt it sees. Run **one** example, then
click **Sign in** on the local site within 30 seconds. If you have not
registered yet, click **Register** instead.

**Python** · Save as `touch.py` and run `python touch.py`.

```python
from rs_key import Emulator

with Emulator.attach(name="alice") as key:
    key.presence().touch(timeout=30)
```

**TypeScript** · Save as `touch.mts` and run `node touch.mts` with Node.js 24.

```ts
import { Emulator } from "@rs-key/sdk"

const session = await Emulator.attach({
  name: "alice"
})
try {
  await session.device.presence().touch({
    timeout: 30_000
  })
} finally {
  await session.close()
}
```

The timeout is in seconds in Python and milliseconds in TypeScript.
Both examples leave the key running. Check the result on the site,
then run `rsk-emu stop alice`. For a test that starts and stops its own
key, see [SDK sessions](sdk.md), [pytest](sdk/pytest.md) or
[Playwright](sdk/playwright.md). You can also [use the CLI](control.md)
from a shell script.

## Requirements and limitations

Local attachment needs **usbip** and **vhci_hcd** on Linux,
**MacUSBIP** on macOS, or **usbip-win2** and its signed driver on
Windows 11 x64. Without a local driver you can [export the key](external-usb.md)
for another USB consumer. Applications on the host will not see that export
until a local client imports it.

**Keep device files private.** Stores and snapshots can contain working
credentials. Use test accounts and synthetic PINs. Keep these files out
of CI artifacts. An emulator run cannot establish physical tamper resistance
or timing on real hardware. [Read the limitations](limits.md).
