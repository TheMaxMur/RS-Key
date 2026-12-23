<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# RS-Key Emulator

Run `rsk-emu` on your workstation and your browser can register a USB security key.
Your application keeps its normal WebAuthn, FIDO HID, PC/SC or OTP HID code.
The emulator gives you a button to press, a screen to operate and a view of
what the application sent. Use disposable accounts. Anyone with a copy of the
key's files can use its credentials.

[![Workspace showing the pending MakeCredential on alice, with Deny and Confirm above the event list](../images/emulator/workspace.png)](../images/emulator/workspace.png)

Here `alice` needs a touch. The other key in the sidebar is waiting for a USB importer.
Selecting one key changes which requests the window answers.

## Start here

| Your task | First step | Check |
| --- | --- | --- |
| Install the emulator | <a id="set-up-the-workstation-once"></a>[Linux](install/linux.md), [macOS](install/macos.md), <a id="windows-folder"></a>[Windows](install/windows.md) or <a id="install-from-a-checkout-on-linux-or-macos"></a><a id="build-a-linux-archive-without-nix"></a>[build it](install/source.md) | `rsk-emu doctor` finds your USB client |
| Try a key you already installed | <a id="first-connection"></a>[Register and sign in](first-key.md) | The local server verifies a signature |
| Use your existing tests | [Open two terminals](existing-tests.md) | Your own test opens the new device |
| See what a site requested | [Inspect Events](desktop/events.md) | Match the response to its request number |
| Repeat from the same credentials | [Save a snapshot](snapshots.md) | Each attempt starts with the same registration |
| Script touches or change state | <a id="work-in-a-terminal"></a>[CLI](control.md) or [SDK](sdk.md) | Your script handles a specific prompt |
| Work without a host driver | [Export a key](external-usb.md) | An external consumer imports it |

Start with **Native** and the default button. Choose **Picoem** to boot the
firmware image on an emulated RP2350. Choose **Touchscreen board** on either
engine to test the display and local verification.

[![Application and OS USB path alongside the independent GUI, CLI and SDK control path](../images/emulator.svg)](../images/emulator.svg)

The application stays in its own project. Any control client can join a
running key. <a id="how-the-parts-fit-together"></a>[See which process owns it](architecture.md) or
[diagnose a missing connection](troubleshooting.md).

## Related tasks

- <a id="try-a-key-from-the-desktop"></a>[Try a key from the desktop](desktop/workspace.md)
