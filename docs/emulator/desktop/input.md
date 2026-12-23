<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Answer a prompt

**User presence** (UP) records a physical action such as a touch.
**User verification** (UV) records a successful verification on the
authenticator. A touch alone need not set UV. Check the [signed
result](../verification.md) at the relying party.

## Button

With manual presence, wait for **User presence requested**, check the
selected key and request number, then click **Confirm**. **Deny** is
available on the Native button. For a Picoem button, cancel in the client
or let its deadline expire. Check `rsk-emu capabilities alice` for `deny`.

Compare the [idle workspace](../first-key.md#open-a-key) with
[the pending registration](workspace.md#work-with-two-keys). The
confirmation controls appear when there is a request to answer.

| Mode at startup | Behavior |
| --- | --- |
| Default | The window offers confirmation when a request is pending |
| `--auto` | The owner automatically answers every button request |
| `--auto --auto-touch-ms 500` | Wait half a second before answering. The firmware deadline still runs |
| `--free-button` | Send a physical gesture even while idle |

For an isolated button test, run the following with no other key active.

```sh
rsk-emu start --free-button
rsk-emu button click
rsk-emu button click --count 2 --interval 200
rsk-emu button hold --duration 1500
rsk-emu stop
```

These commands need a connected device. On an export with no USB
consumer, `button click` returned `state` with `key is disconnected`.
Import the key or start it with a local connection.

Duration and interval use milliseconds. Native measures host time.
Picoem counts a pulse on the virtual board clock and waits between pulses
on the host. Acknowledgment means the gesture was delivered. The
application decides whether the operation succeeded.

## Touchscreen

[![Firmware framebuffer asking whether to set a PIN on the first boot of a Native display key](../../images/emulator/panel.png)](../../images/emulator/panel.png)

The **Set a PIN?** screen belongs to the key. Choose **Continue without
PIN** for a disposable demonstration, or configure the device PIN for
unlock. A configured display can ask you to unlock before USB becomes
available. A separate FIDO Client PIN can be requested for verification.

[![Key display asking whether to save a localhost passkey, with Cancel and Save controls](../../images/emulator/screen-save.png)](../../images/emulator/screen-save.png)

Check the relying party on the firmware screen. For registration, tap
**Save** once. Wait for the application to report that it registered
the credential. Then start a sign-in.

[![Key display showing localhost with Deny and Hold to approve during assertion](../../images/emulator/screen-hold.png)](../../images/emulator/screen-hold.png)

Here the assertion needs a hold. Check the domain again before
approving. Both frames came from a Native display key with a local
USB/IP client.

Click a choice on the framebuffer. For a hold, keep the pointer down
until the firmware accepts it, then lift. Wait for **Releasing…** to
return to **RGB565** before touching again. Early taps are discarded.
**Wake** brings back a sleeping display.

Never reuse an answer after a new prompt, disconnect or takeover.
[Bind programmatic input to the prompt](../sdk/input.md).
If a display never reaches USB readiness, [check onboarding](../troubleshooting.md).
