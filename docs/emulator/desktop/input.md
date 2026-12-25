<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Answer a prompt

First check the selected key in the [sidebar](workspace.md#work-with-two-keys).
Then look at the board in the header. On a **Button-only** key you
answer the banner. On a **Touchscreen** key you can operate the
firmware screen directly.

## Button

Register once on the [local site](../first-key.md), then start a
sign-in. Compare the [idle workspace](../first-key.md#open-a-key) with
the banner that appears when the client asks for a touch.

[![Request 2 on alice with Deny and Confirm above the pending localhost GetAssertion exchange](../../images/emulator/request-wait.png)](../../images/emulator/request-wait.png)

With **User presence requested** visible, check the operation
and relying party in **Events**. Choose **Confirm** once and wait for
the application. To test a refusal on Native, choose **Deny** and
[follow the response](events.md#after-deny). On a Picoem button key,
cancel in the client or wait for its deadline. Run
`cfbk-emu capabilities alice` to check whether `deny` is available.

| How you start the button key | What to expect |
| --- | --- |
| Default, manual presence | The key waits for an answer when the client requests presence |
| **Confirm presence automatically** or `--auto` | The owner answers button requests automatically. Use manual presence to test a refusal |
| `--auto --auto-touch-ms 500` | The owner waits half a second before answering. The firmware deadline keeps running |
| **Enable physical button gestures** or `--free-button` | You can click or hold the idle button, even without a prompt |

If the application signed in before you could answer, [check the
build and presence setting](../backends.md#check-a-button-build-before-testing-refusal).
**User present** (UP) means the authenticator accepted presence.
An automatic answer can set it. **User verified** (UV) records a
separate verification. A touch alone need not set UV. Check the
[signed result](../verification.md) at the site.

## Click, double-click and hold

Use physical gestures when you want to test the button itself.
Start a temporary key with an unused name and a local USB connection.

```sh
cfbk-emu start --name alice --free-button
```

In **Workspace → Physical button**, try **Click** or **Hold**. While
the key is waiting for presence these controls are disabled. Use the
prompt above them. To control timing from a terminal, send the same
gestures by name.

```sh
cfbk-emu button click --name alice
cfbk-emu button click --name alice --count 2 --interval 200
cfbk-emu button hold --name alice --duration 1500
```

[![Physical button controls and four pairs of button events. Selected event 39 shows down changing from true to false](../../images/emulator/gestures.png)](../../images/emulator/gestures.png)

Each press and release made a pair of rows. **#32–#33** show one
click, **#34–#37** show two, and
**#38–#39** show the hold. Subtract the timestamps for the last pair.
The measured interval was 5,935 − 4,426 = **1,509 ms** for a requested
1,500 ms. The final row shows `down` returning to `false`.

**Only one button event in the terminal?** On this Mac the first 31
events included card reader traffic. The first page ended at **#32**,
halfway through the click. Running `cfbk-emu events alice --after 32`
returned the other seven rows. Use the [last sequence number on your
page](../reference/events.md#subscribe-before-triggering-the-application)
as the cursor.

Duration and interval use milliseconds. Native measures host time.
Picoem counts a pulse on the virtual board clock and waits between
pulses on the host. A delivered gesture only confirms button activity.
Check the response in your application too.

If `button click` reports `key is disconnected`, check for an attached
USB consumer. A listening export alone is insufficient. Stop the
practice key with `cfbk-emu stop alice`.

## Touchscreen

Start a new key with **Touchscreen board** selected. What you see in
**Workspace** is the firmware framebuffer. The desktop forwards
touches at the position you choose.

[![Firmware onboarding asks Set a PIN and offers Set a PIN or Continue without PIN](../../images/emulator/panel.png)](../../images/emulator/panel.png)

**First boot.** Choose **Continue without PIN** for a disposable demo.
If you set a device PIN, the key can require unlock before USB becomes
available. A FIDO client can ask for a separate Client PIN.

[![The firmware asks to save a new passkey for localhost and offers Cancel or Save](../../images/emulator/screen-save.png)](../../images/emulator/screen-save.png)

**Registration.** On a connected key, check the domain and tap **Save**
once. Wait for the site to accept the credential before starting a
sign-in.

[![The localhost sign-in screen offers Deny and Hold to approve](../../images/emulator/screen-hold.png)](../../images/emulator/screen-hold.png)

**Sign-in.** Check the domain again. Keep the pointer down on
**Hold to approve** until the firmware accepts the hold, then lift.
Watch the footer change from **Holding** through **Releasing…** to
**RGB565**. Wait for release to finish before the next tap. The key
can discard an early tap.

## Distinguish a sleeping panel from a lost connection

[![The Native screen is black while the USB export is still attached on attachment 1](../../images/emulator/sleeping.png)](../../images/emulator/sleeping.png)

Read the header before pressing anything. Here the USB export still
has **Attachment 1**. Run `cfbk-emu panel default`, substituting your
key's name. If the panel is asleep, press **Wake** once or run
`cfbk-emu wake default`. Read the panel again.

[![After one wake pulse the firmware shows Ready and USB connected, still on attachment 1](../../images/emulator/after-wake.png)](../../images/emulator/after-wake.png)

| Field | Asleep in this Native run | After Wake |
| --- | --- | --- |
| `sleeping` | `"true"` | `"false"` |
| `backlight` | `"0"` | `"255"` |
| USB attachment | 1 | 1 |

**Wake** sends a physical pulse. A second pulse on the lit Native
screen put it back to sleep. In automation compare `sleeping` as a
string. Python treats even `"false"` as truthy. Wait for the boolean
`input_ready` to be `true` before sending a touch.

If the screen is lit but USB is unavailable, [check onboarding](../troubleshooting.md).
After a disconnect, new prompt or takeover, [read the current prompt
again](../sdk/input.md) before sending input.
