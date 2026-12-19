<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Read and operate the display

Use the [display walkthrough](sign-in.md) to start the window. The
pictures below are frames from the native emulator during a registration
and sign-in for `lab.example`. Every keypad was captured before input.

## First boot and host access

| Optional local lock | Host access |
|:---:|:---:|
| [![Set a PIN or continue without one](../images/lab-welcome.png)](../images/lab-welcome.png) | [![Allow host access with a hold](../images/lab-access.png)](../images/lab-access.png) |
| `selection / onboarding` | `confirmation / hold` |

**Continue without PIN** skips the local screen lock. If the client
starts quickly, its request can replace this choice. Answer the current
screen. **Allow host access?** asks you to hold the blue control.
Choose **Deny** to exercise refusal.

## Verify and sign

| User verification | Registration | Authentication |
|:---:|:---:|:---:|
| [![FIDO PIN keypad](../images/lab-fido.png)](../images/lab-fido.png) | [![Save a new passkey for lab.example](../images/lab-save.png)](../images/lab-save.png) | [![Confirm sign-in for lab.example](../images/lab-confirm.png)](../images/lab-confirm.png) |
| `pin / fido` | `confirmation / save` | `confirmation / hold` |

Read the title before entering a value. A local unlock, FIDO PIN, PIV
PIN and OpenPGP PIN can have different values. In the example the client
requests built-in verification twice. Saving the registration is a tap.
The final sign-in requires a hold. Check the client output after the
window closes.

## Try a shuffled keypad

| Settings → Security | Next FIDO operation |
|:---:|:---:|
| [![Scramble PIN pad turned on](../images/lab-settings.png)](../images/lab-settings.png) | [![Same FIDO keypad with digits reordered](../images/lab-shuffled.png)](../images/lab-shuffled.png) |

Start an interactive shell with a [display profile](profiles.md#use-the-screen)
to explore the menu without a client racing the first prompt. Choose
**Settings → Security → Scramble PIN pad**. Read the digits on every new
keypad. The controller reads the current visible layout for each entry.
A script replaying fixed coordinates could submit a different number.

## Share control

Wait for **Touch sensor ready**. The first screen can appear before the
firmware polls for input, especially on picoem. A short click on picoem
lasts until the sensor samples it, up to 150 ms of chip time or two seconds
on the host. Moving off the screen or losing focus releases it immediately.

Request required user verification in your application. Read the approval
prompt, hold the button and enter the FIDO PIN when asked. Check the client
result and the signed authenticator data. A successful click only records
input. A browser can choose a different verification method.

Use **Return control** to let a script take over. Closing a window started
with `--ui` cancels its command. To attach a separate window to an existing
manual or display key, use `rs-key-lab --control sockets/key ui`.
Closing an attached window leaves the owner running. The USB device stays
in the guest or on the Linux or macOS host selected by the command.

When an attached window owns input, another controller may receive
`busy`. Yield before switching. After sleep or a new connection, ask for
a new prompt ID. See [the control contract](control.md) for lease and
frame semantics.

## How the controller answers

A guest client can wait for user input without knowing whether a person
or a test controls the screen. The controller reads the current prompt,
then uses the key's own input path. This sequence covers one request
for built-in verification.

```mermaid
sequenceDiagram
    participant App as Guest client
    participant Key as Virtual key
    participant Lab as Controller
    participant User as Window or test
    App->>Key: Request built-in verification over HID
    Key-->>Lab: Display host access request
    Lab-->>User: Confirmation with request ID
    User->>Lab: Approve this request
    Lab->>Key: Hold the visible control
    Key-->>Lab: Display FIDO keypad
    Lab-->>User: PIN prompt with new ID
    User->>Lab: Enter disposable FIDO PIN
    Lab->>Key: Touch keys using the visible layout
    Key-->>App: Verification result over HID
```

The controller forwards a button press or a keypad entry. Only the
client can check that the resulting signed operation met its requirements.
See [how to verify UV](verification.md).
