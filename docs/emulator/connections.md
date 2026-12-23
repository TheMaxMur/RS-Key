<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Read the connection state

Run `rsk-emu status alice` twice, once after launch and once after your
client opens the device. Check the fields separately.

| Field | What you can infer |
| --- | --- |
| `process` | The device process is present. Check `fault` as well |
| `listening` | A USB endpoint is available to an importer |
| `usb` | A USB consumer has attached. It might be external |
| `host` | The emulator is managing local host attachment |
| `interfaces` | Which of `hid`, `reader` and `otp_hid` are configured |
| `ready` | Owner readiness for this mode. Check the particular interface you need |
| `hid`, `otp_hid` | Local FIDO and OTP handles respectively. They can differ even with one USB identity |
| `reader` | Current local PC/SC name. This may arrive later than HID |

An export can be listening while `usb` is false. Once a guest imports
it, `usb` can be true with no local HID or reader. Query the guest for
those. A CCID-only key can work with `hid` null.

```mermaid
stateDiagram-v2
    [*] --> Stopped: create
    Stopped --> Starting: start / new session
    Starting --> Listening: USB endpoint opens
    Listening --> Imported: consumer attaches
    Imported --> Ready: requested paths appear
    Ready --> Listening: disconnect / discard prompt
    Ready --> Starting: restart / same owner
    Ready --> Stopped: stop
    Imported --> Interrupted: owner lost
    Ready --> Interrupted: owner lost
    Interrupted --> Starting: inspect then start
```

**Disconnect** keeps the key and its persistent state. **Connect** imports
it again. **Restart** power cycles the device. A USB bus reset belongs to
the controller and can leave the worker alive. **Stop** ends the owner.
A temporary key without a store loses its data at stop.

Compare `session`, `attachment` and `request` before acting. A new
owner changes the session. A new attachment invalidates paths and held
input. Each prompt gets its own request token. On any change discard
old input and [read the new prompt](reference/events.md).

## Compare a local detach and reconnect

Start a button key with `rsk-emu start --name trial --wait-pcsc`. Read
`rsk-emu status trial` before and after each of `rsk-emu disconnect trial`
and `rsk-emu connect trial`. These selected fields came from the same
owner on macOS.

| Phase | listening | usb | ready | attachment | hid |
| --- | --- | --- | --- | --- | --- |
| First import | true | true | true | 1 | `4295640077` |
| Disconnected | true | false | false | 1 | null |
| Reattached | true | true | true | 2 | `4295640117` |

[![One owner remains listening during a disconnect and returns with attachment 2](../images/emulator/reconnect.png)](../images/emulator/reconnect.png)

Read each pair of lines as one status sample. During the gap you
can still ask the owner for events. The application has no HID device
to open. Waiting for `listening` alone would let a test race ahead
while the key was unplugged.

A reconnect test can check the transition without a fixed sleep.

1. Save `session`, `attachment` and the current event cursor `seq`.
2. Disconnect. Wait for `usb` to become false and release application handles.
3. Reconnect. Require the same session and a later attachment. Wait for
   the particular interface the next step opens.
4. Send a fresh application request. Throw away any prompt token saved
   before step 2.

A new session means another owner took over. Stop this test and inspect
[the interruption](recovery.md). Comparing attachment numbers across
owners cannot prove the original key reconnected.

The PC/SC name was the same after reconnect. The HID identifier changed.
Close old handles, read status again and reopen the device. Stop with
`rsk-emu stop trial`. Compare [a guest connection](external-usb.md)
where the interface names belong to a different OS.
