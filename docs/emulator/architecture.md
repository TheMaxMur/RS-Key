<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# What runs where

Your browser and the emulator window can both be talking to the same
key. They use different connections. Close the window while the browser
is waiting for a touch and you can still answer from a terminal.

- **From the top**, follow a button press. The desktop, CLI or SDK
  asks the owner of the running key to deliver input to its worker.
- **From the bottom**, follow a sign-in. The browser asks its operating
  system for a security key. The OS sends USB transfers and returns the
  reply to the browser. The browser never opens the Control API.

[![Control clients reach one instance owner. Its worker runs Native or Picoem. The USB listener belongs to the owner for Native and to the worker for Picoem. An application can use the key locally or in a VM.](../images/emulator/owner.svg)](../images/emulator/owner.svg)

[Open the full diagram](../images/emulator/owner.svg) ·
[See a single workstation](../images/emulator.svg)

## One owner per running key

`cfbk-emu start` launches a background **owner** (`cfbk-emu serve`).
The desktop and [SDKs](sdk.md) can launch one too. The owner locks the
store, starts a **worker** and keeps a local control endpoint for that
key. Two keys running side by side have separate owners, sessions and
USB exports. Opening a second view of a running key adds a client.

The worker executes one [backend](backends.md). The owner starts it
with the internal `raw` command. Private pipes carry commands, button
input, screen data and events. With Native they also carry USB transfers.
Restarting the device replaces the worker and reopens its state under
the same owner.

### What survives when a client exits

| How you opened the key | What happens when you leave |
| --- | --- |
| Desktop or `cfbk-emu start` | The key keeps running. Use **Stop** or `cfbk-emu stop NAME` to end the session. |
| `cfbk-emu serve` | The terminal runs the owner in the foreground. Stop the key before closing that terminal. |
| `attach`, `status` or an SDK attached to a running key | Closing this client leaves the original owner in charge. |
| A key launched for an SDK test | The test controls its lifetime. Close the launching context even when an assertion fails. |

## How the application reaches the key

By default the owner asks the local USB/IP client to import the key
from a loopback port. The OS enumerates one USB device. Several drivers
can bind to different interfaces on that device.

| Application | Interface on the application's OS | Example exchange |
| --- | --- | --- |
| Browser or FIDO library | System authenticator service or FIDO HID | CTAPHID carries a CBOR `GetAssertion` command and the signed assertion. |
| Smart card tool | PC/SC and a CCID driver | An APDU selects the PIV applet. The status word `9000` means selection succeeded. |
| OTP configuration tool | OTP HID | The client reads a feature report containing firmware information. |

The default path keeps your project on the workstation. If the application
already runs in a VM, you can [give the VM the USB connection](external-usb.md).
The guest then supplies the drivers. You can still press the button and
inspect events on the emulator host.

## Follow one sign-in across both paths

Open [the captured exchange](../images/emulator/assertion.png). The
browser requested an assertion for `localhost` in event **#75**. The
key replied in **#79**. The rows between them describe the user input.
Here is the same exchange grouped into messages for a Native button key.
Time runs down the page.

[![The browser sends GetAssertion through USB. A second client reads the prompt and approves it. The signed assertion returns over USB. Response 79 links to request 75.](../images/emulator/assertion-flow.svg)](../images/emulator/assertion-flow.svg)

The control client opens a fresh connection for each [API call](api.md).
On Unix it uses a domain socket. On Windows the control file names a
local pipe. Clients can read events concurrently while one holds an
[input lease](desktop/handoff.md).

| Question | What to check in this example |
| --- | --- |
| Which command got the reply? | In the same `session`, response #79 has `request_seq` equal to the `seq` of the request, 75. |
| Which action can I take? | Read `prompt`. Use the opaque `request` token and an action it offers. The number 75 identifies a log entry. |
| Did the key accept the input? | Check the input event. Discard the prompt if the session or USB `attachment` changes. |
| Did sign-in succeed? | Check the [decoded USB response](desktop/exchanges.md) for the key's answer. The site still has to verify the assertion and establish the session. |

The owner retains 128 recent events and returns at most 32 per call.
If a [poll](reference/events.md) reports `gap`, refresh status and read
the prompt again. You may have missed the reply. A [recording](recordings.md)
started before the exchange can help reconstruct its timing.

## Check the boundary without a USB driver

Use a free name. Leave the USB export unclaimed for this exercise.

```sh
cfbk-emu start --name trial --export-only
cfbk-emu status trial
cfbk-emu step trial
cfbk-emu status trial
cfbk-emu stop trial
```

Compare the two status replies. The `step` marker advances `seq` in
the same `session`. Both replies show `process` and `listening` true,
`usb` and `ready` false. The owner accepted a control command while the
OS had no USB device to offer your application. For an application test,
[start with local attachment](first-key.md) and [check the interface](connections.md).

## Where the state comes from

At launch you choose two things. The **store** determines which
credentials and settings the key already has. The **build** determines
which code reads them. A [profile](profiles.md) can initialize a fresh
store and request Cargo features for a [source build](builds.md).
Editing that profile later leaves saved credentials alone.

[![Fresh state, a saved store or a copy of a snapshot meets a compatible build. Device writes go to the opened store. A recording saves events separately.](../images/emulator/session.svg)](../images/emulator/session.svg)

Suppose you registered a [saved key](library.md) named `alice` and took
a [snapshot](snapshots.md) named `enrolled`. Choose where the next
registration should go.

| Command | Where the change goes |
| --- | --- |
| `cfbk-emu start alice` | Into Alice's original store. Stop and start again to reuse the new registration. |
| `cfbk-emu start --snapshot enrolled --name trial` | Into a temporary copy. Stopping `trial` leaves both Alice and `enrolled` as they were. |
| `cfbk-emu create spare --snapshot enrolled` followed by `cfbk-emu start spare` | Into a separate saved key. The original snapshot stays available for another trial. |

These copies share credentials and USB identity. Attach one at a time
and keep the stores and snapshots private. The site has its own account
database. To [repeat a failure](reproduction.md), restore the site and
the device separately. A report can show the failed step but cannot
restore the registration.

## Find the implementation

Start in `tools/emu/src/`. If the owner no longer answers, check for
[an interrupted session](recovery.md) before opening another copy.

| Boundary | Source files |
| --- | --- |
| Owner lifetime, input, event numbers and response pairing | `app/control.rs` and `app/ipc.rs` |
| Build selection, worker launch and choice of USB listener | `app/profile.rs` and `app/engine.rs` |
| USB transfers, cancellation and completion | `usb_port.rs`, plus `app/bridge.rs` and `native_bus.rs` for Native |
| Local import and discovery of OS interfaces | `app/host.rs` and `app/host/` |
| Store lock, snapshots and reports | `app/store.rs`, `app/library.rs` and `app/report.rs` |
