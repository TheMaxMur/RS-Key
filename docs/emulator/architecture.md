<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# What runs where

Your application and tests run where they normally run. The browser asks
the operating system for a security key. In a separate window you can see
the request and press the key's button. The browser gets its answer over
USB even if you press the button from a [Python or TypeScript test](sdk.md).

## One owner per running key

Start at the top left for USB traffic and at the top right for controls.
Follow **one** USB route down to the worker. Native uses the solid line
through the owner. Picoem uses the dashed line on the left. Both use the
same control path on the right.

[![The OS connects to the owner's Native bridge or directly to the Picoem worker. Control clients reach the owner, which forwards input to the worker and locks its storage.](../images/emulator/owner.svg)](../images/emulator/owner.svg)

[Open the full diagram](../images/emulator/owner.svg) ·
[Workstation overview](../images/emulator.svg)

The **owner** (`rsk-emu serve`) holds the device lock, starts the worker
and manages the local USB attachment. It answers status requests, keeps
a short event history and writes [recordings](recordings.md) when enabled.
You can close the desktop, check status from a terminal and reopen the
window without rebooting a key you started there.

The **worker** executes [one backend](backends.md). The owner starts it
with the internal `raw` command and talks to it over private pipes.
A restart replaces the worker. The owner keeps its session and the new
worker opens the same store.

## How the application reaches the key

The local USB/IP client imports the device from a port on `127.0.0.1`.
Linux uses its virtual host controller (`vhci_hcd`), macOS uses MacUSBIP
and Windows uses usbip-win2. Once the OS enumerates the key, each
application opens the interface it needs.

| Application | Path through the OS | What reaches the key |
| --- | --- | --- |
| Browser or FIDO client | System authenticator service or FIDO HID | CTAPHID messages such as a CBOR `GetAssertion` |
| Smart card tool | PC/SC service and CCID driver | APDUs for the selected applet, such as PIV or OpenPGP |
| OTP configuration tool | OTP HID interface | HID feature reports |

A [profile](profiles.md) can limit the interfaces. A working browser sign-in
tells you the FIDO path works. Check `reader` separately for PC/SC.

**Native.** The owner accepts the USB/IP connection. Its bridge sends USB
transfers to the worker, where the Rust applets run with host implementations
of board services. The worker completes the transfers and the bridge returns
them to the importer. The bridge tracks which attachment submitted each
transfer so a late reply cannot reach a new connection.

**Picoem.** The worker accepts the USB/IP connection itself. It boots the
RP2350 model from ROM and runs the combined firmware ELF. The firmware
handles USB through the modeled controller. The owner still receives
events and forwards button presses and screen input.

For a [separate USB consumer](external-usb.md), change the left side of the
diagram. `--export-only` leaves the loopback port for an importer you manage.
With `--usbredir` on Unix, QEMU connects to a Unix socket and presents the
key to the guest's USB controller. The application and drivers then run in
the guest. The owner, worker and controls stay on the host.

## Follow one sign-in across both paths

In [this capture](../images/emulator/assertion.png), the browser asked a
Native button key for an assertion in event **75**. The response was event **79**.
The intervening rows describe input. The arrows below group USB transfers
into messages and show how a control client can follow that exchange.

```mermaid
sequenceDiagram
    participant App as Browser + OS
    participant O as Owner
    participant W as Native worker
    participant C as Desktop or SDK
    C->>O: Read status before sign-in
    O-->>C: Session, attachment, last seq
    App->>O: GetAssertion via USB/IP
    O->>W: Forward USB transfers
    W-->>O: Waiting for presence
    C->>O: Poll events and read prompt
    O-->>C: Event 75 and prompt token
    C->>O: Touch with prompt token
    O->>W: Apply input
    W-->>O: Signed assertion
    O-->>App: USB reply
    C->>O: Read new events
    O-->>C: Response 79, request_seq 75
```

The client polls the owner's [Control API](api.md) over a Unix socket or
Windows named pipe. Each call uses a fresh connection. USB keeps flowing
while the client reads events. A successful `touch` means the owner accepted
input. Check the **USB response** for the key's result and the **site** for
the outcome of signature and flag verification.

| Question | Field to use |
| --- | --- |
| Am I still talking to this run of the key? | `session` changes with the owner. `attachment` changes when USB reconnects |
| Which reply belongs to this command? | In the same session, match `usb-response.request_seq` to the `seq` of `usb-request`. Here both are 75 |
| What can I press now? | Read `prompt` and send its opaque `request` token with the action. That token is separate from event 75 |
| Can another client answer? | Observers can read concurrently. A lease reserves input. [Hand off control](desktop/handoff.md) if another client holds it |

The owner keeps 128 recent events and returns up to 32 at a time. If you
see `gap`, read fresh status and the current prompt. A missing row leaves
the outcome unknown. [Inspect the decoded exchange and hex](desktop/events.md)
or [resume polling](reference/events.md).

## Check the boundary without a USB driver

Run these commands in a terminal with an unused name. The first command
returns while the owner and worker keep running.

```sh
rsk-emu start --name arch-demo --export-only --backend native
rsk-emu status arch-demo
rsk-emu step arch-demo
rsk-emu status arch-demo
rsk-emu stop arch-demo
```

Compare the two status replies. The `session` stays the same and `seq`
advances past the first reading. With no importer, `process` and `listening`
are true, `usb` and `ready` are false. You just sent a marker through the
control path without connecting a USB device. Repeat with `--backend picoem`
to check the same boundary. For a local application, [attach the key](first-key.md)
and [check its interface](connections.md).

## Where the state comes from

[![A new profile initializes state, a saved key reopens it and a snapshot supplies a copy. The running key can produce a new snapshot or a recording.](../images/emulator/session.svg)](../images/emulator/session.svg)

A [profile](profiles.md) sets up a fresh key. Editing that file later
leaves existing registrations and PINs alone. When you reopen a
[saved key](library.md), the owner checks the [selected build](builds.md)
against the store. It holds the lock for the session. A second owner cannot
open the same store under another name.

Suppose you registered `alice` on the local site and saved a
[snapshot](snapshots.md) named `enrolled`. Choose where the next registration
will be stored.

| Command | Where changes go |
| --- | --- |
| `rsk-emu start alice` | Back to Alice's store. They survive stop |
| `rsk-emu start --snapshot enrolled --name trial` | Into a temporary copy. Stop discards it and leaves both Alice and `enrolled` untouched |

The site keeps its own account and credential records. A snapshot only
captures the device side. Keep snapshots private because they contain
credentials. A [recording](recordings.md) can tell you which exchange
failed, but it cannot restore a registration.

## What survives when a client exits

| How you started or opened the key | Who stops it |
| --- | --- |
| Desktop or `rsk-emu start` | The background owner runs until **Stop** or `rsk-emu stop NAME` |
| `rsk-emu serve` | The foreground process supervises the key. Stop the key or terminate that process normally |
| `attach`, `status` or an SDK attached to an existing key | The original owner. Closing an observer leaves the key available |
| SDK session that launches a key | The launching context. Use a context manager or `finally` |

If USB disappears, first check whether `status` still answers. A lost
importer can leave the owner alive. If the owner exited unexpectedly,
[inspect the interrupted session](recovery.md) before starting another copy.

## Find the implementation

Start in `tools/emu/src/`. To trace a missing response, follow a transfer
in the first two rows, then check whether the owner recorded it.

| Boundary | Source files |
| --- | --- |
| Worker launch and choice of USB listener | `app/engine.rs` |
| USB submission, cancellation and completion | `usb_port.rs`, plus `app/bridge.rs` and `native_bus.rs` for Native |
| Local API, event numbers and response pairing | `app/ipc.rs` and `app/control.rs` |
| Device lock, snapshot checks and report output | `app/store.rs` and `app/report.rs` |
