<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Device lifecycle

A process, a USB attachment and a credential have different lifetimes.
Consider a registration followed by a login. You need the original
key identity **and** the public registration held by your application.
You can close the USB connection between those operations.

```mermaid
stateDiagram-v2
    [*] --> Starting
    Starting --> Listening: emulator exports USB
    Listening --> Attached: host connects
    Attached --> Ready: HID discovered
    Ready --> Pending: user action needed
    Pending --> Ready: answer or expiry
    Pending --> Listening: disconnect
    Ready --> Listening: disconnect
    Ready --> Starting: power cycle
    Ready --> Stopped: exit
    Stopped --> [*]
```

The figure follows a managed key. A reader check can delay readiness.
An external VM reports USB attachment to Lab, but only that VM can
confirm that its HID and card drivers have loaded.

## What survives?

| Operation | Device and host | Effect on test state |
|---|---|---|
| Close and reopen a card connection | USB stays attached | Card reset can clear application authorization |
| `device reset` on usbredir | Bus reset reaches the device | In-flight transfers and pending confirmations end. Flash and OTP persist |
| `device host-reset` on USB/IP | Linux resets its device | Rediscover on the host. Do not infer firmware reboot |
| `device disconnect` then `connect` | New attachment, possibly a new node | Discard handles and request IDs. Do not depend on RAM surviving |
| `device power-cycle` | Fresh emulator process with the same backing store | RAM clears. Stored identity remains |
| Exit with no store | Temporary key removed | Next invocation has a new identity |
| `--restore` from a stopped key | Fresh copy of persistent state | No running CPU, session token or pending input |

Here OTP memory means the device's one-time-programmable storage. The
[OTP HID interface](otp.md) is a separate keyboard interface.

## Observe a replug

In terminal A on Linux, create a private directory and leave the guest
running. The short command holds it open for five minutes.

```sh
mkdir -m 700 sockets
rs-key-lab --control sockets/key --transport usbredir exec -- sleep 300
```

In terminal B, from the same directory, wait for `ready` in the status.

```sh
rs-key-lab --control sockets/key device status
rs-key-lab --control sockets/key device disconnect
rs-key-lab --control sockets/key device status
rs-key-lab --control sockets/key device connect
rs-key-lab --control sockets/key device status
```

The middle status should have no USB attachment. After connection,
compare `attachment` with the first status even if the device path looks
unchanged. Stop the waiting job with Ctrl-C in A. See [control
operations](control.md) for action availability.

For separate commands reusing a credential, follow the
[storage exercise](storage.md). For independent rounds with a single
initial state, see [repeat](results.md#repeat-a-test).
