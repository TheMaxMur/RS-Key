<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# What runs where

[![One computer, a USB application and three independent ways to control one virtual key](../images/emulator.svg)](../images/emulator.svg)

The application opens its usual system device. Your test suite stays beside
your application. The GUI, CLI and [SDK](sdk.md) can observe that same
key without handling the application's USB traffic.

## One owner per running key

[![How the desktop, command line and SDK share one running device](../images/emulator/owner.svg)](../images/emulator/owner.svg)

Starting `alice` opens its private storage and starts a worker.
The owner holds the lock, tracks the connection, records events and
coordinates input. The worker runs [one backend](backends.md). A second
start using the same store fails even with a different display name.

| What you do | Who remains responsible for shutdown |
| --- | --- |
| Start in the window or with `start` | The background owner lives until **Stop** or `rsk-emu stop alice` |
| Run `serve` | The foreground process supervises the key. Stop it explicitly or terminate that process normally |
| Open `attach`, run `status` or attach an SDK | The original owner. Closing an observer leaves the key available |
| Enter an SDK session that launches a key | The launching context. Use a context manager or `finally` |

The owner accepts [local requests](api.md) on a Unix socket or a Windows
named pipe. The USB importer connects separately. Losing the importer can
leave the owner running. Losing the owner interrupts the session.
[Check the state](recovery.md) before starting another copy.
