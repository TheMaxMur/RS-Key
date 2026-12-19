<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Read status and resume events

Start `rs-key-lab --control sockets/ctl exec -- sleep 60` on Linux. Run `python3 monitor.py sockets/ctl` in a second terminal. Expect status and an event batch, which can be empty after five seconds. A gap requires a fresh status. No SDK is needed.
