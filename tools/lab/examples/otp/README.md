<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Read the keyboard status report

Build a client with only Python and Docker.

```sh
docker build -t keyboard-report .
rs-key-lab --otp-hid run keyboard-report
```

Expect an eight-byte OTP status and firmware version. Omitting `--otp-hid` leaves the keyboard unavailable.
