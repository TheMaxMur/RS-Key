<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Use an existing USB test

In terminal A run `rsk-emu start --name alice`. In terminal B, open your
own project and run the test you normally run with a USB key plugged in.
Keep the project, dependencies and browser in that same OS.

For example, if the test is in a Rust crate, run `cargo test` there.
When it requests a touch, check `rsk-emu prompt alice` in A, then answer
with `rsk-emu touch alice`. Check the **test's** exit status in B. Finish
with `rsk-emu stop alice` in A.

## Unattended runs

For an isolated test user with a button key, start a fresh automatic key.
Only do this when you control the applications that can send requests.

```sh
rsk-emu start --name alice --auto --wait-pcsc
rsk-emu status alice
```

`--wait-pcsc` makes startup wait for the reader. Omit it for HID-only
tests. A saved key can be selected with `rsk-emu start alice --auto`
after [creating it](library.md). When the test finishes, stop it as above.

| Your client takes | Pass from status | Check |
| --- | --- | --- |
| FIDO device path | `hid` | GetInfo lists the expected versions |
| Smart card reader | `reader` | SELECT returns `9000` |
| OTP feature report handle | `otp_hid` | The correct keyboard interface opens |

If the application always opens the first key, disconnect other keys
before starting. If it can select a target, match the exact current
value. Refresh it after every reconnect. If the value stays null, check
[the interface list](connections.md). For commands you can run without
a browser see [application examples](integrations.md). For cleanup on normal exits and shell errors see [CI](ci.md).
