<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Choose the device implementation

Use the same profile and the same client on both engines. Stop each
instance before the next. These runs begin with separate blank storage.

```sh
rsk-emu start --name trial --backend native
rsk-emu status trial
rsk-emu stop trial
rsk-emu start --name trial --backend picoem
rsk-emu status trial
rsk-emu stop trial
```

[![Native worker and picoem execute different device code behind the same USB port](../images/emulator/engines.svg)](../images/emulator/engines.svg)

| What to compare | Native | Picoem |
| --- | --- | --- |
| Executed code | Shared Rust applets with host hooks | Boot ROM and combined firmware ELF on a modeled RP2350 |
| USB | Host implementation of the virtual device | Firmware USB path and modeled controller |
| Button | Host input and presence timer | Board signals, device clock and firmware handling |
| Touchscreen | Host renderer and display logic | Firmware drawing to the modeled panel |
| Storage | Virtual flash and device state | Modeled flash and OTP state |
| Restart | New worker over persistent state | Firmware boots again from the selected image |
| Timing | Host scheduling | Emulated CPU, peripherals, host pacing and scheduling |

Use `--board display` on a fresh instance to exercise the screen.
Complete [onboarding](desktop/input.md) before depending on USB readiness.
Neither engine needs a physical board. The default build uses the selected
board's ordinary firmware options. For an exact revision, check
**Device & build** and `status.build`, including the actual hash, target,
features and build ID. `unknown` is insufficient for a version claim.
[Prepare custom builds](builds.md) explicitly.

A timing difference helps locate a regression. Host CPU, USB import,
client deadlines and display rendering all affect the measurement.
Physical timing, power and tamper properties require [hardware](limits.md).
