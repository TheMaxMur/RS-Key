<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Choose an emulator

Start with `native` for a client integration. Choose `picoem` when a test
depends on the firmware build, boot sequence or peripheral behavior.
Run both when you need to show the same application works with each.

```mermaid
flowchart TB
    A["Same client and USB interface"] --> B["native"]
    A --> C["picoem"]
    B --> D["Host Rust applets and device hooks"]
    C --> E["RP2350 boot ROM and combined ELF"]
    E --> F["Secure and Non-secure firmware"]
    D --> G["Native store"]
    F --> H["Modeled flash and OTP"]
```

## Select an emulator

Use the [sample client image](project.md) or substitute your own.

```sh
rs-key-lab run my-fido
rs-key-lab --backend picoem run my-fido
rs-key-lab --backend both run my-fido
```

`both` starts native, waits for it to finish and then starts picoem.
Look for a separate exit line for each. A successful native result says
nothing about completion on picoem. Each device has its own identity.
Use one backend for an interactive shell, UI session or persistent device.

| Question | Native | Picoem |
|---|---|---|
| What executes? | Rust applets, host transport and board hooks | Combined Secure and Non-secure firmware on an emulated RP2350 |
| What binary can I supply? | Linux `rsk-emu` executable | Combined firmware ELF |
| What does the display exercise? | Shared UI with in-memory rendering | Firmware display and touch drivers with modeled peripherals |
| What clock is used? | Host time | USB-adjusted timers or cycle time with display or instrumentation |
| Can I measure the firmware stack? | No | Yes, using `--stack` |

Native is a useful first pass for application errors. An ELF-only failure
can involve boot, interrupt handling, peripheral timing or a different
build. Compare [effective build metadata](builds.md) before attributing
the difference to the backend.

## Keep or repeat a session

Use [persistent state](storage.md) to sign in on a later invocation.
For repeated OCI tests, [start each round from the same
state](results.md#repeat-a-test).

## Choose where the device lives

The backend is independent of [where your program runs](commands.md).
Both support both [USB transports](transports.md) in a managed guest.
See the [compatibility matrix](compatibility.md) for restrictions.

## Inputs and outputs

See [files and interfaces](files.md) and [launcher options](options.md).
For the underlying firmware architecture, see
[without a board](../architecture.md#without-a-board).
