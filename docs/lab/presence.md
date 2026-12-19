<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Control the button from a terminal

In default mode the launcher answers presence requests automatically.
Use `--manual` to decide when the key should respond. For a graphical
button start the UI package with `--ui`. A display board uses
[screen prompts](window.md) instead.

## Approve a registration

Use the [first authentication client](first-login.md) with the Nix
launcher. In terminal A, from the directory containing `login.py`, run

```sh
mkdir -m 700 sockets
rs-key-lab --manual --control sockets/key exec -- python3 -c "$(cat login.py)"
```

In terminal B, in the same directory, run

```sh
rs-key-lab --control sockets/key device status
rs-key-lab --control sockets/key --kind presence device wait-for-prompt
rs-key-lab --control sockets/key device touch
```

Respond to each new request until A prints `Verified assertion`. A touch
only answers the current request. Scripts should always pass the returned
identifier with `--request ID`. On native, repeat the exercise with
`device deny` at the first request. The client should exit unsuccessfully.
Picoem's button accepts a press but has no explicit deny action.

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Waiting: device requests presence
    Waiting --> Idle: confirmed or denied
    Waiting --> Idle: timeout or cancellation
    Waiting --> Detached: disconnect
    Detached --> Idle: new attachment
```

## What supplies the touch?

Lab starts the button firmware with its ordinary presence checks. On
picoem, the launcher listens for the current request and sends a virtual
button press. In manual mode the controller waits for your response.

When starting `rsk-emu` directly over its developer TCP ports, there is
no Lab controller. For a firmware ELF use `--touch` and press Enter when
the emulator asks. Waiting without pressing the button can end in
`OPERATION_DENIED`. The [direct emulator](https://github.com/TheMaxMur/RS-Key/blob/develop/tools/emu/README.md)
and [Lab's USB transports](transports.md) have different input paths.

## Automate without guessing

Use a separate `--control PATH` under a private directory for each session.
The default is `rs-key-UID/control` under XDG_RUNTIME_DIR or /tmp.
Linux and macOS host commands receive `RSK_LAB_CONTROL` when you request control. A
delegated `--touch-control PATH` takes precedence in that variable.

Use the [Control API](control.md) or [pytest fixtures](sdk.md) to wait
for a specific presence request. With usbredir, try `device reset` for a
bus reset or `device disconnect` followed by `device connect` for a replug.

Use [the event stream](control.md#events-and-presence) for a controller
that may lose its connection. For a delayed automatic press on native try
`--touch-delay 500` without `--manual`. Time is in milliseconds.
