<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Clocks, timeouts and load

A guest boot, a client library call and a button hold measure different
things. When a job times out, identify which component set the deadline.

| Clock or budget | What it measures |
|---|---|
| Launcher `--timeout` | Command time budget for each backend. The default is 5400 seconds. |
| Client library | An individual operation such as a PC/SC exchange. The library can stop before the launcher does. |
| Python `Run.wait(timeout=…)` | How long the caller waits. The launcher can still be active. |
| Control poll | Time waiting for an event batch or a recognized prompt. An empty batch is a normal poll result. |
| Device clock | Time used by firmware for interaction and peripheral deadlines. |

## When the timer starts

For a standard button key, a managed `exec` or `run` includes guest
startup in the command budget. A display key gets up to 180 seconds
for the guest to report readiness. Its command budget starts at that
point. A repeat shares the same budget across all rounds. In `both`,
the second backend gets its own timer.

An interactive `shell` has no command deadline after setup. For
`with-key`, the timer covers the local command. In CI, leave additional
time for image creation, provisioning, startup checks and output export.
A client with a shorter deadline can still fail first.

## Read the clock field

`session.json` records `host` on native. On picoem the ordinary USB path
uses `usb` to synchronize timers during live USB traffic. Interactive
display, panel capture and stack measurement use `cycles`. A slow host
can take several seconds to advance a small amount of chip time.
A [card timeout](card-help.md#transaction-failed-before-the-pin-prompt)
can therefore occur while the firmware is still progressing.

## How long should a run take?

These are individual local observations for Lab 2.2 on Linux arm64 with
one guest at a time. The window runs used simulated mouse input in Tk.
Times include startup and teardown. They are useful for choosing an
initial CI budget, not for estimating throughput or measuring UI overhead.

| Backend | With a window | Without a window |
|---|---:|---:|
| Native | 47.38 s | 47.22 s |
| Picoem | 245.62 s | 217.75 s |

Measure your own client and image. Record the session duration and
round duration separately. Try a single native guest first, then picoem,
then another transport. Keep the host architecture and translation mode
with the results. Only increase parallelism after establishing a baseline.

## Keep a slow failure reproducible

Use a fresh output directory per attempt and keep the first report.
For repeated jobs distinguish a new VM from [a new round](results.md#repeat-a-test)
in an existing guest. Check memory and scratch space before changing
timeouts. A faster successful retry tells you the conditions changed.
Keep both outcomes in your test report.
