<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Diagnose a test locally

Recording is off by default. Choose a new results directory for each run.

```sh
rs-key-lab --results run1 --trace on with-key -- make test
rs-key-lab show-trace run1/native/1/trace.zip
```

Open `run1/native/1/trace.html` for a standalone timeline. Copy only
`trace.zip` to move it. The viewer reads bounded JSON from the archive.
It never extracts files or sends commands to a key. The launcher records
elapsed milliseconds on its own monotonic clock. Guest scheduling, USB
queues and panel sampling add delay. Use the timeline to establish event order.

Each backend and round has its own archive. Setup can fail before the
first round, in which case look under `setup`. The last event records
the session outcome. Inspect [the client report](results.md) separately
for individual exit codes and durations. Open any row to inspect the last
observed state before and after that event. Use Previous or Next to move
between rows. Unknown state stays unknown until observed again.

Call `key.step()` in Python or Node.js, or `rs-key-lab device step` on the
owner socket, just before each application operation. Lab numbers the
markers starting at one. A managed guest adds a separate command number
at submission and records the code when it receives the result. A test
can handle an expected failure and close the guest successfully. No test
names or arguments enter the archive.

Lab reserves space within 4096 events for an overflow marker and the
outcome. The viewer warns about missing history. For older archives that
end early it reports an unknown outcome. Code generation requires a
complete history. Corrupt archives and unknown fields still fail validation.

## Keep a failure

Use `--trace retain-on-failure` with the CLI. In Python choose
`Session(artifacts=Path("runs"), trace="retain-on-failure")`. The SDK
also keeps a trace when the test raises after the client exits. With
pytest add `--rskey-trace retain-on-failure --rskey-artifacts runs`.
JUnit properties point to the retained HTML file.

**Keep the parent directory private.** It contains the application's
original stdout and stderr. The archive uses a fixed vocabulary for
prompts, actions, connection changes, build digest and result codes.
It omits raw streams, PINs, touch coordinates, user labels, IDs and USB
payloads. Input means a command was attempted. Check the subsequent
application response before drawing conclusions.

## Inspect a running request

Connect `rs-key-lab inspect` to the same `--control` path as the launcher.
In Python use `key.pause()`. The window shows the prompt, available
actions and matching selector. Select the Python locator or the CLI
command and use Copy. Place `key.pause()` at each breakpoint and click
Continue test to return control until the next one.
Deadlines still run. The SDK rejects a changed request after resuming.
Interactive pauses are disabled with `CI` set.

To compare the static onboarding screen, call
`key.compare_screen(Path("welcome.ppm"), update=True)` once, then omit
`update` in tests. Use the same `masks=[(x, y, width, height)]` each time
and a new `diff=Path("change.ppm")` to save changed pixels. A changing,
unrecognized or sensitive screen cannot become a baseline. No image
enters the trace. Raw `frame()` is for a trusted interactive display.

## Turn actions into a starting test

```sh
rs-key-lab --language pytest codegen run1/native/1/trace.zip
```

Choose `python`, `pytest`, `cli` or `typescript`. Record semantic input
commands through the public controller. Coordinate taps do not identify
a safe request. Generated tests require a client launch, a disposable
PIN fixture when applicable and your own final assertion. They fail
until you add that assertion. The shell variant uses `jq`.
