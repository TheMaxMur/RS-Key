<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Reproduce a failed sign-in

Suppose the site stayed signed out. Find the application step, then the
first `GetAssertion` that requested input. A `denied` event followed by a
response means the key answered. A USB loss before the reply leaves the
client outcome uncertain.

[![Compare a new attempt with a recorded failure from the same starting state](../images/emulator/retry.svg)](../images/emulator/retry.svg)

Copy the original `trace.zip` to `failure.zip`. Keep a separate private
copy of the initial state, the matching device build, the original
profile if used, and the application's test database. Recreate the same
host OS, architecture, input mode, board and transport.

```sh
rsk-emu show-report failure.zip
rsk-emu show-trace failure.zip
rsk-emu codegen failure.zip --language cli
rsk-emu codegen failure.zip --language python
rsk-emu codegen failure.zip --language type-script
```

Review generated suggestions before use. They cannot infer a PIN, the
browser request or the server challenge. A new profile can reproduce
policy but creates different credentials.

## Guide a second attempt

This example assumes the original run started with a directory baseline
called `seed`. Use the actual starting state for your recording.

```sh
rsk-emu reproduce failure.zip --restore seed --check-only
rsk-emu reproduce failure.zip --restore seed --record repeat
rsk-emu follow failure.zip
```

Check-only validates the plan without launching a device. Stop on a
missing baseline or mismatched build. For an unknown report version use
a compatible viewer. Avoid editing the manifest to force a match.

Start `follow` promptly so the initial events remain in the queue.
Run the application in another terminal. If the original used `step`,
mark the corresponding action again. Answer prompts yourself. The guide
compares observations and stops at the first mismatch or deadline.
It leaves the device available for inspection.

```sh
rsk-emu stop
rsk-emu compare failure.zip repeat
```

Check configuration changes and `first_difference` before comparing
durations. Treat `full_history: false` as partial evidence. Compare both
application verdicts too. [Interpret an interrupted run](recovery.md).

## Inspect a real mismatch

Use a fresh private directory and keep the [local server](first-key.md)
running. Connect one Native key with manual presence. Register Alice
between the first two commands. The server must retain that credential
through both repeats.

```sh
rsk-emu start --store enrolled --name alice
# Register once, then leave the site signed out.
rsk-emu stop alice
rsk-emu snapshot seed --store enrolled
rsk-emu start --restore seed --record original
rsk-emu step
# Choose Sign in, deny the request and cancel any browser retry.
rsk-emu stop
```

Open the run under `original`. Look for a refusal and a signed-out
application. Use the run's `trace.zip` as `failure.zip` above.

[![Offline timeline filtered to the denied event in the original Native run](../images/emulator/refusal.png)](../images/emulator/refusal.png)

1. In terminal A reproduce the trace and start `follow` as shown above.
   In B run `rsk-emu step`, trigger sign-in again and deny. In a local
   python-fido2 run the guide matched all four observations, including
   the denial. Stop and compare.
2. Repeat in a new directory by changing `--record repeat` to
   `--record approved`. Mark the step, then approve this request.
   The server verified a signature. The guide exited nonzero with the
   following diagnostic.

```text
rsk-emu: step 4: expected {"event":"denied"}, observed {"event":"confirmed"}
```

3. Stop the new owner with `rsk-emu stop`. Run
   `rsk-emu compare failure.zip approved`. Here `first_difference`
   was 10 for **both** repeats.

[![Eleventh row of the approved timeline showing a card power operation before the application step](../images/emulator/difference.png)](../images/emulator/difference.png)

The index is zero-based. The original had a `step` at index 10. The
repeats had a card power request there because the host polled PC/SC
earlier. The user decision differed at index 46. Compare event names,
actions, purposes, iterations, USB state and button state across the
full timeline. The guide follows only selected device observations.
A browser can add its own probes. Always check the application verdict.
