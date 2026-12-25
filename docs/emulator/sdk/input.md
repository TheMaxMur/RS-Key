<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Wait for the right input

A test clicks **Sign in**. By the time the test looks at the key,
the button prompt may already be open. A waiter for the **next** prompt
can sit there until the current one expires.

| What do you know? | What to use |
| --- | --- |
| The application already sent its request | Read `key.prompt()` or [wait for the current button](#answer-exactly-once). A locator checks the current prompt first |
| You control the trigger | [Start observing first](#observe-and-cancel), launch the operation, then answer the prompt you observed |
| Another client might have answered | [Check the original request token](#two-clients-one-screen). A new prompt of the same kind can belong to a different operation |
| You need to type on the display | [Match the PIN purpose](#unlock-a-display) before entering anything |
| You only need the host interface | [Wait for HID or PC/SC](state.md#reopen-after-a-disconnect). A USB connection alone says nothing about a pending prompt |

Install the [Python](python.md#install-in-your-project) or
[Node](node.md#install-in-another-project) package first. The marker,
handoff and unlock examples work without a USB/IP driver. For a real
client, use the [FIDO sign-in test](state.md#include-a-registration).

## Answer exactly once

Use `key.presence().touch(timeout=30)` in Python or
`await key.presence().touch({ timeout: 30_000 })` in TypeScript when
your test can approve the next button request on this key. Each call
waits for the prompt, claims input, answers and releases it.
[Borrow a key from Python](python.md#borrow-a-running-key) or
[answer from Node](node.md#join-a-desktop-session) to try it.

When a decision depends on a particular prompt, keep its `request`
token. The token is opaque. It differs from the event number `seq` and
the USB reply's `request_seq`. Use the same token even if the screen
changes while you decide. If the key rejects it, stop and inspect the
new request.

### Python

This is the client driver from [fork_login.py](state.md#fork-login-py).
The expectation records the current event position **before** `Popen`.
Starting the subprocess returns immediately, so the test can answer
while the client waits for input.

```python
def run_client(key, registration, *args):
    status = key.wait("hid", timeout=30)
    cmd = [sys.executable, here / "fido_counter.py", status.hid, registration, *args]
    app = None
    try:
        with key.expect_prompt("presence", purpose="button", timeout=30) as seen:
            app = subprocess.Popen(cmd)
        if not seen.value.request:
            raise RuntimeError("Missing request token")
        key.presence().touch(request=seen.value.request, timeout=5)
        if app.wait(timeout=30):
            raise subprocess.CalledProcessError(app.returncode, cmd)
    finally:
        if app is not None and app.poll() is None:
            app.kill()
            app.wait()
```

`seen.value` becomes available after the inner block exits. The locator
checks `request=` against the live prompt. A changed or expired token
raises `StaleRequest`. With [asyncio](state.md#fork-login-async-py)
use `async with key.expect_prompt(...)` and await the touch.

### TypeScript

In [fork-login.ts](state.md#fork-login-ts), `before` is a status
record read immediately before launching the client. The event stream
starts after `before.seq`, so it also catches prompts that arrived
between starting the client and entering the loop.

```ts
async function answer(key: Device, before: Status, signal: AbortSignal) {
  for await (const event of key.events(before, { signal })) {
    if (event.attachment !== before.attachment) throw new Error("USB changed")
    if (event.event !== "prompt") continue
    const { kind, purpose, request } = event
    if (kind !== "presence" || purpose !== "button" || !request) {
      throw new Error("Expected a button prompt")
    }
    await key.control(k => k.request("touch", { request }, signal), signal)
    return
  }
  throw new Error("No button prompt")
}
```

In Node, `await key.presence().wait()` followed by
`await key.presence().touch()` performs two searches. To answer the
specific event, the example passes its token to `request` inside
`control`. Returning from the loop closes the iterator. The caller
waits for the client to [verify the signature](state.md#include-a-registration).

## Two clients, one screen

Run this when you need to alternate between a test and a second client.
It uses the first screen on a fresh display key. Check that the
[display build is available](../backends.md). Leave the export unattached.

[![The first screen offers Set a PIN and Continue without PIN](../../images/emulator/panel.png)](../../images/emulator/panel.png)

Choose one language. Save the program under the name shown, then
run the command below it. Use `picoem` instead of `native` to run the
firmware.

<details id="handoff-py">
<summary><code>handoff.py</code> — transfer control between two Python clients</summary>

```python
"""Hand a display prompt to another client without importing USB."""

import argparse

from cfb_key import DeviceError, Emulator


def handoff(key, other):
    setup = key.selection("onboarding")
    first = setup.wait(timeout=30)
    with key.control():
        try:
            with other.control():
                raise RuntimeError("Two clients acquired input")
        except DeviceError as error:
            if error.code != "busy":
                raise
            print("Second client: busy")

    with key.expect_event("prompt-closed", timeout=15):
        other.selection("onboarding").choose("skip", request=first.request, timeout=10)
    print("Second client: skipped onboarding")

    # A decision made on the first screen must not reach the next screen.
    try:
        setup.choose("set", request=first.request, timeout=5)
    except DeviceError as error:
        if error.code != "stale":
            raise
        print("Old request: stale")
    else:
        raise RuntimeError("Accepted an expired request")

    with key.control():
        key.step()
    print("First client: control restored")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", choices=["native", "picoem"])
    backend = parser.parse_args().backend
    with Emulator(backend, board="display", export_only=True) as key:
        with Emulator.attach(control=key.socket) as other:
            handoff(key, other)
```

</details>

```sh
python handoff.py native
```

<details id="handoff-ts">
<summary><code>handoff.ts</code> — transfer control between two TypeScript clients</summary>

```ts
import assert from "node:assert/strict"
import { DeviceError, Emulator, type Device } from "@cfb-key/sdk"

async function handoff(key: Device, other: Device) {
  const first = await key.selection("onboarding").wait({ timeout: 30_000 })
  await key.control(async () => {
    await assert.rejects(other.control(async () => {}),
      e => e instanceof DeviceError && e.code === "busy")
    console.log("Second client: busy")
  })

  const select = (client: Device, choice: string, signal: AbortSignal) =>
    client.control(k => k.request("select", { request: first.request, choice }, signal), signal)

  await key.expectEvent("prompt-closed", signal => select(other, "skip", signal),
    { timeout: 15_000 })
  console.log("Second client: skipped onboarding")

  // The first client still has a decision for a screen that has closed.
  await assert.rejects(select(key, "set", AbortSignal.timeout(5_000)),
    e => e instanceof DeviceError && e.code === "stale")
  console.log("Old request: stale")

  await key.control(k => k.step())
  console.log("First client: control restored")
}

const backend = process.argv[2]
if (backend !== "native" && backend !== "picoem") throw new Error("Choose native or picoem")
const owner = await Emulator.start({ backend, board: "display", exportOnly: true })
try {
  const other = await Emulator.attach(owner.device.socket)
  try {
    await handoff(owner.device, other.device)
  } finally {
    await other.close()
  }
} finally {
  await owner.close()
}
```

</details>

```sh
npx tsc --strict --target ES2022 --module NodeNext --types node handoff.ts
node handoff.js native
```

[![One client holds input, a second receives busy, then chooses Skip after release. The first client's old decision is stale.](../../images/emulator/sdk-handoff.svg)](../../images/emulator/sdk-handoff.svg)

| Output | What the test checked |
| --- | --- |
| `Second client: busy` | While the first client holds `control`, the second can read the key but cannot claim input |
| `Second client: skipped onboarding` | The first scope exited. The second client chose `skip` and the observer saw `prompt-closed` |
| `Old request: stale` | The test deliberately tried the first client's pending `set` decision with the expired token. The key never opened PIN setup |
| `First client: control restored` | The first client acquired input again and wrote a step marker |

The Python locator rejects the expired token while checking the live
prompt. The TypeScript example sends the old token to the owner, which
rejects it. Both tests fail if the stale decision succeeds.

**Why did my test time out instead of returning `busy`?** An explicit
`control` scope asks for input immediately. A locator action waits for a
busy controller to yield while checking the same prompt and deadline.
Avoid holding a scope while waiting for a different client to act.

### Give the desktop a turn

Leave the control scope, then call `key.pause(timeout=120)` or
`await key.pause({ timeout: 120_000 })` in an interactive test.
Inspect the display and choose **Actions → Resume**. Recheck the
prompt before reacquiring control. If a person answered during the
pause, the old request can be stale. Firmware timers continue to run.
See [the two-terminal exercise](../desktop/handoff.md) for a manual
takeover. Interactive pauses are disabled when `CI` is nonempty.

## Unlock a display

Save [screen.toml](../verification.md#verify-on-the-display) in the working directory.
The example uses its disposable **device** PIN. The separate FIDO PIN
in the same file belongs to a later verification prompt.

[![The locked display requests the device PIN before the application can proceed](../../images/emulator/unlock-display.png)](../../images/emulator/unlock-display.png)

Save as `unlock.py` and run `python unlock.py native`.

```python
import sys
from cfb_key import Emulator

with Emulator(sys.argv[1], profile="screen.toml", export_only=True) as key:
    unlock = key.pin("unlock")
    prompt = unlock.wait(timeout=45)
    with key.expect_event("prompt-closed", timeout=30):
        unlock.enter("681902", request=prompt.request, timeout=25)
    if key.prompt() is not None:
        raise RuntimeError("Check the new prompt")
    print("Unlock prompt closed")
```

Or save as `unlock.ts` and run the compiled file.

```ts
import assert from "node:assert/strict"
import { Emulator } from "@cfb-key/sdk"

const backend = process.argv[2]
if (backend !== "native" && backend !== "picoem") throw new Error("Choose a backend")
const owner = await Emulator.start({ backend, profile: "screen.toml", exportOnly: true })
try {
  const key = owner.device
  await key.expectEvent("prompt-closed",
    signal => key.pin("unlock").enter("681902", { signal }),
    { timeout: 45_000 })
  assert.equal(await key.prompt(), null)
  console.log("Unlock prompt closed")
} finally {
  await owner.close()
}
```

```sh
npx tsc --strict --target ES2022 --module NodeNext --types node unlock.ts
node unlock.js native
```

Expect `Unlock prompt closed`. The example checks the screen transition
on an unimported key. For a local application, enable local import and
wait for the required interface too. A HID path can appear while the
screen is still locked. See [verification on the display](../verification.md#unlock-before-opening-a-client).

| Prompt or gesture | Python | TypeScript |
| --- | --- | --- |
| Skip setup | `key.selection("onboarding").choose("skip")` | `await key.selection("onboarding").choose("skip")` |
| Save a registration | `key.confirmation("save").approve()` | `await key.confirmation("save").approve()` |
| Hold to approve | `key.confirmation("hold").hold()` | `await key.confirmation("hold").hold()` |
| Enter the FIDO PIN on screen | `key.pin("fido").enter(value)` | `await key.pin("fido").enter(value)` |
| Refuse a button request | `key.presence().deny()` | `await key.presence().deny()` |

Check `prompt.actions` and `prompt.choices` first. Use `deny` only when
offered. A PIN dialog in the host application belongs to that client.
For a [physical button gesture](operations.md#button-levels-and-panel-pixels),
enable free button input and pair `down()` with `up()` in `finally`.

## Observe and cancel

These programs send two markers on a private key. Each checks both
sequence numbers against the values returned by `step`. On a fresh
Native run the markers were 2 and 3. Other events can change those
numbers.

**Python.** Save as `watch_steps.py` and run `python watch_steps.py`.

```python
from queue import Queue
from cfb_key import Emulator

with Emulator(export_only=True) as key:
    steps = Queue()
    sub = key.on("step", steps.put)
    try:
        sent = [key.step(), key.step()]
        seen = [steps.get(timeout=5).seq for _ in sent]
        if seen != sent:
            raise RuntimeError("Unexpected step sequence")
        print("Observed", seen)
    finally:
        sub.unsubscribe()
```

The callback runs on a watcher thread. Putting the event in a queue
keeps it short. Use `once` for one match or `on` for a stream. In
asyncio [await subscription setup and removal](operations.md#observe-from-a-second-asyncio-client).
For a synchronous cancellable wait, pass a `threading.Event` as
`cancel=` and set it from the thread that requests cancellation.

**TypeScript.** Save as `watch-steps.ts`. Reading from an earlier cursor
lets the test consume both markers even though it sent them before
starting the loop.

```ts
import assert from "node:assert/strict"
import { Emulator } from "@cfb-key/sdk"

const owner = await Emulator.start({ exportOnly: true })
try {
  const key = owner.device
  const before = await key.status()
  const sent = [await key.step(), await key.step()]
  const seen: number[] = []
  for await (const event of key.events(before, { timeout: 5_000 })) {
    if (event.event === "step") seen.push(event.seq)
    if (seen.length === sent.length) break
  }
  assert.deepEqual(seen, sent)
  console.log("Observed", seen)
} finally {
  await owner.close()
}
```

```sh
npx tsc --strict --target ES2022 --module NodeNext --types node watch-steps.ts
node watch-steps.js
```

Break the loop once you have the rows you need. If the cursor falls
behind retained history, `gap` means part of the sequence is missing.
[Read a fresh status](../reference/events.md#advance-a-cursor-without-skipping-rows)
before observing again. A new cursor cannot prove that a missing touch
succeeded.

### Set the right deadline

| Budget | Python and asyncio | TypeScript |
| --- | --- | --- |
| Ready, locator, event or pause | `timeout=5` in seconds | `timeout: 5_000` in milliseconds |
| Delay after a matching event | `after(..., delay=0.25)` in seconds | `after(..., { delay: 250 })` in milliseconds |
| Launch or cycle | `timeout` in seconds | `timeoutSeconds` in seconds |
| Button duration and interval | Milliseconds | Milliseconds |
| Interval between reconnects | `interval_ms` in milliseconds | `intervalMs` in milliseconds |

A locator action shares one deadline across search, claim and input.
A one-shot expectation includes the trigger. Python checks the elapsed
time on exit. Node passes a signal to the trigger. Neither can undo
input or interrupt arbitrary application code. Give the client a
deadline of its own.

[Cancel an asyncio task](asyncio.md#cancel-a-wait-and-keep-the-key) or
[abort a Node observation](node.md#cancel-an-observation). If a write
returns `uncertain`, check the device timeline and the client result
before making another decision. Never resend a touch automatically.
