<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Wait for the right input

The first example starts its own manual button key. It needs a local USB
importer. For the later attachment example start a key named `alice`
and open your application on the same host.
A status read answers what is true now. To observe a change, subscribe
before the operation. This example marks a step on a private key.

```python
from rs_key import Emulator, expect

with Emulator() as key:
    expect(key, timeout=30).to_be_ready()
    with key.expect_event("step", timeout=5) as seen:
        marker = key.step()
    assert seen.value.seq == marker
    print(key.wait("hid").hid)
```

For an application request put the trigger inside
`with key.expect_prompt("presence", timeout=30)`. The trigger must
start the operation and return without waiting for a touch. If it blocks,
use a separate thread or task. Always await the application result.

## Answer exactly once

```python
from rs_key import Emulator

with Emulator.attach(name="alice") as key:
    with key.control():
        prompt = key.presence().wait(timeout=30)
        key.presence().touch(request=prompt.request, timeout=5)
```

If the user cancels or USB reconnects between the two lines, the token
is stale. Do not retry the touch. Read the new prompt first. A competing
owner can produce `busy`. Yield by leaving the scope, or
[pause for a person](../desktop/handoff.md). TypeScript wraps the same
scope around `await key.control(async device => { ... })`.

| Prompt | Python | TypeScript |
| --- | --- | --- |
| Button | `key.presence().touch()` | `await key.presence().touch()` |
| First boot | `key.selection("onboarding").choose("skip")` | `await key.selection("onboarding").choose("skip")` |
| Confirm save | `key.confirmation("save").approve()` | `await key.confirmation("save").approve()` |
| Screen PIN | `key.pin("unlock").enter(value)` | `await key.pin("unlock").enter(value)` |
| FIDO on screen | `key.pin("fido").enter(value)` | `await key.pin("fido").enter(value)` |

Match the purpose reported by the running firmware. The locators wait
for their target. Use `deny` only where offered. For a held button
use `button.down()` and release in `finally` with `button.up()`.
For an on-screen hold use the confirmation locator.

## Observe and cancel

Python `on` and `once` return a subscription. Call `unsubscribe()` in
`finally`. In asyncio await subscription setup and removal. A callback
must return promptly. TypeScript exposes an async generator and
`expectEvent`. Break the loop or abort it using an AbortSignal.

```js
import { Emulator } from "@rs-key/sdk"

const owner = await Emulator.start({ exportOnly: true })
try {
  const key = owner.device
  const row = await key.expectEvent("step", signal => key.step(signal),
    { timeout: 5000 })
  console.log(row.seq)
} finally {
  await owner.close()
}
```

Python observation budgets and `after` delays use seconds. Use a
`threading.Event` for cancellable sync waits or cancel the asyncio task.
Node `timeout`, `delay` and AbortSignal timers use milliseconds.
Startup and cycle deadlines use seconds in both languages.
Gesture and reconnect intervals use milliseconds. A deadline covers
the wait and action together. It cannot stop arbitrary blocking
application code. [More on timing and actions](reference.md).
