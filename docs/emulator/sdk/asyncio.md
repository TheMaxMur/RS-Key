<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Python asyncio

Use [the same Python installation](python.md). Import the asynchronous
namespace when the application or test already runs an event loop.

```python
import asyncio
from rs_key.async_api import Emulator

async def main():
    async with Emulator(export_only=True) as key:
        first = await key.status()
        async with key.expect_event("step", timeout=5) as event:
            await key.step()
        assert (await event.wait()).seq > first.seq
        waiter = asyncio.create_task(key.wait_for_touch(timeout=10))
        await asyncio.sleep(0)
        waiter.cancel()
        try:
            await waiter
        except asyncio.CancelledError:
            print("Observation cancelled")

asyncio.run(main())
```

The subscription starts on entry. Cancelling a wait interrupts observation.
It cannot undo an input that has already reached the key. Await cancelled
tasks before leaving the owner context. Keep concurrent observers separate
from the one task answering input.

To answer a request on a running key, start this script, then request
sign-in. In an existing event loop use `await answer()` on the last line.

```python
import asyncio
from rs_key.async_api import Emulator

async def answer():
    async with Emulator.attach(name="alice") as key:
        token = await key.wait_for_touch(timeout=30)
        await key.touch(token)

asyncio.run(answer())
```

Constructors, `attach`, locator factories and context builders return
objects immediately. Await operations such as `status`, `step` and
`Library.create`. Use `async with` for the session, control lease and
event expectations. See [input timeouts](input.md).
