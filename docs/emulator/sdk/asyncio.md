<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Python asyncio

Use `cfb_key.async_api` when your test already has an event loop or
you want to notice a client failure while the key waits for a touch.
Follow the [Python installation](python.md#install-in-your-project)
once for both APIs.

## Start a key without a driver

Save as `probe_async.py` and run `python probe_async.py`. Leave the USB
export unattached. In an existing event loop, replace `asyncio.run(main())`
with `await main()` inside your coroutine.

```python
import asyncio
from cfb_key.async_api import Emulator


async def main():
    async with Emulator(export_only=True) as key:
        status = await key.wait("listening", timeout=5)
        print(status.capabilities.backend, "ready:", status.ready)

        async with key.expect_event("step", timeout=5) as seen:
            marker = await key.step()
        if seen.value.seq != marker:
            raise RuntimeError("Unexpected marker")
        print("Observed step", marker)


asyncio.run(main())
```

You should see `native ready: False` and a marker number. The event
subscription starts on entry to the inner block. Its exit waits for
the event, so read `seen.value` after the block.

| Call | How to use it |
| --- | --- |
| `Emulator(...)`, `Emulator.attach(...)` | Use `async with`. Entering opens the session. Leaving closes it |
| `key.status()`, `key.step()`, `key.wait(...)` | Await the result, then read fields on the returned object |
| `key.presence()` | Build the locator immediately. Await its `wait()` or `touch()` |
| `key.expect_event(...)`, `key.control(...)` | Use `async with` to bound the observation or input claim |

## Register and sign in

Save `sdk_login_async.py` below and
[check_key.py](../existing-tests.md#check-key-py) in the same directory.
Use a [host with USB access](python.md#register-and-sign-in) and close
other applications that could ask for a touch. This script answers both
button prompts on a new key. Keep manual presence enabled.

<details id="sdk-login-async-py">
<summary><code>sdk_login_async.py</code> — run the client and handle prompts concurrently</summary>

```python
"""Run a FIDO client and answer its two button prompts concurrently."""

import argparse
import asyncio
from pathlib import Path
import sys

from cfb_key.async_api import Emulator


async def answer(key):
    await key.presence().touch(timeout=30)  # Registration
    await key.presence().touch(timeout=30)  # Sign-in


async def check_exit(app):
    code = await asyncio.wait_for(app.wait(), timeout=90)
    if code:
        raise RuntimeError(f"FIDO client exited with {code}")


async def login(backend):
    client = Path(__file__).with_name("check_key.py")
    async with Emulator(backend=backend, record="runs") as key:
        status = await key.wait("hid", timeout=30)
        print(backend, "attachment", status.attachment, flush=True)
        await key.step()
        app = await asyncio.create_subprocess_exec(sys.executable, client, status.hid)
        tasks = [asyncio.create_task(answer(key)), asyncio.create_task(check_exit(app))]
        try:
            await asyncio.gather(*tasks)
        finally:
            for task in tasks:
                task.cancel()
            if app.returncode is None:
                app.kill()
            await asyncio.gather(*tasks, return_exceptions=True)
            await app.wait()
    print("Recording:", status.record)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", choices=["native", "picoem"])
    asyncio.run(login(parser.parse_args().backend))
```

</details>

```sh
python -m pip install "fido2>=2,<3"
python sdk_login_async.py native
```

To exercise the firmware, run `python sdk_login_async.py picoem`.
Both commands use the exact HID path reported for that session.
Expect `Signature verified` and a [recording directory](python.md#read-the-result)
under `runs`.

### Why two tasks?

The FIDO client waits for a touch before it can return. If you await
`app.wait()` first, the code that presses the button never gets a turn.
Here `answer` handles registration and sign-in **in order** while
`check_exit` watches the client. A single task owns both decisions so
two waiters cannot race for the same prompt.

| What happens | What the caller sees |
| --- | --- |
| The client verifies the signature and exits zero | Both tasks finish and the key stops |
| The client exits 7 | `RuntimeError: FIDO client exited with 7`, even if both touches succeeded |
| A prompt fails to arrive within 30 seconds | The button wait fails and the script stops the client if it is still running |
| The client hangs after both touches | The 90-second client deadline expires. It runs from the start of `check_exit` |

`gather` propagates the first exception. The other task might still be
running. The `finally` block cancels pending tasks, stops a live child
and awaits both tasks and the process before the session closes.
Keep this cleanup when replacing `check_key.py` with your executable.

## Cancel a wait and keep the key

Save as `cancel_wait.py` and run `python cancel_wait.py` without a USB
importer. One wait has a short deadline. The other is explicitly
cancelled when the first ends.

```python
import asyncio
from cfb_key.async_api import Emulator


async def main():
    async with Emulator(export_only=True) as key:
        pending = asyncio.create_task(key.wait("usb", timeout=30))
        try:
            await key.wait("request", timeout=0.5)
            raise RuntimeError("Unexpected request")
        except TimeoutError:
            print("No request in 0.5 seconds")
        finally:
            pending.cancel()
            try:
                await pending
            except asyncio.CancelledError:
                print("USB wait cancelled")
            else:
                raise RuntimeError("Unexpected USB import")

        print("Still listening:", (await key.status()).listening)


asyncio.run(main())
```

```text
No request in 0.5 seconds
USB wait cancelled
Still listening: True
```

A timeout and a cancellation are different outcomes. Await the task
after calling `cancel()` so its cleanup finishes. This example catches
`CancelledError` from the task it cancelled. If your test itself is
cancelled, let cancellation propagate after cleanup. Cancelling an
observation cannot undo a touch that reached the device. Read
[the current request](input.md#answer-exactly-once) before acting again.

## Borrow a running key

Start `cfbk-emu start --name alice` or keep a manual button key named
`alice` open in the desktop app. Save as `answer_async.py`.

```python
import asyncio
from cfb_key.async_api import Emulator


async def answer():
    async with Emulator.attach(name="alice") as key:
        prompt = await key.presence().wait(timeout=30)
        await key.presence().touch(request=prompt.request, timeout=5)
        print("Answered one button prompt")


asyncio.run(answer())
```

Run `python answer_async.py`, then choose **Register** on the
[local site](../first-key.md#start-the-sample-site). Run it again for
**Sign in**. In an existing test, await `answer()` while your client
is waiting for input. The helper handles one prompt per call.

Check the site result and run `cfbk-emu status alice`. The same session
should still be there. If you started a temporary key for this example,
stop it with `cfbk-emu stop alice`.
