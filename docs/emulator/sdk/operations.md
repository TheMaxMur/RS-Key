<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Choose the right SDK call

Start with the lifetime of the thing you want to test. Alice can keep
her registration for a week, connect twice in one test and see several
prompts on each connection. Each has a different identity.

| What the test needs | Keep | Invalidate it when |
| --- | --- | --- |
| The same saved key tomorrow | Library home and saved ID | The entry is deleted or replaced |
| An untouched starting point | Snapshot ID and the matching application data | A test resets the server or removes the snapshot |
| The same running key | `session` | The owner exits |
| An open HID handle | `session` and `attachment` | USB disconnects or the attachment changes |
| Permission to answer once | The actual `request` token | The prompt ends or control changes |
| The events after a marker | `session` and `seq` | The session changes or a gap loses history |

Examples below use the [installed Python package](python.md) or
[ES modules](node.md). Run each block as its own program. Save Node
programs as `.mjs` files. See [TypeScript declarations](typescript-api.md)
for the corresponding types. The tables show expressions inside
an existing test. Choose **one** expression per action.

## Create a baseline you can use twice

A profile describes the initial configuration. A snapshot can include
a credential created later. Run this in a fresh directory with
[pin.toml](../profiles.md). It exercises the library without a USB driver.

```python
from pathlib import Path
from tempfile import TemporaryDirectory
from rs_key import Library

with TemporaryDirectory() as tmp, Library.temporary() as lib:
    lib.import_profile("pin.toml", "login")
    assert lib.profiles()
    saved = lib.create("alice", profile="@login")
    lib.delete_profile("login", confirm=True)
    snap = saved.snapshot("baseline")
    snap.describe("Before the first login")
    saved.rename("primary")
    assert lib.get("primary").id == saved.id
    assert lib.snapshot("baseline").id == snap.id

    spare = saved.clone("spare")
    restored = spare.restore(snap.id, confirm=True)
    assert restored["backup"]["id"] != snap.id
    spare.delete(confirm=True)
    checkpoint = Path(tmp) / "copy.rsk"
    snap.export(checkpoint)
    lib.import_state(checkpoint, "copy")
    assert len(lib.snapshots()) == 3

    with lib.snapshot("copy").fork(export_only=True) as key:
        assert key.status().listening
    other = snap.create("persistent")
    assert other.id != saved.id
    other.delete(confirm=True)
    saved.delete(confirm=True)
    assert lib.snapshot(snap.id).id == snap.id
```

```js
import assert from "node:assert/strict"
import { Library } from "@rs-key/sdk"

const lib = await Library.temporary()
try {
  await lib.importProfile("pin.toml", "login")
  assert.ok((await lib.profiles()).length)
  const saved = await lib.create("alice", { profile: "@login" })
  await lib.deleteProfile("login", true)
  const snap = await saved.snapshot("baseline")
  await snap.describe("Before the first login")
  await saved.rename("primary")
  assert.equal((await lib.get("primary")).id, saved.id)
  assert.equal((await lib.snapshot("baseline")).id, snap.id)
  const spare = await saved.clone("spare")
  const restored = await spare.restore(snap.id, true)
  assert.notEqual(restored.backup.id, snap.id)
  await spare.delete(true)
  const trial = await snap.fork({ exportOnly: true })
  try {
    assert.ok((await trial.device.status()).listening)
  } finally {
    await trial.close()
  }
  const other = await snap.create("persistent")
  assert.notEqual(other.id, saved.id)
  await other.delete(true)
  await saved.delete(true)
  assert.equal((await lib.snapshots()).length, 2)
} finally {
  await lib.close()
}
```

Why do two snapshots remain in the Node example? Restoring `spare`
created a backup before replacing its state. Deleting `spare` left
both the backup and `baseline`. The Python example also imported
a third snapshot called `copy`. Inspect `backup` and `cleanup_pending`
in the restore result before removing any files.

Once you create the key, you can delete the imported profile. Deleting
the saved key leaves the named snapshot intact. Neither example
registers a credential. For that, add [one application registration](state.md#include-a-registration)
before taking the snapshot.

### Library calls

Use `lib = Library(home=path)` or `const lib = new Library({home: path})`
to keep the library on disk. A temporary library removes its files
on close. Close each owner first. A live entry can make cleanup fail
with `busy`. A persistent library keeps its files after close.

| Python | Node, with `await` | Result and reason to use it |
| --- | --- | --- |
| `lib.list()` | `lib.list()` | Current records. Recheck `process` before an operation that needs a stopped key |
| `lib.profiles()` / `lib.snapshots()` | `lib.profiles()` / `lib.snapshots()` | Separate lists of templates and frozen state |
| `lib.import_profile(file, "login")` | `lib.importProfile(file, "login")` | Copies the TOML. A duplicate name fails. Keep inline values private |
| `lib.delete_profile("login", confirm=True)` | `lib.deleteProfile("login", true)` | Removes only the named template |
| `lib.create("alice", profile=file)` | `lib.create("alice", {profile: file})` | Writes a new key and returns a `SavedDevice`. A name collision fails |
| `lib.get("alice")` | `lib.get("alice")` | Finds a saved reference by name or ID. A missing key raises an error |
| `lib.snapshot("baseline")` | `lib.snapshot("baseline")` | Opens an existing `Snapshot`. `saved.snapshot(name)` creates one |
| `lib.start(device=saved.id)` | `lib.start({device: saved.id})` | Starts in this library. Equivalent to using `saved.start()` |
| `lib.import_state(file, "copy")` | `lib.importState(file, "copy")` | Imports a private archive. Use the lookup matching the exported kind |
| `lib.close()` | `lib.close()` | Releases temporary storage. Using a closed temporary home can fail with `state` |

`await Emulator.createSaved("alice", {home: path})` returns launcher
data in Node. Use `await lib.get("alice")` to obtain a reference with
methods. `await lib.command("list")` exposes the raw CLI result. Prefer
the typed calls for operations you can express directly.

### References to saved keys and snapshots

A reference has `library`, `id` and `info`. Use `saved.info.name` in Node or `saved.info["name"]` in Python for
display and `saved.id` to find the same key after a rename. Read a
fresh entry if another process changed it. Do not modify `info` to
change the device.

| Call on a reference | Result | Failure or side effect |
| --- | --- | --- |
| `saved.start()` | Owner for this key | Changes persist. A second writer cannot open it |
| `saved.clone("spare")` | New saved key | Copies credentials and USB identity |
| `saved.snapshot("baseline")` | Independent snapshot | Stop the source before capture |
| `saved.restore(snap.id, confirm=True)` or `await saved.restore(snap.id, true)` | Launcher response | Replaces the stopped key's state. Preserve its previous state first |
| `snap.describe("Before login")` | Updates `snap.info` | Changes metadata only |
| `snap.fork()` | Temporary owner | Writes disappear when the owner stops |
| `snap.create("spare")` | New saved key | Persists after the owner stops |
| `snap.rename("ready")` or `saved.rename("primary")` | Updates reference in place | A duplicate name fails. The ID stays fixed |
| `snap.export(file)` or `saved.export(file)` | Launcher response and a private file | Use a new destination. The archive contains usable device state |
| `snap.delete(confirm=True)` or `await saved.delete(true)` | Launcher response | Removes that entry. Both kinds require explicit confirmation |

In Python, `start` and `fork` return contexts. Use `with` or
`async with`. Await other I/O in asyncio, including `await lib.get(...)`.
A Node launch returns a Promise for an owner. Always close it in
`finally`. [Python signatures](python-api.md#library) ·
[TypeScript declarations](typescript-api.md#library)

## Observe the first event without racing it

Reading `status` twice can miss a prompt that appears and disappears
between reads. Subscribe before triggering the application. This
example uses a marker so you can run it without an application.

```python
from queue import Queue
from rs_key import Emulator

with Emulator(export_only=True) as key:
    before = key.status()
    observed = Queue()
    sub = key.on("step", observed.put)
    try:
        with key.expect_event("step", timeout=5) as first:
            marker = key.step()
        assert first.value.step == marker
        assert observed.get(timeout=5).seq == marker
        page = key.events(before.session, after=before.seq)
        assert any(row.seq == marker for row in page)
    finally:
        sub.unsubscribe()
```

```js
import assert from "node:assert/strict"
import { Emulator, deadline } from "@rs-key/sdk"

const owner = await Emulator.start({ exportOnly: true })
try {
  const key = owner.device
  const signal = deadline({ timeout: 5000 })
  const before = await key.status(signal)
  const first = await key.expectEvent("step", s => key.step(s), { signal })
  assert.ok(first.seq > before.seq)
  let found = false
  for await (const event of key.events(before, { signal })) {
    if (event.seq === first.seq) {
      found = true
      break
    }
  }
  assert.ok(found)
} finally {
  await owner.close()
}
```

`key.on("step", callback)` watches until you unsubscribe. In sync
Python, `Subscription(key, "step", callback)` starts the same kind
of watcher. Use `once=True, timeout=5` for a bounded single match.
For prompt events, `kind="selection", purpose="onboarding"` narrows
the match to the initial choice.

Use a queue to receive each match. Calling `sub.wait()` waits for
the watcher to finish. A continuing subscription can time out even
after its callback received the event.
`key.once("step", callback)` watches one match. Keep Python callbacks
short. They run in a watcher thread. With asyncio, await registration
and use `loop.call_soon_threadsafe` to notify the event loop.

`expect_event` returns a scoped `Subscription`. `expect_prompt("pin",
purpose="fido")` matches a prompt by kind and purpose. The `value`
is an event. Read `key.prompt()` for the actionable request. A
subscription can time out, close, or report `gap`. Unsubscribe long-lived
watchers in `finally`. A slow callback can delay cleanup.

In Node the trigger receives an `AbortSignal`. Pass it to cooperative
work. A timeout does not retract input already sent. `deadline({timeout:
5000, signal: parent})` ends on timeout or earlier parent cancellation.
See [timeouts and cancellation](input.md).

### Observe from a second asyncio client

When an application and its monitor share an event loop, the monitor
must finish subscribing before the application acts. Here the owner
emits a step and the borrowed client observes it. The callback runs
on a watcher thread. `call_soon_threadsafe` schedules delivery on
the event loop that owns the queue.

```python
import asyncio
from rs_key.async_api import Emulator

async def main():
    owner = Emulator(export_only=True)
    async with owner as key:
        loop = asyncio.get_running_loop()
        received = asyncio.Queue()
        def deliver(event):
            loop.call_soon_threadsafe(received.put_nowait, event)

        async with Emulator.attach(owner.control) as observer:
            sub = await observer.on("step", deliver)
            try:
                marker = await key.step()
                event = await asyncio.wait_for(received.get(), 5)
                assert event.step == marker
                assert event.session == (await key.status()).session
            finally:
                await sub.unsubscribe()
        assert (await key.status()).listening

asyncio.run(main())
```

`async with key.expect_event(...)` starts observing on entry. With
`on` and `once` the `await` on registration serves that purpose.
Await `unsubscribe()` before closing the event loop. Closing the
borrowed client leaves the owner listening. Cancelling a task while
it waits releases the observer. See [task cancellation](asyncio.md)
for an example that cancels a wait without sending input.

## Give a request one answer

A selector describes the next matching prompt. A token identifies
one request. In a negative test, keep the token you saw before the
disconnect. Answering a new request by mistake can turn a refusal
test into a successful login.

| Intent | Python | Node, with `await` |
| --- | --- | --- |
| Read once, without waiting | `key.prompt()` | `key.prompt()` |
| Wait for a button | `key.wait_for_touch(timeout=15)` returns the token | `key.presence().wait({timeout: 15000})` returns a prompt |
| Wait for a screen choice | `key.wait_for_prompt("selection")` | `key.selection("onboarding").wait()` |
| Require a visible prompt | `expect(key.pin("fido")).to_be_visible()` | `key.pin("fido").wait()` |
| Approve a button request | `key.presence().touch(request=p.request)` | `key.presence().touch()` |
| Decline when available | `key.presence().deny(request=p.request)` | `key.presence().deny()` |
| Submit a test PIN on the display | `key.pin("fido").enter(test_pin)` | `key.pin("fido").enter(testPin)` |
| Skip first-use setup | `key.selection("onboarding").choose("skip")` | `key.selection("onboarding").choose("skip")` |
| Save the credential | `key.confirmation("save").approve()` | `key.confirmation("save").approve()` |
| Complete a hold | `key.confirmation("hold").hold()` | `key.confirmation("hold").hold()` |

A synchronous Python or Node locator keeps its `kind` and `purpose`.
Sync Python also exposes the associated `key`. Construct one through the device so it uses the
active session. `wait` returns a `Prompt` without answering. The
answer methods return no application result. Read the verified result
at the relying party.

Python accepts `timeout` in seconds, a cancellation event and an
optional `request` on locator actions. Node's locator takes `timeout`
in milliseconds and `signal`. It checks the request it finds during
that call. Calling `wait` and later `touch` in Node starts two searches.
If the test must reject any intervening prompt, bind the original
token explicitly through [Control API fields](../reference/actions.md).

| Existing prompt `p` | Direct Python call | Action and extra fields in `key.request` |
| --- | --- | --- |
| Button | `key.touch(p.request)` | `"touch"` |
| Refusal | `key.deny(p.request)` | `"deny"` |
| PIN pad | `key.enter_pin(p.request, test_pin)` | `"enter-pin"` with `pin` |
| Selection | `key.select(p.request, "skip")` | `"select"` with `choice` |
| Confirmation | `key.approve(p.request)` | `"approve"` |

For example, inside a Node test with an active button request, use
`await key.control(k => k.request("touch", {request: p.request}))`.
The scope releases control when the callback completes. In Python
use `with key.control():` around the direct input. Read-only clients
can keep watching during either scope. A competing claim can return
`busy`. A changed target can return `stale`. An `uncertain` result
means the owner may have accepted the input. Check the application
and event history before making another decision.

### Button levels and panel pixels

A hold on the display answers a confirmation. A hold on the button
generates a physical signal. For the latter, start a connected button
board with `free_button=True` or `freeButton: true`. Do not mix a
held button and automatic presence.

| Python | Node, with `await` | Result |
| --- | --- | --- |
| `key.button.click(count=2, interval=200)` | `key.button.click({count: 2, interval: 200})` | Two 120 ms pulses separated by 200 ms. Set `duration` to change pulse width |
| `key.button.hold(1500)` | `key.button.hold(1500)` | Holds for 1.5 seconds and releases |
| `key.button.down()` | `key.button.down()` | Keeps a lease for the held level |
| `key.button.pressed()` | `key.button.pressed()` | Boolean. A missing button state gives `unsupported` |
| `key.button.up()` | `key.button.up()` | Releases a level owned by this client. An unmatched release can give `stale` |
| `key.button.close()` | `key.button.close()` | Relinquishes any held lease during cleanup |

Put `up()` in a `finally` block after a successful `down()`.
For [a sleeping display](../desktop/input.md#distinguish-a-sleeping-panel-from-a-lost-connection)
inspect `panel` before sending `wake`.

For a pixel comparison use a fresh display key and the initial
onboarding prompt. The example creates the baseline inside a temporary
directory so the first run cannot replace an approved reference.

```python
from pathlib import Path
from tempfile import TemporaryDirectory
from rs_key import Emulator, expect

with TemporaryDirectory() as tmp, Emulator(board="display", export_only=True) as key:
    target = key.selection("onboarding")
    expect(target, timeout=30).to_be_visible()
    p = target.wait(timeout=5)
    assert "skip" in p.choices
    assert len(key.frame(safe=True)) == 240 * 320 * 2
    image = Path(tmp) / "onboarding.ppm"
    key.compare_screen(image, update=True)
    key.compare_screen(image, diff=Path(tmp) / "difference.ppm")
    target.choose("skip", request=p.request)
```

`frame(safe=True)` and `await key.frame(true)` return RGB565 bytes
for an allowed frame. Unrestricted frames may contain private content.
The comparison writes PPM in RGB888. In Node use
`await key.compareScreen(file, {update: true})` once and
`await key.compareScreen(file, {diff: freshFile})` in the test.
Apply the same `masks` on both runs. A mask such as `[[0, 0, 20, 8]]`
blanks a rectangle in pixels, ordered x, y, width, height. A mismatch
raises `AssertionError` in Python or `DeviceError` with `mismatch` in
Node. Use a new diff path and inspect the change before approving a
replacement.

## Trace a disconnect

For this example the host must be able to import a USB key.
Use an isolated machine or account with no physical key attached.
The step marker triggers a single disconnect. The application
under test would usually supply the event.

```python
from rs_key import Emulator, after, expect

with Emulator(pcsc=True) as key:
    expect(key).to_be_connected()
    expect(key).to_have_reader()
    before = key.wait("hid")
    with after(key, "step", "disconnect", timeout=15) as watch:
        key.step()
    t = watch.transition
    assert t.action == "disconnect" and t.event == "step"
    assert t.attachment == before.attachment
    print(t.elapsed, t.clock)
    key.connect()
    current = key.wait("hid")
    assert current.session == before.session
    assert current.attachment > before.attachment
```

```js
import assert from "node:assert/strict"
import { Emulator, after } from "@rs-key/sdk"

const owner = await Emulator.start()
try {
  const key = owner.device
  const before = await key.ready({ timeout: 30000 })
  const event = await after(key, "step", "disconnect",
    signal => key.step(signal), { delay: 0, timeout: 15000 })
  assert.equal(event.attachment, before.attachment)
  await key.connect()
  const current = await key.ready({ timeout: 30000 })
  assert.equal(current.session, before.session)
  assert.ok(current.attachment > before.attachment)
} finally {
  await owner.close()
}
```

Python's `transition.elapsed` measures the host interval from observing
the trigger through the action. It includes the requested delay.
The clock is `host-monotonic`. Node resolves with the triggering
`Event`. For Node's lower-level `expectEvent`, pass a schedule such
as `{action: "disconnect", delay: 0}` as its fourth argument. Filter
events with `kind` and `purpose` in the third argument.

| Operation | Python | Node | What to check afterwards |
| --- | --- | --- | --- |
| Remove and reattach | `key.disconnect()` then `key.connect()` | `await key.disconnect()` then `await key.connect()` | Reopen handles. Python returns no value, Node returns status |
| Reboot | `key.power_cycle()` | `await key.powerCycle()` | Wait for any first-use or unlock prompt again |
| Repeat twice | `key.cycle(2, interval_ms=500, timeout=60)` | `await key.cycle(2, undefined, 500, 60)` | Status on completion. Interval is in ms, total budget in seconds |
| Cancel an active series | `key.cancel_cycle()` | `await key.cancelCycle()` | Use a second client. Keep the partial count shown by the first |
| Revert the running trial | `key.restore()` | `await key.restore()` | Returns status after reloading initial state. Persistent keys reject this |
| Pause for a person | `key.pause(timeout=60)` | `await key.pause({timeout: 60000})` | Waits for resume. Firmware deadlines continue |
| Take input | `key.take_control()` | `await key.takeControl()` | Revokes competing control. Check the current epoch before answering |
| Resume | `key.resume()` | `await key.resume()` | Read the prompt again. The old request can have expired |

A scheduled action must be advertised by this owner. Check
`key.capabilities().actions` or `(await key.status()).actions`. The
Python spellings `key.reset()` and `key.host_reset()` send `reset`
and `host-reset`. An unsupported controller cannot perform either
operation.

## Save a report without stopping the owner

```python
from pathlib import Path
from tempfile import TemporaryDirectory
from rs_key import Emulator

with TemporaryDirectory() as tmp, Emulator(export_only=True) as key:
    directory = key.start_recording(Path(tmp))
    try:
        key.step()
    finally:
        finished = key.stop_recording()
    assert directory == finished
    assert (directory / "trace.zip").is_file()
    assert key.status().listening
```

In Node use `const path = await key.startRecording(root)` followed by
`await key.stopRecording()` in `finally`. Both return the session
directory. Opening another recording while one is active fails.
Only the client that started a recording knows which recording it
can safely stop. A borrowed client can observe the existing path
through `status.record`.

If you need the first connection in the report, pass `record` at
launch. Inspect `owner.recording` after startup. [Report contents](../recordings.md)
explain why you need a separate baseline to reproduce device state.
