<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Choose the right SDK call

Which value should a test remember between calls? A USB path can
stay the same after a disconnect. A saved key can change its name.
Use the identifier that belongs to the operation.

| What the test needs | Keep | Invalidate it when |
| --- | --- | --- |
| The same saved key tomorrow | Library home and saved ID | The entry is deleted or replaced |
| An untouched starting point | Snapshot ID and the matching application data | A test resets the server or removes the snapshot |
| The same running key | `session` | The owner exits |
| An open HID handle | `session` and `attachment` | USB disconnects or the attachment changes |
| Permission to answer once | The actual `request` token | The prompt ends or control changes |
| The events after a marker | `session` and `seq` | The session changes or a gap loses history |

## Run the examples

| Goal | Needs local USB? | Check |
| --- | --- | --- |
| [Keep a baseline](#create-a-baseline-you-can-use-twice) | No | The snapshot survives deleting its source |
| [Observe a marker](#observe-the-first-event-without-racing-it) | No | The subscriber and the journal agree |
| [Hold and release a button](#button-levels-and-panel-pixels) | Yes | Check the level before and after release |
| [Compare display pixels](#compare-two-starts-of-the-display) | No | A fresh key matches a reviewed PPM |
| [Match real USB replies](#match-real-usb-replies) | Yes | The client verifies a signature and the journal accounts for each command |
| [Disconnect at a marker](#trace-a-disconnect) | Yes | The session survives and the attachment changes |
| [Record one interval](#save-a-report-without-stopping-the-owner) | No | A second client can still reach the owner after the report closes |

Install the [Python wheel](python.md#install-in-your-project) or set up
a [TypeScript project](node.md#install-in-another-project). Put `cfbk-emu`
on PATH. Each complete block is a separate program. For instance, save
a pair as `example.py` and `example.ts` and run the one you need.

```sh
python example.py
```

```sh
npx tsc --strict --target ES2022 --module NodeNext --types node example.ts
node example.js
```

Keep Python assertions enabled. Use a private working directory and
leave export-only keys unattached. These examples close their owners
and delete temporary libraries when they finish.

## Create a baseline you can use twice

A profile describes the initial configuration. A snapshot can include
a credential created later. Run this in a fresh directory with
[pin.toml](../profiles.md#give-alice-a-test-pin). It exercises the library without a USB driver.

```python
from pathlib import Path
from tempfile import TemporaryDirectory
from cfb_key import Library

with TemporaryDirectory() as tmp, Library.temporary() as lib:
    lib.import_profile("pin.toml", "login")
    assert [row["name"] for row in lib.profiles()] == ["login"]
    saved = lib.create("alice", profile="@login")
    lib.delete_profile("login", confirm=True)
    snap = saved.snapshot("baseline")
    snap.describe("Before the first login")
    saved.rename("primary")
    assert lib.get("primary").id == saved.id
    assert lib.snapshot("baseline").id == snap.id

    spare = saved.clone("spare")
    restored = spare.restore(snap.id, confirm=True)
    assert not restored["cleanup_pending"]
    assert restored["device"]["id"] == spare.id
    assert restored["backup"]["id"] != snap.id
    spare.delete(confirm=True)
    checkpoint = Path(tmp) / "copy.cfbk"
    snap.export(checkpoint)
    lib.import_state(checkpoint, "copy")
    assert {row["id"] for row in lib.snapshots()} == {
        snap.id, restored["backup"]["id"], lib.snapshot("copy").id
    }

    assert lib.snapshot("copy").id != snap.id
    with lib.snapshot("copy").fork(export_only=True) as key:
        assert key.status().listening
    other = snap.create("persistent")
    assert other.id != saved.id
    other.delete(confirm=True)
    saved.delete(confirm=True)
    assert lib.snapshot(snap.id).id == snap.id
```

```ts
import assert from "node:assert/strict"
import { mkdtemp, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Library } from "@cfb-key/sdk"

const lib = await Library.temporary()
try {
  await lib.importProfile("pin.toml", "login")
  assert.deepEqual((await lib.profiles()).map(row => row.name), ["login"])
  const saved = await lib.create("alice", { profile: "@login" })
  await lib.deleteProfile("login", true)
  const snap = await saved.snapshot("baseline")
  await snap.describe("Before the first login")
  await saved.rename("primary")
  assert.equal((await lib.get("primary")).id, saved.id)
  assert.equal((await lib.snapshot("baseline")).id, snap.id)
  const spare = await saved.clone("spare")
  const restored = await spare.restore(snap.id, true)
  assert.equal(restored.cleanup_pending, false)
  assert.equal(restored.device.id, spare.id)
  assert.notEqual(restored.backup.id, snap.id)
  await spare.delete(true)
  const tmp = await mkdtemp(join(tmpdir(), "archive-"))
  try {
    const file = join(tmp, "copy.cfbk")
    await snap.export(file)
    await lib.importState(file, "copy")
  } finally {
    await rm(tmp, { recursive: true, force: true })
  }
  const copy = await lib.snapshot("copy")
  assert.notEqual(copy.id, snap.id)
  const trial = await copy.fork({ exportOnly: true })
  try {
    assert.ok((await trial.device.status()).listening)
  } finally {
    await trial.close()
  }
  const other = await snap.create("persistent")
  assert.notEqual(other.id, saved.id)
  await other.delete(true)
  await saved.delete(true)
  assert.equal((await lib.snapshot(snap.id)).id, snap.id)
  assert.deepEqual(new Set((await lib.snapshots()).map(row => row.id)),
    new Set([snap.id, restored.backup.id, copy.id]))
} finally {
  await lib.close()
}
```

Both libraries finish with three snapshots. Restoring `spare` created
an automatic backup. Deleting the two saved keys left that backup,
`baseline` and the imported `copy`. Inspect `cleanup_pending` before
continuing and retain the backup ID for [undo](state.md#restore-and-undo-without-usb).
The launcher copies the profile when creating the key. Deleting the
template leaves the key usable.

The export contains private key state. Keep it out of CI artifacts.
For a baseline that includes a credential, [register once](state.md#include-a-registration)
before taking the snapshot.

### Library calls

Use `lib = Library(home=path)` or `const lib = new Library({home: path})`
to keep the library on disk. A temporary library removes its files
on close. Close each owner first. A live entry can make cleanup fail
with `busy`. A persistent library keeps its files after close.

| Python | TypeScript, with `await` | Result and reason to use it |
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

A reference has `library`, `id` and `info`. Use `saved.info.name` in
Node or `saved.info["name"]` in Python for display and `saved.id` to find the same key after a rename. Read a
fresh entry if another process changed it. Do not modify `info` to
change the device.

| Call on a reference | Result | Failure or side effect |
| --- | --- | --- |
| `saved.start()` | Owner for this key | Changes persist. A second writer cannot open it |
| `saved.clone("spare")` | New saved key | Copies credentials and USB identity |
| `saved.snapshot("baseline")` | Independent snapshot | Stop the source before capture |
| `saved.restore(snap.id, confirm=True)` or `await saved.restore(snap.id, true)` | Launcher response | Replaces stopped state. Keep the automatic backup ID |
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
from cfb_key import Emulator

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

```ts
import assert from "node:assert/strict"
import { Emulator, deadline } from "@cfb-key/sdk"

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
Python, `Subscription(key, "step", callback)` from `cfb_key` starts
the same kind of watcher. Use `once=True, timeout=5` for a bounded single match.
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
from cfb_key.async_api import Emulator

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

| Intent | Python | TypeScript, with `await` |
| --- | --- | --- |
| Read once, without waiting | `key.prompt()` | `key.prompt()` |
| Wait for a button | `key.wait_for_prompt("presence", timeout=15)` checks the kind | `key.presence().wait({timeout: 15000})` returns a prompt |
| Wait for a screen choice | `key.wait_for_prompt("selection")` | `key.selection("onboarding").wait()` |
| Require a visible prompt | `expect(key.pin("fido")).to_be_visible()` | `key.pin("fido").wait()` |
| Approve a button request | `key.presence().touch(request=p.request)` | `key.presence().touch()` |
| Decline when available | `key.presence().deny(request=p.request)` | `key.presence().deny()` |
| Submit a test PIN on the display | `key.pin("fido").enter(test_pin)` | `key.pin("fido").enter(testPin)` |
| Skip first-use setup | `key.selection("onboarding").choose("skip")` | `key.selection("onboarding").choose("skip")` |
| Save the credential | `key.confirmation("save").approve()` | `key.confirmation("save").approve()` |
| Complete a hold | `key.confirmation("hold").hold()` | `key.confirmation("hold").hold()` |

`key.wait_for_touch()` returns the first nonempty `status.request`.
Use `wait_for_prompt("presence")` if a different prompt would be a
test failure. To check a specific purpose too, use a locator.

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

| Python | TypeScript, with `await` | Result |
| --- | --- | --- |
| `key.button.click(count=2, interval=200)` | `key.button.click({count: 2, interval: 200})` | Two 120 ms pulses separated by 200 ms. Set `duration` to change pulse width |
| `key.button.hold(1500)` | `key.button.hold(1500)` | Holds for 1.5 seconds and releases |
| `key.button.down()` | `key.button.down()` | Keeps a lease for the held level |
| `key.button.pressed()` | `key.button.pressed()` | Boolean. A missing button state gives `unsupported` |
| `key.button.up()` | `key.button.up()` | Releases a level owned by this client. An unmatched release can give `stale` |
| `key.button.close()` | `key.button.close()` | Relinquishes any held lease during cleanup |

These two tests check a held level on a fresh key with local USB
import. Use a disposable key with no keyboard slots configured.
Pressing an idle key with a configured slot can type into the active
window. Put `up()` in `finally` so a failed assertion still releases
the button. Expect `Released` after both checks.

```python
from cfb_key import Emulator

with Emulator(free_button=True) as key:
    key.wait("hid", timeout=30)
    key.button.down()
    try:
        assert key.button.pressed()
    finally:
        key.button.up()
    assert not key.button.pressed()
    print("Released")
```

```ts
import assert from "node:assert/strict"
import { Emulator } from "@cfb-key/sdk"

const owner = await Emulator.start({ freeButton: true })
try {
  const key = owner.device
  await key.ready({ timeout: 30_000 })
  await key.button.down()
  try {
    assert.equal(await key.button.pressed(), true)
  } finally {
    await key.button.up()
  }
  assert.equal(await key.button.pressed(), false)
  console.log("Released")
} finally {
  await owner.close()
}
```

If `Emulator.start` fails with `MacUSBIP stopped`, the script has
not reached `button.down()`. Check the [macOS import](../install/macos.md#trace-a-missing-key)
and look for the key in the USB tree before debugging input. Run one
local attachment at a time when keys share the same USB identity.

### Compare two starts of the display

Save the program for your language below. The first run captures
a safe onboarding screen. Open the PPM in an image viewer and check
the setup choices before accepting the baseline. The next run starts
a fresh key and checks every color channel before skipping setup.

<details id="check-panel-py">
<summary><code>check_panel.py</code> — capture and compare a display in Python</summary>

```python
"""Capture or check the first-use screen on a disposable display key."""

import argparse
from pathlib import Path

from cfb_key import Emulator, expect

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("backend", choices=["native", "picoem"])
parser.add_argument("baseline", type=Path)
parser.add_argument("--capture", action="store_true")
args = parser.parse_args()
if args.capture and args.baseline.exists():
    parser.error("Choose a new baseline file")

with Emulator(args.backend, board="display", export_only=True) as key:
    target = key.selection("onboarding")
    expect(target, timeout=30).to_be_visible()
    prompt = target.wait(timeout=5)
    if "skip" not in prompt.choices or "select" not in prompt.actions:
        raise RuntimeError("Missing setup choice")
    if len(key.frame(safe=True)) != 240 * 320 * 2:
        raise RuntimeError("Incomplete RGB565 frame")
    key.compare_screen(args.baseline, update=args.capture,
                       diff=Path(f"{args.baseline}.diff.ppm"))
    with key.expect_event("prompt-closed", timeout=15):
        target.choose("skip", request=prompt.request, timeout=10)
    print("Captured" if args.capture else "Matched", args.baseline)
```

</details>

```sh
python check_panel.py native first.ppm --capture
python check_panel.py native first.ppm
```

<details id="check-panel-ts">
<summary><code>check-panel.ts</code> — capture and compare a display in TypeScript</summary>

```ts
import assert from "node:assert/strict"
import { existsSync } from "node:fs"
import { Emulator } from "@cfb-key/sdk"

const [backend, path, mode] = process.argv.slice(2)
if (backend !== "native" && backend !== "picoem") throw new Error("Choose native or picoem")
if (!path || (mode !== undefined && mode !== "--capture")) {
  throw new Error("Expected baseline.ppm [--capture]")
}
const update = mode === "--capture"
if (update && existsSync(path)) throw new Error("Choose a new baseline file")

const owner = await Emulator.start({ backend, board: "display", exportOnly: true })
try {
  const key = owner.device
  const target = key.selection("onboarding")
  const prompt = await target.wait({ timeout: 30_000 })
  assert.ok(prompt.choices?.includes("skip") && prompt.actions.includes("select"))
  assert.equal((await key.frame(true)).length, 240 * 320 * 2)
  await key.compareScreen(path, { update, diff: path + ".diff.ppm" })
  await key.expectEvent("prompt-closed",
    signal => target.choose("skip", { signal }), { timeout: 15_000 })
  console.log(update ? "Captured" : "Matched", path)
} finally {
  await owner.close()
}
```

</details>

```sh
npx tsc --strict --target ES2022 --module NodeNext --types node check-panel.ts
node check-panel.js picoem second.ppm --capture
node check-panel.js picoem second.ppm
```

To compare the SDKs, run `node check-panel.js native first.ppm` against
the Python capture or `python check_panel.py picoem second.ppm` against
the Node capture. Both should print `Matched` and the filename.
The programs refuse to replace an existing capture.

`frame(safe=True)` and `await key.frame(true)` return RGB565 bytes
for an allowed frame. Unrestricted frames may contain private content.
The comparison writes PPM in RGB888. In Node use
`await key.compareScreen(file, {update: true})` once and
`await key.compareScreen(file, {diff: freshFile})` in the test.
For a [sleeping panel](../desktop/input.md#distinguish-a-sleeping-panel-from-a-lost-connection)
inspect `panel` before sending `wake`. Apply the same `masks` on both runs. A mask such as `[[0, 0, 20, 8]]`
blanks a rectangle in pixels, ordered x, y, width, height. A mismatch
raises `AssertionError` in Python or `DeviceError` with `mismatch` in
Node. Use a new diff path and inspect the change before approving a
replacement.

## Match real USB replies

On a Mac running Picoem, request 20 was `GetInfo` and its reply was
event 27. Other USB traffic arrived in between. Matching the next row
would have attributed a different response to the FIDO client.

1. Enable [local USB import](../overview.md#start-here) and
   [direct FIDO access](../integrations.md#how-the-client-chooses-the-fido-device).
   Disconnect physical keys and close other clients. These tests use
   automatic presence on a new disposable key.
2. Save [check_key.py](../existing-tests.md#check-key-py) in the working directory.
   Run `python -m pip install "fido2>=2,<3"` in the active environment.
   Both drivers call this same client on the exact HID path reported
   by the emulator. It verifies the RP ID, presence and signature.
3. Save one of the two drivers below beside the client. Node runs
   `python` from PATH or the interpreter named by `PYTHON`. The Node
   version only needs Python for the FIDO client.

<details id="trace-login-py">
<summary><code>trace_login.py</code> — match the client's requests and replies in Python</summary>

```python
"""Match the FIDO client's requests and replies between two test markers."""

import argparse
from pathlib import Path
import subprocess
import sys

from cfb_key import Emulator


def exchanges(key, start, cursor, end):
    pending = {}
    seen = []
    while cursor < end:
        page = key.request("events", session=start.session, after=cursor)
        if not page:
            raise RuntimeError("Missing end marker")
        for row in page:
            cursor += 1
            if (row["session"], row["attachment"], row["seq"]) != (
                start.session, start.attachment, cursor
            ):
                raise RuntimeError("Connection changed or events missing")
            if cursor == end:
                if row["event"] != "step" or pending:
                    raise RuntimeError("Incomplete exchange at end marker")
                return seen

            op = row.get("operation")
            if row["event"] == "usb-request" and op in (
                "GetInfo", "MakeCredential", "GetAssertion"
            ):
                pending[cursor] = op
            if row["event"] == "usb-response" and row.get("request_seq") in pending:
                request = row["request_seq"]
                if pending.pop(request) != op or row.get("status_code") != "00":
                    raise RuntimeError(f"Unexpected reply to request {request}")
                print(f"{op} {request} -> {cursor} OK")
                seen.append(op)


def trace(backend):
    client = Path(__file__).with_name("check_key.py")
    with Emulator(backend, auto=True) as key:
        start = key.wait("hid", timeout=30)
        begin = key.step()
        subprocess.run([sys.executable, client, start.hid], check=True, timeout=90)
        seen = exchanges(key, start, begin, key.step())
        if seen != ["GetInfo", "MakeCredential", "GetAssertion"]:
            raise RuntimeError(f"Unexpected FIDO sequence: {seen}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", choices=["native", "picoem"])
    trace(parser.parse_args().backend)
```

</details>

```sh
python trace_login.py picoem
```

<details id="trace-login-ts">
<summary><code>trace-login.ts</code> — match the client's requests and replies in TypeScript</summary>

```ts
import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { fileURLToPath } from "node:url"
import { promisify } from "node:util"
import { Emulator, deadline, type Device, type Status } from "@cfb-key/sdk"

const expected = ["GetInfo", "MakeCredential", "GetAssertion"]

async function exchanges(key: Device, start: Status, cursor: number, end: number) {
  const pending = new Map<number, string>()
  const seen: string[] = []
  const signal = deadline({ timeout: 5_000 })
  while (cursor < end) {
    const page = await key.request<unknown>("events",
      { session: start.session, after: cursor }, signal)
    assert.ok(Array.isArray(page) && page.length, "Missing end marker")
    for (const row of page) {
      assert.equal(row.session, start.session)
      assert.equal(row.attachment, start.attachment)
      assert.equal(row.seq, ++cursor, "Missing event")
      if (cursor === end) {
        assert.equal(row.event, "step")
        assert.equal(pending.size, 0, "Incomplete exchange")
        return seen
      }

      if (row.event === "usb-request" && expected.includes(row.operation)) {
        pending.set(cursor, row.operation)
      }
      if (row.event === "usb-response" && pending.has(row.request_seq)) {
        assert.equal(row.operation, pending.get(row.request_seq))
        assert.equal(row.status_code, "00")
        pending.delete(row.request_seq)
        console.log(row.operation, row.request_seq, "->", cursor, "OK")
        seen.push(row.operation)
      }
    }
  }
  throw new Error("Expected two distinct markers")
}

const backend = process.argv[2]
if (backend !== "native" && backend !== "picoem") throw new Error("Choose native or picoem")
const client = fileURLToPath(new URL("./check_key.py", import.meta.url))
const owner = await Emulator.start({ backend, auto: true })
try {
  const key = owner.device
  const start = await key.ready({ timeout: 30_000 })
  assert.ok(start.hid, "Missing FIDO path")
  const begin = await key.step()
  const { stdout } = await promisify(execFile)(process.env.PYTHON ?? "python",
    [client, start.hid], { timeout: 90_000 })
  process.stdout.write(stdout)
  assert.deepEqual(await exchanges(key, start, begin, await key.step()), expected)
} finally {
  await owner.close()
}
```

</details>

```sh
npx tsc --strict --target ES2022 --module NodeNext --types node trace-login.ts
node trace-login.js picoem
```

Replace `picoem` with `native` for the host applets. This is the end
of one Python run. The numbers vary with host traffic.

```text
Signature verified
GetInfo 20 -> 27 OK
MakeCredential 30 -> 40 OK
GetAssertion 41 -> 46 OK
```

### Read the full journal row

The Python `Event` record drops protocol-specific fields. The TypeScript
`Event` declaration omits them too. Use `key.request("events", ...)`
when you need `operation`, `request_seq` or `status_code`. This reads the
ordinary journal without enabling private payload capture.

The drivers bracket the application with two `step()` calls. They
[read every page](../reference/events.md#advance-a-cursor-without-skipping-rows)
between those markers and require a continuous sequence on the same
attachment. Match `request_seq` on a response to `seq` on the request.
The response's own `seq` identifies its place in the journal.

The drivers expect exactly the three successful FIDO operations above
from this client. They ignore unrelated smart-card commands. An extra
`GetInfo`, a missing reply, a nonzero CTAP status or a failed client
makes the test fail. If another application also uses FIDO, isolate it
before interpreting the count. The journal identifies exchanges on a
key and carries no caller PID. For a test with more than 128 events,
[start a recording](../recordings.md) before the operation.

## Trace a disconnect

For this example the host must be able to import a USB key.
Use an isolated machine or account with no physical key attached.
The step marker triggers a single disconnect. The application
under test would usually supply the event.

```python
from cfb_key import Emulator, after, expect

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

```ts
import assert from "node:assert/strict"
import { Emulator, after } from "@cfb-key/sdk"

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
| Cancel an active series | `key.cancel_cycle()` | `await key.cancelCycle()` | Use a second client. Read `series.completed` while the series is active |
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
from cfb_key import Emulator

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

The TypeScript version lets an observer verify the interval while it
is open. The observer remains connected after the writer finalizes
`trace.zip`. The example deletes the private report after checking it.

```ts
import assert from "node:assert/strict"
import { mkdtemp, rm, stat } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Emulator } from "@cfb-key/sdk"

const root = await mkdtemp(join(tmpdir(), "trace-"))
try {
  const owner = await Emulator.start({ exportOnly: true })
  try {
    const key = owner.device
    const observer = await Emulator.attach(key.socket)
    try {
      const dir = await key.startRecording(root)
      try {
        assert.equal((await observer.device.status()).record, dir)
        await key.step()
      } finally {
        assert.equal(await key.stopRecording(), dir)
      }
      assert.ok((await stat(join(dir, "trace.zip"))).size > 0)
      assert.ok((await observer.device.status()).listening)
    } finally {
      await observer.close()
    }
  } finally {
    await owner.close()
  }
} finally {
  await rm(root, { recursive: true, force: true })
}
```

Both start and stop return the unique recording directory. Opening
another recording while one is active fails.
Only the client that started a recording knows which recording it
can safely stop. A borrowed client can observe the existing path
through `status.record`.

If you need the first connection in the report, pass `record` at
launch. Inspect `owner.recording` after startup. [Report contents](../recordings.md)
explain why you need a separate baseline to reproduce device state.
