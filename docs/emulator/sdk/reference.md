<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# SDK reference

Use the table below to port a test or look up a method on a running
key. For a first installation, start with the [SDK examples](../sdk.md).
These pages cover `cfb-key-sdk` `3.0.0rc2` and `@cfb-key/sdk` `3.0.0-rc.2`.
The launcher has its own version. Check the actions on the running
key before sending a [Control API v1](../api.md) request.

| I need… | Where to look |
| --- | --- |
| Exact parameters, defaults and return types | [Python signatures](python-api.md) and [TypeScript declarations](typescript-api.md) |
| The order of calls in a test | [Call examples](operations.md), [input and waits](input.md), [saved state](state.md) |
| A field from a response | [Status](fields.md#read-a-status-record), [events and prompts](fields.md#pair-an-event-with-a-prompt), [owner errors](../reference/events.md#error-codes) |
| A failing example I can reproduce | [Unsupported interface](#results-and-errors), [busy controller and stale request](input.md#two-clients-one-screen), [wrong counter](state.md#check-the-outcome) |

## Match the same operation across clients

Import from `cfb_key`, `cfb_key.async_api` or `@cfb-key/sdk`.
In the tables, `key` is a live `Device`. A Python context gives you
the device directly. In TypeScript keep the owner and pass
`owner.device` to your client helper.

### Session and saved state

| Task | Python | asyncio | TypeScript |
| --- | --- | --- | --- |
| [Start](python.md#start-a-key-without-a-driver) | `with Emulator() as key:` | `async with Emulator() as key:` | `const owner = await Emulator.start()` |
| [Attach](node.md#join-a-desktop-session) | `with Emulator.attach(name="alice") as key:` | `async with Emulator.attach(name="alice") as key:` | `const client = await Emulator.attach({name: "alice"})` |
| [Create a temporary library](state.md) | `with Library.temporary() as lib:` | `async with Library.temporary() as lib:` | `const lib = await Library.temporary()` |
| Find a saved key | `saved = lib.get("alice")` | `saved = await lib.get("alice")` | `const saved = await lib.get("alice")` |
| [Take a snapshot](state.md#include-a-registration) | `snap = saved.snapshot("enrolled")` | `snap = await saved.snapshot("enrolled")` | `const snap = await saved.snapshot("enrolled")` |
| Start a disposable copy | `with snap.fork() as key:` | `async with snap.fork() as key:` | `const fork = await snap.fork()` |
| [Restore a stopped key](state.md#restore-and-undo-without-usb) | `saved.restore(snap.id, confirm=True)` | `await saved.restore(snap.id, confirm=True)` | `await saved.restore(snap.id, true)` |
| Release resources | Leave each `with` | Leave each `async with` | `await fork.close()` in `finally`, then `await lib.close()` |

`saved.snapshot(name)` creates a snapshot. `lib.snapshot(name)` looks up
an existing one. `snap.create(name)` creates a persistent copy.
Use the [library examples](operations.md#library-calls) to rename,
export or import a saved object.

### Ready, observe and answer

| Task | Python | asyncio | TypeScript |
| --- | --- | --- | --- |
| Read once | `key.status()` | `await key.status()` | `await key.status()` |
| Read advertised actions | `key.capabilities().actions` | `(await key.capabilities()).actions` | `(await key.status()).actions` |
| [Wait for local readiness](state.md#reopen-after-a-disconnect) | `key.wait("ready", timeout=5)` | `await key.wait("ready", timeout=5)` | `await key.ready({timeout: 5000})` |
| Assert readiness | `expect(key).to_be_ready()` | `await expect(key).to_be_ready()` | Assert the fields returned by `ready()` in your test runner |
| Inspect the current prompt | `key.prompt()` | `await key.prompt()` | `await key.prompt()` |
| [Observe a future event](input.md#observe-and-cancel) | `with key.expect_event("step") as seen:` | `async with key.expect_event("step") as seen:` | `await key.expectEvent("step", s => key.step(s))` |
| Watch a stream | `key.on("step", callback)` | `await key.on("step", callback)` | `for await (const event of key.events(before))` |
| [Touch the next matching button](input.md#answer-exactly-once) | `key.presence().touch()` | `await key.presence().touch()` | `await key.presence().touch()` |
| [Hold input](input.md#two-clients-one-screen) | `with key.control():` | `async with key.control():` | `await key.control(fn)` |
| [Inspect manually](../desktop/handoff.md) | `pause`, `take_control`, `resume` | Await each operation | `pause`, `takeControl`, `resume` |
| [Click twice](operations.md#button-levels-and-panel-pixels) | `key.button.click(count=2)` | `await key.button.click(count=2)` | `await key.button.click({count: 2})` |

A locator answers a matching prompt. A physical click exercises the
button level. When a test depends on a specific request, [bind the
token](input.md#answer-exactly-once). Check the client result after
the input returns.

### Transport, builds and evidence

| Task | Python | asyncio | TypeScript |
| --- | --- | --- | --- |
| [Reconnect](../connections.md) | `disconnect` then `connect` | Await each operation | `disconnect` then `connect` |
| Restart the worker | `key.power_cycle()` | `await key.power_cycle()` | `await key.powerCycle()` |
| [Act on a marker](operations.md#trace-a-disconnect) | `with after(key, "step", "disconnect"):` | `async with after(key, "step", "disconnect"):` | `await after(key, "step", "disconnect", trigger)` |
| [Measure reconnects](../recordings.md) | `cycle`, `cancel_cycle` | Await each operation | `cycle`, `cancelCycle` |
| [Read a safe screen](operations.md#button-levels-and-panel-pixels) | `frame(safe=True)`, `compare_screen` | Await both | `frame(true)`, `compareScreen` |
| [Record](operations.md#save-a-report-without-stopping-the-owner) | `start_recording`, `stop_recording` | Await both | `startRecording`, `stopRecording` |
| [Prepare a build](fields.md#build-before-starting-a-key) | `Emulator().doctor(build=True)`, `build`, `prepare` | Await each operation | Static `Emulator.doctor`, `build`, `prepare` |

A method or accepted argument can exist even when the owner lacks the
action. For example, a USB bus reset belongs to the USB controller.
Check [connection behavior](../connections.md) before using `reset`,
`host_reset` or a scheduled action.

## Launch options

Pass these options to the constructor in Python or to `Emulator.start`
in TypeScript. [Options and records](fields.md#choose-a-launch-option)
lists example values. The [CLI constraints](../reference/cli.md)
also apply to the SDK.

| Python | TypeScript | What it selects |
| --- | --- | --- |
| `launcher`, `home` | Same | Executable and private library. Use the same library to find a key by name |
| `device`, `snapshot` | Same | A saved key or a disposable fork. The stored configuration follows the key |
| `backend`, `board` | Same | Native or Picoem, button or display. Set the board inside the profile when using one |
| `profile`, `secrets` | Same | Initial configuration and an optional file for private values |
| `store`, `restore` | Same | Persistent directory or starting copy for the [directory workflow](fields.md#work-with-a-stopped-directory) |
| `revision`, `features`, `cache`, `offline`, `image` | Same | Source or firmware selection. Node takes an array of feature names |
| `build_id` | `buildId` | A specific cached build |
| `auto`, `auto_touch_ms`, `free_button` | `auto`, `autoTouchMs`, `freeButton` | Automatic presence, delay in milliseconds and idle button gestures |
| `pcsc`, `sudo_usbip` | `pcsc`, `sudoUsbip` | Wait for a reader, use the configured Linux import helper |
| `export_only`, `usbredir` | `exportOnly`, `usbredir` | An external USB/IP importer or a VM socket |
| `timeout` | `timeoutSeconds` | Integer startup budget in seconds. [Observation units differ](input.md#set-the-right-deadline) |
| `record` | Same | Root for a new private report |

Python also accepts a private `control` path. To share a running
session, use `Emulator.attach`. Starting another owner on that path
can conflict with the first.

## Results and errors

A quick way to check error handling is to ask an export-only owner
for a local interface. Save one of these programs and run it without
an importer. Both require `unsupported` and then read the live owner.
A timeout or an unexpected success fails the program.

**Python.** Run `python probe_error.py`.

```python
from cfb_key import DeviceError, Emulator

with Emulator(export_only=True) as key:
    try:
        key.wait("hid", timeout=2)
    except DeviceError as error:
        if error.code != "unsupported":
            raise
        print(error.code, "listening:", key.status().listening)
    else:
        raise RuntimeError("Unexpected local HID")
```

**TypeScript.** Save as `probe-error.ts` in the [ES module project](node.md#install-in-another-project).

```ts
import { DeviceError, Emulator } from "@cfb-key/sdk"

const owner = await Emulator.start({ exportOnly: true })
try {
  const key = owner.device
  try {
    await key.ready({ timeout: 2_000 })
    throw new Error("Unexpected local readiness")
  } catch (error) {
    if (!(error instanceof DeviceError && error.code === "unsupported")) throw error
    console.log(error.code, "listening:", (await key.status()).listening)
  }
} finally {
  await owner.close()
}
```

```sh
npx tsc --strict --target ES2022 --module NodeNext --types node probe-error.ts
node probe-error.js
```

The result is `unsupported listening: True` in Python and
`unsupported listening: true` in Node. Waiting longer cannot give this
owner a local HID path. Open the key on the importing host or start
another session with local USB enabled.

| Observed outcome | What to do next |
| --- | --- |
| `unsupported` | Check `actions`, `interfaces` and the current prompt's own `actions`. Each describes a different limit |
| `busy` | Check `controller`. Let the other client leave its control scope before claiming input |
| `stale` | Drop the old decision. Check session, attachment and request again |
| `gap` | Record that the history is incomplete. Read a fresh cursor for future events |
| `uncertain` | Inspect the application and the key. An input may have reached the device before the reply was lost |
| `lost`, a refused connection or a missing control socket | Check [recovery state](../recovery.md) before opening a fresh handle |
| Timeout or cancellation | Identify which wait expired and whether it could already have sent input. [Cancel outstanding work](asyncio.md#cancel-a-wait-and-keep-the-key) |

Branch on `DeviceError.code` for device errors. Python exposes
`StaleRequest` and `ProtocolError` as specializations. A failed
`expect(key).to_be_ready()` can raise `AssertionError`, while a timed
`key.wait` can raise `TimeoutError`. Node can reject with an abort
reason. Missing executables and failed child processes can surface
as OS or process errors. Preserve unexpected exceptions and the
client's exit status.

## What survives a call

| Value | When to refresh or discard it |
| --- | --- |
| `Status` | Read again after an operation. Paths and reader names describe one attachment |
| `Event` and `seq` | Keep the cursor with its session. A sequence number has no meaning in a new session |
| `Prompt.request` | Discard it when the request ends. A new claim cannot revive an earlier request |
| Subscription | Unsubscribe in `finally`. Leave the async iterator or abort the observation in Node |
| `Device` | Keep it inside the session. Closing a borrowed client leaves the original owner running |
| `SavedDevice` | Use its stable ID across renames. Refresh metadata with `lib.get` after another client changes the key |
| `Snapshot` | Independent of the source after creation. Stopping a fork discards that fork's changes |
| Restore result | Keep `backup.id` to undo a replacement. Check `cleanup_pending` before another operation |
| Exported file or recording | Stored outside the session. Keep exports and private frames out of public test artifacts |

Close each owner before closing a temporary library. A persistent
library keeps its saved objects after the SDK client exits. Use a
separate home per test worker when tests mutate saved state.
