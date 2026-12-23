<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# SDK reference

Use the [Python signatures](python-api.md) for positional arguments,
keyword defaults and record fields. The [TypeScript declarations](typescript-api.md)
give the ESM types and Promise results. These pages follow Python
`3.0.0rc2` and npm `3.0.0-rc.2`. The executable has its own version and
speaks Control API v1. Check advertised actions on the running device.

To adapt a working test, start with [call examples](operations.md).
For a missing interface or a launch setting, see
[options and records](fields.md).

## Match the same operation across clients

| Task | Python | asyncio | TypeScript |
| --- | --- | --- | --- |
| [Own a key](python.md) | `with Emulator() as key` | `async with Emulator() as key` | `await Emulator.start()` then `owner.device` |
| [Borrow a key](node.md) | `Emulator.attach(name="alice")` | Same factory with `async with` | `await Emulator.attach({name:"alice"})` |
| [Library](state.md) | `Library.temporary()` | `async with Library.temporary()` | `await Library.temporary()` |
| [Inspect](../reference/events.md) | `key.status()`, `key.capabilities()` | Await either | `await key.status()` includes `actions` |
| [Ready](input.md) | `key.wait("reader")` | `await key.wait("reader")` | `await key.ready()` then check `reader` or pass `pcsc: true` at startup |
| [Observe](input.md) | `on`, `once`, `expect_event`, `expect_prompt` | Await callback registration, async context for expectations | `events` async iterator, `expectEvent` with a trigger |
| [Check a condition](input.md) | `expect(key).to_be_ready()` | `await expect(key).to_be_ready()` | Use a runner assertion on status or locator output |
| [Input](input.md) | `key.presence().touch()` | `await key.presence().touch()` | `await key.presence().touch()` |
| [Physical controls](../desktop/input.md) | `key.button.click(count=2)` | Await the gesture | `await key.button.click({count:2})` |
| [Manual takeover](../desktop/handoff.md) | `control`, `pause`, `take_control`, `resume` | Async scope and awaited actions | `control(fn)`, `pause`, `takeControl`, `resume` |
| [Screen](../desktop/input.md) | `frame(safe=True)`, `compare_screen` | Await both | `frame(true)`, `compareScreen` |
| [Connection](../connections.md) | `disconnect`, `connect`, `power_cycle` | Await changes | `disconnect`, `connect`, `powerCycle` |
| [Series](../recordings.md) | `cycle`, `cancel_cycle` | Await both | `cycle`, `cancelCycle` |
| [Trace](../recordings.md) | `start_recording`, `stop_recording` | Await both | `startRecording`, `stopRecording` |
| [Transport trigger](../reference/actions.md) | `with after(key, "step", "disconnect")` | `async with after(...)` | `await after(key, "step", "disconnect", trigger)` |
| [Prepare](../builds.md) | `Emulator().doctor(build=True)`, `build`, `prepare` | Await the operation | Static `Emulator.doctor`, `build`, `prepare` |
| [Release](../architecture.md) | Leave the context | Leave the async context | `await owner.close()` in `finally` |

The Python helpers `reset` and `host_reset` and the names accepted by
`after` do not guarantee owner support. A USB controller owns its bus
reset. Use only actions listed in `status.actions` or Python
`status.capabilities.actions`. Call `step` to obtain a sequence number.
For custom fields use `request` with the [wire contract](../api.md).

## Launch options

| Python | TypeScript | Meaning |
| --- | --- | --- |
| `launcher`, `home` | Same | Executable and private library. Default PATH and normal user library |
| `device`, `snapshot` | Same | One saved key or one disposable fork |
| `backend`, `board` | Same | Native or Picoem, button or display. Put board selection inside a profile when using one |
| `profile`, `secrets`, `store`, `restore` | Same | File, optional secret source, persistent directory or initial copy |
| `revision`, `features`, `cache`, `offline`, `image` | Same | Device build selection. Node features are a string array |
| `build_id` | `buildId` | Exact cached variant |
| `auto`, `auto_touch_ms`, `free_button` | `auto`, `autoTouchMs`, `freeButton` | Presence policy, delay and physical gestures |
| `pcsc`, `sudo_usbip` | `pcsc`, `sudoUsbip` | Wait for local reader, optional Linux import helper |
| `export_only`, `usbredir` | `exportOnly`, `usbredir` | External importer or QEMU socket |
| `timeout` | `timeoutSeconds` | Integer startup budget in seconds. Observation timeouts use [different units](input.md) |
| `record` | Same | Root for a new private report |

The same [CLI constraints](../reference/cli.md) apply. Python also
accepts a private `control` path. For a borrowed client use `attach`.
The launcher's selected home must match the one used for discovery.

## Results and errors

A library listing returns records. `create` and `get` return saved
references. `snapshot` returns a snapshot reference. A library start or
fork produces a context in Python and an owner Promise in Node. Store
mutations operate by ID. Closing a temporary library with a live session
can raise `busy`. Close sessions before the library. Screen comparisons
use recognized safe frames. Treat private frame bytes as sensitive.

Catch `DeviceError` and branch on `code`. Python also exposes
`ProtocolError` and `StaleRequest`. Launcher errors include a missing
executable and failed CLI commands. Library errors can report a rejected
name or confirmation. Timeouts and cancellation may also surface as
language exceptions. [Owner errors](../reference/events.md#error-codes)
include `busy`, `gap` and `stale`. Re-read state after a lost reply.
Keep assertion failures distinct from device and cleanup failures.

## What survives a call

| Operation and example | Return value and lifetime | Failure to handle |
| --- | --- | --- |
| [Read status](python.md), e.g. `key.status()` | A Status record at the time of the call. A subsequent reconnect can change every path | A dead endpoint can surface as an OS error before the owner can return a code |
| [Watch for a step](asyncio.md), e.g. `key.expect_event("step")` | Python subscription. Await the result inside the session. Node `expectEvent` resolves to one Event | Timeout, cancellation or a cursor gap |
| [Answer](input.md), e.g. `key.presence().touch()` | The action affects the active prompt. Inspect the application result separately | Stale request or busy controller. Never retry a lost write blindly |
| [Get a saved reference](state.md), e.g. `lib.get("alice")` | SavedDevice, scoped to its library. Its ID survives a rename. Read `info` for metadata | Unknown name or ID. Python can raise `not_found` |
| [Create a snapshot](state.md), e.g. `saved.snapshot("enrolled")` | Snapshot, independent of subsequent changes to the key. `lib.snapshot("enrolled")` reads an existing copy | Name in use, or saved but restart failed |
| [Fork](state.md), e.g. `snap.fork()` | A fresh disposable owner on entry or resolution. Exit discards that fork | Missing build or incompatible board |
| [Rename or copy](../library.md), e.g. `saved.rename("spare")` | Rename updates the reference metadata. `saved.clone("second")` returns another SavedDevice | Library busy or name in use |
| [Transfer](../library.md), e.g. `saved.export(path)` | A private file and launcher result. Import returns a record. Use `get` for a new saved reference | Existing destination or incompatible archive |
| [Restore](../snapshots.md), e.g. `saved.restore("enrolled", confirm=True)` | Changes persistent state, returns launcher data. Node requires an explicit confirmation argument | Missing confirmation or active writer |
| [Record](../recordings.md), e.g. `key.start_recording(path)` | Python returns the recording directory. Retained files outlive the session | An active recording or inaccessible destination |

A Python observer on macOS raised `ConnectionRefusedError` when the
owner was forcibly stopped on both backends. Handle transport errors
outside the context too. A missing reply leaves the outcome uncertain. Preserve the failed attempt, read [recovery
state](../recovery.md) and obtain a fresh handle.

When using a temporary library, close each owner before leaving the
library scope. In the export-only parallel check four independent
libraries provided four distinct ports and sessions. Simultaneous
exports alone do not exercise host reader selection.
