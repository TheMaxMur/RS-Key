<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Python signatures

Use `from cfb_key import Emulator, Library, after, expect` in a script.
For asyncio import the same names from `cfb_key.async_api`. The two
modules export the same 16 names in `cfb-key-sdk` `3.0.0rc2`. Use the
device returned on context entry. Keep the `Emulator` if you need to
share its endpoint or copy its store after shutdown.

| I have… | Go to |
| --- | --- |
| A profile or a running session | [Emulator](#emulator) · [Device](#device) · [Status](#status) |
| A condition to wait for | [Waits](#wait-for-state) · [Subscriptions](#subscription) · [Assertions](#assertions) |
| A prompt to answer | [Input](#reserve-input) · [Locator](#locator) · [Button](#button) |
| A test to interrupt or diagnose | [Transport](#change-the-connection) · [Reports and pixels](#inspect-a-run) · [Scheduling and exceptions](#scheduling-and-exceptions) |
| A saved identity | [Library](#library) · [SavedDevice](#saveddevice) · [Snapshot](#snapshot) |

[Install the wheel](python.md#install-in-your-project) · [Run the examples](operations.md) ·
[Port a test to TypeScript](reference.md#match-the-same-operation-across-clients)

## Read the return values

The signatures use synchronous spelling. The tables give the actual
result where the package omits an annotation. JSON means the decoded
launcher or owner result. Keep unknown fields when forwarding it.

| Operation | Synchronous | asyncio |
| --- | --- | --- |
| Construct a handle | `owner = Emulator(...)` | Same. No I/O until entry |
| Open a session | `with owner as key:` | `async with owner as key:` |
| Look up a key | `saved = lib.get("alice")` | `saved = await lib.get("alice")` |
| Start a saved key | `with saved.start() as key:` | `async with saved.start() as key:` |
| Locate a prompt | `pin = key.pin("fido")` | Same. Only `await pin.wait()` and actions do I/O |
| Watch one operation | `with key.expect_event("step") as sub:` | `async with key.expect_event("step") as sub:` |
| Install a callback | `sub = key.on("step", fn)` | `sub = await key.on("step", fn)` |
| Read or write | `value = key.status()` | `value = await key.status()`. Read fields directly |
| Check a condition | `expect(key).to_be_ready()` | `await expect(key).to_be_ready()` |

`Library.temporary()`, `lib.start()`, `Emulator.attach()`, `snap.fork()`,
`key.control()`, `key.expect_prompt()` and `after(...)` also return
contexts directly. In asyncio, await their **entry** with `async with`.
Await other I/O, including library mutations, button actions,
subscription cleanup and explicit `close()`. The async device wraps
blocking operations in workers. Cancel the task for cancellable waits.
Do not pass a second `cancel` event. Cleanup can outlive cancellation.

### Observe a step in asyncio

This complete program starts a private export. The observer subscribes
before the writer adds a marker. Closing the observer leaves the same
session reachable. No USB driver is required.

```python
import asyncio
from cfb_key.async_api import Emulator

async def main():
    owner = Emulator(export_only=True)
    async with owner as key:
        before = await key.status()
        async with Emulator.attach(owner.control) as observer:
            async with observer.expect_event("step", timeout=5) as watch:
                marker = await key.step()
            event = watch.value
            assert event and event.step == marker == event.seq
            assert event.session == before.session
        assert (await key.status()).session == before.session
        print("Observed marker", marker)

asyncio.run(main())
```

For the equivalent synchronous call and a callback that can receive
multiple events, see [watch a marker](operations.md#observe-the-first-event-without-racing-it).

## Emulator

```text
Emulator(backend="native", *, launcher="cfbk-emu", control=None, device=None, snapshot=None,
    home=None, profile=None, store=None, restore=None, secrets=None, board=None,
    features=None, auto=False, auto_touch_ms=None, pcsc=False, free_button=False,
    timeout=420, image=None, record=None, export_only=False, usbredir=None,
    sudo_usbip=False, cache=None, offline=False, revision=None, build_id=None)
attach(control=None, *, name=None, launcher="cfbk-emu", home=None)
build(*, source=None)
close()
doctor(*, build=False, source=None)
prepare(destination)
snapshot(destination)
```

Pass `backend` positionally or by name. Everything after `*` is
keyword-only. See [launch options](fields.md#choose-a-launch-option)
for allowed combinations, paths and [timeout units](fields.md#choose-a-time-budget).
The constructor builds the argument list. Enter the context once to
start the process and get a session-bound `Device`.

| Example | Result and effect |
| --- | --- |
| `Emulator.attach(name="alice", home=root)` | Borrow a live session. Pass exactly one of `name` and `control` or get `ValueError`. Resolves the name on entry |
| `Emulator.attach(key.socket)` | Borrow by endpoint. No launcher lookup by name. Closing the borrower leaves the owner running |
| `owner.doctor(build=True, source=src)` | JSON [readiness report](fields.md#build-before-starting-a-key). A source path implies build checks. Inspect `ok` even on normal return |
| `owner.build(source=src)` | JSON build results. Runs the selected sources and writes the cache. A structured failure has `code="build"` and `results` |
| `owner.prepare(seed)` | JSON. Provisions an unused directory from a profile. No application session |
| `owner.snapshot(copy)` | `None`. Writes a [directory baseline](fields.md#work-with-a-stopped-directory). A borrowed, live or storeless owner raises `state` |
| `owner.close()` | `None`. Also called on context exit. Checks the owner's session before stopping it and waits up to 60 s for endpoint removal |

`owner.launcher`, `home`, `store` and `timeout` reflect construction.
`options` holds strings for the launcher. Keep it private.
`borrowed` distinguishes attach from start. `control` is a `Path`
while open. `recording` is the report path observed on entry or `None`.
For later changes read `key.status().record`. The synchronous `owner.key`
is set while open. Use the context's return value in both clients.

## Device

```text
Device(path: str | Path)
```
```text
status() -> Status
capabilities() -> Capabilities
prompt() -> Prompt | None
request(action: str, **fields: Any) -> Any
close() -> None
```

`key.socket` is the endpoint `Path`. On Windows it names the private pipe
descriptor file. `key.button` exposes [gestures](#button). `launcher`
is set by the owning context. Use [status](#status) for the name and
report path. The handle's `name` and `trace` can remain `None`.

- `status()` reads a fresh record and checks a bound session.
  `capabilities()` reads the same status and extracts its capabilities.
  `prompt()` reads once and can return `None` during a redraw.
- `request("events", session=s.session, after=s.seq)` returns raw rows.
  Pass [action fields](../reference/actions.md) as keyword arguments.
  The SDK supplies framing and the bound session for non-status
  operations. For guarded writes include the observed attachment too.
  [Match a real USB reply](operations.md#match-real-usb-replies).
- `Device(path)` alone neither starts nor binds an owner. Prefer
  `Emulator.attach`. `key.close()` releases held input and unsubscribes
  watchers. Leave the owner context to stop a key you started.

### Wait for state

```text
wait(interface: str = "hid", timeout: float = 180, *, cancel=None) -> Status
wait_for_prompt(kind: str | None = None, timeout: float = 180, *, cancel=None) -> Prompt
wait_for_touch(timeout: float = 180, *, cancel=None) -> str
```

| Call | Success condition |
| --- | --- |
| `key.wait("process")` or `key.wait("listening")` | Owner process or USB export available. Works without a local importer |
| `key.wait("usb")` or `key.wait("ready")` | A USB connection or local readiness. External owners can reject `ready` with `unsupported` |
| `key.wait("hid")`, `key.wait("reader")`, `key.wait("otp_hid")` | Requested path or reader name is present. Use the returned status to open it. Enable `pcsc=True` for the reader |
| `key.wait("request")` | A nonempty request. `wait_for_touch()` returns only that token |
| `key.wait_for_prompt("selection", timeout=5)` | First current prompt of that kind. Omit the kind to accept any. Use a [locator](#locator) to also check purpose |

Unknown interface or prompt names raise `ValueError`. The accepted kinds
are `presence`, `pin`, `selection` and `confirmation`. A missing
capability can fail immediately. A supported wait can expire with
`TimeoutError`. In sync Python set a `threading.Event` passed as
`cancel` to interrupt a wait with `DeviceError("cancelled", ...)`.

### Read the journal

```text
events(session: str, after: int, timeout: float = 0) -> list[Event]
step() -> int
expect_event(event: str, *, timeout: float = 180) -> Subscription
expect_prompt(kind: str, *, purpose: str | None = None, timeout: float = 180) -> Subscription
on(event: str, callback: Callable[[Event], None]) -> Subscription
once(event: str, callback: Callable[[Event], None]) -> Subscription
```

- `events(s.session, s.seq, timeout=1.5)` reads **one** page strictly
  after the cursor. Timeout is 0–30 seconds. An empty page is valid.
  Advance to the last row processed. A `gap` invalidates the interval.
- `step()` writes a marker and returns its sequence. A competing claim
  can block the write. `expect_event("step")` observes a future marker.
- `expect_prompt("pin", purpose="fido")` observes a new prompt event.
  For presence it watches `waiting`. To find a prompt already visible,
  call `prompt()` or [wait for state](#wait-for-state).
- `on("*", fn)` observes all future events. `once("step", fn)` stops
  after one match. Both take a synchronous callback, even in asyncio.
  See [Subscription](#subscription) for cleanup and exceptions.

### Find an input target

```text
presence() -> Locator
pin(purpose: str) -> Locator
selection(purpose: str) -> Locator
confirmation(purpose: str) -> Locator
```

These factories return a [Locator](#locator) immediately. Each pairs
one kind with a purpose from the live prompt. `presence()` selects the
button. The display factories require the exact purpose, such as
`"onboarding"` for the first choice or `"save"` for a confirmation.

### Reserve input

```text
control()
take_control()
touch(request: str) -> None
deny(request: str) -> None
approve(request: str) -> None
select(request: str, choice: str) -> None
enter_pin(request: str, pin: str) -> None
```

`with key.control():` claims input, yields this device and renews the
lease every five seconds until exit. A nested or competing claim can
raise `busy`. `key.take_control()` revokes the existing controller and
returns raw status. It can cancel pending automatic confirmation.
Claim separately before sending a decision.

This runnable example binds a decision to the exact onboarding prompt.
It then checks that the same decision cannot be applied twice.

```python
from cfb_key import Emulator, StaleRequest

with Emulator(board="display", export_only=True) as key:
    p = key.selection("onboarding").wait(timeout=30)
    assert "select" in p.actions and "skip" in p.choices
    with key.control():
        key.select(p.request, "skip")
        try:
            key.select(p.request, "skip")
        except StaleRequest as error:
            print("Old choice rejected", error.code)
        else:
            raise AssertionError("Reused a closed request")
```

Choose the action from `p.actions`. `touch` answers a button request,
`approve` accepts a confirmation and `deny` rejects an offered request.
`select` requires a string from `p.choices`. `enter_pin` passes a digit
string to the display. Preserve leading zeros. Read the next prompt
or check the client result after delivery. An `uncertain` error requires
inspection before any further input.

### Change the connection

```text
disconnect() -> None
connect() -> None
power_cycle() -> None
reset() -> None
host_reset() -> None
cycle(count: int = 1, *, interval_ms: int = 0, timeout: int = 3600) -> Status
cancel_cycle() -> None
restore() -> Status
```

| Call | Effect |
| --- | --- |
| `key.disconnect()` then `key.connect()` | Detach and import again. [Reopen the client's handles](state.md#reopen-after-a-disconnect) on the new attachment |
| `key.power_cycle()` | Restart the worker and refresh USB. Persistent state survives |
| `key.reset()` or `key.host_reset()` | Send `reset` or `host-reset`. Check advertised actions first. The current local owner can reject both |
| `key.cycle(2, interval_ms=500, timeout=60)` | Two reconnects, 500 ms apart, one 60 s budget. Returns fresh status. Count 1–1000, interval 0–60000 ms, budget 1–86400 s |
| `key.cancel_cycle()` | Ask to stop a running series from a second client. The first call can raise `cancelled`. Check progress before another batch |
| `key.restore()` | Reboot this disposable key from its initial private state. A persistent key needs [saved restore](#saveddevice) |

For a disconnect triggered by a journal event see [after](#scheduling-and-exceptions).
For long series check the [socket limit](fields.md#choose-a-time-budget).

### Inspect a run

```text
pause(*, timeout: float = 300, cancel=None) -> None
resume()
start_recording(directory: str | Path) -> Path
stop_recording() -> Path
frame(*, safe: bool = False) -> bytes
compare_screen(baseline: Path, *, update: bool = False, masks=(), diff: Path | None = None)
```

| Call | Result and failure |
| --- | --- |
| `key.pause(timeout=30)` | Wait for resume. Disabled when `CI` has a nonempty value. A changed request, attachment or breakpoint raises `stale`. Firmware timers keep running |
| `key.resume()` | Raw status. Resumes the current pause. To target a specific one, send `key.request("resume", pause_id=s.pause_id)` with the observed ID |
| `key.start_recording(root)` | Creates a unique directory. A second recording cannot start while one is active |
| `key.stop_recording()` | Finalizes the [report](operations.md#save-a-report-without-stopping-the-owner) and returns its directory. A client without a recording gets `state` |
| `key.frame(safe=True)` | 153,600 RGB565 bytes, big-endian. Safe mode requires stable onboarding. Other screens can give `forbidden`. Default unrestricted frames can contain private data |
| `key.compare_screen(path, masks=[(0, 0, 20, 8)], diff=out)` | Compares a safe frame with a P6 PPM baseline. `update=True` writes or replaces it. Use the same masks for both calls. A difference raises `AssertionError` after writing a fresh optional diff |

Each mask is `(x, y, width, height)` in a 240 × 320 screen. Invalid
rectangles or malformed baselines raise `ValueError`. Pass `Path`
objects. A pre-existing diff file causes a file error on mismatch.
[Check the same pixels from Python and TypeScript](operations.md#compare-two-starts-of-the-display).

## Library

```text
Library(*, home=None, launcher="cfbk-emu")
close()
create(name, *, snapshot=None, **options)
delete_profile(name, *, confirm=False)
get(name)
import_profile(path, name)
import_state(path, name)
list()
profiles()
snapshot(name)
snapshots()
start(**options)
temporary(**kwargs)
```

`Library(home=root)` keeps a library on disk. `home` becomes an
absolute `Path` or stays `None` for the launcher's default. `launcher`
selects the executable. `Library.temporary(launcher=...)` supplies
its own home. In asyncio it initializes the library on context entry.

| Call | Return and effect |
| --- | --- |
| `lib.list()`, `lib.snapshots()`, `lib.profiles()` | Lists of [metadata mappings](fields.md#inspect-a-saved-object). Re-read after another writer acts |
| `lib.create("alice", profile="key.toml")` | `SavedDevice`. Creates stopped state. Use `snapshot=snap.id` instead to copy an existing baseline |
| `lib.get("alice")` | `SavedDevice` by name or ID. Missing key gives `not_found` |
| `lib.snapshot("seed")` | Look up an existing `Snapshot`. A missing snapshot can produce a launcher `library` error |
| `lib.import_profile(path, "login")` | JSON metadata. Copies a template for later use as `profile="@login"` |
| `lib.delete_profile("login", confirm=True)` | JSON. Removes the template and leaves created keys in place |
| `lib.import_state(file, "copy")` | JSON. Imports an archive under a fresh name. Look it up by its original kind |
| `lib.start(device=saved.id)` | `Emulator` context. Uses this home and launcher with the given session options |
| `lib.close()` | `None`. A persistent home remains on disk. A temporary one is removed unless a listed process is still running (`busy`) |

Use `confirm=True` for replacement and deletion or get `ValueError`
before a command runs. A duplicate name or a refused library command
can raise `DeviceError` with `code="library"`. Stop owned keys before
closing a temporary library. [Run the complete import and export example](operations.md#create-a-baseline-you-can-use-twice).

## SavedDevice

```text
SavedDevice(library, info)
clone(name)
delete(*, confirm=False)
export(destination)
rename(name)
restore(name, *, confirm=False)
snapshot(name)
start(**options)
```

Use `lib.get` or `lib.create` to obtain a reference. Constructing the
sync wrapper directly only stores the library and metadata and reads
`info["id"]`. It performs no lookup. `saved.library` identifies the library. `saved.id` survives a rename.
`saved.info` is a cached mapping. In asyncio keep using the original
async `lib` for subsequent lookups. The reference's `library` attribute
can refer to the underlying synchronous library.

| Call | Return and effect |
| --- | --- |
| `saved.start(export_only=True)` | `Emulator`. Changes persist after exit. A second owner cannot open the same key |
| `saved.clone("spare")` | `SavedDevice` with a separate ID and copied credentials |
| `saved.snapshot("seed")` | Independent `Snapshot`. Stop the source first |
| `saved.restore("seed", confirm=True)` | JSON. Replaces stopped state. Keep `result["backup"]["id"]` for [undo](state.md#restore-and-undo-without-usb) |
| `saved.rename("primary")` | `None`. Updates this reference's `info` |
| `saved.export(file)` | JSON. Writes an unencrypted archive to a new path |
| `saved.delete(confirm=True)` | JSON. Removes the saved key. Other snapshots survive |

## Snapshot

```text
Snapshot(library, info)
create(name)
delete(*, confirm=False)
describe(text)
export(destination)
fork(**options)
rename(name)
```

`snap.id`, `snap.info` and `snap.library` work like the saved reference.
`rename`, `export` and `delete` have the same results and target only
this snapshot. `snap.describe("Before enrollment")` updates the
description and `info` and returns `None`.

`snap.fork(export_only=True)` returns an `Emulator` context that discards
changes on exit. `snap.create("spare")` writes a new `SavedDevice` that
keeps changes. Both copy the baseline. [Test isolation with signed counters](state.md#include-a-registration).

## Button

```text
Button(key)
click(count: int = 1, duration: int = 120, interval: int = 160)
close()
down()
hold(duration: int)
pressed() -> bool
up()
```

Use `key.button` on a connected button key with `free_button=True`.
`pressed()` reads the level and can raise `unsupported`. Other methods
return `None`. `down()` reserves a held press. A second `down()` renews
it. Call `up()` in `finally`. An unmatched release raises `stale`.
`close()` yields any remaining button lease.

`click(count=2, interval=200)` sends two pulses with a 200 ms gap.
`hold(1500)` sends one 1.5 s pulse. Use 1–10 clicks, duration 20–10000 ms
and interval 20–5000 ms, with a total at most 10000 ms. These are
[physical gestures](operations.md#button-levels-and-panel-pixels).
A gesture can trigger a keyboard slot on an idle key.

## Locator

```text
Locator(key: Device, kind: str, purpose: str)
key: Device
kind: str
purpose: str
approve(**options) -> None
choose(choice: str, **options) -> None
deny(**options) -> None
enter(pin: str, **options) -> None
hold(**options) -> None
touch(**options) -> None
wait(*, timeout: float = 180, cancel: threading.Event | None = None) -> Prompt
```

Use `Locator(key, kind, purpose)` in sync code or the device factories
below in both clients. Creating a locator does no I/O. `wait` reads
a matching prompt without consuming it. Each action searches again.
To pin it to a prompt, pass `request=p.request`. Action options are
`timeout=180` seconds, `request=None` and, in sync Python, `cancel=None`.
The locator acquires its own claim and waits through `busy` within
that budget. Use direct calls inside a manual claim.

| Factory | Typical action |
| --- | --- |
| `key.presence()` | `touch()` on a button prompt, or `deny()` if offered |
| `key.pin("fido")` | `enter(test_pin)`. Pass a string of 1–63 ASCII digits. The firmware enforces its own policy |
| `key.selection("onboarding")` | `choose("skip")` if listed in `choices` |
| `key.confirmation("save")` | `approve()`, or `deny()` if offered |
| `key.confirmation("hold")` | `hold()`. Other purposes reject this method with `unsupported` |

Sync locators expose `key`, `kind` and `purpose`. In asyncio read these
prompt fields from `await target.wait()`. Use the async device's
factories rather than constructing its wrapper around a sync locator.
[Handle a competing client and an expired prompt](input.md#two-clients-one-screen).

## Subscription

```text
Subscription(key: Device, event: str, callback: Callable[[Event], None] | None = None,
    *, once: bool = False, timeout: float = 180, kind: str | None = None,
    purpose: str | None = None)
value: Event | None
unsubscribe() -> None
wait(timeout: float | None = None) -> Event
```

The sync constructor starts a watcher immediately. Prefer the
[device factories](#read-the-journal). In asyncio enter the scoped
subscription or await callback registration. Callbacks run on a
watcher thread. Use [thread-safe delivery](operations.md#observe-from-a-second-asyncio-client)
to feed an asyncio queue.

| Member | Contract |
| --- | --- |
| `event`, `kind`, `purpose` | Sync filters. `"*"` accepts any event. Omit optional filters for any kind or purpose |
| `key`, `callback`, `once` | Sync binding, optional callback and whether to finish after the first match |
| `value` | Last matched `Event` or `None`. For a one-shot, read after successful context exit |
| `wait(timeout=5)` | Wait for **completion**, then unsubscribe. A shorter timeout limits the remaining wait. Can raise a callback error, `TimeoutError`, `gap` or `cancelled` |
| `unsubscribe()` | Stop the watcher. Can time out if the callback blocks for more than a second |

A continuing watcher has no automatic deadline. Use a queue for each
delivery. The sync watcher also exposes `before` (starting status),
`end` (monotonic deadline), `error`, `thread` and three threading
events (`ready`, `stop`, `done`). Use `wait` and `unsubscribe` to manage
its lifetime. One-shot deadlines include the body of the context.
A late exit can fail even after the event arrived.

## Assertions

```text
to_be_connected() -> None
to_be_ready() -> None
to_be_visible() -> None
to_have_reader() -> None
```

`expect(key, timeout=5)` creates checks for `usb` (`to_be_connected`),
`ready` (`to_be_ready`) and `reader` (`to_have_reader`). A missed
condition raises `AssertionError` with the last observation. Missing
interfaces can raise `unsupported` earlier.
`expect(key.pin("fido")).to_be_visible()` delegates to a locator
wait and can raise `TimeoutError`. In asyncio await the final check.

## Capabilities

```text
backend: str
transport: str
actions: tuple[str, ...]
```

`s.capabilities.backend` selects Native or Picoem. `transport` is
`"usbip"` or `"usbredir"`. Test `"button" in s.capabilities.actions`
before offering gestures. The current [prompt](#prompt) has its own actions.

## Status

```text
session: str
seq: int
attachment: int
request: str | None
process: bool
listening: bool
usb: bool
hid: str | None
reader: str | None
capabilities: Capabilities
interfaces: tuple[str, ...] | None
button: bool | None
keyboard: bool
otp_hid: str | None
build: dict | None
name: str | None
ready: bool
record: str | None
export_port: int | None
panel: bool
controller: str | None
paused: bool
fault: bool
device_id: str | None
interrupted: bool
touch_pending: bool
control_epoch: int | None
pause_id: int | None
```

Read `s = key.status()` after each transition. Use
`(s.session, s.attachment)` to validate handles and `s.seq` as a cursor.
`s.hid`, `s.otp_hid` and `s.reader` can be `None`. Fields absent in an
older reply can become `None` or `False`. If `ready` is missing, the SDK
uses `bool(hid)`. [Status fields and build metadata](fields.md#read-a-status-record)

## Prompt

```text
request: str
kind: str
purpose: str
choices: tuple[str, ...]
session: str | None
attachment: int | None
actions: tuple[str, ...]
```

`key.prompt()` can return `None`. Check `p.kind` and `p.purpose`, choose
one of `p.actions` and use the exact `p.request`. Only a selection offers
`choices`. Re-read after a controller or connection change.
[Answer a request once](operations.md#give-a-request-one-answer)

## Event

```text
seq: int
attachment: int
event: str
request: str | None
kind: str | None
purpose: str | None
session: str | None
hid: str | None
reader: str | None
step: int | None
down: bool | None
attempt: int | None
controller: str | None
control_epoch: int | None
fault: bool | None
```

Use `row.event` to decide which fields apply. For example, `down=False`
means release and `down=None` gives no edge. `request` names an input
decision, while a USB response's numeric `request_seq` requires
[the raw journal](operations.md#read-the-full-journal-row).

## Transition

```text
action: str
event: str
attachment: int
elapsed: float
clock: str
```

After successful scheduling, `watch.value` holds the trigger and
`watch.transition` holds the action, triggering event name and original
attachment. `elapsed` measures host seconds from observation through
completion, including delay. `clock` is `"host-monotonic"`.

## Scheduling and exceptions

```text
expect(value, *, timeout: float = 180, cancel: threading.Event | None = None) -> Expect
after(key: cfb_key.device.Device, event: str, action: str, *, delay: float = 0, timeout: float = 180)
DeviceError(code: str, message: str)
ProtocolError(code: str, message: str)
StaleRequest(code: str, message: str)
```

`after(key, "step", "disconnect", delay=0.1)` watches once and schedules
one transport operation. Trigger the event **inside** the context.
A negative delay or an unknown action raises `ValueError`. The allowed
names are `disconnect`, `connect`, `power-cycle`, `reset`, `host-reset`
and `cancel`. The owner must also advertise the action. A changed
attachment raises `stale`. [Run a scheduled disconnect](operations.md#trace-a-disconnect).

Catch `StaleRequest` for an expired decision and `ProtocolError` for
invalid replies before `DeviceError`, their base class. Also check
`error.code` on the base class. Some helpers raise `DeviceError` with
`code="stale"` directly. A launcher failure can have `code="launcher"`
or propagate `OSError` or `subprocess.TimeoutExpired`.
[Handle an unsupported interface](reference.md#results-and-errors) ·
[Owner error codes](../reference/events.md#error-codes)
