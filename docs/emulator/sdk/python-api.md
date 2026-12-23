<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Python signatures

These signatures describe the installed wheel. Import public names from
`rs_key` or `rs_key.async_api`. The signatures below use synchronous
notation. In [asyncio](asyncio.md) await I/O, including library queries,
and use async context managers. Constructors, locator factories,
`expect`, `after`, `attach`, `start` returning an Emulator context and
`Snapshot.fork` are immediate. Use task cancellation for asynchronous
waits. `Button`, assertion helpers and scheduled transitions are reached
through their parent objects.

[Launch options and errors](reference.md) apply throughout. A missing
return annotation means the package leaves the type unspecified. Use
the [operation table](reference.md) for the result and ownership rules.

[Call examples](operations.md) · [Option values and result fields](fields.md)

## Read the return values

For calls without a return annotation, use the following results.
`JSON` below means the decoded launcher or control response. Read the
fields you need and allow extra fields. In asyncio these are the
results **after** awaiting I/O.

| Object | Calls | Result |
| --- | --- | --- |
| `Emulator` | `attach` | Borrowed context. Enter it to obtain a `Device` |
| `Emulator` | `doctor`, `build`, `prepare` | JSON. The latter two can write a cache entry or baseline |
| `Emulator` | `snapshot`, `close` | `None`. A snapshot writes a directory |
| `Device` | `control` | Context manager yielding the same device with an input claim |
| `Device` | `take_control`, `resume` | JSON from the owner. Refresh status if another client may act |
| `Device` | `compare_screen` | `None` on success. A difference raises an assertion |
| `Library` | `temporary` | Temporary library context. In asyncio initialization happens on entry |
| `Library` | `list`, `snapshots`, `profiles` | Lists of mappings |
| `Library` | `get`, `create`, `snapshot` | `SavedDevice` for the first two, `Snapshot` for the last |
| `Library` | `import_state`, `import_profile`, `delete_profile` | JSON. Read back the appropriate list to confirm the mutation |
| `Library` | `close` | `None`. Temporary cleanup can raise if a writer remains |
| `Library`, `SavedDevice`, `Snapshot` | `start` where present, or `fork` on a snapshot | Owned `Emulator` context |
| `SavedDevice`, `Snapshot` | `clone` on a device, `create` on a snapshot | Another `SavedDevice` |
| `SavedDevice` | `snapshot` | Independent `Snapshot` |
| Saved references | `delete`, `export`, `restore` where available | JSON. Check the [restore backup](operations.md#create-a-baseline-you-can-use-twice) |
| Saved references | `rename`, `describe` on a snapshot | `None`. Read updated `info` on the same reference |
| `Button` | `click`, `hold`, `down`, `up`, `close` | `None`. Read `pressed()` to check a held level |
| Module | `after` | A scheduled subscription with a `transition` on completion |

The async wrapper supplies `cancel` internally for waits, pause and
locator actions. Cancel the task instead of passing a second cancellation
event. Use `await key.once(...)` for registration and
`async with key.expect_prompt(...)` for a scoped observation.
A synchronous locator exposes `key`, `kind` and `purpose` directly.
For a portable check across both Python clients read the returned
`Prompt` instead of inspecting the locator.

## Emulator

Use [a launch context](python.md) or attach to a live owner. Construction prepares arguments. Entering the context returns a Device. The owner exposes its control path and recording directory while active. `close()` releases borrowed sessions and stops owned sessions. Build operations invoke the launcher. Inspect its returned JSON before selecting a build.

```text
Emulator(backend="native", *, launcher="rsk-emu", control=None, device=None, snapshot=None,
    home=None, profile=None, store=None, restore=None, secrets=None, board=None,
    features=None, auto=False, auto_touch_ms=None, pcsc=False, free_button=False,
    timeout=420, image=None, record=None, export_only=False, usbredir=None,
    sudo_usbip=False, cache=None, offline=False, revision=None, build_id=None)
attach(control=None, *, name=None, launcher="rsk-emu", home=None)
build(*, source=None)
close()
doctor(*, build=False, source=None)
prepare(destination)
snapshot(destination)
```

## Device

Use the Device returned by the context. It is bound to the current session. Queries return snapshots. Mutations can affect every observer. The button property exposes physical gestures. The path identifies the local control channel. See [input examples](input.md) and [action fields](../reference/actions.md).

```text
Device(path: str | Path)
approve(request: str) -> None
cancel_cycle() -> None
capabilities() -> Capabilities
close() -> None
compare_screen(baseline: Path, *, update: bool = False, masks=(), diff: Path | None = None)
confirmation(purpose: str) -> Locator
connect() -> None
control()
cycle(count: int = 1, *, interval_ms: int = 0, timeout: int = 3600) -> Status
deny(request: str) -> None
disconnect() -> None
enter_pin(request: str, pin: str) -> None
events(session: str, after: int, timeout: float = 0) -> list[Event]
expect_event(event: str, *, timeout: float = 180) -> Subscription
expect_prompt(kind: str, *, purpose: str | None = None, timeout: float = 180) -> Subscription
frame(*, safe: bool = False) -> bytes
host_reset() -> None
on(event: str, callback: Callable[[Event], None]) -> Subscription
once(event: str, callback: Callable[[Event], None]) -> Subscription
pause(*, timeout: float = 300, cancel=None) -> None
pin(purpose: str) -> Locator
power_cycle() -> None
presence() -> Locator
prompt() -> Prompt | None
request(action: str, **fields: Any) -> Any
reset() -> None
restore() -> Status
resume()
select(request: str, choice: str) -> None
selection(purpose: str) -> Locator
start_recording(directory: str | Path) -> Path
status() -> Status
step() -> int
stop_recording() -> Path
take_control()
touch(request: str) -> None
wait(interface: str = "hid", timeout: float = 180, *, cancel=None) -> Status
wait_for_prompt(kind: str | None = None, timeout: float = 180, *, cancel=None) -> Prompt
wait_for_touch(timeout: float = 180, *, cancel=None) -> str
```

## Library

Use a private home or a temporary context. Inventory methods read JSON records. Create and import write new objects. Temporary cleanup refuses running owners. See [both Python examples](state.md).

```text
Library(*, home=None, launcher="rsk-emu")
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

## SavedDevice

A mutable reference with library, id and info. Start returns an Emulator context. Clone creates another saved device. Snapshot creates an independent Snapshot. Confirm restore or deletion explicitly. Export writes an unencrypted file.

```text
clone(name)
delete(*, confirm=False)
export(destination)
rename(name)
restore(name, *, confirm=False)
snapshot(name)
start(**options)
```

## Snapshot

An independent reference with library, id and info. Fork returns a disposable Emulator context. Create returns a SavedDevice. Description and name changes affect metadata only.

```text
create(name)
delete(*, confirm=False)
describe(text)
export(destination)
fork(**options)
rename(name)
```

## Button

Use key.button with free_button enabled. Hold and click use milliseconds. Down holds a lease until up or cleanup.

```text
click(count: int = 1, duration: int = 120, interval: int = 160)
close()
down()
hold(duration: int)
pressed() -> bool
up()
```

## Locator

Construct via key.presence(), key.pin(purpose), key.confirmation(purpose) or key.selection(purpose). Wait observes the target. Other operations consume input. Options include timeout in seconds, cancel and request.

```text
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

## Subscription

Use `on`, `once`, `expect_event` or `expect_prompt`. Read `value`
after completion. Unsubscribe long-lived observers before closing the
device. The synchronous constructor below starts observation immediately.
In asyncio use the [device factories](operations.md#observe-from-a-second-asyncio-client)
so the task can await registration.

```text
Subscription(key: Device, event: str, callback: Callable[[Event], None] | None = None,
    *, once: bool = False, timeout: float = 180, kind: str | None = None,
    purpose: str | None = None)
value: Event | None
unsubscribe() -> None
wait(timeout: float | None = None) -> Event
```

## Assertions

Construct with expect. A failed expectation raises instead of returning a Boolean. Use to_be_visible on a locator and readiness checks on a key.

```text
to_be_connected() -> None
to_be_ready() -> None
to_be_visible() -> None
to_have_reader() -> None
```

## Capabilities

Read-only values from the current session. See [status and event fields](../reference/events.md).

```text
backend: str
transport: str
actions: tuple[str, ...]
```

## Status

Read-only values from the current session. See [status and event fields](../reference/events.md).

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

## Prompt

Read-only values from the current session. See [status and event fields](../reference/events.md).

```text
request: str
kind: str
purpose: str
choices: tuple[str, ...]
session: str | None
attachment: int | None
actions: tuple[str, ...]
```

## Event

Read-only values from the current session. See [status and event fields](../reference/events.md).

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

## Transition

The transition on a scheduled subscription measures host time in seconds.

```text
action: str
event: str
attachment: int
elapsed: float
clock: str
```

## Scheduling and exceptions

Use [event-based input](input.md). A `DeviceError` carries a code. `ProtocolError` and `StaleRequest` specialize device failures.

```text
expect(value, *, timeout: float = 180, cancel: threading.Event | None = None) -> Expect
after(key: rs_key.device.Device, event: str, action: str, *, delay: float = 0, timeout: float = 180)
DeviceError(code: str, message: str)
ProtocolError(code: str, message: str)
StaleRequest(code: str, message: str)
```
