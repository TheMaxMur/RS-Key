<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# TypeScript declarations

These are the public declarations of `@cfb-key/sdk` `3.0.0-rc.2`.
Use Node.js 22 or later. [Set up an ES module project](node.md#install-in-another-project)
and [compile the examples](operations.md#run-the-examples) with
`--strict`. The optional [Playwright fixtures](playwright.md) have a
separate import path.

| Task | Declarations |
| --- | --- |
| Start or join | [EmulatorOptions](#emulatoroptions) · [Emulator](#emulator) |
| Save state | [Library](#library) · [Entry](#entry) · [SavedDevice](#saveddevice) · [Snapshot](#snapshot) |
| Inspect a key | [Device](#device) · [Status](#status) · [Event](#event) · [Prompt](#prompt) |
| Observe an action | [Options](#options) · [deadline](#deadline) · [events and expectEvent](#watch-the-journal) · [after](#after) |
| Drive input | [Claims](#control-and-inspection) · [Locator](#locator) · [Button](#button) |
| Diagnose a test | [USB](#usb-and-restore) · [Pixels and reports](#pixels-and-reports) · [DeviceError](#deviceerror) |

### What can I import?

The package root exports ten runtime names. The seven type-only
exports disappear from the compiled JavaScript. `Entry`, `LibraryOptions`,
`Reference`, `TransportAction` and `Schedule` describe values in the
declarations. They are local to the package. Infer them from a public
call if you need to name them in your code.

```ts
import {
  Button, Device, DeviceError, Emulator, Library, Locator,
  SavedDevice, Snapshot, after, deadline,
} from "@cfb-key/sdk"
import type {
  Backend, EmulatorOptions, Event, Options, Prompt, Status, Transport,
} from "@cfb-key/sdk"

type Row = Awaited<ReturnType<Library["snapshots"]>>[number]
type Action = Parameters<typeof after>[2]
type Plan = NonNullable<Parameters<Device["expectEvent"]>[3]>

const action: Action = "disconnect"
const plan: Plan = { action, delay: 250 }
console.log(plan.action, plan.delay)
```

## EmulatorOptions

```text
export interface EmulatorOptions {
    home?: string;
    device?: string;
    snapshot?: string;
    launcher?: string;
    backend?: Backend;
    profile?: string;
    board?: "default" | "display";
    store?: string;
    restore?: string;
    secrets?: string;
    features?: string[];
    revision?: string;
    buildId?: string;
    cache?: string;
    offline?: boolean;
    auto?: boolean;
    autoTouchMs?: number;
    pcsc?: boolean;
    freeButton?: boolean;
    image?: string;
    record?: string;
    usbredir?: string;
    exportOnly?: boolean;
    sudoUsbip?: boolean;
    /** Startup and device preparation budget, in whole seconds. */
    timeoutSeconds?: number;
}
```

All properties are optional. The default is a fresh manual Native
button key imported on the local host. The owner picks a private control
endpoint. Set `launcher` to select an executable. `home` selects a
library. `device` reopens a saved key and `snapshot` starts a disposable
copy. Choose one. See [the full option table](fields.md#choose-a-launch-option)
for profiles, button gestures, firmware selection and external import.

`timeoutSeconds` is an integer from 1 to 3600. Invalid values throw
`RangeError`. When omitted, the launcher uses 90 s for Native and
420 s for Picoem. `autoTouchMs` uses milliseconds and requires `auto`.
Use [Options](#options) for method deadlines.

## Emulator

```text
export class Emulator {
    recording?: string;
    static start(settings?: EmulatorOptions): Promise<Emulator>;
    static attach(control: string | (LibraryOptions & {
        name: string;
    })): Promise<Emulator>;
    static createSaved(name: string, settings: EmulatorOptions): Promise<any>;
    static doctor(settings?: Omit<EmulatorOptions, "backend"> & {
        backend?: Backend | "both";
        build?: boolean;
        source?: string;
    }): Promise<any>;
    static build(settings?: Omit<EmulatorOptions, "backend"> & {
        backend?: Backend | "both";
    }, source?: string): Promise<any>;
    static prepare(destination: string, settings: EmulatorOptions): Promise<any>;
    snapshot(destination: string): Promise<void>;
    get device(): Device;
    close(): Promise<void>;
}
```

| Call | What happens |
| --- | --- |
| `await Emulator.start(settings)` | Starts a supervised process. Keep the returned owner until all clients are done |
| `await Emulator.attach(key.socket)` | Joins the current session by endpoint. Supply `{ name: "alice", home }` for a launcher lookup instead |
| `owner.device` | Session-bound handle. Access after close throws `DeviceError` with `code="state"` |
| `owner.recording` | Directory observed at startup or attach. Read `(await key.status()).record` for the current interval |
| `await owner.close()` | Releases held input. A borrower leaves the process alive. An owner requests stop and waits up to 60 s for endpoint removal |
| `await Emulator.createSaved("alice", { home })` | Creates stopped state and returns launcher JSON. `lib.create` returns a [SavedDevice](#saveddevice) with methods |
| `await Emulator.doctor({ backend: "both" })` | [Readiness report](fields.md#build-before-starting-a-key). Check `ok` and each backend. A source path implies build checks |
| `await Emulator.build({ offline: true }, src)` | Executes the selected build and writes to the cache. `src` is a checkout path. A structured build failure adds `results` to the child process error |
| `await Emulator.prepare(seed, { profile })` | Provisions a fresh directory without running the client |
| `await owner.snapshot(copy)` | Writes a [directory baseline](fields.md#work-with-a-stopped-directory). A borrowed, live or storeless owner rejects with `state` |

`Promise<any>` reflects untyped launcher JSON. Inspect the result
before using fields as paths, IDs or success flags. The launcher can
also fail with an ordinary child process error. Close a successful
start or attach in `finally`.

### Read a status with a shared deadline

The observer in this complete program borrows the endpoint. Both
reads share a five-second budget. The final read uses a fresh budget
and proves that closing the observer left the original key running.

```ts
import assert from "node:assert/strict"
import { Emulator, deadline, type EmulatorOptions } from "@cfb-key/sdk"

const settings = { exportOnly: true, backend: "native" } satisfies EmulatorOptions
const owner = await Emulator.start(settings)
try {
  const key = owner.device
  const observer = await Emulator.attach(key.socket)
  try {
    const signal = deadline({ timeout: 5_000 })
    const before = await key.status(signal)
    const seen = await observer.device.status(signal)
    assert.equal(seen.session, before.session)
    assert.equal(seen.attachment, before.attachment)
  } finally {
    await observer.close()
  }
  assert.ok((await key.status(deadline({ timeout: 5_000 }))).listening)
} finally {
  await owner.close()
}
```

## LibraryOptions

```text
type LibraryOptions = {
    home?: string;
    launcher?: string;
};
```

Use `new Library({ home, launcher })` for a persistent library. Omit
`home` to use the launcher's default. Use absolute paths when several
processes work from different directories. A temporary library picks
its own home even if you supply one.

## Entry

```text
type Entry = {
    id: string;
    name: string;
    kind: string;
    description?: string;
    process?: boolean;
    backend?: Backend;
};
```

`info` holds cached metadata. Use `id` for lookup across renames,
`name` for display and `kind` to distinguish `devices`, `snapshots` and
`profiles`. A running temporary session in `list()` can lack a saved ID.
Check it before treating a row as persistent, even though the declaration
requires `id`. [Inventory fields and naming rules](fields.md#inspect-a-saved-object)

## Library

```text
export class Library {
    readonly options: LibraryOptions;
    constructor(options?: LibraryOptions);
    static temporary(options?: LibraryOptions): Promise<Library>;
    command(...args: string[]): Promise<any>;
    list(): Promise<Entry[]>;
    profiles(): Promise<Entry[]>;
    snapshots(): Promise<Entry[]>;
    importProfile(file: string, name: string): Promise<any>;
    deleteProfile(name: string, confirm: boolean): Promise<any>;
    importState(file: string, name: string): Promise<any>;
    create(name: string, options?: EmulatorOptions): Promise<SavedDevice>;
    get(name: string): Promise<SavedDevice>;
    snapshot(name: string): Promise<Snapshot>;
    start(options?: EmulatorOptions): Promise<Emulator>;
    close(): Promise<void>;
}
```

| Call | Result and effect |
| --- | --- |
| `await Library.temporary()` | Private home for this test. `lib.options` holds the frozen settings |
| `await lib.list()` | Current inventory. Refresh before assuming an entry has stopped |
| `await lib.profiles()`, `await lib.snapshots()` | Separate lists of templates and frozen state |
| `await lib.importProfile("pin.toml", "login")` | Copies a profile under a new name. Use `profile: "@login"` when creating a key |
| `await lib.deleteProfile("login", true)` | Removes the named template. Provisioned keys survive |
| `await lib.importState(file, "copy")` | Imports a private archive under a fresh name. Look it up by the exported kind |
| `await lib.create("alice", options)` | Creates stopped state. Use `{ snapshot: snap.id }` for a copy. A duplicate name fails |
| `await lib.get("alice")` | Saved reference by name or ID. Missing key gives `not_found` |
| `await lib.snapshot("seed")` | Looks up an existing snapshot. Missing entries can surface as child process errors |
| `await lib.start({ device: saved.id })` | Launches inside this library. Library settings override supplied options having the same names |
| `await lib.command("snapshot", "list")` | Raw JSON from separate CLI arguments. Use only commands with JSON output |
| `await lib.close()` | Leaves a persistent home intact. Removes temporary storage. A listed running owner gives `busy`. Stop it and close again |

### Check a refusal before deletion

`delete(false)`, `deleteProfile(name, false)` and `restore(name, false)`
can throw `confirm` **before** returning a promise. Put the call itself
inside `try` or use `assert.throws` for this local guard. Use
`assert.rejects` for a failed asynchronous lookup.

```ts
import assert from "node:assert/strict"
import { DeviceError, Library } from "@cfb-key/sdk"

const lib = await Library.temporary()
try {
  const saved = await lib.create("alice")
  const snap = await saved.snapshot("seed")
  assert.throws(() => saved.delete(false),
    e => e instanceof DeviceError && e.code === "confirm")
  assert.equal((await lib.get("alice")).id, saved.id)
  await saved.delete(true)
  await assert.rejects(lib.get("alice"),
    e => e instanceof DeviceError && e.code === "not_found")
  assert.equal((await lib.snapshot("seed")).id, snap.id)
} finally {
  await lib.close()
}
```

## Reference

```text
class Reference {
    readonly library: Library;
    info: Entry;
    constructor(library: Library, info: Entry);
    get id(): string;
    rename(name: string): Promise<void>;
    delete(confirm: boolean): Promise<any>;
    export(file: string): Promise<any>;
}
```

Both saved object types inherit these members. Get a reference from
the library. `await ref.rename("primary")` refreshes `ref.info` and
preserves `ref.id`. Re-read other references yourself. `ref.library`
points to the original library. `await ref.export(file)` writes usable,
unencrypted device state to a fresh path. `await ref.delete(true)`
removes this entry. Discard its reference afterwards.

## SavedDevice

```text
export class SavedDevice extends Reference {
    start(options?: EmulatorOptions): Promise<Emulator>;
    snapshot(name: string): Promise<Snapshot>;
    clone(name: string): Promise<SavedDevice>;
    restore(name: string, confirm: boolean): Promise<any>;
}
```

`await saved.start({ exportOnly: true })` opens a writer whose changes
persist. Close it before cloning, taking a snapshot or restoring.
`await saved.clone("spare")` duplicates the current state in another
mutable key. `await saved.snapshot("seed")` freezes an independent copy.
`await saved.restore("seed", true)` replaces the stopped key's state.
Keep `backup.id` from the result and check `cleanup_pending` before
continuing. [Restore and undo](state.md#restore-and-undo-without-usb)

## Snapshot

```text
export class Snapshot extends Reference {
    describe(text: string): Promise<void>;
    fork(options?: EmulatorOptions): Promise<Emulator>;
    create(name: string): Promise<SavedDevice>;
}
```

`await snap.fork()` starts a disposable owner. Use `await owner.close()`
to end the trial. `await snap.create("spare")` creates a persistent
key instead. `await snap.describe("Before login")` changes metadata
and refreshes `info`. Use up to 512 UTF-8 bytes without control characters.
[Export and import a baseline](operations.md#create-a-baseline-you-can-use-twice)

## Backend

```text
export type Backend = "native" | "picoem";
```

`native` runs the applet stack on the host. `picoem` boots firmware on
the modeled RP2350. Only `doctor` and `build` allow `"both"`.

## Transport

```text
export type Transport = "usbip" | "usbredir";
```

Read `status.transport`. `usbip` covers local and external import.
`usbredir` sends USB to an external consumer over a Unix socket.
[Connection choices](../connections.md)

## Options

```text
export type Options = {
    timeout?: number;
    signal?: AbortSignal;
};
```

`timeout` defaults to 180,000 ms for readiness, events, locators and
pause. `signal` can cancel earlier. Methods whose last parameter is
`signal?: AbortSignal` take the signal directly. For example, use
`key.status(signal)` and `key.ready({ signal })`. Startup and USB series
use [whole seconds](fields.md#choose-a-time-budget).

## TransportAction

```text
type TransportAction = "disconnect" | "connect" | "power-cycle" | "host-reset" | "reset" | "cancel";
```

Use these strings with [after](#after) or a schedule. Check
`s.actions.includes(action)` first. The type lists more operations than
a given transport can provide. `cancel` is distinct from `cancelCycle()`.

## Schedule

```text
type Schedule = {
    action: TransportAction;
    delay: number;
};
```

Pass a schedule as the fourth argument of `expectEvent`. `delay` is a
finite nonnegative number of milliseconds from the matching event.
A changed attachment or session aborts the scheduled write with `stale`.

## Status

```text
export interface Status {
    session: string;
    seq: number;
    attachment: number;
    backend: Backend;
    transport: Transport;
    process: boolean;
    listening: boolean;
    usb: boolean;
    hid: string | null;
    reader: string | null;
    request: string | null;
    actions: string[];
    interfaces?: string[];
    button?: boolean | null;
    keyboard?: boolean;
    otp_hid?: string | null;
    build?: Record<string, unknown>;
    name?: string;
    ready?: boolean;
    record?: string | null;
    export_port?: number | null;
    controller?: string | null;
    control?: string;
    paused?: boolean;
    pause_id?: number | null;
    control_epoch?: number;
    fault?: boolean;
    interrupted?: boolean;
    touch_pending?: boolean;
    device_id?: string | null;
    panel?: boolean;
}
```

Read `const s = await key.status()` after an operation. `s.session`
identifies this owner and `s.attachment` identifies a USB generation.
Check the required path even if `s.ready` is true. `s.actions` describes
the owner. `s.interfaces` lists monitored local interfaces. Narrow
optional properties and `s.build` values before use. Response names such
as `otp_hid` and `control_epoch` retain their wire spelling.
[Every status field](fields.md#read-a-status-record)

## Event

```text
export interface Event {
    session: string;
    seq: number;
    attachment: number;
    event: string;
    step?: number;
    down?: boolean;
    attempt?: number;
    controller?: string | null;
    control_epoch?: number;
    fault?: boolean;
    kind?: string;
    purpose?: string;
    request?: string;
    hid?: string | null;
    reader?: string | null;
}
```

Use `seq` for ordering within a session. `event` determines which
optional fields apply. For example, `down === false` indicates a
release. `request` is an input token. For numeric USB `request_seq`
read the [raw event page](operations.md#read-the-full-journal-row).

## Prompt

```text
export interface Prompt {
    session: string;
    attachment: number;
    kind: string;
    purpose: string;
    request: string;
    choices?: string[];
    actions: string[];
}
```

A current prompt binds `kind`, `purpose` and `request` to one attachment.
Only send an action from `actions`. For a selection, check
`prompt.choices?.includes(choice)`. A fresh `key.prompt()` can return
`null` while the panel redraws. [Answer a single request](operations.md#give-a-request-one-answer)

## DeviceError

```text
export class DeviceError extends Error {
    code: string;
    constructor(code: string, message: string);
}
```

Narrow a caught value with `error instanceof DeviceError` before
checking `error.code`. `busy` means a claim or operation competes with
another one. On `stale` discard the decision. On `uncertain` input may
already have reached the device. Inspect the client and journal before
doing anything else. Abort reasons, filesystem errors and failed
processes can arrive separately. [Handle a real unsupported operation](reference.md#results-and-errors)

## deadline

```text
export function deadline(options: Options): AbortSignal;
```

`deadline({ timeout: 5000, signal: parent })` creates an `AbortSignal`
that expires after five seconds or when the parent aborts. Reuse it to
share one budget. It cannot interrupt work that ignores the signal.
[Cancel an observation](node.md#cancel-an-observation)

## Device

Use `owner.device`. The groups below list the public members of
`export class Device`. A method returning `Promise<void>` still needs `await`.

### Read the owner

```text
readonly socket: string;
readonly button: Button;
constructor(socket: string, ownerAlive?: () => boolean);
bind(session: string, recording?: string): void;
request<T>(action: string, fields?: Record<string, unknown>, signal?: AbortSignal): Promise<T>;
status(signal?: AbortSignal): Promise<Status>;
prompt(signal?: AbortSignal): Promise<Prompt | null>;
ready(options?: Options): Promise<Status>;
```

| Call | Contract |
| --- | --- |
| `new Device(socket, ownerAlive)` | Low-level client. Starts no process. `ownerAlive` defaults to a function returning true. A false result makes `status` reject with `ended` |
| `key.bind(session, recording)` | Synchronously remembers the expected session and optional owned recording. `Emulator` does this automatically. Use `attach` for a borrower |
| `await key.status(signal)` | Checks the bound session. An owner change gives `stale`. Re-read after any mutation |
| `await key.ready({ timeout: 5000 })` | Waits for `ready`, falling back to `Boolean(hid)` when absent. An empty monitored interface list can give `unsupported` |
| `await key.prompt()` | A single read without waiting for a particular kind |
| `await key.request<unknown>("events", fields, signal)` | Sends [action fields](../reference/actions.md) and returns decoded `result`. `T` supplies no runtime validation. For writes guard the observed session and attachment |

`key.socket` supplies the endpoint to another trusted client.
`key.button` exposes [gestures](#button). Close the owner or borrower
to release its held button. Finish any event iterators first.

### Watch the journal

```text
step(signal?: AbortSignal): Promise<number>;
events(from: Status, options?: Options): AsyncGenerator<Event>;
expectEvent(name: string, action: (signal: AbortSignal) => unknown, options?: Options & {
    kind?: string;
    purpose?: string;
}, schedule?: Schedule): Promise<Event>;
```

- `await key.step()` appends a marker and returns its sequence.
- `key.events(before, { signal })` starts strictly after `before.seq`
  in `before.session`. Pass an earlier `Status`. Use `for await` and
  `break` when done. A non-contiguous journal gives `gap`.
- `await key.expectEvent("step", s => key.step(s))` captures the cursor
  before the callback. It waits for the event **and** callback, then
  returns the event. Pass the supplied signal to the callback's work.
  It is aborted on exit. Optional `kind` and `purpose` filter the event
  fields. Use `"waiting"` for button presence and `"prompt"` for a display.
- An optional [schedule](#schedule) runs against the original attachment.
  The deadline covers the trigger, observation and scheduled operation.
  [Compare the live event and the journal](operations.md#observe-the-first-event-without-racing-it).

### Control and inspection

```text
control<T>(fn: (key: Device) => Promise<T>, signal?: AbortSignal): Promise<T>;
takeControl(signal?: AbortSignal): Promise<Status>;
resume(signal?: AbortSignal): Promise<Status>;
pause(options?: Options): Promise<void>;
pin(purpose: string): Locator;
confirmation(purpose: string): Locator;
selection(purpose: string): Locator;
presence(): Locator;
```

`key.control(fn, signal)` claims input, renews it every five seconds,
calls `fn(key)` and releases it in `finally`. It returns the callback's
result. A nested or competing claim can give `busy`. Pass the signal to
work inside the callback too. A [locator](#locator) acquires its own
claim. Use a direct request when holding a claim yourself.

The following example targets the observed token. Its result checks
delivery and closure of that particular prompt.

```ts
import assert from "node:assert/strict"
import { Emulator, deadline } from "@cfb-key/sdk"

const owner = await Emulator.start({ board: "display", exportOnly: true })
try {
  const key = owner.device
  const p = await key.selection("onboarding").wait({ timeout: 30_000 })
  assert.ok(p.actions.includes("select") && p.choices?.includes("skip"))
  const signal = deadline({ timeout: 15_000 })
  const event = await key.expectEvent("prompt-closed", async s => {
    const result = await key.control(k => k.request<unknown>("select", {
      session: p.session, attachment: p.attachment, request: p.request, choice: "skip",
    }, s), s)
    assert.deepEqual(result, { delivered: true })
  }, { signal })
  assert.equal(event.request, p.request)
} finally {
  await owner.close()
}
```

`takeControl()` revokes a competing controller using the observed
control epoch. Acquire a new claim separately. `pause()` waits for a
human to resume and rejects with `unsupported` when `CI` is nonempty.
A change of request, attachment or breakpoint gives `stale`. `resume()`
targets the current pause. Use a guarded `request` with `pause_id` to
target a specific one. Firmware timeouts continue during inspection.

### USB and restore

```text
disconnect(signal?: AbortSignal): Promise<Status>;
connect(signal?: AbortSignal): Promise<Status>;
powerCycle(signal?: AbortSignal): Promise<Status>;
cycle(count?: number, signal?: AbortSignal, intervalMs?: number, timeoutSeconds?: number): Promise<Status>;
cancelCycle(signal?: AbortSignal): Promise<Status>;
restore(signal?: AbortSignal): Promise<Status>;
```

| Call | What changes |
| --- | --- |
| `disconnect()` then `connect()` | Reimports a local device. Reopen handles after the attachment changes |
| `powerCycle()` | Restarts the worker and refreshes USB. Device storage persists |
| `cycle(2, undefined, 500, 60)` | Two reconnects, no caller signal, 500 ms interval, total 60 s. Defaults 1, 0 ms and 3600 s. Limits 1–1000, 0–60000 ms and 1–86400 s |
| `cancelCycle()` | Request cancellation from another client. The original call can reject with `cancelled`. Aborting a local signal alone does not stop the owner series |
| `restore()` | Reboot a disposable key from its initial private state. Persistent keys require [saved restore](#saveddevice) |

These methods resolve with status. Check the new paths
before reopening the client. [Run a real disconnect](operations.md#trace-a-disconnect)

### Pixels and reports

```text
frame(safe?: boolean, signal?: AbortSignal): Promise<Buffer<ArrayBuffer>>;
compareScreen(path: string, options?: {
    update?: boolean;
    diff?: string;
    masks?: number[][];
    signal?: AbortSignal;
}): Promise<void>;
startRecording(directory: string, signal?: AbortSignal): Promise<string>;
stopRecording(signal?: AbortSignal): Promise<string>;
```

- `await key.frame(true)` reads 153,600 big-endian RGB565 bytes from a
  stable onboarding frame. Other screens can give `forbidden`. The
  default `safe=false` can expose private content.
- `await key.compareScreen(path, { update: true })` creates or replaces
  a 240 × 320 P6 PPM baseline using safe mode. Omit `update` to compare.
  `masks` contains integer `[x, y, width, height]` rectangles. Use the
  same masks for both runs. An out-of-range mask throws `RangeError`.
  Invalid PPM data gives `frame`. On `mismatch` the optional `diff` path
  receives the absolute pixel difference. Choose a new path or the file
  error can mask the mismatch. [Compare across SDKs](operations.md#compare-two-starts-of-the-display).
- `await key.startRecording(root)` creates a new interval and returns
  its directory. `await key.stopRecording()` finalizes the files and
  returns the same path. A client without a recording gets `state`.
  [Observe a report from a second client](operations.md#save-a-report-without-stopping-the-owner).

## after

```text
export function after(key: Device, event: string, action: TransportAction, trigger: (signal: AbortSignal) => unknown, options?: Options & {
    delay?: number;
}): Promise<Event>;
```

`await after(key, "step", "disconnect", s => key.step(s), { delay: 100 })`
runs a single transport action 100 ms after observing a marker. Delay
defaults to zero. The result is the triggering event. Invalid action
or delay gives `invalid`. A missing capability gives `unsupported`
before the trigger runs. Read status for the resulting attachment.

## Locator

```text
export class Locator {
    readonly kind: string;
    readonly purpose: string;
    constructor(key: Device, kind: string, purpose: string);
    wait(options?: Options): Promise<Prompt>;
    enter(pin: string, options?: Options): Promise<void>;
    choose(choice: string, options?: Options): Promise<void>;
    hold(options?: Options): Promise<void>;
    approve(options?: Options): Promise<void>;
    deny(options?: Options): Promise<void>;
    touch(options?: Options): Promise<void>;
}
```

A locator stores `kind` and `purpose`. Each call looks for that pair
again. `wait` returns the prompt without consuming it. An action
rechecks the token while waiting for a busy controller, claims input,
sends once and releases. A changed target can give `stale`. To answer
only a previously observed token use [control](#control-and-inspection).

| Factory | Typical action |
| --- | --- |
| `key.presence()` | `await target.touch()` or `await target.deny()` when offered |
| `key.pin("fido")` | `await target.enter(testPin)`. Use a string of 1–63 ASCII digits. The firmware enforces its own policy |
| `key.selection("onboarding")` | `await target.choose("skip")` if offered |
| `key.confirmation("save")` | `await target.approve()` or `await target.deny()` if offered |
| `key.confirmation("hold")` | `await target.hold()`. Other purposes reject with `unsupported` |

Construct through the device factories. `new Locator(key, kind, purpose)`
is the equivalent low-level form. A resolved action confirms delivery.
Check the result in the [application](operations.md#match-real-usb-replies).

## Button

```text
export class Button {
    constructor(key: Device);
    pressed(signal?: AbortSignal): Promise<boolean>;
    down(signal?: AbortSignal): Promise<void>;
    up(signal?: AbortSignal): Promise<void>;
    close(): Promise<void>;
    click(options?: {
        count?: number;
        duration?: number;
        interval?: number;
        signal?: AbortSignal;
    }): Promise<void>;
    hold(duration: number, signal?: AbortSignal): Promise<void>;
}
```

Use `key.button` on a connected manual button key launched with
`freeButton: true`. `pressed()` reads the level and can reject with
`unsupported`. `click({ count: 2 })` sends two pulses. Defaults are one
120 ms pulse and a 160 ms gap. `hold(1500)` holds for 1.5 s. Use
1–10 clicks, duration 20–10000 ms and interval 20–5000 ms, with total
time at most 10000 ms.

`down()` reserves a held press. A second call renews the lease.
Use `up()` in `finally` with a fresh signal. An unmatched release
rejects with `stale`. `close()` yields a remaining lease.
[Physical button examples](operations.md#button-levels-and-panel-pixels)
