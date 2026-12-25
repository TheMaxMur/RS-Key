<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Options and records

A test reports `listening=true` and `ready=false`. On an export-only
key this can be the expected result for the entire session. A local
FIDO test needs a usable `hid` path. A test inside a VM must check
the guest's device list.

[Launch options](#choose-a-launch-option) · [Timeouts](#choose-a-time-budget) ·
[Directory snapshots](#work-with-a-stopped-directory) · [Build probes](#build-before-starting-a-key) ·
[Status](#read-a-status-record) · [Events and prompts](#pair-an-event-with-a-prompt) ·
[Library results](#inspect-a-saved-object) · [Errors](#when-the-control-socket-disappears)

## Read the owner before opening a client

Run either [complete example](operations.md#run-the-examples) without
an importer. Both attach a second client to the same live session,
close it, then check that the owner still responds. The session and
port change on each run.

```python
from cfb_key import Emulator

owner = Emulator(export_only=True, timeout=60)
with owner as key:
    s = key.status()
    assert s.process and s.listening and not s.usb
    assert s.hid is None
    caps = key.capabilities()
    assert caps.transport == "usbip"
    assert not s.ready and s.export_port
    assert (s.build or {}).get("interfaces")
    print(caps.backend, caps.transport, "listening", s.listening, "ready", s.ready)
    with Emulator.attach(owner.control) as observer:
        assert observer.status().session == s.session
    assert key.status().listening
```

```ts
import assert from "node:assert/strict"
import { Emulator, deadline } from "@cfb-key/sdk"

const owner = await Emulator.start({exportOnly: true, timeoutSeconds: 60})
try {
  const key = owner.device
  const s = await key.status(deadline({timeout: 5000}))
  assert.ok(s.process && s.listening && !s.usb)
  assert.equal(s.hid, null)
  assert.equal(s.transport, "usbip")
  assert.equal(s.ready, false)
  assert.ok(s.export_port)
  assert.ok(Array.isArray(s.build?.interfaces) && s.build.interfaces.length > 0)
  console.log(s.backend, s.transport, "listening", s.listening, "ready", s.ready)
  const observer = await Emulator.attach(key.socket)
  try {
    assert.equal((await observer.device.status()).session, s.session)
  } finally {
    await observer.close()
  }
  assert.ok((await key.status()).listening)
} finally {
  await owner.close()
}
```

Expect `native usbip listening True ready False` in Python and
`native usbip listening true ready false` in Node. The key has a USB
configuration in `build.interfaces` even though its owner monitors no
local paths in `interfaces`.

Python stores `backend`, `transport` and `actions` on
`s.capabilities`. Node puts them on `s`. In Node the **options** use
camel case, while the **response** keeps fields such as `export_port`.
A missing optional property can mean the owner did not report it.
Require positive evidence before opening an interface.

## Choose a launch option

Start with no options for a new temporary Native key, manual
presence on a button board and local USB/IP import. Boolean flags
default to false. Omit unused paths. Python accepts strings and
`Path` objects for filesystem paths. TypeScript takes strings.
Resolve relative paths from the launching process's working directory.

Pass Python options to `Emulator(...)` in either client. For TypeScript
pass an [EmulatorOptions](typescript-api.md#emulatoroptions) object to
`Emulator.start`. Each row below shows a separate choice.

### Executable and storage

| Python example | TypeScript example | When to set it |
| --- | --- | --- |
| `launcher="/opt/bin/cfbk-emu"` | `launcher: "/opt/bin/cfbk-emu"` | Default `cfbk-emu` on PATH. Select an executable, without flags or shell quoting |
| `home=tmp` | `home: tmp` | Override `CFBK_EMU_HOME` for this client. Use the same library for lookup and attach by name |
| `control=path` | Owner chooses its path | Python only. Omit for a supervised temporary endpoint. Use `Emulator.attach(path)` to join an owner |
| `device="alice"` | `device: "alice"` | Persist changes in a stopped library entry. A running entry has a writer already |
| `snapshot="clean"` | `snapshot: "clean"` | Discard changes on close. Choose one of device and snapshot |
| `store="disk"` | `store: "disk"` | Keep changes in a managed directory until you remove it |
| `restore="seed"` | `restore: "seed"` | Start from a copy of a prepared directory. Leave the baseline intact |

Use one storage mode at a time. A saved key or snapshot already
specifies the board, firmware and identity. Use `profile` and `board`
only when configuring a new key. For directory workflows, see
[stopped stores](#work-with-a-stopped-directory).

### Firmware and board

| Python example | TypeScript example | What changes |
| --- | --- | --- |
| `backend="picoem"` | `backend: "picoem"` | Boot firmware on the emulated RP2350. Default `native` runs applets in a worker |
| `board="display"` | `board: "display"` | Use the screen on a fresh key. The button board is `default`. A profile or restore supplies its own board |
| `profile="key.toml"` | `profile: "key.toml"` | File or `@name` from the library. Implies the board. Editing it cannot change a running device |
| `secrets="secrets.toml"` | `secrets: "secrets.toml"` | Supply a private TOML file alongside `profile` |
| `features=["fido-conformance"]` | `features: ["fido-conformance"]` | Select Cargo features. Python also accepts a comma-separated string. Check the dependency closure |
| `revision=commit` | `revision: commit` | Build from a trusted source revision. A tag can move |
| `cache=cache_dir` | `cache: cacheDir` | Reuse artifacts across jobs with the same trust boundary |
| `build_id=chosen` | `buildId: chosen` | Pin a cached build. A missing entry cannot be selected by ID |
| `offline=True` | `offline: true` | Refuse a network fetch. Supply the source and build dependencies locally |
| `image=elf` | `image: elf` | Use a matching combined firmware ELF with Picoem. Omit source selectors |

Use `"both"` only for `doctor` and `build`. A start needs one backend.
Use a [profile](../profiles.md) to share a configuration. The SDK
forwards choices to the launcher. A type-correct option can still
conflict with its neighbors.

### Input and transport

| Python example | TypeScript example | What changes |
| --- | --- | --- |
| `auto=True` | `auto: true` | Approve presence automatically for this session. Omit in refusal tests |
| `auto=True, auto_touch_ms=300` | `auto: true, autoTouchMs: 300` | Delay from 0 ms after a pending request. Requires `auto`. The key can still time out |
| `free_button=True` | `freeButton: true` | Enable gestures on a manual button key. Conflicts with `auto` |
| `pcsc=True` | `pcsc: true` | Wait for local reader enumeration. Requires CCID and a local import |
| `sudo_usbip=True` | `sudoUsbip: true` | Use the Linux import helper under sudo. Check privileges before starting an unattended job |
| `export_only=True` | `exportOnly: true` | Serve a separate importer. Omit `pcsc` and `sudo_usbip` for either external transport |
| `usbredir=socket_path` | `usbredir: socketPath` | Let a VM connect through a private socket. Choose one transport |
| `timeout=60` | `timeoutSeconds: 60` | Allow 60 seconds for startup. Individual observations have their own deadline |
| `record=folder` | `record: folder` | Create a recording under a private root. Wait for finalization before collecting it |

A missing variant, a conflicting board and an unavailable transport
all fail before a useful USB conversation. Check [build selection](../builds.md),
[profile inputs](../profiles.md) and [host prerequisites](../troubleshooting.md)
in that order. Avoid retrying a provisioning command on a half-written
directory. Inspect the error and keep the original copy.

### Choose a time budget

| Operation | Python | TypeScript |
| --- | --- | --- |
| Startup and preparation | `timeout=420` seconds on either backend | Omit `timeoutSeconds` for the launcher's 90 s Native or 420 s Picoem. Both clients accept whole seconds from 1 to 3600 |
| Ready, prompts, locators, one-shot events, assertions | `timeout=180` seconds | `timeout: 180_000` ms for observations. Assertions belong to your test framework |
| Pause | `timeout=300` seconds | `timeout: 180_000` ms |
| Event page | `events(..., timeout=0)` returns immediately. Accepts 0–30 seconds | `events(from, options)` polls in 0.1 s pages. `options.timeout` bounds the iterator in ms |
| Scheduled action | `delay=0` seconds | `delay: 0` ms |
| Button click | `duration=120, interval=160` ms | `duration: 120, interval: 160` ms |
| USB series | `cycle(1, interval_ms=0, timeout=3600)` | `cycle(1, undefined, 0, 3600)`. In both, interval in ms, total in seconds |

For a launch command the Python subprocess timeout is `timeout + 60`
seconds. Node gives the child `max(420, timeoutSeconds) + 60` seconds
with a minimum of 480. That extra time allows the process to finish
after the device budget expires.

These budgets apply to different layers. The owner accepts a series
lasting up to 86,400 seconds. A single Python control exchange has a
420 s limit and Node sets a 420 s socket inactivity timeout. For long
jobs run shorter batches and check the owner before restarting an
interrupted series. A client timeout cannot cancel an accepted input.
[Cancellation and claims](input.md#set-the-right-deadline)

## Work with a stopped directory

Use this route if the test already manages private directories.
For named keys and independent library snapshots see
[the library example](operations.md#create-a-baseline-you-can-use-twice).
This example keeps the managed store and its baseline under a temporary directory.

```python
from pathlib import Path
from tempfile import TemporaryDirectory
from cfb_key import DeviceError, Emulator

with TemporaryDirectory() as tmp:
    root = Path(tmp)
    owner = Emulator(store=root / "live", export_only=True)
    with owner as key:
        assert key.status().listening
        try:
            owner.snapshot(root / "too-early")
        except DeviceError as exc:
            assert exc.code == "state"
        else:
            raise AssertionError("a live store was copied")
    owner.snapshot(root / "seed")
    with Emulator(restore=root / "seed", export_only=True) as fork:
        assert fork.status().listening
```

```ts
import assert from "node:assert/strict"
import { mkdtemp, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Emulator } from "@cfb-key/sdk"

const root = await mkdtemp(join(tmpdir(), "cfbk-example-"))
try {
  const seed = join(root, "seed")
  const profile = join(root, "profile.toml")
  await writeFile(profile, "version = 1\n")
  await Emulator.prepare(seed, {backend: "native", profile})
  const owner = await Emulator.start({restore: seed, exportOnly: true})
  try {
    assert.ok((await owner.device.status()).listening)
  } finally {
    await owner.close()
  }
} finally {
  await rm(root, {recursive: true, force: true})
}
```

Python takes a copy after the first session. The deliberate early
snapshot must fail with `state`. Node builds a starting point straight
from a minimal version 1 profile. Both trials start with `restore`.
A later `key.restore()` resets a disposable trial to its own starting
point. [Saved-key restore](state.md#restore-and-undo-without-usb)
instead replaces the files of a stopped library entry.

For `prepare` supply a profile and an unused destination. A stopped owned store also supports
`await owner.snapshot(path)` after `await owner.close()`. Python
`owner.snapshot(path)` returns `None` and Node resolves to `void`.
Attaching a borrowed client never transfers ownership of the store.

## Build before starting a key

Check the selected variant before provisioning a device. These probes
inspect both bundled backends with external import. They leave the
library unchanged. Remove the export-only option to require the
local import path.

```python
from cfb_key import Emulator

report = Emulator("both", export_only=True).doctor()
for name in ("native", "picoem"):
    row = report["backends"][name]
    print(name, "can start", row["run_ready"])
    for issue in row["issues"]:
        print(issue["code"], issue["detail"])
if not report["ok"]:
    raise SystemExit("Check the selected artifacts and transport")
```

```ts
import assert from "node:assert/strict"
import { Emulator } from "@cfb-key/sdk"

const report = await Emulator.doctor({ backend: "both", exportOnly: true })
for (const name of ["native", "picoem"]) {
  const row = report.backends[name]
  console.log(name, "can start", row.run_ready)
  for (const issue of row.issues) console.log(issue.code, issue.detail)
}
assert.equal(report.ok, true)
```

`host` describes the local import helper. `diagnosis` can explain
a missing helper even when export works. Each backend reports
`artifact_ready` and `run_ready`. Set `build` or pass `source` to
check `build_ready`. Otherwise it can be null. In build mode `ok`
summarizes build readiness instead of run readiness. Read
`issues[].code` for branching and `issues[].detail` for the operator.

A host can run the packaged image and still lack the compiler for a
custom build. Read `host` and `backends` separately. Use `source` for
the path of a checkout you trust. Run `build` only after reviewing
that checkout. It can execute its build scripts.

| Python | Node | Result, lifetime and failure |
| --- | --- | --- |
| `Emulator().doctor()` | `await Emulator.doctor()` | JSON probe. Read `diagnosis` even when the call returns normally. No key starts |
| `Emulator(offline=True).doctor(build=True, source=src)` | `await Emulator.doctor({offline: true, build: true, source: src})` | Inspect the local inputs. A missing tool or variant can appear in the report |
| `Emulator(features=["strict-up"]).build(source=src)` | `await Emulator.build({features: ["strict-up"]}, src)` | JSON build results. The cache outlives the caller. A failed build can leave other variants usable |
| `Emulator(profile=path).prepare(seed)` | `await Emulator.prepare(seed, {profile: path})` | JSON result and a private directory on disk. A reused destination fails |

In Python, a failed build with structured output raises
`DeviceError` with `code == "build"` and the per-build rows in
`exc.results`. In Node a failed build with JSON output adds `results` to the child
process error. Narrow the caught value before accessing it. Keep paths and build logs private. Check
[which variant was selected](../builds.md) on the running key too.

## Read a status record

Take a new `s = key.status()` or `const s = await key.status()` after
each change. Reading a field does no I/O. A record you keep after
a disconnect still describes the old connection.

| Read | Decision |
| --- | --- |
| `s.name`, `s.device_id` | Use the name to locate the running key. Match the saved device ID if present. A temporary key can lack a saved ID |
| `s.session`, `s.attachment`, `s.seq` | Compare session first, then attachment. Use the sequence as a cursor only in that session |
| `s.process`, `s.listening` | A running owner and an exported USB device are separate milestones. If the endpoint is gone, the status call itself can fail |
| `s.usb`, `s.ready` | `usb` shows a connection, including an external one. `ready` requires a local import. Check the other OS for external access |
| `s.export_port` | Use the current USB/IP port for an external importer. A usbredir socket uses a path instead |
| `s.hid`, `s.otp_hid`, `s.reader` | Open the FIDO HID, OTP HID or PC/SC endpoint for this attachment. A null path cannot be opened |
| `s.interfaces`, `s.keyboard` | Compare expected interfaces with the key's keyboard support. An interface name alone does not establish host access |
| `s.build` | Compare the effective firmware variant with the requested one. Keep this metadata with a reproducer |
| `s.panel`, `s.touch_pending` | Check for a display and a pending touch. Read the prompt before issuing a gesture |
| `s.button` | True is pressed, false is released. Null means the free button level is unavailable |
| `s.request` | If present, re-read `key.prompt()` to see which action is allowed |
| `s.controller`, `s.control_epoch` | Check who owns input. A change of epoch invalidates a previous claim even if the label is unchanged |
| `s.paused`, `s.pause_id` | Identify this pause before resuming. Refresh the record after manual intervention |
| `s.fault`, `s.interrupted` | Look for a failed operation or an interrupted previous run. Follow [recovery](../recovery.md) before reusing state |
| `s.record` | Locate the current recording. An absent value means there is no directory to collect here |
| `s.control` in Node, `owner.control` in Python | Endpoint for another trusted local client. Sharing it gives access to the key |

Python's `Capabilities` record has `backend` (`native` or `picoem`),
`transport` (`usbip` or `usbredir`) and `actions`. In Node the first two
types are `Backend` and `Transport`. For example, check
`"cycle" in s.capabilities.actions` or `s.actions.includes("cycle")`
before offering a cycle. The action can still fail if another client
takes control first.

### Inspect the selected build

Read `s.build` when available. It describes the running instance.
For example, `s.build["interfaces"]` in Python and `s.build?.interfaces`
in TypeScript list configured functions such as `fido`, `ccid` and
`otp`. In TypeScript narrow the field before iterating it.

| Build fields | Use |
| --- | --- |
| `backend`, `board`, `target`, `version`, `control_api` | Identify the selected implementation, board, target and runtime contract |
| `vid`, `pid`, `interfaces` | Compare the USB identity and configured functions with the client's selection criteria |
| `presence`, `auto_touch_ms`, `presence_timeout_s` | Distinguish `manual`, `auto`, `button` and `panel`. Check the two time units |
| `features`, `enabled` | Compare requested features with those enabled after resolution |
| `requested_revision`, `revision`, `source_hash`, `sha256`, `build_id` | Record the source request, resolved revision and artifact identity when provided. A bundled build can lack a cache ID |

### Read an extra field

Both clients expose the decoded `result` of a raw request.
`key.request("status")` returns a mapping in Python.
`await key.request<unknown>("status")` in TypeScript requires narrowing.
For example, a second observer can read `series.completed` and
`series.count` during `cycle`. A null `series` means there is no
current series. Keep a separate record of completed trials.
Use typed `status()` for normal checks because it verifies the bound
session. A raw status request omits that guard.

## Pair an event with a prompt

The event stream tells you what happened. A `Locator` such as
`key.selection("onboarding")` finds a matching prompt when you use it.
A historical event cannot authorize input. If the current prompt is
absent, the request may already have expired.

| Read | How to use it |
| --- | --- |
| `e.event`, `e.seq` | For a `step` event, advance the cursor to `e.seq`. Compare `e.step` to the number returned by the trigger |
| `e.session`, `e.attachment` | Discard handles for a different connection. Stop using the cursor on a session change |
| `e.hid`, `e.reader` | Discover a new path after connect. Refresh status if either is absent |
| `e.down` | Check the direction of a button edge. False is a release |
| `e.attempt` | Identify the iteration in a connection series. Check completion separately |
| `e.controller`, `e.control_epoch`, `e.fault` | Refresh control and fault state before issuing the next action |
| `e.kind`, `e.purpose`, `e.request` | Match the expected prompt and token. These values can be absent on unrelated events |
| `p.session`, `p.attachment`, `p.request` | Compare with current status and the observed request immediately before answering |
| `p.kind`, `p.purpose` | Distinguish a selection for onboarding from a PIN entry or a confirmation |
| `p.choices`, `p.actions` | At onboarding, `skip` is a choice and `select` is the action. In Node handle absent choices with `p.choices ?? []` |

A Python scheduled subscription exposes its `transition` after
completion. Compare `t.action` with the requested action, `t.event`
with the trigger and `t.attachment` with the observed connection.
`t.elapsed` uses seconds and `t.clock` identifies the host clock.
[The disconnect example](operations.md#trace-a-disconnect) shows
what the Node helper returns instead.

For a live USB exchange also read `operation` and `request_seq`
from the [full journal row](operations.md#read-the-full-journal-row).
These fields are outside the typed `Event` surface. A typed record
is enough for most state transitions.

## Inspect a saved object

For library inventory, read `entry.id` and `entry.kind` before
selecting `entry.name`. In Node, `entry.description`, `entry.process`
and `entry.backend` are optional. In Python a row is a mapping, for
example `entry["id"]` and `entry.get("description")`. Re-list after
renaming a snapshot. Mutating a returned row changes only the local copy.

| Source | Shape and lifetime |
| --- | --- |
| `list()` | May include running temporary sessions. Use rows with an ID to select a saved key. `process` can change immediately |
| `profiles()` | Template metadata with `kind="profiles"`. Pass `@name` to provisioning |
| `snapshots()` | Frozen copies with `kind="snapshots"`. The source can disappear. A description is optional |
| `get(name)` | A saved entry with `kind="devices"`. A lookup by name can find a different key after a deletion |
| `saved.restore(...)` | `device.id` stays the same. Keep `backup.id` and inspect `cleanup_pending`. If true, inspect [recovery state](../recovery.md) before starting more work |

Library names are case-insensitive within each kind. Use 1–32 ASCII
letters, digits, hyphens or underscores, starting with a letter or
digit. [Reserved names](../library.md) include 32-digit hex IDs and
Windows device names. A description accepts up to 512 UTF-8 bytes
without control characters.

## When the control socket disappears

Use `Emulator.attach` for normal tests. For a low-level client,
`Device(path)` in Python or `new Device(socket)` in Node creates a
handle. Neither constructor starts the emulator. The owner's path can
be reused. Match the expected session before sending input. The Node
launcher calls `key.bind(session, recording)` to remember that identity
and optional recording path. Binding changes local state only.

- `key.close()` in Python releases button state and subscriptions.
  Exiting the owning context also stops the key. Node's
  `await owner.close()` closes the client and stops a key it started.
  Reading `owner.device` after close throws `DeviceError` with code `state`.
- `deadline({timeout: 5000, signal})` returns an AbortSignal in Node.
  The caller can cancel first. An expired deadline cannot undo a write
  already accepted by the owner.
- A Python `StaleRequest` means the request is no longer current.
  A `ProtocolError` indicates a problem interpreting the exchange.
  Catch these before their base class `DeviceError` if the distinction
  matters. In Node inspect `err.code` on a `DeviceError`.
- On `uncertain` the owner may already have performed the action.
  Preserve the exception, check status and read events before deciding
  whether to abandon the trial. A second PIN submission could consume
  another attempt. See [error codes](../reference/events.md#error-codes).
