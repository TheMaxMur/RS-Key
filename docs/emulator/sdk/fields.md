<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->


# Options and records

A CI job reports `listening=true` and `ready=false`. Did the key fail
to start? For a USB/IP server waiting for an external client, those
values describe a normal startup. For a test about to open a reader,
they tell you to check the import first.

## Read the owner before opening a client

These two programs use a fresh key without importing USB. Run either
from a directory with the [Python](python.md) or [Node](node.md) package
installed. The launcher must be on PATH. The printed session changes
on each run. No host HID path is expected.

```python
from rs_key import Emulator

owner = Emulator(export_only=True, timeout=60)
with owner as key:
    s = key.status()
    assert s.process and s.listening and not s.usb
    assert s.hid is None
    caps = key.capabilities()
    assert caps.transport == "usbip"
    print(s.session, s.attachment, caps.backend, s.export_port)
    with Emulator.attach(owner.control) as observer:
        assert observer.status().session == s.session
    assert key.status().listening
```

```js
import assert from "node:assert/strict"
import { Emulator, deadline } from "@rs-key/sdk"

const owner = await Emulator.start({exportOnly: true, timeoutSeconds: 60})
try {
  const key = owner.device
  const s = await key.status(deadline({timeout: 5000}))
  assert.ok(s.process && s.listening && !s.usb)
  assert.equal(s.hid, null)
  assert.equal(s.transport, "usbip")
  console.log(s.session, s.attachment, s.backend, s.export_port)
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

Python stores `backend`, `transport` and `actions` on
`s.capabilities`. Node puts them on `s`. In Node the **options** use
camel case, while the **response** keeps fields such as `export_port`.
A missing optional property can mean the owner did not report it.
Require positive evidence before opening an interface.

## Choose a launch option

Each row shows **one** choice. Paths are local to the launching
process. Submit the choices together in `Emulator(...)` or in the
object passed to `Emulator.start({...})`. Python asyncio accepts the
same settings as sync Python. For Node types see
[EmulatorOptions](typescript-api.md#emulatoroptions).

| Python example | Node example | When to set it |
| --- | --- | --- |
| `launcher="/opt/bin/rsk-emu"` | `launcher: "/opt/bin/rsk-emu"` | Select a particular installation. A missing executable fails before the owner can answer |
| `home=tmp` | `home: tmp` | Use a job-specific library. Pass it again on lookup and attach by name |
| `control=path` | Owner chooses its path | Pick a fresh private endpoint. To **join** an owner use `Emulator.attach(path)` instead |
| `device="alice"` | `device: "alice"` | Persist changes in a stopped library entry. A running entry has a writer already |
| `snapshot="clean"` | `snapshot: "clean"` | Discard changes on close. Choose one of device and snapshot |
| `store="disk"` | `store: "disk"` | Keep changes in a managed directory until you remove it |
| `restore="seed"` | `restore: "seed"` | Start from a copy of a prepared directory. Leave the baseline intact |
| `backend="picoem"` | `backend: "picoem"` | Boot firmware on the emulated RP2350. Default `native` runs applets in a worker |
| `board="display"` | `board: "display"` | Use the screen on a fresh key. The button board is `default`. A profile or restore supplies its own board |
| `profile="key.toml"` | `profile: "key.toml"` | Provision initial values. Editing the file cannot change a running device |
| `secrets="secrets.toml"` | `secrets: "secrets.toml"` | Supply a private TOML file alongside `profile` |
| `features=["fido-conformance"]` | `features: ["fido-conformance"]` | Select Cargo features. Python also accepts a comma-separated string. Check the dependency closure |
| `revision=commit` | `revision: commit` | Build from a trusted source revision. A tag can move |
| `cache=cache_dir` | `cache: cacheDir` | Reuse artifacts across jobs with the same trust boundary |
| `build_id=chosen` | `buildId: chosen` | Pin a cached build. A missing entry cannot be selected by ID |
| `offline=True` | `offline: true` | Refuse a network fetch. Supply the source and build dependencies locally |
| `image=elf` | `image: elf` | Use a matching combined firmware ELF with Picoem. Omit source selectors |
| `auto=True` | `auto: true` | Approve presence automatically for this session. Omit in refusal tests |
| `auto=True, auto_touch_ms=300` | `auto: true, autoTouchMs: 300` | Give the client time to observe pending presence before approval |
| `free_button=True` | `freeButton: true` | Allow physical gestures outside a named request on a button key |
| `pcsc=True` | `pcsc: true` | Wait for local reader enumeration. Requires CCID and a local import |
| `sudo_usbip=True` | `sudoUsbip: true` | Use the Linux import helper under sudo. Check privileges before starting an unattended job |
| `export_only=True` | `exportOnly: true` | Start a USB/IP listener for a separate importer |
| `usbredir=socket_path` | `usbredir: socketPath` | Let a VM connect through a private socket. Choose one transport |
| `timeout=60` | `timeoutSeconds: 60` | Allow 60 seconds for startup. Individual observations have their own deadline |
| `record=folder` | `record: folder` | Create a recording under a private root. Wait for finalization before collecting it |

A missing variant, a conflicting board and an unavailable transport
all fail before a useful USB conversation. Check [build selection](../builds.md),
[profile inputs](../profiles.md) and [host prerequisites](../troubleshooting.md)
in that order. Avoid retrying a provisioning command on a half-written
directory. Inspect the error and keep the original copy.

## Work with a stopped directory

Use this route if the test already manages private directories.
For named keys and independent library snapshots see
[the library example](operations.md#create-a-baseline-you-can-use-twice).
This example keeps the managed store and its baseline under a temporary directory.

```python
from pathlib import Path
from tempfile import TemporaryDirectory
from rs_key import DeviceError, Emulator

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

```js
import assert from "node:assert/strict"
import { mkdtemp, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Emulator } from "@rs-key/sdk"

const root = await mkdtemp(join(tmpdir(), "rsk-example-"))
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

Here `prepare` provisions a baseline without running the client.
Supply a profile and an unused destination. A stopped owned store also supports
`await owner.snapshot(path)` after `await owner.close()`. Python
`owner.snapshot(path)` returns `None` and Node resolves to `void`.
Attaching a borrowed client never transfers ownership of the store.

## Build before starting a key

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
`exc.results`. In Node preserve the original rejection, including
any launcher output. Keep paths and build logs private. Check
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
| `s.usb`, `s.ready` | Check local connection and readiness. Verify external import in the other OS |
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

For library inventory, read `entry.id` and `entry.kind` before
selecting `entry.name`. In Node, `entry.description`, `entry.process`
and `entry.backend` are optional. In Python a row is a mapping, for
example `entry["id"]` and `entry.get("description")`. Re-list after
renaming a snapshot. Mutating a returned row changes only the local copy.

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
