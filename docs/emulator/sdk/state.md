<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Repeat a test with isolated state

You registered Alice once. How do you run a sign-in test twice without
the first attempt changing the second? Save the registered key as a
snapshot and start a fresh copy for each test.

| What should survive the test? | Use |
| --- | --- |
| The configuration, with no registration | Create a new key from a [profile](../profiles.md) |
| The registration, with each test starting at the same point | `saved.snapshot("enrolled")` once, then `snapshot.fork()` for each trial |
| Changes made during a trial | `snapshot.create("spare")`, then start and stop `spare` as a saved key |
| An existing key's identity in the library, with its files replaced | [Restore to the stopped key](#restore-and-undo-without-usb). Keep the automatic backup |

If you have no USB/IP driver, start with [restore and undo](#restore-and-undo-without-usb).
To check which key your application can open, [reconnect both interfaces](#reopen-after-a-disconnect).

## Include a registration

The following test registers one discoverable credential through FIDO
HID. It signs in twice on fork A, closes it, then signs in once on
fork B. Each sign-in uses a fresh challenge. The client verifies the
signature before checking the counter in the signed data.

[![The enrolled snapshot supplies both trials. The first fork signs with counters 1 and 2. A fresh fork signs with 1 again. The client keeps the registration separately.](../../images/emulator/fork-counters.svg)](../../images/emulator/fork-counters.svg)

**Why a discoverable credential?** The test asks for `rk=true` so
RS-Key stores the credential and tracks its counter on the key. A
non-resident credential in this build can keep reporting zero. Distinct
session IDs alone would only prove that two sessions ran.

### Prepare the client

1. Set up [local USB import](../overview.md#start-here) and
   [direct FIDO access](../integrations.md#how-the-client-chooses-the-fido-device).
   Disconnect physical security keys and close applications that might
   send requests. The test answers button prompts on its own key.
2. Save [usb.toml](../examples/usb.toml) and
   [fido_counter.py](../examples/fido_counter.py) together. The profile
   exposes only FIDO HID. Keep manual touch enabled.
3. Save **one** of the drivers below in that directory. Use a Python
   environment with `python -m pip install "fido2>=2,<3"` for the sample
   client. The TypeScript driver can use the same client without the
   Python SDK.

Each driver owns a temporary library and a separate temporary directory
for the client's `alice.bin`. This file holds the credential ID and
public registration data. Both directories disappear on normal exit.

## Python

Install the [Python SDK](python.md#install-in-your-project) and save
[fork_login.py](../examples/fork_login.py).

```sh
python fork_login.py native
```

This is the part of the driver that manages key state. `run_client`
[waits for the button request](input.md#python) and checks the process
exit code. Leaving `saved.start()` stops the key before the snapshot.
The inner loop deliberately stays on the same live fork.

```python
{{#include ../examples/fork_login.py:35:49}}
```

## asyncio

Save [fork_login_async.py](../examples/fork_login_async.py) with the
same client and profile. It uses `rs_key.async_api` from the same package.

```sh
python fork_login_async.py native
```

`create` and `snapshot` return awaitables. `start` and `fork` give
you async context managers. Keep the two trials sequential on a shared
USB host. The application and the button handler can still make
progress concurrently within one trial.

```python
{{#include ../examples/fork_login_async.py:37:50}}
```

## TypeScript

Set up the [ES module project](node.md#install-in-another-project).
Save [fork-login.ts](../examples/fork-login.ts). Compile it beside
`fido_counter.py` and `usb.toml`. If needed, set `PYTHON` to the
interpreter that has `fido2` installed.

```sh
npx tsc --strict --target ES2022 --module NodeNext --types node fork-login.ts
node fork-login.js native
```

`runClient` starts the application and [answers its exact request](input.md#typescript).
Each `finally` closes the resource created just above it. Closing the
outer library while a saved key is running can fail with `busy`.

```ts
{{#include ../examples/fork-login.ts:48:}}
```

### Check the outcome

Replace `native` with `picoem` in any of the three commands to exercise
the firmware. Each command registers once per invocation. Both forks
must report the requested backend.

[![Python on Native and TypeScript on Picoem both register once and verify signatures with counters 1, 2 and 1](../../images/emulator/fork-counters.png)](../../images/emulator/fork-counters.png)

| Observation | What to check |
| --- | --- |
| A reports `1, 2` and B reports `1` | Both started from the saved registration. A advanced its own counter |
| `Expected counter 1, got 3` | Check whether both trials reopened the same mutable copy. We reproduced this by creating one `spare` and starting it twice |
| Every assertion returns zero | Check that the registration requested a discoverable credential and that the tested build maintains its counter |
| The key answers, but the site cannot find Alice | Restore the site's matching account data. Check the relying party ID and credential ID |
| The second trial has no HID path | Close the previous owner, then read the current attachment and [reopen the interface](#reopen-after-a-disconnect) |

A snapshot does **not** rewind the relying party. This sample compares
each counter with the expected value for that trial. A real server may
flag a repeated value. Isolate the test accounts or reset the matching
server fixture between trials. Keep the server's counter checks enabled.

### Keep the snapshot for tomorrow

Use a private library instead of `Library.temporary()`. Choose a new
directory per worker. On Windows let the emulator create the final
directory so it can set its permissions.

| Operation | Python | TypeScript |
| --- | --- | --- |
| Open a persistent library | `lib = Library(home=path)` | `const lib = new Library({ home: path })` |
| Find the saved device | `saved = lib.get("alice")` | `const saved = await lib.get("alice")` |
| Look up a snapshot by name | `snap = lib.snapshot("enrolled")` | `const snap = await lib.snapshot("enrolled")` |
| Keep changes in a new key | `spare = snap.create("spare")` | `const spare = await snap.create("spare")` |

Keep the client's registration file separately if you adapt this
example. The sample refuses to overwrite an existing registration.
On subsequent runs, open the existing snapshot and skip registration.
Renaming or deleting the source key leaves a named snapshot available.
Keep the library private. Copies contain the same credential material.

## Restore and undo without USB

Use a disposable library for this exercise. Save
[pin.toml](../examples/pin.toml) in the working directory. Create one
configured key and a blank target. Restore the configured state to
`spare`, then undo the change using the exact backup ID returned by
restore. Both programs compare the stored file hashes after **each**
operation and require the target device ID to stay the same.

**Python.** Save as `undo.py` and run `python undo.py native`.

```python
import sys
from rs_key import Library

backend = sys.argv[1]
with Library.temporary() as lib:
    saved = lib.create("alice", backend=backend, profile="pin.toml")
    baseline = saved.snapshot("configured")
    target = lib.create("spare", backend=backend)
    before = target.snapshot("blank")
    if baseline.info["hashes"] == before.info["hashes"]:
        raise RuntimeError("Expected distinct starting states")

    def restore(source, label, expected):
        result = target.restore(source, confirm=True)
        if result["cleanup_pending"] or result["device"]["id"] != target.id:
            raise RuntimeError("Inspect the restore result")
        if target.snapshot(label).info["hashes"] != expected.info["hashes"]:
            raise RuntimeError("Wrong files after restore")
        print(label, "verified")
        return result["backup"]["id"]

    backup = restore(baseline.id, "restored", baseline)
    restore(backup, "undone", before)
```

**TypeScript.** Save as `undo.ts`. The snapshot metadata includes
`hashes` in this build. Check the field at runtime because the SDK's
shared entry type only declares the common fields.

```ts
import assert from "node:assert/strict"
import { Library, type Snapshot } from "@rs-key/sdk"

function hashes(snapshot: Snapshot) {
  const info = snapshot.info
  assert.ok("hashes" in info && info.hashes)
  return info.hashes
}

const backend = process.argv[2]
if (backend !== "native" && backend !== "picoem") throw new Error("Choose a backend")
const lib = await Library.temporary()
try {
  const saved = await lib.create("alice", { backend, profile: "pin.toml" })
  const baseline = await saved.snapshot("configured")
  const target = await lib.create("spare", { backend })
  const before = await target.snapshot("blank")
  assert.notDeepEqual(hashes(baseline), hashes(before))

  async function restore(source: string, label: string, expected: Snapshot) {
    const result = await target.restore(source, true)
    assert.equal(result.cleanup_pending, false)
    assert.equal(result.device.id, target.id)
    assert.deepEqual(hashes(await target.snapshot(label)), hashes(expected))
    console.log(label, "verified")
    return result.backup.id
  }

  const backup = await restore(baseline.id, "restored", baseline)
  await restore(backup, "undone", before)
} finally {
  await lib.close()
}
```

```sh
npx tsc --strict --target ES2022 --module NodeNext --types node undo.ts
node undo.js native
```

Expect `restored verified` followed by `undone verified`. Repeat with
`picoem` to test that backend's stored files. An undo creates its own
backup. In a persistent library, keep the backup ID and inspect
[cleanup_pending](../snapshots.md#restore-deliberately) before doing
anything else. If it is true, the replacement has already happened.
Do not repeat the restore to clear the warning.

## Reopen after a disconnect

Use a default key here. The FIDO-only profile above has no card reader.
Enable PC/SC at launch, then take both `hid` and `reader` from one
status record. Two keys may have the same product name. Never pick
the first HID device or reader returned by the OS.

### Open both interfaces from Python

Save [reopen.py](../examples/reopen.py) in a project with the Python
SDK and [PC/SC support](../integrations.md#select-piv-with-pcsc).

```sh
python -m pip install "fido2>=2,<3" pyscard
python reopen.py native
```

The program reads **GetInfo**, selects PIV and closes both handles.
It disconnects the key, waits up to ten seconds for the old HID path
and reader to disappear from the OS, then reconnects and repeats both
operations. A reused reader name is fine once you have seen it disappear.

### Check the attachment from TypeScript

Save as `reopen.ts`. This version checks the interfaces reported by
the owner. Put your own client calls before disconnection and after
rediscovery. Open `next.hid` and `next.reader` afresh even if their text
matches the old values.

```ts
import assert from "node:assert/strict"
import { Emulator } from "@rs-key/sdk"

const backend = process.argv[2]
if (backend !== "native" && backend !== "picoem") throw new Error("Choose a backend")
const owner = await Emulator.start({ backend, pcsc: true })
try {
  const key = owner.device
  const first = await key.ready({ timeout: 30_000 })
  assert.ok(first.hid && first.reader)
  await key.expectEvent("disconnected", signal => key.disconnect(signal),
    { timeout: 30_000 })
  const unplugged = await key.status()
  assert.equal(unplugged.hid, null)
  assert.equal(unplugged.reader, null)

  await key.connect(AbortSignal.timeout(30_000))
  const next = await key.ready({ timeout: 30_000 })
  assert.equal(next.session, first.session)
  assert.ok(next.attachment > first.attachment && next.hid && next.reader)
  console.log("Attachment", first.attachment, "to", next.attachment)
} finally {
  await owner.close()
}
```

```sh
npx tsc --strict --target ES2022 --module NodeNext --types node reopen.ts
node reopen.js native
```

[![After the old interfaces disappear Python reopens FIDO and PIV on attachment 2. Node checks that the attachment advances.](../../images/emulator/sdk-reopen.png)](../../images/emulator/sdk-reopen.png)

A reconnect preserves `session` and advances `attachment`. A new
fork starts another session. Discard old event cursors and request
tokens when switching sessions. For parallel runs, use independent
libraries and USB consumers. Two exports on different ports can still
represent keys with the same USB identity.
