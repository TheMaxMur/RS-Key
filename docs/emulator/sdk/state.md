<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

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
cfb-Key stores the credential and tracks its counter on the key. A
non-resident credential in this build can keep reporting zero. Distinct
session IDs alone would only prove that two sessions ran.

### Prepare the client

1. Set up [local USB import](../overview.md#start-here) and
   [direct FIDO access](../integrations.md#how-the-client-chooses-the-fido-device).
   Disconnect physical security keys and close applications that might
   send requests. The test answers button prompts on its own key.
2. Save [usb.toml](../reference/profile.md#expose-only-fido) and the client below,
   `fido_counter.py`, together. The profile exposes only FIDO HID.
   Keep manual touch enabled.
3. Save **one** of the drivers below in that directory. Use a Python
   environment with `python -m pip install "fido2>=2,<3"` for the sample
   client. The TypeScript driver can use the same client without the
   Python SDK.

<details id="fido-counter-py">
<summary><code>fido_counter.py</code> — store a registration and check the counter on each sign-in</summary>

```python
"""Store the public registration once and check a signed counter per sign-in."""

import argparse
from hashlib import sha256
import os
from pathlib import Path

from fido2.cose import ES256
from fido2.ctap2 import Ctap2
from fido2.hid import open_device
from fido2.webauthn import AttestedCredentialData, PublicKeyCredentialType

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("hid")
parser.add_argument("registration", type=Path)
action = parser.add_mutually_exclusive_group(required=True)
action.add_argument("--register", action="store_true")
action.add_argument("--expect", type=int, help="expected signature counter")
args = parser.parse_args()

rp = "example.test"
kind = PublicKeyCredentialType.PUBLIC_KEY
challenge = os.urandom(32)


def check(data):
    if data.rp_id_hash != sha256(rp.encode()).digest() or not data.is_user_present():
        raise SystemExit("Unexpected relying party or missing user presence")


with open_device(args.hid.encode() if os.name == "nt" else args.hid) as device:
    client = Ctap2(device)
    if args.register:
        result = client.make_credential(
            challenge, {"id": rp}, {"id": os.urandom(16), "name": "alice"},
            [{"type": kind, "alg": ES256.ALGORITHM}], options={"rk": True},
        )
        check(result.auth_data)
        credential = result.auth_data.credential_data
        if credential is None:
            raise SystemExit("Missing credential")
        with args.registration.open("xb") as file:
            file.write(credential)
        print("Registered one discoverable credential")
    else:
        credential = AttestedCredentialData(args.registration.read_bytes())
        reply = client.get_assertion(
            rp, challenge, [{"type": kind, "id": credential.credential_id}]
        )
        check(reply.auth_data)
        credential.public_key.verify(reply.auth_data + challenge, reply.signature)
        count = reply.auth_data.counter
        if count != args.expect:
            raise SystemExit(f"Expected counter {args.expect}, got {count}")
        print("Signature verified, counter", count)
```

</details>

Each driver owns a temporary library and a separate temporary directory
for the client's `alice.bin`. This file holds the credential ID and
public registration data. Both directories disappear on normal exit.

## Python

Install the [Python SDK](python.md#install-in-your-project) and save
this driver as `fork_login.py`.

<details id="fork-login-py">
<summary><code>fork_login.py</code> — register once and test two independent forks</summary>

```python
"""Register once, then sign in twice on one fork and once on a fresh fork."""

import argparse
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from cfb_key import Library

here = Path(__file__).resolve().parent


def run_client(key, registration, *args):
    status = key.wait("hid", timeout=30)
    cmd = [sys.executable, here / "fido_counter.py", status.hid, registration, *args]
    app = None
    try:
        with key.expect_prompt("presence", purpose="button", timeout=30) as seen:
            app = subprocess.Popen(cmd)
        if not seen.value.request:
            raise RuntimeError("Missing request token")
        key.presence().touch(request=seen.value.request, timeout=5)
        if app.wait(timeout=30):
            raise subprocess.CalledProcessError(app.returncode, cmd)
    finally:
        if app is not None and app.poll() is None:
            app.kill()
            app.wait()


def test_forks(backend):
    with TemporaryDirectory() as folder, Library.temporary() as library:
        registration = Path(folder) / "alice.bin"
        saved = library.create("alice", backend=backend, profile=here / "usb.toml")
        with saved.start() as key:
            run_client(key, registration, "--register")

        snapshot = saved.snapshot("enrolled")
        for label, counters in [("A", [1, 2]), ("B", [1])]:
            with snapshot.fork() as key:
                if key.status().capabilities.backend != backend:
                    raise RuntimeError("Unexpected backend")
                print("Fork", label, flush=True)
                for counter in counters:
                    run_client(key, registration, "--expect", str(counter))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", choices=["native", "picoem"])
    test_forks(parser.parse_args().backend)
```

</details>

```sh
python fork_login.py native
```

In the driver, `run_client`
[waits for the button request](input.md#python) and checks the process
exit code. Leaving `saved.start()` stops the key before the snapshot.
The inner loop deliberately stays on the same live fork.

## asyncio

Save this as `fork_login_async.py` beside the client and profile.
It uses `cfb_key.async_api` from the same Python package.

<details id="fork-login-async-py">
<summary><code>fork_login_async.py</code> — test isolated forks with asyncio</summary>

```python
"""Run two independent sign-in trials with the asyncio SDK."""

import argparse
import asyncio
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from cfb_key.async_api import Library

here = Path(__file__).resolve().parent


async def run_client(key, registration, *args):
    status = await key.wait("hid", timeout=30)
    app = None
    try:
        async with key.expect_prompt("presence", purpose="button", timeout=30) as seen:
            app = await asyncio.create_subprocess_exec(
                sys.executable, here / "fido_counter.py", status.hid, registration, *args
            )
        if not seen.value.request:
            raise RuntimeError("Missing request token")
        await key.presence().touch(request=seen.value.request, timeout=5)
        code = await asyncio.wait_for(app.wait(), timeout=30)
        if code:
            raise RuntimeError(f"FIDO client exited with {code}")
    finally:
        if app is not None and app.returncode is None:
            app.kill()
            await app.wait()


async def test_forks(backend, registration):
    async with Library.temporary() as library:
        saved = await library.create("alice", backend=backend, profile=here / "usb.toml")
        async with saved.start() as key:
            await run_client(key, registration, "--register")

        snapshot = await saved.snapshot("enrolled")
        for label, counters in [("A", [1, 2]), ("B", [1])]:
            async with snapshot.fork() as key:
                if (await key.status()).capabilities.backend != backend:
                    raise RuntimeError("Unexpected backend")
                print("Fork", label, flush=True)
                for counter in counters:
                    await run_client(key, registration, "--expect", str(counter))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", choices=["native", "picoem"])
    with TemporaryDirectory() as folder:
        asyncio.run(test_forks(parser.parse_args().backend, Path(folder) / "alice.bin"))
```

</details>

```sh
python fork_login_async.py native
```

`create` and `snapshot` return awaitables. `start` and `fork` give
you async context managers. Keep the two trials sequential on a shared
USB host. The application and the button handler can still make
progress concurrently within one trial.

## TypeScript

Set up the [ES module project](node.md#install-in-another-project).
Save the driver as `fork-login.ts`. Compile it beside
`fido_counter.py` and `usb.toml`. If needed, set `PYTHON` to the
interpreter that has `fido2` installed.

<details id="fork-login-ts">
<summary><code>fork-login.ts</code> — test isolated forks from TypeScript</summary>

```ts
import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { mkdtemp, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"
import { promisify } from "node:util"
import { Library, type Device, type Status } from "@cfb-key/sdk"

const run = promisify(execFile)
const client = fileURLToPath(new URL("./fido_counter.py", import.meta.url))
const profile = fileURLToPath(new URL("./usb.toml", import.meta.url))

async function answer(key: Device, before: Status, signal: AbortSignal) {
  for await (const event of key.events(before, { signal })) {
    if (event.attachment !== before.attachment) throw new Error("USB changed")
    if (event.event !== "prompt") continue
    const { kind, purpose, request } = event
    if (kind !== "presence" || purpose !== "button" || !request) {
      throw new Error("Expected a button prompt")
    }
    await key.control(k => k.request("touch", { request }, signal), signal)
    return
  }
  throw new Error("No button prompt")
}

async function runClient(key: Device, registration: string, ...args: string[]) {
  const before = await key.ready({ timeout: 30_000 })
  assert.ok(before.hid)
  const stop = new AbortController()
  const signal = AbortSignal.any([stop.signal, AbortSignal.timeout(30_000)])
  const app = run(process.env.PYTHON ?? "python",
    [client, before.hid, registration, ...args], { signal })
  const touch = answer(key, before, signal)
  try {
    const [{ stdout }] = await Promise.all([app, touch])
    process.stdout.write(stdout)
  } finally {
    stop.abort()
    await Promise.allSettled([app, touch])
  }
}

const backend = process.argv[2]
if (backend !== "native" && backend !== "picoem") throw new Error("Choose native or picoem")

const folder = await mkdtemp(join(tmpdir(), "rp-"))
try {
  const registration = join(folder, "alice.bin")
  const library = await Library.temporary()
  try {
    const saved = await library.create("alice", { backend, profile })
    const owner = await saved.start()
    try {
      await runClient(owner.device, registration, "--register")
    } finally {
      await owner.close()
    }

    const snapshot = await saved.snapshot("enrolled")
    for (const [label, counters] of [["A", [1, 2]], ["B", [1]]] as const) {
      const fork = await snapshot.fork()
      try {
        assert.equal((await fork.device.status()).backend, backend)
        console.log("Fork", label)
        for (const count of counters) {
          await runClient(fork.device, registration, "--expect", String(count))
        }
      } finally {
        await fork.close()
      }
    }
  } finally {
    await library.close()
  }
} finally {
  await rm(folder, { recursive: true, force: true })
}
```

</details>

```sh
npx tsc --strict --target ES2022 --module NodeNext --types node fork-login.ts
node fork-login.js native
```

`runClient` starts the application and [answers its exact request](input.md#typescript).
Each `finally` closes the resource created just above it. Closing the
outer library while a saved key is running can fail with `busy`.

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
[pin.toml](../profiles.md#give-alice-a-test-pin) in the working directory. Create one
configured key and a blank target. Restore the configured state to
`spare`, then undo the change using the exact backup ID returned by
restore. Both programs compare the stored file hashes after **each**
operation and require the target device ID to stay the same.

**Python.** Save as `undo.py` and run `python undo.py native`.

```python
import sys
from cfb_key import Library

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
import { Library, type Snapshot } from "@cfb-key/sdk"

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

Save this as `reopen.py` in a project with the Python SDK and [PC/SC support](../integrations.md#select-piv-with-pcsc).

<details id="reopen-py">
<summary><code>reopen.py</code> — reopen HID and PC/SC after a disconnect</summary>

```python
"""Reopen the exact FIDO path and PC/SC reader after a local reconnect."""

import argparse
import os
import time

from fido2.ctap2 import Ctap2
from fido2.hid import list_descriptors, open_device
from cfb_key import Emulator
from smartcard.System import readers


def hid_path(status):
    if not status.hid:
        raise RuntimeError("Missing FIDO path")
    return status.hid.encode() if os.name == "nt" else status.hid


def probe(status):
    with open_device(hid_path(status)) as device:
        if not Ctap2(device).info.versions:
            raise RuntimeError("Empty GetInfo response")

    matches = [reader for reader in readers() if str(reader) == status.reader]
    if len(matches) != 1:
        raise RuntimeError("Expected one matching PC/SC reader")
    card = matches[0].createConnection()
    card.connect()
    try:
        aid = bytes.fromhex("A000000308000010000100")
        _, sw1, sw2 = card.transmit([0, 0xA4, 4, 0, len(aid), *aid])
        if (sw1, sw2) != (0x90, 0):
            raise RuntimeError(f"PIV SELECT failed: {sw1:02X}{sw2:02X}")
    finally:
        card.disconnect()
    print("Attachment", status.attachment, "GetInfo OK, PIV SELECT 9000")


def wait_removed(old):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        paths = {device.path for device in list_descriptors()}
        if hid_path(old) not in paths and old.reader not in map(str, readers()):
            print("Old HID path and reader gone")
            return
        time.sleep(0.1)
    raise TimeoutError("Host still lists an old interface")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", choices=["native", "picoem"])
    with Emulator(parser.parse_args().backend, pcsc=True) as key:
        first = key.wait("reader", timeout=30)
        probe(first)
        with key.expect_event("disconnected", timeout=30):
            key.disconnect()
        wait_removed(first)
        key.connect()
        next_status = key.wait("reader", timeout=30)
        if next_status.session != first.session or next_status.attachment <= first.attachment:
            raise RuntimeError("Expected a new connection to the same key")
        probe(next_status)
```

</details>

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
import { Emulator } from "@cfb-key/sdk"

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
