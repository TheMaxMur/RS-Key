<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# RS-Key SDK

Use `Emulator` to start a virtual key or attach to a running one.
Both paths give you a `Device`. Install one package for your language.

Keep your existing test runner and USB library. Put
[`rsk-emu` on PATH](overview.md). Use a client to control the virtual
hardware while your application handles the protocol. You can also use
[JSON directly](control.md#use-the-local-api-without-a-library).

On Windows the SDK launches `rsk-emu.exe` directly. Python and Node wait
for the launcher's response and exit even when the running key inherits
its output handles. Concurrent Python clients can wait for a busy named
pipe within the request timeout. A command already sent is never replayed.
On shutdown the owner gives the client up to two seconds to read the
`stop` reply before closing the Windows pipe.

For a slow first boot, use `Emulator("picoem", timeout=600)` in Python
or `await Emulator.start({backend: "picoem", timeoutSeconds: 600})` in
TypeScript. Both settings take whole seconds from 1 to 3600. Python
defaults to 420 seconds. Node follows the CLI defaults of 90 seconds for
native and 420 for picoem.

On a display board, the control socket can appear before the first USB
connection. If your profile starts at the welcome screen, handle it
before opening the browser page. Wait for the local USB interface before
asking the browser to register a credential. Node uses milliseconds for
these two waits.

```ts
await key.selection("onboarding").choose("skip", {timeout: 180000})
await key.ready({timeout: 120000})
```

Once attached, a disconnect or a different device session invalidates
the current prompt. Read the new prompt before deciding whether to act.
An action's timeout includes the wait for the matching prompt and for
input ownership. Increasing it above the default three minutes also
extends the wait for the prompt.

## Check an attestation build

Use the matching ID from [Attestation profiles](control.md#attestation-profiles).
The SDK owns the device lifecycle. Your CTAP or WebAuthn client requests
registration and your RP verifies the signed statement. An enabled feature
alone cannot tell you which statement the RP received.

```python
from rs_key import Emulator

with Emulator("native", build_id=native_id, offline=True) as key:
    assert "pqc-self-attestation" in key.status().build["enabled"]
    key.wait("hid")
    # Run the registration and login with your client while this key is attached.
```

For async Python use `rs_key.async_api.Emulator`, `async with` and
`await key.status()`. In Node the same feature list is available on
the device status.

```ts
import { Emulator } from "@rs-key/sdk"

const owner = await Emulator.start({backend: "native", buildId: nativeId, offline: true})
try {
  const status = await owner.device.status()
  const enabled = status.build?.enabled
  if (!Array.isArray(enabled) || !enabled.includes("pqc-self-attestation")) {
    throw new Error("Expected a self-attestation build")
  }
  await owner.device.ready()
  // Keep the owner open for the entire browser ceremony.
} finally {
  await owner.close()
}
```

In CI without a host USB driver use the export-only example linked above.
Ordinary HID applications cannot discover a loopback export by themselves.

## Prepare a device build

For a standard key, skip this step. To use different device code, read
[Select a build](control.md#select-a-build) first. Both SDKs delegate
compilation and startup to your installed emulator. An explicit build
can run code from the selected sources.

```python
from rs_key import Emulator

variant = Emulator("native", features=["strict-up"])
print(variant.doctor(build=True))
build = variant.build()
with Emulator("native", build_id=build["build_id"], offline=True) as key:
    print(key.status())
```

With `from rs_key.async_api import Emulator`, await `doctor()` and `build()`
and use `async with`. For changes on disk, pass `source="./RS-Key"` to
the build and toolchain check. For a version, set `revision` on
`Emulator` or in the profile.

```ts
import { Emulator } from "@rs-key/sdk"

const options = { backend: "native" as const, features: ["strict-up"] }
console.log(await Emulator.doctor({ ...options, build: true }))
const build = await Emulator.build(options)
const owner = await Emulator.start({ buildId: build.build_id, offline: true })
try {
  console.log(await owner.device.status())
} finally {
  await owner.close()
}
```

For a checkout, use `Emulator.build(options, "./RS-Key")`. For a version,
include `revision` in the options. Keep the requested revision consistent
with the profile. A build for `both` returns separate `native` and `picoem`
objects. If only one succeeds, inspect `results` on the build error.

### Version matrix in your CI

On each runner, prepare both backends once per compatible commit.
Use a private cache on that host. Give each test a fresh key. Here
`exercise` is your own test function, and both profiles use the same
board and build settings.

```python
from rs_key import Emulator

def matrix(revisions, exercise):
    builds = {rev: Emulator("both", revision=rev).build() for rev in revisions}
    for rev, pair in builds.items():
        for backend, artifact in pair.items():
            for profile in ("default.toml", "pin.toml"):
                with Emulator(backend, build_id=artifact["build_id"],
                              profile=profile, offline=True) as key:
                    exercise(key, rev, backend, profile)
```

Use a profile containing only `version = 1` for `default.toml`. A
[Client PIN profile](control.md#choose-a-profile) adds initial state.
Choose repeats, timeouts and reporting in your existing test runner.

## Python

From the checkout, run `python -m pip install ./tools/rs-key-sdk/python`. For a separate
project, build a wheel and install it with Python 3.10 or later.

```sh
nix build '.#rs-key-sdk^dist' -o sdk
python -m pip install sdk-dist/*.whl
```

Start a temporary key, check the selected backend and simulate two
presses followed by a hold. The context manager stops its own key.

```python
from rs_key import Emulator

with Emulator("picoem", free_button=True) as key:
    print(key.capabilities().backend)
    key.button.click(count=2)
    key.button.hold(duration=1500)
    key.button.down()
    try:
        assert key.button.pressed()
    finally:
        key.button.up()
```

Use `hold` for a timed gesture. Separate `down` and `up` take a short
input lease. The controller releases the button if the lease expires.
The SDK releases its lease on close. A new USB attachment invalidates
the old gesture.

For an existing key, use its `control` path from `rsk-emu status`.
For the example below, first create `control` with mode 0700 and run
`rsk-emu start --control control/key`. Start a registration
in your app, then run the test below while the request is pending.

```python
from pathlib import Path
from rs_key import Device, Emulator

def confirm(key: Device):
    key.presence().touch()

with Emulator.attach(Path("control/key")) as key:
    confirm(key)
```

Closing a borrowed client leaves the key running. The desktop can still operate it. To manage a persistent key yourself, pass `store=Path("demo")`
to `Emulator`. After the context exits, call `owner.snapshot(Path("copy"))`
on the owner. Pass `restore=Path("copy")` to a new owner to start a copy.

For asyncio, use `async with` and await each operation.

```python
import asyncio
from rs_key.async_api import Emulator

async def main():
    async with Emulator(free_button=True) as key:
        await key.button.click()
        await key.disconnect()
        await key.connect()
        assert (await key.status()).usb

asyncio.run(main())
```

## TypeScript and Node.js

With Node.js 22 or later, build the SDK in `tools/rs-key-sdk/node`.

```sh
npm ci
npm pack
```

Copy the tarball to your project. Run
`npm install ./rs-key-sdk-3.0.0-rc.2.tgz` and save the following as
`key.mjs`. Run it with `node key.mjs`.

```js
import { Emulator } from "@rs-key/sdk"

const owner = await Emulator.start({ freeButton: true })
try {
  const key = owner.device
  console.log((await key.status()).backend)
  await key.button.click({ count: 2 })
  await key.button.hold(1500)
} finally {
  await owner.close()
}
```

Use `await Emulator.attach(controlPath)` for a borrowed client.
`close()` then releases the client only. Type declarations ship in the
tarball. In a TypeScript test, the same helper can take a new or
attached device. Wait for a prompt in your application before calling it.

```ts
import type { Device } from "@rs-key/sdk"

async function confirm(key: Device) {
  await key.presence().touch()
}
```

## Install only what you use

| Task | What needs to be available |
|---|---|
| Start a key | The SDK, `rsk-emu` and the OS USB client for host attachment |
| Control an existing key | The SDK and access to its local control endpoint |
| Use framework fixtures | Install pytest or Playwright separately |

## Work with a library

Use `Emulator(device="personal")` to start a saved device. Use
`Emulator.attach(name="personal")` to borrow it when it is already
running. The TypeScript equivalents are `Emulator.start({device: "personal"})`
and `Emulator.attach({name: "personal"})`. The library also accepts a
stable ID. Save that ID if a user may rename the device.

On Windows the SDK asks `rsk-emu` to create the temporary library in a
new subdirectory. This gives it private permissions even when the system
temp folder grants other users access. For a persistent library set
`RSK_EMU_HOME` to a new path and let the emulator create it. The launcher
leaves permissions on existing folders alone.

### Two attempts from one snapshot

These three standalone programs exercise the same workflow. Save one
as `trial.py` or `trial.mts`. Run it in an empty working directory with
the SDK installed and `rsk-emu` on PATH. The default device uses native.
The examples export USB on loopback, so they also work on a runner
without a USB/IP driver. Expect two distinct session IDs and no saved
key in your personal library.

Run `python trial.py` for either Python example. For TypeScript use
`node --experimental-strip-types trial.mts` with Node.js 22.6 or newer.
To check types separately, install `typescript` and `@types/node` in the
project and run `npx tsc --strict --target ES2022 --module NodeNext --types node --noEmit trial.mts`.

```python
from rs_key import Library

with Library.temporary() as library:
    saved = library.create("source")
    baseline = saved.snapshot("prepared")
    saved.delete(confirm=True)
    for _ in range(2):
        with baseline.fork(export_only=True) as key:
            status = key.status()
            assert status.listening
            print(status.session)
```

```python
import asyncio
from rs_key import async_api

async def main():
    async with async_api.Library.temporary() as library:
        saved = await library.create("source")
        baseline = await saved.snapshot("prepared")
        await saved.delete(confirm=True)
        for _ in range(2):
            async with baseline.fork(export_only=True) as key:
                status = await key.status()
                assert status.listening
                print(status.session)

asyncio.run(main())
```

```ts
import { Library } from "@rs-key/sdk"

const library = await Library.temporary()
try {
  const saved = await library.create("source")
  const baseline = await saved.snapshot("prepared")
  await saved.delete(true)
  for (let i = 0; i < 2; i++) {
    const owner = await baseline.fork({exportOnly: true})
    try {
      const status = await owner.device.status()
      if (!status.listening) throw new Error("USB export unavailable")
      console.log(status.session)
    } finally {
      await owner.close()
    }
  }
} finally {
  await library.close()
}
```

### Use an existing USB test

1. On a runner with the USB driver, remove `export_only=True` or
   `{exportOnly: true}`. Choose a backend when creating the source.
   To prepare a fresh device from your project settings, pass
   `profile="key.toml"` or `{profile: "key.toml"}` to `create`.
2. Before taking the snapshot, start the source with `saved.start()`.
   Wait for `key.wait().hid` in Python or `(await owner.device.ready()).hid`
   in TypeScript. Register the credential with your application. Stop
   the source by leaving its context or closing that owner.
3. Save the matching application test data. Create a snapshot for each
   backend. Each attempt should use a separate fork and a matching copy
   of the application data. Wait for the new HID path on each connection.
4. Let the framework schedule retries. Keep its failure reports outside
   the temporary library. Use a regular `Library()` and
   `baseline.create("debugging")` if you want to keep a working copy.

### Hand input to another client

A second client can read status while a test controls input. Hold
`with key.control():` in Python, `async with key.control():` in asyncio,
or `await key.control(async () => { /* input */ })` in TypeScript to
reserve input across several actions. The SDK renews the lease and
releases it when the block ends. Taking control from the desktop
invalidates that lease. Read the current prompt again before responding.

An input error with code `uncertain` means the key may already have acted.
The SDK tries a bounded status read when the caller's deadline permits.
Inspect the prompt and events before deciding what to do next. Neither
SDK retries input on a broken connection.

For interactive debugging, call `key.pause(timeout=60)` outside the
control block. Attached windows switch to **Events** once. Switch back to
**Workspace** for manual input. Choose **Actions → Resume**, or run
`rsk-emu resume personal` for a named key. Pause waits in the client.
The firmware clock keeps running. A different session, USB attachment or
request invalidates the paused step. Interactive pauses are disabled in CI.

Read `interrupted` on the saved key's status to check for an unclean
previous shutdown. On a display key, check `touch_pending` before starting
a separate tap. Both values are available through synchronous Python,
asyncio and TypeScript. Taking control ends the previous hold. A revoked
scope reports `stale` on exit unless the operation already failed or was
cancelled, in which case the original error propagates.

## Restore a baseline and keep the evidence

Set up a profile once with `rsk-emu prepare seed --profile pin.toml`.
Use `restore` for independent attempts. Use `cycle` to investigate
reconnection while keeping changes made since the start.

```python
from rs_key import Emulator

with Emulator(restore="seed") as key:
    folder = key.start_recording("reports")
    try:
        key.cycle(3)
        print(key.wait().hid)
        key.restore()
        print(key.wait().hid)
    finally:
        key.stop_recording()
    print(folder / "index.html")
```

For the entire session, pass `record="reports"` when creating the owner.
In TypeScript pass `{restore: "seed", record: "reports"}` and use
`await key.cycle(3)` and `await key.restore()`. To record a shorter interval
use `await key.startRecording("reports")` and `await key.stopRecording()`.
See [how to compare a repeat with the original](control.md#revisit-a-failure).

## Multiple devices and recordings

Open an independent owner for each key. Use the HID path from each
device when a client needs to distinguish them. Keep one owner per
writable store. These two instances start from the same snapshot.

```python
import json
from rs_key import Emulator

first = Emulator(restore="seed", auto=True, auto_touch_ms=500, record="reports")
with first as blue, Emulator(restore="seed") as green:
    assert blue.wait().hid != green.wait().hid
    blue.cycle()
    blue.restore()

report = json.loads((first.recording / "report.json").read_text())
archive = first.recording / "trace.zip"
print(report["complete"], archive)
```

Use `async with` and await each operation in Python's async API.
In TypeScript close each owner even if the second start fails.

```typescript
import { Emulator } from "@rs-key/sdk"
import { readFile } from "node:fs/promises"
import { join } from "node:path"

const blue = await Emulator.start({restore: "seed", auto: true, autoTouchMs: 500, record: "reports"})
try {
  const green = await Emulator.start({restore: "seed"})
  try {
    console.log((await blue.device.status()).hid, (await green.device.status()).hid)
    await blue.device.cycle()
    await blue.device.restore()
  } finally {
    await green.close()
  }
} finally {
  await blue.close()
}
const report = JSON.parse(await readFile(join(blue.recording!, "report.json"), "utf8"))
console.log(report.complete, join(blue.recording!, "trace.zip"))
```

For CCID-only profiles, Python's `expect(key).to_be_ready()` and Node's
`await key.ready()` wait for the card reader. In Python, use
`key.wait("reader")` for the PC/SC path or `key.wait("otp_hid")` for the
OTP keyboard. A bare `key.wait()` specifically requests FIDO HID.

## pytest

Install the wheel with its `pytest` extra. The plugin supplies a fresh
`rskey` fixture for each attempt. In a project with an existing test,
pass `rskey.wait().hid` to the application or let the OS enumerate the
virtual key. Here is a connection test.

```python
def test_reconnect(rskey):
    before = rskey.status()
    rskey.cycle()
    after = rskey.wait()
    assert after.session == before.session
    assert after.attachment > before.attachment
```

```sh
pytest --rskey-backend both --rskey-trace retain-on-failure --rskey-artifacts reports
```

Use `--rskey-trace on` to keep successful attempts too. Use
`on-first-retry` with a retry plugin that supplies `execution_count` to
record only the first retry. Playwright uses its own retry number. The default is
`off`. The plugin waits for teardown before deciding which reports to
keep. A setup or cleanup failure retains the HTML report and ZIP archive.
A skip or expected failure alone leaves neither. Inspect the
`rs-key-report` and `rs-key-trace` properties on the test result.
Use `--rskey-revision` or `--rskey-build-id` to select a prepared build
and `--rskey-cache` to locate it on a runner. Pass
`--rskey-restore seed` for a baseline matching the selected backend,
`--rskey-profile pin.toml` for a new key each time, or
`--rskey-snapshot prepared` for a named baseline. In Playwright the
corresponding option is `keyOptions: {snapshot: "prepared"}`.
`--rskey-socket` borrows an existing owner with its original settings.

## Playwright

Install `@playwright/test` in the consuming project. The optional fixture
uses the real USB path on the same machine as the browser.

```ts
import { test, expect } from "@rs-key/sdk/playwright"

test.use({keyOptions: {backend: "native", trace: "retain-on-failure"}})

test("USB reconnect", async ({ securityKey }) => {
  const before = await securityKey.ready()
  await securityKey.cycle()
  const after = await securityKey.ready()
  expect(after.attachment).toBeGreaterThan(before.attachment)
})
```

When tracing, the fixtures mark the first attempt as 1, the first retry as
2, and so on. In Inspector, select a step to compare the controller and
device state before and after the event. A missing interval is a gap in
the recording. Avoid inferring a successful action across a gap.

The framework owns the test, retry and browser. Each retained attempt has
an HTML report and ZIP attachment alongside its USB metadata. A passing
retry leaves the first failure intact. `rs-key-interval` links the test ID,
worker and retry to the device session and event sequence numbers. When a
test borrows a key, read events after `firstEvent` through `lastEvent`.
If the key disappears, `lastEvent` is null. Do not extend that interval
into the next test. In pytest, the `rs-key` property uses
`worker/attempt/session/start-end`, with `unknown` for a missing end.
The `rs-key-test` property holds a digest of the pytest node ID so the
device metadata does not repeat parameter values.
Use the same SDK client to start and finish a recording. Both plugins report export problems
separately as `rs-key-export-error`. This fixture
also works with a `page` fixture. A complete login test still needs to
check the application's result at the relying party.

## CI on a workstation or a dedicated runner

Install the OS client and the executable on the runner first. Check that
its user can import USB and access the HID devices. Keep the application
steps on the same machine. Give concurrent jobs distinct names and
record directories. The following snippets only manage the key. Pick
the test step in your project and keep cleanup in the same job.

**GitHub Actions** on a self-hosted runner

```yaml
steps:
  - run: rsk-emu start --name ci --auto --record reports
  # Insert the application's steps here.
  - if: always()
    run: rsk-emu stop --name ci
```

**GitLab CI** on a shell executor

```yaml
usb:
  script:
    - rsk-emu start --name ci --backend picoem --auto --record reports
    # Insert the application's steps here.
  after_script:
    - rsk-emu stop --name ci
  artifacts:
    when: always
    paths: [reports/]
```

**Jenkins** on a Unix agent

```groovy
stage('USB') {
  steps {
    sh 'rsk-emu start --name ci --auto --record reports'
    // Insert the application's steps here.
  }
  post {
    always {
      sh 'rsk-emu stop --name ci'
      archiveArtifacts artifacts: 'reports/**'
    }
  }
}
```

These examples assume an exclusive runner. On a shared machine use
the returned session ID with `stop --session`, or let the SDK scope the
owner. A hard-killed agent can miss cleanup. Inspect `rsk-emu list` and
verify the session before stopping any remaining key. A hosted runner's
driver support needs separate verification.
