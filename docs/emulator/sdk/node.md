<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# TypeScript and Node.js

Use `@cfb-key/sdk` from Node.js 22 or later. You can start a key,
answer a browser prompt or run [a USB test with `node:test`](#test-usb-with-node-alone).
The package exports ES modules and TypeScript declarations. The
[Playwright integration](playwright.md) is optional.

## Install in another project

First install [`cfbk-emu`](../overview.md#start-here) and run
`cfbk-emu --version`. The npm package starts that executable. Pass
`launcher` to `Emulator.start` to select a different path.

Build the tarball from the root of the cfb-Key checkout.

```sh
cd tools/cfb-key-sdk/node
npm ci
npm pack
```

Copy the resulting `.tgz` to a new empty directory and run the
following commands there. Use the filename printed by `npm pack`.
If your project already uses ES modules, skip the first two commands.

```sh
npm init -y
npm pkg set type=module
npm install ./cfb-key-sdk-3.0.0-rc.2.tgz
```

JavaScript users can run the probe now. For the TypeScript examples
also install the compiler and Node types in your project.

```sh
npm install --save-dev typescript @types/node
```

The commands below assume a directory without a `tsconfig.json`.
With `"type": "module"`, each `.ts` file compiles to an ES module
with the extension `.js`. For a CommonJS project keep this example in
its own directory so the package setting only applies to the example.

## Launch without a host driver

Save as `probe.mjs` and run `node probe.mjs`. Leave the USB export
unattached for this check.

```js
import { Emulator } from "@cfb-key/sdk"

const owner = await Emulator.start({ exportOnly: true })
try {
  const key = owner.device
  const status = await key.status(AbortSignal.timeout(5_000))
  if (!status.listening) throw new Error("Missing USB export")
  console.log(status.backend, "ready:", status.ready)

  const row = await key.expectEvent("step", signal => key.step(signal),
    { timeout: 5_000 })
  console.log("Observed step", row.seq)
} finally {
  await owner.close()
}
```

Expect `native ready: false` and an observed step number. The key is
listening for a USB importer. `status()` and `step()` work through the
control endpoint. `expectEvent` starts watching before calling the
function that inserts the marker. Pass its signal to the operation so
both share the deadline. Node timeouts are in **milliseconds**.

## Test USB with Node alone

Save the test below as `reconnect.test.ts`. It needs [local USB import](../overview.md#start-here) and a build with
[Native and Picoem](../backends.md). Check `cfbk-emu doctor` first.
On Linux, if the USB/IP client requires the configured sudo helper,
add `sudoUsbip: true` to the options passed to `Emulator.start`.

<a id="reconnect-test-ts"></a>

**`reconnect.test.ts`**

```ts
import assert from "node:assert/strict"
import { test } from "node:test"
import { Emulator } from "@cfb-key/sdk"

for (const backend of ["native", "picoem"] as const) {
  test(backend + " reopens FIDO on the same key", async () => {
    const owner = await Emulator.start({ backend })
    try {
      const key = owner.device
      const first = await key.ready({ timeout: 30_000 })
      assert.ok(first.hid)

      await key.disconnect()
      const unplugged = await key.status()
      assert.equal(unplugged.usb, false)
      assert.equal(unplugged.hid, null)

      await key.connect()
      const next = await key.ready({ timeout: 30_000 })
      assert.equal(next.session, first.session)
      assert.ok(next.attachment > first.attachment)
      assert.ok(next.hid)
    } finally {
      await owner.close()
    }
  })
}
```

```sh
npx tsc --strict --target ES2022 --module NodeNext --types node reconnect.test.ts
node --test --test-reporter=spec reconnect.test.js
```

[![node:test passes both USB reconnect tests with zero failures and zero skips](../../images/emulator/sdk-reconnect.png)](../../images/emulator/sdk-reconnect.png)

The **session** stays the same and the **attachment** increases.
While unplugged, `hid` is `null`. After reconnect, open the new
`next.hid` even if its text matches `first.hid`. The OS may reuse a
path. This test checks discovery. Use the next example to send an
actual FIDO request.

## Register and sign in

Save `sdk-login.ts` below and the sample application
[check_key.py](../existing-tests.md#check-key-py) together. TypeScript drives the
key. The application uses Python and `fido2` so you can compare the
result with the [same client driven from Python](python.md#register-and-sign-in).
Only this example needs Python.

<details id="sdk-login-ts">
<summary><code>sdk-login.ts</code> — drive a FIDO application from TypeScript</summary>

```ts
import { execFile } from "node:child_process"
import { fileURLToPath } from "node:url"
import { promisify } from "node:util"
import { Emulator, type Device } from "@cfb-key/sdk"

const run = promisify(execFile)
const client = fileURLToPath(new URL("./check_key.py", import.meta.url))

async function answer(key: Device, signal: AbortSignal) {
  await key.presence().touch({ signal, timeout: 30_000 }) // Registration
  await key.presence().touch({ signal, timeout: 30_000 }) // Sign-in
}

const backend = process.argv[2]
if (backend !== "native" && backend !== "picoem") {
  throw new Error("Choose native or picoem")
}

const owner = await Emulator.start({ backend, record: "runs" })
try {
  const key = owner.device
  const status = await key.ready({ timeout: 30_000 })
  if (!status.hid) throw new Error("Missing FIDO HID interface")
  console.log(backend, "attachment", status.attachment)
  await key.step()

  const stop = new AbortController()
  const app = run(process.env.PYTHON ?? "python", [client, status.hid], { timeout: 90_000 })
  const buttons = answer(key, stop.signal)
  try {
    const [{ stdout }] = await Promise.all([app, buttons])
    process.stdout.write(stdout)
  } finally {
    stop.abort()
    if (app.child.exitCode === null && app.child.signalCode === null) app.child.kill()
    await Promise.allSettled([app, buttons])
  }
} finally {
  await owner.close()
}
console.log("Recording:", owner.recording)
```

</details>

Use a host with [direct FIDO HID access](../integrations.md#how-the-client-chooses-the-fido-device).
Keep the default manual button and close other applications that might
send requests. This script answers the next two button prompts on its key.
With a Python virtual environment active, run these commands.

```sh
python -m pip install "fido2>=2,<3"
npx tsc --strict --target ES2022 --module NodeNext --types node sdk-login.ts
node sdk-login.js native
```

Repeat with `node sdk-login.js picoem`. If the Python interpreter is
outside PATH, set `PYTHON` to its executable path. The script looks
for `check_key.py` beside the compiled `.js` file.

`execFile` starts the application with the current HID path. The
script starts answering prompts **before** awaiting the application.
`Promise.all` waits for both successes. Only then does the script
print the client's buffered output, including `Signature verified`.
Open the [recording under `runs`](python.md#read-the-result) to inspect
the requests.

If either promise rejects, the other may still be running. The inner
`finally` cancels pending input, stops a live client and waits for both
to settle. The outer `finally` closes the owner. A nonzero client exit
still fails the test, even if the device recorded two confirmations.

To use your own executable, replace the `run(...)` call, keep the HID
argument if your client accepts it and adjust `answer` to the prompts
your test expects.

## Join a desktop session

Open a manual button key named `alice` in the desktop app or run
`cfbk-emu start --name alice`. Save this helper as `answer.ts`.

```ts
import { Emulator, type Device } from "@cfb-key/sdk"

async function answer(key: Device) {
  await key.presence().touch({ timeout: 30_000 })
  console.log("Answered one button prompt")
}

const client = await Emulator.attach({ name: "alice" })
try {
  await answer(client.device)
} finally {
  await client.close()
}
```

```sh
npx tsc --strict --target ES2022 --module NodeNext --types node answer.ts
node answer.js
```

Within 30 seconds choose **Register** on the
[local site](../first-key.md#start-the-sample-site). For sign-in,
run `node answer.js` again and choose **Sign in**. Check the user on
the site. `client.close()` leaves the key running. Verify with
`cfbk-emu status alice`. If you started a temporary key for this
exercise, finish with `cfbk-emu stop alice`.

For a private endpoint use `await Emulator.attach(controlPath)`.
The same `answer` function accepts a `Device` from either source.

## Cancel an observation

Save as `cancel.ts`. The callback aborts its own observation before
any marker is sent. The catch block accepts only that cancellation.
A timeout or a lost session still fails the script.

```ts
import { Emulator } from "@cfb-key/sdk"

const owner = await Emulator.start({ exportOnly: true })
try {
  const key = owner.device
  const cancel = new AbortController()
  try {
    await key.expectEvent("step", () => cancel.abort(),
      { signal: cancel.signal, timeout: 5_000 })
    throw new Error("Unexpected step")
  } catch (error) {
    if (error !== cancel.signal.reason) throw error
    console.log("Observation cancelled")
  }
  console.log("Still listening:", (await key.status()).listening)
} finally {
  await owner.close()
}
```

```sh
npx tsc --strict --target ES2022 --module NodeNext --types node cancel.ts
node cancel.js
```

Expect `Observation cancelled` and `Still listening: true`. Use a new
controller for a new operation. Aborting cannot recall a touch that
already reached the device. [Inspect the pending request](input.md)
before deciding whether to send another.
