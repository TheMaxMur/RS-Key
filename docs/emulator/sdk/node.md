<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# TypeScript and Node.js

Use `@rs-key/sdk` from Node.js 22 or later. You can start a key,
answer a browser prompt or run [a USB test with `node:test`](#test-usb-with-node-alone).
The package exports ES modules and TypeScript declarations. The
[Playwright integration](playwright.md) is optional.

## Install in another project

First install [`rsk-emu`](../overview.md#start-here) and run
`rsk-emu --version`. The npm package starts that executable. Pass
`launcher` to `Emulator.start` to select a different path.

Build the tarball from the root of the RS-Key checkout.

```sh
cd tools/rs-key-sdk/node
npm ci
npm pack
```

Copy the resulting `.tgz` to a new empty directory and run the
following commands there. Use the filename printed by `npm pack`.
If your project already uses ES modules, skip the first two commands.

```sh
npm init -y
npm pkg set type=module
npm install ./rs-key-sdk-3.0.0-rc.2.tgz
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
import { Emulator } from "@rs-key/sdk"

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

Save [reconnect.test.ts](../examples/reconnect.test.ts). This test
needs [local USB import](../overview.md#start-here) and a build with
[Native and Picoem](../backends.md). Check `rsk-emu doctor` first.
On Linux, if the USB/IP client requires the configured sudo helper,
add `sudoUsbip: true` to the options passed to `Emulator.start`.

```sh
npx tsc --strict --target ES2022 --module NodeNext --types node reconnect.test.ts
node --test --test-reporter=spec reconnect.test.js
```

```ts
{{#include ../examples/reconnect.test.ts:4:}}
```

[![node:test passes both USB reconnect tests with zero failures and zero skips](../../images/emulator/sdk-reconnect.png)](../../images/emulator/sdk-reconnect.png)

The **session** stays the same and the **attachment** increases.
While unplugged, `hid` is `null`. After reconnect, open the new
`next.hid` even if its text matches `first.hid`. The OS may reuse a
path. This test checks discovery. Use the next example to send an
actual FIDO request.

## Register and sign in

Save [sdk-login.ts](../examples/sdk-login.ts) and the sample application
[check_key.py](../examples/check_key.py) together. TypeScript drives the
key. The application uses Python and `fido2` so you can compare the
result with the [same client driven from Python](python.md#register-and-sign-in).
Only this example needs Python.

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

```ts
{{#include ../examples/sdk-login.ts:4:}}
```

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
`rsk-emu start --name alice`. Save this helper as `answer.ts`.

```ts
import { Emulator, type Device } from "@rs-key/sdk"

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
`rsk-emu status alice`. If you started a temporary key for this
exercise, finish with `rsk-emu stop alice`.

For a private endpoint use `await Emulator.attach(controlPath)`.
The same `answer` function accepts a `Device` from either source.

## Cancel an observation

Save as `cancel.ts`. The callback aborts its own observation before
any marker is sent. The catch block accepts only that cancellation.
A timeout or a lost session still fails the script.

```ts
import { Emulator } from "@rs-key/sdk"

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
