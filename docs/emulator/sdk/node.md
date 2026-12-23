<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# TypeScript and Node.js

Use Node.js 22 or later. In `tools/rs-key-sdk/node` run

```sh
npm ci
npm pack
```

Copy the tarball to your application's directory and install it there
with `npm install ./rs-key-sdk-3.0.0-rc.2.tgz`. Check the actual filename.
The package exports ES modules and TypeScript declarations. For
TypeScript use a project with `"type": "module"` and NodeNext module
resolution. The optional [Playwright integration](playwright.md) has
its own import path.

## Launch without a host driver

Put `rsk-emu` on PATH or pass `launcher`. Save as `probe.mjs` and run
`node probe.mjs`.

```js
import { Emulator } from "@rs-key/sdk"

const owner = await Emulator.start({ exportOnly: true })
try {
  const state = await owner.device.status(AbortSignal.timeout(5000))
  if (!state.listening) throw Error("USB export unavailable")
  console.log(state.backend, state.export_port)
} finally {
  await owner.close()
}
```

## Join a desktop session

Start `alice` with manual presence. Trigger registration or sign-in
while this helper is waiting.

```ts
import { Emulator, type Device } from "@rs-key/sdk"

async function answer(key: Device) {
  await key.presence().touch({ timeout: 30000 })
}

const observer = await Emulator.attach({ name: "alice" })
try {
  await answer(observer.device)
} finally {
  await observer.close()
}
```

The observer leaves the key running. For a private control endpoint use
`Emulator.attach(controlPath)`. Cancellation signals apply to an operation.
Always close the owner in `finally`. [Timeout units and subscriptions](input.md).
