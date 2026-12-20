<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# RS-Key SDK for TypeScript and Node.js

Use Node.js 22 or later. Run `npm ci`, `npm test` and `npm pack` in this
directory. Install the `rs-key-sdk` tarball in the consuming project.

Set up the OS USB client and put `rsk-emu` on PATH for a single key.
Your own tests can use it without Lab, Docker, QEMU or Playwright.

```js
import { Emulator, Lab } from "@rs-key/sdk"

const owner = await Emulator.start()
try {
  console.log((await owner.device.status()).hid)
} finally {
  await owner.close()
}
```

Use the same package and imports to run a command in a managed guest.
Put the matching `rs-key-lab` launcher on PATH first.

```js
const session = await new Lab().session()
try {
  const run = await session.exec(["ls", "/dev"])
  const [result] = await run.toSucceed()
  console.log(result.stdout.toString())
} finally {
  await session.close()
}
```

Only `@rs-key/sdk/playwright` needs `@playwright/test`. See the
[SDK guide](https://github.com/TheMaxMur/RS-Key/blob/develop/docs/emulator/sdk.md)
for attachment and migration from earlier previews.
