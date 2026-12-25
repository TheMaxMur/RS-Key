<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# cfb-Key SDK for TypeScript and Node.js

Use Node.js 22 or later. Run `npm ci`, `npm test` and `npm pack` in this
directory. Install the `cfb-key-sdk` tarball in the consuming project.

Set up the OS USB client and put `cfbk-emu` on PATH for a single key.
Your own tests can use it without Docker, QEMU or Playwright.

```js
import { Emulator } from "@cfb-key/sdk"

const owner = await Emulator.start()
try {
  console.log((await owner.device.status()).hid)
} finally {
  await owner.close()
}
```

Only `@cfb-key/sdk/playwright` needs `@playwright/test`.
See [how to attach to a running key](https://github.com/cofob/cfb-Key/blob/develop/docs/emulator/sdk/node.md).
