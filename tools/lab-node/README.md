<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# @rs-key/lab

Local TypeScript and Node.js client for RS-Key Lab. Requires Node.js 22+
and a matching `rs-key-lab` on PATH. From this directory use `npm ci`,
`npm test` and `npm pack`. Install the tarball in the consuming project.

```js
import { Session } from "@rs-key/lab"

const lab = await Session.create()
try {
  const run = await lab.exec(["ls", "/dev"])
  const [result] = await run.toSucceed()
  console.log(result.stdout.toString())
} finally {
  await lab.close()
}
```

For host attachment install your system's USB/IP client separately.
The optional `@rs-key/lab/playwright` entry point needs `@playwright/test`.
See [the guide](https://github.com/TheMaxMur/RS-Key/blob/develop/docs/lab/node.md)
for examples and browser limitations.
