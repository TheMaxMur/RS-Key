<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Repeat a test with isolated state

Copy [pin.toml](../profiles.md) beside the script. These three programs
run the same experiment without a USB driver. A temporary library holds
a saved key, a snapshot and two short-lived forks. Here `enrolled`
contains the configured PIN. To include a registration, use the
[registration step](#include-a-registration) before taking the snapshot.

## Python

```python
from rs_key import Library

with Library.temporary() as lib:
    saved = lib.create("alice", profile="pin.toml")
    snap = saved.snapshot("enrolled")
    for attempt in range(2):
        with snap.fork(export_only=True) as key:
            print(attempt, key.status().session)
```

## asyncio

```python
import asyncio
from rs_key.async_api import Library

async def main():
    async with Library.temporary() as lib:
        saved = await lib.create("alice", profile="pin.toml")
        snap = await saved.snapshot("enrolled")
        for attempt in range(2):
            async with snap.fork(export_only=True) as key:
                print(attempt, (await key.status()).session)

asyncio.run(main())
```

## TypeScript

```js
import { Library } from "@rs-key/sdk"

const lib = await Library.temporary()
try {
  const saved = await lib.create("alice", { profile: "pin.toml" })
  const snap = await saved.snapshot("enrolled")
  for (let attempt = 0; attempt < 2; attempt++) {
    const owner = await snap.fork({ exportOnly: true })
    try {
      console.log(attempt, (await owner.device.status()).session)
    } finally {
      await owner.close()
    }
  }
} finally {
  await lib.close()
}
```

Expect two distinct session IDs and no remaining key when the program
exits. To keep state between invocations, open `Library(home=path)` or
`new Library({home: path})` with a private directory. Use a new directory
per worker. On Windows choose an unused child path so the emulator
can create it with private permissions.

## Include a registration

Start the local site. After creating `saved`, use `with saved.start() as key`
on Python or `const owner = await saved.start()` on Node. Run the
registration through your application and answer its prompts. Close
the owner before the snapshot. For the login forks omit the export-only
option, use one copy at a time and keep the server's database available.
Each fork begins with the same counters. See [server state](../snapshots.md).

For unrelated devices use distinct USB identities. Match FIDO by
`status.hid` and PC/SC by `status.reader`. Keep the old handle until
you observe removal, close it and wait for a new attachment. A reused
path string alone cannot establish continuity. The client example in
`tests/compat/guest/examples` checks reconnection in a Linux guest.
[Choose a specific interface](../integrations.md).
