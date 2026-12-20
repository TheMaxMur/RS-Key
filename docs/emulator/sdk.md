<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# RS-Key SDK

One SDK gives you two ways to work. Use `Emulator` to start a single key
or attach to one. Use `Lab` to manage commands, environments and results.
Both give you the same `Device` type, so a helper that confirms a prompt
works in either workflow. Install one package for your language.

Keep your existing test runner and USB library. Put
[`rsk-emu` on PATH](overview.md). Use a client to control the virtual
hardware while your application handles the protocol. You can also use
[JSON directly](control.md#use-the-local-api-without-a-library).

## Python

From the checkout, run `python -m pip install ./tools/lab-sdk`. For a separate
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

For an existing key start `rsk-emu gui --control control/key`. Make
`control` with mode 0700 first. Use
**Return control** in the window if it holds input. Start a registration
in your app, then run the test below while the request is pending.

```python
from pathlib import Path
from rs_key import Device, Emulator, Lab

def confirm(key: Device):
    key.presence().touch()

with Emulator.attach(Path("control/key")) as key:
    confirm(key)
```

Closing a borrowed client leaves the key running. Take control again
in the window. To manage a persistent key yourself, pass `store=Path("demo")`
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

With Node.js 22 or later, build the SDK in `tools/lab-node`.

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
tarball. In a TypeScript test, the same helper can take a device from
either owner. Wait for a prompt in your own application before calling it.

```ts
import { Emulator, Lab, type Device } from "@rs-key/sdk"

async function confirm(key: Device) {
  await key.presence().touch()
}
```

## Let Lab manage a command

Choose `nix shell .#rs-key-lab-host` for direct Linux or macOS runs.
For a fresh key per command, run `rs-key-lab with-key -- make test`.
To run against the same connected key as the window, use

```sh
rs-key-lab --attach control/key with-key -- make test
```

A borrowed command inherits the current profile, connection and input
policy. Lab reports a lost attachment if the owner reconnects during the
command. It leaves the key running after the command exits.

To hand the next run to [Lab](../lab/sdk.md), keep the same SDK and
reuse `confirm` above. Start a registration in your app once the new
key is attached.

```python
with Lab().environment() as env:
    key = env.add_key("login", manual=True)
    confirm(key)
```

Use `env.attach_key("login", Path("control/key"))` to borrow the window's
key instead. Choose [the full Lab launcher](../lab/install.md) when
your test needs an isolated guest or an OCI image.

## Install only what you use

| Task | What needs to be available |
|---|---|
| Start a key | The SDK, `rsk-emu` and the OS USB client for host attachment |
| Control an existing key | The SDK and access to its local control endpoint |
| Run a command with Lab | The same SDK and `rs-key-lab` |
| Use a managed guest | The full Lab environment or its Docker launcher |
| Use framework fixtures | Add [pytest](../lab/pytest.md) or [Playwright](../lab/node.md) separately |

## Upgrade a local preview

For Python, use a fresh virtual environment or uninstall the old
`rs-key-emu` and `rs-key-lab` wheels **before** installing `rs-key-sdk`.
They previously owned some of the same files. Old `rs_key_emu` and
`rs_key_lab` imports continue to work. Both old Nix SDK names now
resolve to the same `rs-key-sdk` output.

For Node, switch imports to `@rs-key/sdk` and `@rs-key/sdk/playwright`.
To keep existing imports, run `npm run pack:compat` in `tools/lab-node`
and install the three resulting tarballs together. The `@rs-key/emu` and
`@rs-key/lab` compatibility packages forward to one installed SDK.
