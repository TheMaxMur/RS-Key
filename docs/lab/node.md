<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Node.js and Playwright Test

Use Node.js 22 or newer and the [launcher](install.md) from the same
checkout. Both the TypeScript declarations and the ES modules ship in
`@rs-key/sdk`. The package uses the local launcher and Control API v1.
You can run Node without Playwright or a browser.

For direct control without the Lab launcher, see
[`Emulator` in the same SDK](../emulator/sdk.md#typescript-and-nodejs).
To borrow an existing owner in a Lab environment, use
`await env.attachKey("login", controlPath)`.

## Install from a local checkout

In `tools/lab-node` run

```sh
npm ci
npm test
npm pack
```

Copy the resulting tarball into your own test directory. From there run

```sh
npm install --save-dev ./rs-key-sdk-3.0.0-rc.2.tgz
```

## Run a client

Save as `check.mjs` and run `node check.mjs`. This starts one managed
Linux guest, checks the exit status and prints its device list.

```js
import { Session } from "@rs-key/sdk"

const lab = await Session.create({ backend: "native" })
try {
  const run = await lab.exec(["ls", "/dev"])
  const [result] = await run.toSucceed({ timeout: 180_000 })
  console.log(result.stdout.toString())
} finally {
  await lab.close()
}
```

Use `lab.run("my-tests")` for a Linux image. To execute a local command,
set up [Linux](linux.md) or [macOS](macos.md) USB/IP and use
`lab.withKey(["node", "my-client.mjs"])`. A host client should open
`process.env.RSK_LAB_HID`. Select one backend per session. A second
command in a session reuses the device store.

Use `run.wait()` for expected client errors. A client exiting 125 is
still a client result. A broken launcher, missing round or lost owner
throws. Inspect `RunError.results` for completed rounds. Timeouts use
milliseconds. Pass an `AbortSignal` with `{ signal }` to interrupt a wait.
Choose `trace: "on", artifacts: "reports"` to keep [local traces](traces.md)
under `run.directory`. Keep stdout, stderr and state files private.

## Attach a key to Playwright Test

Install `@playwright/test` separately. This first test needs a working
host attachment. It exercises the fixture without starting a browser.

```ts
import { test, expect } from "@rs-key/sdk/playwright"

test.use({ keyOptions: { backend: "native", manual: true, trace: "on" } })

test("reconnect", async ({ securityKey }) => {
  const key = securityKey
  const off = await key.expectEvent("disconnected", () => key.disconnect())
  const on = await key.expectEvent("ready", () => key.connect())
  expect(on.attachment).toBeGreaterThan(off.attachment)
})
```

Save the file as `key.spec.ts`. Start with one worker so a browser can
only see one virtual key.

```sh
npx playwright test key.spec.ts --workers=1 --timeout=180000
```

The fixture creates a key per test attempt. In the report, expand
**Attach virtual USB key** for USB metadata, the worker and the attempt.
Expand **Detach virtual USB key** for the optional Lab trace. Playwright
versions without step attachments list both under the test. With `trace: "retain-on-failure"` it keeps that trace for
unexpected outcomes. Browser tracing and screenshots are separate. They
can include private data.

## Connect your page

Run the browser and the USB controller in the same OS. For a host test
both run on the workstation. For a guest test put your browser, page
driver and local test server in the guest image. Use the SDK outside the
guest to control the command. A browser on the host cannot use a key
attached only to the guest.

In a test requesting both `page` and `securityKey`, start the wait before
the click that initiates registration. The click must return without
waiting for registration to finish.

```ts
await securityKey.expectEvent("waiting", () =>
  page.getByRole("button", { name: "Register" }).click()
)
await securityKey.presence().touch()
await expect(page.getByText("Registration verified")).toBeVisible()
```

Use an isolated local RP. Repeat for authentication. Check the challenge,
origin, credential, signature and required UP/UV flags on the server.
Assert a rejection on the server for a denied request. A touch alone
does not establish UV. A system chooser may require human input. Browser
virtual-authenticator APIs would test a different device.

After a denial, wait for the page to report the result and confirm that
the RP created neither a registration nor a session. Check the current
prompt before starting another operation. Reconnecting can return the
display to onboarding. A new USB attachment does not tell you whether
the browser has reopened it. In a controlled OCI run, Lab refreshes
the kernel names visible to the browser. If you manage your own
container, a bind mount of one HID node can still refer to the removed
device. See [the browser results](compatibility.md).


## Timeouts

Use milliseconds. `expectEvent` waits for both the event and your action
within one timeout. Pass its signal through to cancellable work.

```ts
await key.expectEvent("disconnected", signal => key.disconnect(signal), {timeout: 5000})
```

An action that ignores the signal can keep running after the rejection.
The locator waits for a busy input lease while the same request remains
active. It sends a tap or PIN only once.

## Choose when to change the connection

Use `after` to arm a transition before the application starts. The
trigger and transition share a deadline. Timeouts and delays are in
milliseconds. The transition checks the attachment again before sending.

```ts
import { after } from "@rs-key/sdk"

await after(key, "waiting", "disconnect", signal => runClient(signal),
            { delay: 150, timeout: 5000 })
```

`new Lab().environment()` owns host keys and their clients. Use
`await env.addKey("left")`, `env.key("left")` and
`await env.run(["my-client"], "left")`. For concurrent applications use
`await env.start(argv, name)`, then await the returned client's `done`
promise. Close the environment in `finally`. For a fixed batch inside one
guest, `await session.execMany([["true"], ["false"]])` returns one run
that stops on the first failure.

## Keep the guest open

```ts
import { Session } from "@rs-key/sdk"

const session = await Session.create({timeout: 300000})
try {
  const guest = await session.guest()
  try {
    const first = await guest.exec(["uname", "-m"])
    if (first.code !== 0) throw new Error("uname failed")
    const next = await guest.exec(["test", "-d", "/sys/bus/usb"])
    if (next.code !== 0) throw new Error("USB bus unavailable")
  } finally {
    await guest.close()
  }
} finally {
  await session.close()
}
```

Start `guest.exec(argv)` without awaiting it when you need to respond to
a prompt first. Await the promise before sending the next command. See
[guest limits and cleanup](environments.md#decide-what-to-run-next-in-the-same-vm).

To share an existing key with a Playwright test, set
`test.use({keySocket: process.env.LAB_TEST_SOCKET})` with an explicit
Control API v1 socket. The fixture attaches to that owner, which manages
the trace and shutdown. Run the browser where the virtual USB device is
attached. An attached fixture does not forward USB to another OS.
